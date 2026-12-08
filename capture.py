"""Read interface-qualified enhanced packets from a PCAPNG stream."""
from dataclasses import dataclass
from fractions import Fraction
import struct

SECTION = b'\x0a\x0d\x0d\x0a'
MAX_BLOCK = 4 * 1024 * 1024
MAX_INTERFACES = 256


class CaptureError(ValueError):
    pass


@dataclass(frozen=True)
class Interface:
    link_type: int
    snap_length: int
    ticks_per_second: int = 10**6
    seconds_offset: int = 0


@dataclass(frozen=True)
class Packet:
    section: int
    interface: int
    link_type: int
    timestamp: Fraction
    original_size: int
    data: bytes


def read_up_to(stream, count):
    data = bytearray()
    while len(data) < count:
        part = stream.read(count - len(data))
        if not part:
            break
        data.extend(part)
    return bytes(data)


def exact(stream, count):
    data = read_up_to(stream, count)
    if len(data) != count:
        raise CaptureError('truncated block')
    return data


def options(raw, endian):
    offset = 0
    while offset < len(raw):
        if len(raw) - offset < 4:
            raise CaptureError('truncated option header')
        code, size = struct.unpack_from(endian + 'HH', raw, offset)
        offset += 4
        if code == 0:
            if size or offset != len(raw):
                raise CaptureError('invalid end of options')
            return
        padded = (size + 3) & ~3
        if offset + padded > len(raw):
            raise CaptureError('option exceeds block')
        yield code, raw[offset:offset + size]
        offset += padded


def interface_description(body, endian):
    if len(body) < 8:
        raise CaptureError('short interface description')
    link, _, snap = struct.unpack_from(endian + 'HHI', body)
    ticks, offset = 10**6, 0
    seen = set()
    for code, value in options(body[8:], endian):
        if code not in (9, 14):
            continue
        if code in seen:
            raise CaptureError('duplicate timestamp option')
        seen.add(code)
        if code == 9:
            if len(value) != 1:
                raise CaptureError('invalid timestamp resolution')
            symbol = value[0]
            ticks = 2**(symbol & 127) if symbol & 128 else 10**symbol
        else:
            if len(value) != 8:
                raise CaptureError('invalid timestamp offset')
            offset, = struct.unpack(endian + 'q', value)
    return Interface(link, snap, ticks, offset)


def enhanced_packet(body, endian, section, interfaces):
    if len(body) < 20:
        raise CaptureError('short enhanced packet')
    iface, high, low, captured, original = struct.unpack_from(endian + 'IIIII', body)
    if iface >= len(interfaces):
        raise CaptureError('unknown packet interface')
    config = interfaces[iface]
    end = 20 + ((captured + 3) & ~3)
    if (captured > original or end > len(body)
            or config.snap_length and captured > config.snap_length):
        raise CaptureError('invalid captured packet length')
    for _ in options(body[end:], endian):
        pass
    timestamp = Fraction((high << 32) + low, config.ticks_per_second) + config.seconds_offset
    return Packet(section, iface, config.link_type, timestamp, original, body[20:20 + captured])


def packets(stream):
    """Yield only validated Enhanced Packet Blocks. Other block types are skipped."""
    endian, section, remaining = None, 0, None
    interfaces = []
    while header := read_up_to(stream, 8):
        if len(header) != 8:
            raise CaptureError('truncated block header')
        opening = header[:4] == SECTION
        prefix = b''
        if opening:
            if remaining not in (None, 0):
                raise CaptureError('section ended before its declared length')
            prefix = exact(stream, 4)
            endian = {b'\x4d\x3c\x2b\x1a': '<', b'\x1a\x2b\x3c\x4d': '>'}.get(prefix)
            if endian is None:
                raise CaptureError('invalid section byte order')
        elif endian is None:
            raise CaptureError('expected a Section Header Block')
        kind, size = struct.unpack(endian + 'II', header)
        minimum = 28 if opening else 12
        if size < minimum or size > MAX_BLOCK or size % 4:
            raise CaptureError('invalid block size')
        if not opening and remaining is not None:
            if size > remaining:
                raise CaptureError('block exceeds declared section length')
            remaining -= size
        chunk = prefix + exact(stream, size - 8 - len(prefix))
        if struct.unpack_from(endian + 'I', chunk, len(chunk) - 4)[0] != size:
            raise CaptureError('mismatched block trailer size')
        body = chunk[:-4]
        if opening:
            major, minor, length = struct.unpack_from(endian + 'HHq', body, 4)
            if (major, minor) != (1, 0) or length < -1 or (length >= 0 and length % 4):
                raise CaptureError('unsupported section version or length')
            for _ in options(body[16:], endian):
                pass
            remaining = None if length == -1 else length
            interfaces.clear()
            section += 1
        elif kind == 1:
            if len(interfaces) >= MAX_INTERFACES:
                raise CaptureError('interface limit reached')
            interfaces.append(interface_description(body, endian))
        elif kind == 6:
            yield enhanced_packet(body, endian, section, interfaces)
    if section == 0:
        raise CaptureError('expected a Section Header Block')
    if remaining not in (None, 0):
        raise CaptureError('capture ended before declared section length')
