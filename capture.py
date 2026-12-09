"""Read interface-qualified enhanced packets from a PCAPNG stream."""
from dataclasses import dataclass
from fractions import Fraction
import os
import struct
import tempfile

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


# ---------------------------------------------------------------------------
# Range-isolated, filtered export into a single renumbered PCAPNG section
# ---------------------------------------------------------------------------

EXPORT_ENDIAN = '<'
MAX_REGISTERED_END = 128 * 1024 * 1024
MAX_RANGE_COUNT = 64
MAX_ALLOWED_COUNT = 256


def _validate_export_arguments(ranges, allowed, start, stop):
    """Validate the public contract; every problem raises ValueError."""
    if not isinstance(ranges, (list, tuple)):
        raise ValueError('ranges must be a list or tuple of integer pairs')
    if not 1 <= len(ranges) <= MAX_RANGE_COUNT:
        raise ValueError('ranges must contain 1 to 64 segments')

    normalized = []
    expected_start = 0
    for number, pair in enumerate(ranges, 1):
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError(f'range {number} must be a (start, end) integer pair')
        lo, hi = pair
        if not isinstance(lo, int) or not isinstance(hi, int):
            raise ValueError(f'range {number} endpoints must be integers')
        if lo != expected_start:
            raise ValueError('ranges must start at 0 and be contiguous in order')
        if hi <= lo:
            raise ValueError(f'range {number} must be non-empty')
        normalized.append((lo, hi))
        expected_start = hi

    if normalized[-1][1] > MAX_REGISTERED_END:
        raise ValueError('registered ranges must end at or before 128 MiB')

    if not isinstance(allowed, (list, tuple)):
        raise ValueError('allowed must be a list or tuple of (segment, interface) pairs')
    if len(allowed) > MAX_ALLOWED_COUNT:
        raise ValueError('allowed may contain at most 256 pairs')

    allowed_set = set()
    for pair in allowed:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError('each allowed entry must be a (segment, interface) pair')
        segment, interface = pair
        if not isinstance(segment, int) or not isinstance(interface, int):
            raise ValueError('allowed pair members must be integers')
        if not 1 <= segment <= len(normalized):
            raise ValueError('allowed segment number is outside the registered ranges')
        if not 0 <= interface < MAX_INTERFACES:
            raise ValueError('allowed interface number is outside the original per-section limit')
        key = (segment, interface)
        if key in allowed_set:
            raise ValueError('allowed pairs must be distinct')
        allowed_set.add(key)

    def as_seconds(value, name):
        if isinstance(value, Fraction):
            return value
        if isinstance(value, int):
            return Fraction(value)
        raise ValueError(f'{name} must be an int or Fraction of seconds')

    start_time = as_seconds(start, 'start')
    stop_time = as_seconds(stop, 'stop')
    if not start_time < stop_time:
        raise ValueError('start must be strictly less than stop')

    return normalized, allowed_set, start_time, stop_time


class _BoundedReader:
    """Read from the caller's stream without ever crossing a range end.

    The underlying stream may return short reads; ``read_up_to`` loops over us,
    so no byte is lost and no read past ``hi`` is ever issued.
    """

    def __init__(self, source, lo, hi):
        self._source = source
        self.lo = lo
        self.hi = hi
        self.pos = lo
        self.early_eof = False

    def read(self, size=-1):
        if size is None or size < 0:
            size = self.hi - self.pos
        size = min(size, self.hi - self.pos)
        if size <= 0:
            return b''
        chunk = self._source.read(size)
        if not chunk:
            # The underlying stream reached EOF before the registered range end.
            self.early_eof = True
            return b''
        self.pos += len(chunk)
        return chunk


def _range_events(source, lo, hi):
    """Parse exactly one section inside ``[lo, hi)`` with the original checks.

    Yields ``('idb', interface_index, Interface)`` and
    ``('epb', Packet)`` events in file order.  Any structural problem (including
    a second Section Header Block, a bad trailer or an early end) raises
    ``CaptureError``; the caller decides that the whole range is undeliverable.
    """
    reader = _BoundedReader(source, lo, hi)
    source.seek(lo)

    endian = None
    remaining = None
    interfaces = []
    section_count = 0

    while True:
        header = read_up_to(reader, 8)
        if not header:
            if reader.early_eof or section_count == 0:
                raise CaptureError('unexpected end of source inside registered range')
            if remaining not in (None, 0):
                raise CaptureError('capture ended before declared section length')
            return
        if len(header) != 8:
            raise CaptureError('truncated block header')

        opening = header[:4] == SECTION
        prefix = b''
        if opening:
            section_count += 1
            if section_count > 1:
                raise CaptureError('more than one Section Header Block in registered range')
            if remaining not in (None, 0):
                raise CaptureError('section ended before its declared length')
            prefix = exact(reader, 4)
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

        chunk = prefix + exact(reader, size - 8 - len(prefix))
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
        elif kind == 1:
            if len(interfaces) >= MAX_INTERFACES:
                raise CaptureError('interface limit reached')
            config = interface_description(body, endian)
            interfaces.append(config)
            yield 'idb', len(interfaces) - 1, config
        elif kind == 6:
            packet = enhanced_packet(body, endian, 0, interfaces)
            yield 'epb', packet


def _resolution_symbol(ticks_per_second):
    """Inverse of the ``if_tsresol`` decoding used by ``interface_description``."""
    for symbol in range(256):
        ticks = 2 ** (symbol & 127) if symbol & 128 else 10 ** symbol
        if ticks == ticks_per_second:
            return symbol
    return None


def _output_section_header():
    # Length -1: the section length is unspecified, which packets() accepts and
    # which keeps the writer independent of the final payload sizes.
    body = struct.pack(EXPORT_ENDIAN + 'IHHq', 0x1A2B3C4D, 1, 0, -1)
    size = 12 + len(body)
    return (struct.pack(EXPORT_ENDIAN + 'II', 0x0A0D0D0A, size)
            + body + struct.pack(EXPORT_ENDIAN + 'I', size))


def _output_interface_block(config):
    """Rebuild one IDB in the output byte order, preserving timing semantics."""
    options = b''
    symbol = _resolution_symbol(config.ticks_per_second)
    if symbol is not None:
        value = bytes((symbol,))
        options += struct.pack(EXPORT_ENDIAN + 'HH', 9, len(value))
        options += value + b'\x00' * ((-len(value)) % 4)
    offset_value = struct.pack(EXPORT_ENDIAN + 'q', config.seconds_offset)
    options += struct.pack(EXPORT_ENDIAN + 'HH', 14, len(offset_value))
    options += offset_value
    options += struct.pack(EXPORT_ENDIAN + 'HH', 0, 0)  # end of options

    body = struct.pack(EXPORT_ENDIAN + 'HHI', config.link_type, 0, config.snap_length) + options
    size = 12 + len(body)
    return (struct.pack(EXPORT_ENDIAN + 'II', 1, size)
            + body + struct.pack(EXPORT_ENDIAN + 'I', size))


def _write_output_packet(out, output_interface, config, packet):
    """Write a minimal EPB whose timestamp reproduces ``packet.timestamp``."""
    raw_ticks = int((packet.timestamp - config.seconds_offset) * config.ticks_per_second)
    high = (raw_ticks >> 32) & 0xFFFFFFFF
    low = raw_ticks & 0xFFFFFFFF
    data = packet.data
    captured = len(data)
    padding = (-captured) & 3
    block_size = 32 + captured + padding

    out.write(struct.pack(EXPORT_ENDIAN + 'II', 6, block_size))
    out.write(struct.pack(EXPORT_ENDIAN + 'IIIII',
                         output_interface, high, low, captured, packet.original_size))
    out.write(data)
    if padding:
        out.write(b'\x00' * padding)
    out.write(struct.pack(EXPORT_ENDIAN + 'I', block_size))


def export_selected(source, ranges, allowed, start, stop, destination):
    """Export filtered EPBs from registered ranges as one PCAPNG section.

    Each registered range is adjudicated independently: a range without one
    complete validated PCAPNG 1.0 section (second section header, block/trailer
    failure or early EOF) is dropped wholesale and its 1-based number is
    returned.  Selected packets are written in source order to
    ``destination`` via a temporary file plus atomic replace; OSError from the
    source or the destination propagates and the existing destination is left
    untouched.  The caller's stream is never closed.
    """
    ranges, allowed_set, start_time, stop_time = _validate_export_arguments(
        ranges, allowed, start, stop)

    try:
        initial_position = source.tell()
    except OSError:
        initial_position = None

    # Pass 1: validate every registered range in isolation.  A CaptureError only
    # condemns that range; OSError from the stream propagates immediately.
    undeliverable = []
    healthy = []
    for number, (lo, hi) in enumerate(ranges, 1):
        try:
            for _event in _range_events(source, lo, hi):
                pass
        except CaptureError:
            undeliverable.append(number)
        else:
            healthy.append(number)

    destination_path = os.fspath(destination)
    parent = os.path.dirname(destination_path) or '.'
    temporary_path = None
    try:
        fd, temporary_path = tempfile.mkstemp(
            prefix='.capture-export-', suffix='.tmp', dir=parent)
        try:
            os.fchmod(fd, 0o644)
        except OSError:
            pass
        with os.fdopen(fd, 'wb') as out:
            out.write(_output_section_header())

            # Identity key -> output interface number, assigned by first
            # selection in (registration order, file order).
            interface_map = {}

            # Pass 2: re-read only the healthy ranges and stream the result.
            for number in healthy:
                lo, hi = ranges[number - 1]
                source_interfaces = []
                for event in _range_events(source, lo, hi):
                    if event[0] == 'idb':
                        source_interfaces.append(event[2])
                        continue

                    packet = event[1]
                    identity = (number, packet.interface)
                    if identity not in allowed_set:
                        continue
                    if not (start_time <= packet.timestamp < stop_time):
                        continue

                    if identity not in interface_map:
                        output_interface = len(interface_map)
                        interface_map[identity] = output_interface
                        config = source_interfaces[packet.interface]
                        out.write(_output_interface_block(config))
                    else:
                        output_interface = interface_map[identity]
                        config = source_interfaces[packet.interface]

                    _write_output_packet(out, output_interface, config, packet)

        os.replace(temporary_path, destination_path)
        temporary_path = None
    except BaseException:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
        raise

    if initial_position is not None:
        try:
            source.seek(initial_position)
        except OSError:
            pass

    return tuple(undeliverable)
