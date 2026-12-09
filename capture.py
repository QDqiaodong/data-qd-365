"""Read interface-qualified enhanced packets from a PCAPNG stream."""
from dataclasses import dataclass
from fractions import Fraction
import errno
import fcntl
import hashlib
import json
import os
import re
import shutil
import struct
import tempfile

SECTION = b'\x0a\x0d\x0d\x0a'
MAX_BLOCK = 4 * 1024 * 1024
MAX_INTERFACES = 256

# Reopenable circular archive limits (see capture.Archive).
MAX_SEGMENT_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_BYTES = 12 * 1024 * 1024
MAX_ARCHIVE_SEGMENTS = 64
MAX_PIN_IDS = 64
_RECEIVE_CHUNK = 64 * 1024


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


# ---------------------------------------------------------------------------
# Legacy classic-PCAP handover (pack_legacy) and annotation recycling
# (annotate_legacy)
# ---------------------------------------------------------------------------

LEGACY_MAX_SECTIONS = 16
LEGACY_MAX_INTERFACES = 32          # total interface descriptions per handover
LEGACY_MAX_PACKETS = 32768
LEGACY_MAX_INPUT = 96 * 1024 * 1024
LEGACY_MAX_CAPTURED = 1024 * 1024
LEGACY_MAX_MARKS = 32768
LEGACY_MAX_COMMENT = 64
LEGACY_MANIFEST_NAME = 'manifest.json'
LEGACY_MANIFEST_FORMAT = 'capture-legacy-bundle'
LEGACY_MANIFEST_LIMIT = 4 * 1024 * 1024
LEGACY_PCAP_MAGIC_NSEC = 0xA1B23C4D  # little-endian nanosecond classic PCAP
LEGACY_PCAP_MAJOR = 2
LEGACY_PCAP_MINOR = 4

_VOLUME_NAME_RE = re.compile(r's[1-9][0-9]*-i[0-9]+\.pcap')
_HEX_DIGITS = frozenset('0123456789abcdef')


class _MeteredSource:
    """Forward-only wrapper failing once more than ``limit`` bytes are read."""

    def __init__(self, source, limit):
        self._source = source
        self._limit = limit
        self.consumed = 0

    def read(self, size=-1):
        data = self._source.read(size)
        if data:
            self.consumed += len(data)
            if self.consumed > self._limit:
                raise CaptureError('capture exceeds the 96 MiB handover limit')
        return data


def _legacy_split_timestamp(timestamp):
    """Exact ``(seconds, nanoseconds)`` classic PCAP fields for ``timestamp``.

    The time must be non-negative, below 2**32 seconds and an exact whole
    number of nanoseconds; anything else raises :class:`CaptureError`.
    """
    total = timestamp * 10**9
    if total.denominator != 1:
        raise CaptureError('packet time is not an exact number of nanoseconds')
    ticks = total.numerator
    if not 0 <= ticks < (1 << 32) * 10**9:
        raise CaptureError('packet time is outside the classic PCAP range')
    return divmod(ticks, 10**9)


class _VolumeWriter:
    """Append classic-PCAP records to per-interface volumes, one fd at a time.

    Volumes are created lazily on the first packet of their source interface,
    so interfaces that never deliver a packet get no file.  Every written byte
    is hashed for the manifest; ``packets`` counts the records per volume.
    """

    def __init__(self, directory):
        self._directory = directory
        self._open_name = None
        self._open_file = None
        self.volumes = {}  # name -> {'hash': sha256, 'packets': int}

    def append(self, name, header, record):
        state = self.volumes.get(name)
        if state is None:
            state = self.volumes[name] = {'hash': hashlib.sha256(), 'packets': 0}
            payload = header + record
        else:
            payload = record
        if self._open_name != name:
            self._close_current()
            self._open_file = open(os.path.join(self._directory, name), 'ab')
            self._open_name = name
        self._open_file.write(payload)
        state['hash'].update(payload)
        state['packets'] += 1

    def _close_current(self):
        if self._open_file is not None:
            self._open_file.close()
            self._open_file = None
            self._open_name = None

    def close(self):
        self._close_current()


def _pack_legacy_blocks(stream, writer):
    """Parse the handover with the ``packets()`` checks plus legacy limits.

    ``stream`` is the metered source.  Delivered packets are appended to
    per-interface volumes as they are validated; the manifest dictionary is
    returned once EOF closes a healthy capture.
    """
    endian = None
    remaining = None
    interfaces = []
    section_no = 0
    total_interfaces = 0
    total_packets = 0
    order = []          # one (section - 1) * 32 + interface code per packet
    section_tables = []  # per section: list of Interface configs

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
            section_no += 1
            if section_no > LEGACY_MAX_SECTIONS:
                raise CaptureError('section limit of 16 exceeded')
            major, minor, length = struct.unpack_from(endian + 'HHq', body, 4)
            if (major, minor) != (1, 0) or length < -1 or (length >= 0 and length % 4):
                raise CaptureError('unsupported section version or length')
            for _ in options(body[16:], endian):
                pass
            remaining = None if length == -1 else length
            interfaces = []
            section_tables.append([])
        elif kind == 1:
            total_interfaces += 1
            if total_interfaces > LEGACY_MAX_INTERFACES:
                raise CaptureError('interface description limit of 32 exceeded')
            config = interface_description(body, endian)
            interfaces.append(config)
            section_tables[-1].append(config)
        elif kind == 6:
            total_packets += 1
            if total_packets > LEGACY_MAX_PACKETS:
                raise CaptureError('enhanced packet limit of 32768 exceeded')
            packet = enhanced_packet(body, endian, section_no, interfaces)
            captured = len(packet.data)
            if captured > LEGACY_MAX_CAPTURED:
                raise CaptureError('captured packet length exceeds the 1 MiB limit')
            seconds, nanoseconds = _legacy_split_timestamp(packet.timestamp)
            config = interfaces[packet.interface]
            name = f's{section_no}-i{packet.interface}.pcap'
            volume_header = struct.pack(
                '<IHHIIII', LEGACY_PCAP_MAGIC_NSEC, LEGACY_PCAP_MAJOR,
                LEGACY_PCAP_MINOR, 0, 0, config.snap_length, config.link_type)
            record = struct.pack('<IIII', seconds, nanoseconds, captured,
                                 packet.original_size) + packet.data
            writer.append(name, volume_header, record)
            order.append((section_no - 1) * LEGACY_MAX_INTERFACES + packet.interface)
        # Simple Packet Blocks and every other kind keep the packets() skip.

    if section_no == 0:
        raise CaptureError('expected a Section Header Block')
    if remaining not in (None, 0):
        raise CaptureError('capture ended before declared section length')

    sections = []
    for s_idx, configs in enumerate(section_tables, 1):
        entries = []
        for i_idx, config in enumerate(configs):
            state = writer.volumes.get(f's{s_idx}-i{i_idx}.pcap')
            if state is None:
                entries.append({'link_type': config.link_type,
                                'snap_length': config.snap_length,
                                'volume': None, 'packets': 0, 'sha256': None})
            else:
                entries.append({'link_type': config.link_type,
                                'snap_length': config.snap_length,
                                'volume': f's{s_idx}-i{i_idx}.pcap',
                                'packets': state['packets'],
                                'sha256': state['hash'].hexdigest()})
        sections.append({'interfaces': entries})
    return {'format': LEGACY_MANIFEST_FORMAT, 'version': 1,
            'sections': sections, 'order': order}


def pack_legacy(source, bundle):
    """Pack a PCAPNG handover into per-interface classic PCAP volumes.

    ``source`` is read from its current position to EOF (forward-only, short
    reads looped, never closed) and validated with the :func:`packets` checks
    plus the handover limits: at most 16 sections, 32 interface descriptions,
    32768 enhanced packets, 96 MiB of input and 1 MiB captured per packet.
    Packet times must be exactly representable as unsigned 32-bit seconds plus
    nanoseconds.  Non-enhanced blocks (including Simple Packet Blocks) are
    skipped exactly as in :func:`packets`.

    For every source interface that delivered at least one packet a separate
    volume ``s<section>-i<interface>.pcap`` (1-based sections, 0-based
    interfaces) is created inside ``bundle`` — identically configured
    interfaces still get their own volumes.  Volumes are little-endian
    nanosecond classic PCAP 2.4 carrying the exact time, link type, original
    length and payload of each delivered packet in delivery order.  A
    ``manifest.json`` for :func:`annotate_legacy` completes the bundle.

    ``bundle`` must not exist beforehand (``ValueError``).  Format, limit or
    timestamp problems raise :class:`CaptureError`; an ``OSError`` from the
    source or the filesystem propagates.  On any failure ``bundle`` does not
    appear.
    """
    bundle_path = os.fspath(bundle)
    if os.path.lexists(bundle_path):
        raise ValueError('bundle path already exists')
    parent = os.path.dirname(bundle_path) or '.'
    staging = tempfile.mkdtemp(prefix='.capture-pack-', dir=parent)
    try:
        writer = _VolumeWriter(staging)
        try:
            manifest = _pack_legacy_blocks(_MeteredSource(source, LEGACY_MAX_INPUT),
                                           writer)
        finally:
            writer.close()
        payload = json.dumps(manifest, separators=(',', ':')).encode('utf-8')
        with open(os.path.join(staging, LEGACY_MANIFEST_NAME), 'wb') as out:
            out.write(payload)
        os.replace(staging, bundle_path)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def _is_uint(value, maximum):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= maximum


def _validate_legacy_marks(marks):
    """Structural mark validation; every problem raises ``ValueError``.

    Returns ``{volume_name: {packet_index: annotation_bytes}}``.
    """
    if not isinstance(marks, (list, tuple)):
        raise ValueError('marks must be a list or tuple of (volume, index, annotation)')
    if len(marks) > LEGACY_MAX_MARKS:
        raise ValueError(f'at most {LEGACY_MAX_MARKS} marks are accepted')
    annotations = {}
    for item in marks:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            raise ValueError('each mark must be a (volume, index, annotation) triple')
        name, index, comment = item
        if not isinstance(name, str):
            raise ValueError('mark volume names must be strings')
        if isinstance(index, bool) or not isinstance(index, int) or index < 1:
            raise ValueError('mark packet indexes must be positive integers')
        if (not isinstance(comment, str)
                or not 1 <= len(comment) <= LEGACY_MAX_COMMENT
                or not all(' ' <= char <= '~' for char in comment)):
            raise ValueError('annotations must be 1 to 64 printable ASCII characters')
        per_volume = annotations.setdefault(name, {})
        if index in per_volume:
            raise ValueError('the same packet may be marked only once')
        per_volume[index] = comment.encode('ascii')
    return annotations


def _validate_legacy_manifest(manifest):
    """Schema-check the decoded manifest; every problem raises CaptureError.

    Returns ``{'sections': [[(link_type, snap_length), ...], ...],
    'order': [code, ...], 'volumes': {name: (section, interface, packets,
    sha256)}}``.
    """
    if not isinstance(manifest, dict):
        raise CaptureError('bundle manifest is not a JSON object')
    if manifest.get('format') != LEGACY_MANIFEST_FORMAT:
        raise CaptureError('bundle manifest format is not recognized')
    if manifest.get('version') != 1:
        raise CaptureError('unsupported bundle manifest version')
    raw_sections = manifest.get('sections')
    if (not isinstance(raw_sections, list)
            or not 1 <= len(raw_sections) <= LEGACY_MAX_SECTIONS):
        raise CaptureError('bundle manifest section table is invalid')

    sections = []
    volumes = {}
    total_interfaces = 0
    for s_idx, raw_section in enumerate(raw_sections, 1):
        if not isinstance(raw_section, dict):
            raise CaptureError('bundle manifest section is invalid')
        raw_interfaces = raw_section.get('interfaces')
        if not isinstance(raw_interfaces, list):
            raise CaptureError('bundle manifest interface table is invalid')
        total_interfaces += len(raw_interfaces)
        if total_interfaces > LEGACY_MAX_INTERFACES:
            raise CaptureError('bundle manifest declares too many interfaces')
        configs = []
        for i_idx, entry in enumerate(raw_interfaces):
            if not isinstance(entry, dict):
                raise CaptureError('bundle manifest interface is invalid')
            link_type = entry.get('link_type')
            snap_length = entry.get('snap_length')
            if not _is_uint(link_type, 0xFFFF) or not _is_uint(snap_length, 0xFFFFFFFF):
                raise CaptureError('bundle manifest interface parameters are invalid')
            volume = entry.get('volume')
            count = entry.get('packets')
            digest = entry.get('sha256')
            if volume is None:
                if count != 0 or digest is not None:
                    raise CaptureError('bundle manifest packetless interface is invalid')
            else:
                if volume != f's{s_idx}-i{i_idx}.pcap' or volume in volumes:
                    raise CaptureError('bundle manifest volume name is invalid')
                if not _is_uint(count, LEGACY_MAX_PACKETS) or count < 1:
                    raise CaptureError('bundle manifest packet count is invalid')
                if (not isinstance(digest, str) or len(digest) != 64
                        or not set(digest) <= _HEX_DIGITS):
                    raise CaptureError('bundle manifest digest is invalid')
                volumes[volume] = (s_idx, i_idx, count, digest)
            configs.append((link_type, snap_length))
        sections.append(configs)

    order = manifest.get('order')
    if not isinstance(order, list) or len(order) > LEGACY_MAX_PACKETS:
        raise CaptureError('bundle manifest packet order is invalid')
    delivered = {}
    previous_section = 1
    for code in order:
        if not _is_uint(code, LEGACY_MAX_SECTIONS * LEGACY_MAX_INTERFACES - 1):
            raise CaptureError('bundle manifest packet order entry is invalid')
        s_idx, i_idx = divmod(code, LEGACY_MAX_INTERFACES)
        s_idx += 1
        if s_idx > len(sections) or i_idx >= len(sections[s_idx - 1]):
            raise CaptureError('bundle manifest packet order references an '
                               'unknown interface')
        if s_idx < previous_section:
            raise CaptureError('bundle manifest packet order crosses sections')
        previous_section = s_idx
        key = (s_idx, i_idx)
        delivered[key] = delivered.get(key, 0) + 1
    total = 0
    for s_idx, i_idx, count, _digest in volumes.values():
        if delivered.get((s_idx, i_idx), 0) != count:
            raise CaptureError('bundle manifest packet order does not match '
                               'the volumes')
        total += count
    if total != len(order):
        raise CaptureError('bundle manifest packet order does not match the volumes')
    return {'sections': sections, 'order': order, 'volumes': volumes}


def _read_legacy_manifest(bundle_path):
    with open(os.path.join(bundle_path, LEGACY_MANIFEST_NAME), 'rb') as fh:
        raw = fh.read(LEGACY_MANIFEST_LIMIT + 1)
    if len(raw) > LEGACY_MANIFEST_LIMIT:
        raise CaptureError('bundle manifest exceeds the size limit')
    try:
        manifest = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CaptureError(f'invalid bundle manifest: {exc}') from exc
    return _validate_legacy_manifest(manifest)


def _check_legacy_volume_set(bundle_path, volumes):
    """The volume-shaped files in the bundle must be exactly the declared set."""
    names = os.listdir(bundle_path)
    found = {name for name in names if _VOLUME_NAME_RE.fullmatch(name)}
    if found != set(volumes):
        raise CaptureError('bundle volumes do not match the manifest')


def _check_legacy_volume(fh, name, link_type, snap_length, count, digest):
    """Parse one volume and verify structure, count and digest."""
    hasher = hashlib.sha256()
    header = read_up_to(fh, 24)
    if len(header) != 24:
        raise CaptureError(f'volume {name} is truncated')
    hasher.update(header)
    magic, major, minor, _tz, _sig, snap, network = struct.unpack('<IHHIIII', header)
    if (magic, major, minor) != (LEGACY_PCAP_MAGIC_NSEC,
                                 LEGACY_PCAP_MAJOR, LEGACY_PCAP_MINOR):
        raise CaptureError(f'volume {name} is not little-endian nanosecond PCAP 2.4')
    if network != link_type or snap != snap_length:
        raise CaptureError(f'volume {name} does not match the manifest')
    seen = 0
    while True:
        record_header = read_up_to(fh, 16)
        if not record_header:
            break
        if len(record_header) != 16:
            raise CaptureError(f'volume {name} has a truncated record')
        hasher.update(record_header)
        _sec, nsec, included, original = struct.unpack('<IIII', record_header)
        if (nsec >= 10**9 or included > LEGACY_MAX_CAPTURED
                or included > original):
            raise CaptureError(f'volume {name} holds an invalid record')
        data = read_up_to(fh, included)
        if len(data) != included:
            raise CaptureError(f'volume {name} has a truncated record')
        hasher.update(data)
        seen += 1
        if seen > count:
            raise CaptureError(f'volume {name} holds more packets than the manifest')
    if seen != count:
        raise CaptureError(f'volume {name} packet count does not match the manifest')
    if hasher.hexdigest() != digest:
        raise CaptureError(f'volume {name} digest does not match the manifest')


def _validate_legacy_volumes(bundle_path, manifest):
    sections = manifest['sections']
    for name, (s_idx, i_idx, count, digest) in manifest['volumes'].items():
        link_type, snap_length = sections[s_idx - 1][i_idx]
        try:
            fh = open(os.path.join(bundle_path, name), 'rb')
        except FileNotFoundError as exc:
            raise CaptureError(f'volume {name} is missing') from exc
        with fh:
            _check_legacy_volume(fh, name, link_type, snap_length, count, digest)


def _plan_legacy_annotations(manifest, annotations):
    """Map marks to ``{(section, interface, occurrence): bytes}``.

    A mark naming an unknown volume or an index beyond the volume's packet
    count raises ``ValueError`` (only reached after the whole bundle passed
    validation, so bundle failures take priority).
    """
    plan = {}
    for name, per_volume in annotations.items():
        info = manifest['volumes'].get(name)
        if info is None:
            raise ValueError(f'mark refers to unknown volume {name!r}')
        s_idx, i_idx, count, _digest = info
        for index, comment in per_volume.items():
            if index > count:
                raise ValueError(
                    f'mark index {index} is beyond the {count} packets of {name!r}')
            plan[(s_idx, i_idx, index)] = comment
    return plan


class _LegacyVolumeReader:
    """Sequential per-volume record reader keeping at most one fd open."""

    def __init__(self, directory):
        self._directory = directory
        self._offsets = {}
        self._open_name = None
        self._open_file = None

    def next_record(self, name):
        if self._open_name != name:
            self._close_current()
            path = os.path.join(self._directory, name)
            self._open_file = open(path, 'rb')
            self._open_name = name
            self._open_file.seek(self._offsets.get(name, 24))
        header = read_up_to(self._open_file, 16)
        if len(header) != 16:
            raise CaptureError(f'volume {name} changed during recycling')
        seconds, nanoseconds, included, original = struct.unpack('<IIII', header)
        data = read_up_to(self._open_file, included)
        if len(data) != included:
            raise CaptureError(f'volume {name} changed during recycling')
        self._offsets[name] = self._offsets.get(name, 24) + 16 + included
        return seconds, nanoseconds, data, original

    def _close_current(self):
        if self._open_file is not None:
            self._open_file.close()
            self._open_file = None
            self._open_name = None

    def close(self):
        self._close_current()


def _legacy_interface_block(link_type, snap_length):
    """IDB with nanosecond resolution so recycled times stay exact."""
    opts = struct.pack('<HH', 9, 1) + b'\x09\x00\x00\x00'
    opts += struct.pack('<HH', 0, 0)  # end of options
    body = struct.pack('<HHI', link_type, 0, snap_length) + opts
    size = 12 + len(body)
    return struct.pack('<II', 1, size) + body + struct.pack('<I', size)


def _write_legacy_packet(out, interface, seconds, nanoseconds, data, original,
                         comment):
    ticks = seconds * 10**9 + nanoseconds
    captured = len(data)
    padding = (-captured) & 3
    opts = b''
    if comment is not None:
        opts = (struct.pack('<HH', 1, len(comment)) + comment
                + b'\x00' * ((-len(comment)) & 3) + struct.pack('<HH', 0, 0))
    block_size = 32 + captured + padding + len(opts)
    out.write(struct.pack('<II', 6, block_size))
    out.write(struct.pack('<IIIII', interface, (ticks >> 32) & 0xFFFFFFFF,
                          ticks & 0xFFFFFFFF, captured, original))
    out.write(data)
    if padding:
        out.write(b'\x00' * padding)
    out.write(opts)
    out.write(struct.pack('<I', block_size))


def _emit_legacy_capture(bundle_path, manifest, plan, out):
    reader = _LegacyVolumeReader(bundle_path)
    try:
        position = 0
        occurrences = {}
        order = manifest['order']
        for s_idx, configs in enumerate(manifest['sections'], 1):
            out.write(_output_section_header())
            for link_type, snap_length in configs:
                out.write(_legacy_interface_block(link_type, snap_length))
            while position < len(order):
                section_code, i_idx = divmod(order[position], LEGACY_MAX_INTERFACES)
                if section_code + 1 != s_idx:
                    break
                key = (s_idx, i_idx)
                occurrence = occurrences.get(key, 0) + 1
                occurrences[key] = occurrence
                seconds, nanoseconds, data, original = reader.next_record(
                    f's{s_idx}-i{i_idx}.pcap')
                _write_legacy_packet(out, i_idx, seconds, nanoseconds, data,
                                     original, plan.get((s_idx, i_idx, occurrence)))
                position += 1
    finally:
        reader.close()


def annotate_legacy(bundle, marks, destination):
    """Recycle a :func:`pack_legacy` bundle plus reviewer marks into PCAPNG.

    ``marks`` is a list/tuple of ``(volume_name, packet_index, annotation)``
    triples with 1-based per-volume indexes and 1–64 printable-ASCII
    annotations; at most 32768 marks and each packet at most once
    (``ValueError``).  The bundle is only read, never modified.

    The manifest and every volume are fully verified first (structure,
    counts, digests and cross-consistency; any damage, truncation, missing or
    extra volume raises :class:`CaptureError` — this takes priority over
    marks pointing at nonexistent packets, which raise ``ValueError``).

    On success ``destination`` is atomically replaced with a little-endian
    PCAPNG 1.0 capture whose :func:`packets` sequence reproduces the handover
    source (section, interface, exact time, original length, payload); only
    the marked packets carry an ``opt_comment`` option with the annotation
    bytes.  A failure leaves a previous ``destination`` untouched and the
    bundle ready for another attempt; other ``OSError`` propagates.
    """
    annotations = _validate_legacy_marks(marks)
    bundle_path = os.fspath(bundle)
    manifest = _read_legacy_manifest(bundle_path)
    _check_legacy_volume_set(bundle_path, manifest['volumes'])
    _validate_legacy_volumes(bundle_path, manifest)
    plan = _plan_legacy_annotations(manifest, annotations)
    del annotations

    destination_path = os.fspath(destination)
    parent = os.path.dirname(destination_path) or '.'
    temporary_path = None
    fd, temporary_path = tempfile.mkstemp(
        prefix='.capture-legacy-', suffix='.tmp', dir=parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            _emit_legacy_capture(bundle_path, manifest, plan, out)
        os.replace(temporary_path, destination_path)
        temporary_path = None
    except BaseException:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
        raise


# ---------------------------------------------------------------------------
# Reopenable, capacity-bounded circular archive of confirmed PCAPNG sections
# ---------------------------------------------------------------------------

STATE_FILE = 'state.json'
LOCK_FILE = 'archive.lock'
SEGMENTS_DIR = 'segments'
PINS_DIR = 'pins'
STAGING_DIR = 'staging'

_LOCK_EAGAIN = {errno.EAGAIN, errno.EWOULDBLOCK}


def _pid_is_alive(pid):
    """Best-effort liveness check for a holder process (Linux).

    ``os.kill(pid, 0)`` returns success for a live process; ESRCH means the
    process is gone; EPERM means it exists but belongs to another user and is
    conservatively treated as alive (its rights must not be reclaimed).
    """
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        return exc.errno not in (errno.ESRCH, errno.EINVAL)
    return True


class Catalog(tuple):
    """Ordered ``(segment_number, raw_byte_count)`` pairs.

    A real tuple (so indexing, iteration, ``isinstance(..., tuple)`` and
    ``assertTupleEqual`` all work), but with equality that also accepts a plain
    list of the same pairs, since the contract describes a sequence of tuples
    without fixing the outer container type.
    """

    def __eq__(self, other):
        if isinstance(other, (list, tuple)):
            return tuple.__eq__(self, tuple(other))
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result


class ArchiveFull(CaptureError):
    """A legal new segment cannot fit because every releasable segment is pinned.

    Raised only at commit time, after the candidate has been fully received and
    validated.  No confirmed byte or segment number changes.
    """


def validate_single_section(stream):
    """Validate exactly one complete PCAPNG 1.0 section on ``stream``.

    Uses the same block/section/interface/option/trailer checks as
    :func:`packets`.  EOF must delimit the single section: an empty stream,
    a truncated block, a second Section Header Block or trailing garbage all
    raise :class:`CaptureError`.  Every block is consumed and trailer-checked,
    including block kinds that never deliver a packet.
    """
    endian = None
    remaining = None
    interfaces = []
    section_count = 0

    while header := read_up_to(stream, 8):
        if len(header) != 8:
            raise CaptureError('truncated block header')
        opening = header[:4] == SECTION
        prefix = b''
        if opening:
            section_count += 1
            if section_count > 1:
                raise CaptureError('more than one Section Header Block in segment')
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
        elif kind == 1:
            if len(interfaces) >= MAX_INTERFACES:
                raise CaptureError('interface limit reached')
            interfaces.append(interface_description(body, endian))
        elif kind == 6:
            # Full EPB validation (lengths, snap limit, options, timestamps).
            enhanced_packet(body, endian, 1, interfaces)
        # All other block kinds (including unknown blocks and SPB) are kept as
        # raw bytes; their boundaries and trailers were already checked.

    if section_count == 0:
        raise CaptureError('expected a Section Header Block')
    if remaining not in (None, 0):
        raise CaptureError('capture ended before declared section length')


class PinView:
    """Read rights for a fixed set of distinct confirmed segment numbers.

    The shared ``flock`` on each segment's pin lock is held by this view's
    process for the view's lifetime; the kernel releases it when the holding
    process exits, even after SIGKILL.  Several views (possibly in several
    processes) may hold the same segment; it stays protected until the last
    holder releases.
    """

    def __init__(self, archive, ids, lock_fds, claim_paths=None):
        self._archive = archive
        self._ids = tuple(ids)
        self._id_set = frozenset(ids)
        self._lock_fds = lock_fds
        self._claim_paths = claim_paths or {}
        self._closed = False

    @property
    def ids(self):
        """The pinned segment numbers in the order requested by ``pin()``."""
        return self._ids

    def open(self, segment_id):
        """Open the segment's preserved raw bytes at offset zero.

        Returns a binary file object owned by the caller (use as a context
        manager).  A segment outside this view's rights raises ``KeyError``.
        """
        if self._closed:
            raise RuntimeError('pin view is already released')
        if segment_id not in self._id_set:
            raise KeyError(segment_id)
        return open(self._archive.segment_path(segment_id), 'rb')

    def close(self):
        """Release every read right held by this view (idempotent)."""
        if self._closed:
            return
        self._closed = True
        lock_fds = self._lock_fds
        claim_paths = self._claim_paths
        self._lock_fds = {}
        self._claim_paths = {}
        for claim_path in claim_paths.values():
            self._archive._unlink_quiet(claim_path)
        for fd in lock_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def __repr__(self):
        state = 'closed' if self._closed else 'active'
        return f'<PinView {state} ids={self._ids!r}>'


class Archive:
    """A reopenable, on-disk circular archive of confirmed PCAPNG sections.

    Layout (all regular files inside ``root``):

    * ``state.json`` -- atomic catalog: next segment number and the confirmed
      ``(id, size)`` entries in confirmation order;
    * ``segments/NNNNNNNN.pcapng`` -- immutable original segment bytes;
    * ``pins/NNNNNNNN.lock`` -- zero-byte ``flock`` targets for read rights;
    * ``staging/.pending-*.part`` -- bytes of an in-flight ``append()``;
    * ``archive.lock`` -- serializes catalog commit across writer processes.

    The receive phase of :meth:`append` holds no catalog lock, so a writer that
    is paused on a slow source never blocks other processes from reopening the
    archive, reading the catalog or pinning segments.
    """

    def __init__(self, root):
        self.root = os.path.abspath(os.fspath(root))
        self._state_path = os.path.join(self.root, STATE_FILE)
        self._lock_path = os.path.join(self.root, LOCK_FILE)
        self._segments_dir = os.path.join(self.root, SEGMENTS_DIR)
        self._pins_dir = os.path.join(self.root, PINS_DIR)
        self._staging_dir = os.path.join(self.root, STAGING_DIR)

        os.makedirs(self._segments_dir, exist_ok=True)
        os.makedirs(self._pins_dir, exist_ok=True)
        os.makedirs(self._staging_dir, exist_ok=True)

        # Reclaim staging files left by a writer that died before committing.
        # A live writer keeps an exclusive flock on its staging file, so its
        # partial data is never touched (and the 17 MiB directory bound holds
        # after an interrupted-writer reopen).
        self._sweep_staging()

        if not os.path.exists(self._state_path):
            self._write_state_atomic({'version': 1, 'next_id': 1, 'segments': []})
        else:
            self._read_state()  # validate the existing catalog eagerly

    # -- paths and small filesystem helpers ---------------------------------

    def segment_path(self, segment_id):
        return os.path.join(self._segments_dir, f'{int(segment_id):08d}.pcapng')

    def _pin_lock_path(self, segment_id):
        return os.path.join(self._pins_dir, f'{int(segment_id):08d}.lock')

    def _holders_dir(self, segment_id):
        return os.path.join(self._pins_dir, f'{int(segment_id):08d}.holders')

    def _create_claim(self, segment_id):
        """Atomically create one holder claim; return ``(path, fd)``."""
        directory = self._holders_dir(segment_id)
        os.makedirs(directory, exist_ok=True)
        last_error = None
        for _ in range(8):
            path = os.path.join(
                directory, f'{os.getpid()}-{os.urandom(8).hex()}.claim')
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            except FileExistsError as exc:
                last_error = exc
                continue
            return path, fd
        raise OSError('could not allocate a unique pin claim file') from last_error

    @staticmethod
    def _claim_owner_pid(claim_path):
        name = os.path.basename(claim_path)
        try:
            return int(name.split('-', 1)[0])
        except (ValueError, IndexError):
            return None

    def _has_live_claim_holder(self, segment_id):
        """True if any atomic holder claim belongs to a still-live process.

        Dead holders' claims (e.g. a process killed with SIGKILL) are reaped
        here, so rights release at process exit even on filesystems where
        ``flock`` is not enforced across processes.
        """
        directory = self._holders_dir(segment_id)
        try:
            names = os.listdir(directory)
        except OSError:
            return False
        live = False
        for name in names:
            claim_path = os.path.join(directory, name)
            pid = self._claim_owner_pid(claim_path)
            if pid is None or not _pid_is_alive(pid):
                self._unlink_quiet(claim_path)
                continue
            live = True
        return live

    def _staging_owner_is_dead(self, staging_name):
        # Name: .pending-<pid>-<random>.part
        try:
            body = staging_name[len('.pending-'):-len('.part')]
            pid = int(body.split('-', 1)[0])
        except (ValueError, IndexError):
            return True
        return not _pid_is_alive(pid)

    def _new_staging_path(self):
        name = f'.pending-{os.getpid()}-{os.urandom(8).hex()}.part'
        return os.path.join(self._staging_dir, name)

    @staticmethod
    def _unlink_quiet(path):
        try:
            os.unlink(path)
        except OSError:
            pass

    @staticmethod
    def _fsync_directory(path):
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _sweep_staging(self):
        try:
            names = os.listdir(self._staging_dir)
        except OSError:
            return
        for name in names:
            path = os.path.join(self._staging_dir, name)
            try:
                fd = os.open(path, os.O_RDWR)
            except OSError:
                continue
            flock_acquired = False
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    flock_acquired = True
                except OSError as exc:
                    if exc.errno in _LOCK_EAGAIN:
                        continue  # a live writer still owns this pending file
                    raise
                # On a lock-enforcing local FS acquiring the lock proves the
                # writer is gone.  On filesystems that ignore flock across
                # processes, also require the recorded owner PID to be dead.
                if flock_acquired and self._staging_owner_is_dead(name):
                    self._unlink_quiet(path)
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass

    # -- catalog state -------------------------------------------------------

    def _read_state(self):
        try:
            with open(self._state_path, 'rb') as fh:
                state = json.loads(fh.read().decode('utf-8'))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CaptureError(f'invalid archive catalog: {exc}') from exc
        if not isinstance(state, dict) or state.get('version') != 1:
            raise CaptureError('invalid archive catalog version')
        next_id = state.get('next_id')
        entries = state.get('segments')
        if not isinstance(next_id, int) or isinstance(next_id, bool) or next_id < 1:
            raise CaptureError('invalid archive next segment number')
        if not isinstance(entries, list):
            raise CaptureError('invalid archive segment catalog')
        previous = 0
        normalized = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise CaptureError('invalid archive catalog entry')
            sid, size = entry.get('id'), entry.get('size')
            if (not isinstance(sid, int) or isinstance(sid, bool) or sid <= previous
                    or not isinstance(size, int) or isinstance(size, bool) or size < 0):
                raise CaptureError('invalid archive catalog entry')
            previous = sid
            normalized.append({'id': sid, 'size': size})
        state['segments'] = normalized
        return state

    def _write_state_atomic(self, state):
        payload = json.dumps(state, separators=(',', ':')).encode('utf-8')
        tmp_path = os.path.join(
            self.root, f'.state-{os.getpid()}-{os.urandom(8).hex()}.tmp')
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            with os.fdopen(fd, 'wb') as out:
                out.write(payload)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp_path, self._state_path)
        except BaseException:
            self._unlink_quiet(tmp_path)
            raise

    def catalog(self):
        """Return the confirmed ``(segment_number, raw_byte_count)`` pairs.

        Ordered by confirmation (assignment) order; evicted segments are
        absent and numbers are never reused.
        """
        state = self._read_state()
        return Catalog((entry['id'], entry['size']) for entry in state['segments'])

    # -- read rights ---------------------------------------------------------

    def pin(self, ids):
        """Acquire read rights for 1–64 distinct existing segment numbers.

        Returns a :class:`PinView` used as a context manager.  If any requested
        segment does not exist, the whole call raises ``KeyError`` and no right
        is retained.  Malformed id lists raise ``ValueError``.
        """
        if isinstance(ids, int):
            requested = [ids]
        else:
            try:
                requested = list(ids)
            except TypeError as exc:
                raise ValueError('pin ids must be a sequence of segment numbers') from exc

        if not 1 <= len(requested) <= MAX_PIN_IDS:
            raise ValueError(f'pin requires 1 to {MAX_PIN_IDS} distinct segment ids')

        normalized = []
        seen = set()
        for sid in requested:
            if isinstance(sid, bool) or not isinstance(sid, int):
                raise ValueError('segment ids must be integers')
            if sid < 1:
                raise ValueError('segment ids must be positive')
            if sid in seen:
                raise ValueError('pin ids must be distinct')
            seen.add(sid)
            normalized.append(sid)

        # Lock in ascending id order (the same order the committer probes) so
        # lock acquisition can never form a cycle; blocking shared locks wait
        # out the committer's brief exclusive probe.  Each right additionally
        # gets an O_EXCL holder claim so protection survives on filesystems
        # whose flock is not enforced across processes.
        lock_fds = {}
        claim_paths = {}
        try:
            for sid in sorted(normalized):
                fd = os.open(self._pin_lock_path(sid), os.O_RDWR | os.O_CREAT, 0o644)
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH)
                except BaseException:
                    os.close(fd)
                    raise
                lock_fds[sid] = fd

                claim_path, claim_fd = self._create_claim(sid)
                claim_paths[sid] = claim_path
                # The fd is owned by the file object; any failure is cleaned
                # up by the outer handler (which unlinks every registered claim).
                with os.fdopen(claim_fd, 'w', encoding='utf-8') as claim:
                    claim.write(json.dumps({'pid': os.getpid(), 'segment': sid}))
                    claim.flush()
                    os.fsync(claim.fileno())

            present = {sid for sid, _size in self.catalog()}
            missing = next((sid for sid in normalized if sid not in present), None)
            if missing is not None:
                raise KeyError(missing)
            return PinView(self, normalized, lock_fds, claim_paths)
        except BaseException:
            for claim_path in claim_paths.values():
                self._unlink_quiet(claim_path)
            for fd in lock_fds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

    # -- writing -------------------------------------------------------------

    def append(self, source):
        """Receive one complete PCAPNG 1.0 section from ``source`` and confirm it.

        The caller's binary stream is read with short-read-safe loops until EOF
        delimits the section; the stream is never closed.  The raw bytes
        (original byte order and all unrecognized blocks included) are stored
        verbatim.  Returns the new 1-based-consecutive segment number.

        Validation or size failure raises :class:`CaptureError` and changes
        nothing; an ``OSError`` from the source propagates unchanged.  If the
        confirmed total/count would exceed the limits, the oldest unprotected
        segments are evicted (never any segment with a live read right,
        including rights acquired while reception was still paused); if even
        that cannot make room, :class:`ArchiveFull` is raised without waiting
        for readers and without consuming a segment number.
        """
        staging_path = self._new_staging_path()
        staging = open(staging_path, 'wb')
        try:
            fcntl.flock(staging.fileno(), fcntl.LOCK_EX)
        except BaseException:
            staging.close()
            self._unlink_quiet(staging_path)
            raise

        size = 0
        try:
            while True:
                remaining = MAX_SEGMENT_BYTES - size
                # At the exact cap we still issue a one-byte read so that a
                # clean EOF is distinguished from a segment with one more byte.
                want = min(_RECEIVE_CHUNK, max(1, remaining))
                chunk = source.read(want)
                if not chunk:
                    break
                if size + len(chunk) > MAX_SEGMENT_BYTES:
                    raise CaptureError(
                        f'segment exceeds the {MAX_SEGMENT_BYTES} byte limit')
                staging.write(chunk)
                size += len(chunk)
            staging.flush()
            os.fsync(staging.fileno())
        except BaseException:
            staging.close()
            self._unlink_quiet(staging_path)
            raise

        # Validate the exact received bytes with the original checks.
        try:
            with open(staging_path, 'rb') as candidate:
                validate_single_section(candidate)
        except CaptureError:
            staging.close()
            self._unlink_quiet(staging_path)
            raise

        try:
            new_id = self._commit(staging_path, size)
        except BaseException:
            staging.close()
            self._unlink_quiet(staging_path)
            raise
        staging.close()
        return new_id

    def _commit(self, staging_path, size):
        lock_fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        except BaseException:
            os.close(lock_fd)
            raise

        probe_fds = []
        try:
            state = self._read_state()
            entries = state['segments']
            new_id = int(state['next_id'])

            total_bytes = sum(int(entry['size']) for entry in entries)
            count = len(entries)
            need_bytes = max(0, total_bytes + size - MAX_ARCHIVE_BYTES)
            need_slots = max(0, count + 1 - MAX_ARCHIVE_SEGMENTS)

            evicted = []
            freed_bytes = 0
            freed_slots = 0
            for entry in entries:  # confirmation order == oldest first
                if freed_bytes >= need_bytes and freed_slots >= need_slots:
                    break
                sid = int(entry['id'])
                entry_size = int(entry['size'])

                # A non-blocking exclusive probe is the exact "no live read
                # right" test on lock-enforcing filesystems.  On filesystems
                # where flock is ignored across processes, the atomic holder
                # claims + PID liveness provide the same protection.  When the
                # segment is reclaimable the probe fd stays locked until the
                # catalog commit and unlink are done, closing the race against a
                # pin acquired concurrently.
                pin_fd = os.open(self._pin_lock_path(sid), os.O_RDWR | os.O_CREAT, 0o644)
                try:
                    fcntl.flock(pin_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    os.close(pin_fd)
                    if exc.errno in _LOCK_EAGAIN:
                        continue  # protected: one or more shared holders
                    raise
                if self._has_live_claim_holder(sid):
                    os.close(pin_fd)
                    continue  # protected by a live claim (flock not enforced here)
                probe_fds.append(pin_fd)

                evicted.append(sid)
                freed_bytes += entry_size
                freed_slots += 1

            if freed_bytes < need_bytes or freed_slots < need_slots:
                raise ArchiveFull(
                    'archive is full and every segment that could be reclaimed '
                    f'is protected (need {need_bytes} bytes/{need_slots} slots, '
                    f'releasable {freed_bytes} bytes/{freed_slots} slots)')

            # Install the new raw segment first; the atomic catalog replace
            # below is the single visibility point for new callers and carries
            # both the evictions and the new segment together.
            segment_path = self.segment_path(new_id)
            os.replace(staging_path, segment_path)

            evicted_set = set(evicted)
            new_entries = [entry for entry in entries if int(entry['id']) not in evicted_set]
            new_entries.append({'id': new_id, 'size': size})
            self._write_state_atomic({
                'version': 1,
                'next_id': new_id + 1,
                'segments': new_entries,
            })
            self._fsync_directory(self.root)

            # The catalog no longer lists these; their exclusive probe locks
            # still block any late pin until this method returns.
            for sid in evicted:
                self._unlink_quiet(self.segment_path(sid))
            self._fsync_directory(self._segments_dir)
            return new_id
        finally:
            for pin_fd in probe_fds:
                try:
                    os.close(pin_fd)
                except OSError:
                    pass
            try:
                os.close(lock_fd)
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False
