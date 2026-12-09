"""End-to-end acceptance scenario for pack_legacy / annotate_legacy.

Drives the task's acceptance narrative in one resource-limited process:

* RLIMIT_NOFILE is lowered to 16 before either call;
* the handover mixes section byte orders (little + big endian), interleaves
  enhanced packets across 32 interfaces and totals over 24 MiB, with simple
  packet/unknown blocks that must be skipped;
* both calls run under tracemalloc and each added peak must stay <= 16 MiB;
* classic PCAP volumes are re-read independently to verify times and bytes;
* reversed-order marks tag packets whose time and payload are identical, and
  the recycled PCAPNG must keep the original order with exact comment spots;
* an unannotated volume is corrupted: recycling must refuse and leave the
  destination untouched; after restoring the volume, recycling succeeds with
  a byte-identical result.

Run standalone::

    python3 -B legacy_scenario.py [ROOT]

Exits 0 and prints ``SCENARIO PASS`` when every check holds.
"""
import gc
import hashlib
import os
import resource
import struct
import sys
import tempfile
import tracemalloc
from fractions import Fraction
from pathlib import Path

PROJECT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT))

from capture import CaptureError, annotate_legacy, pack_legacy, packets  # noqa: E402
from sample import block, iface, packet, section  # noqa: E402

MI = 1024 * 1024
HEAP_BUDGET = 16 * MI
ROUNDS = 24
INTERFACES_PER_SECTION = 16


class ScenarioError(AssertionError):
    pass


def _check(condition, message):
    if not condition:
        raise ScenarioError(message)


def _payload(n, size):
    seed = hashlib.sha256(f'payload-{n}'.encode()).digest()
    return (seed * (size // len(seed) + 1))[:size]


def build_handover():
    """Build the handover capture and the independent expectations.

    Returns ``(data, sequence, volumes)`` where ``sequence`` is the expected
    ``packets()`` tuple list and ``volumes`` maps each expected volume name to
    ``(link_type, snap_length, [(sec, nsec, original, data), ...])``.
    """
    sequence = []
    volumes = {}

    # Section 1: little endian, declared length.  Interface 3 uses microsecond
    # resolution, interface 7 a 2**3-ticks resolution; the rest use ns.
    body1 = b''
    configs1 = []
    for i in range(INTERFACES_PER_SECTION):
        link = 147 + (i % 4)
        snap = 65535 if i % 3 == 0 else 0
        resolution = 6 if i == 3 else (0x83 if i == 7 else 9)
        body1 += iface('<', link, limit=snap, resolution=resolution)
        configs1.append((link, snap, resolution))

    # Section 2: big endian, unspecified length.
    body2 = b''
    configs2 = []
    for i in range(INTERFACES_PER_SECTION):
        link = 200 + i
        body2 += iface('>', link, limit=0, resolution=9)
        configs2.append((link, 0, 9))

    ticks_per_second = {9: 10**9, 6: 10**6, 0x83: 8}
    counters = {}
    for sec_no, configs in ((1, configs1), (2, configs2)):
        for i in range(INTERFACES_PER_SECTION):
            # ~1000 s (section 1) / ~2000 s (section 2) in the interface's unit.
            counters[(sec_no, i)] = sec_no * 1000 * ticks_per_second[configs[i][2]]
    steps = {9: 1_000_000, 6: 1_000, 0x83: 1}  # 1 ms (125 ms for 8 tps)

    # Identical (time, payload) packets: three in section 2/interface 5
    # (rounds 5-7) and two in section 1/interface 2 (rounds 10-11).
    identical = {(2, 5): {5, 6, 7}, (1, 2): {10, 11}}
    identical_payload = {
        (2, 5): b'DUP2-' + b'Z' * 29995,
        (1, 2): b'DUP1-' + b'Q' * 29995,
    }

    n = 0
    bodies = {}
    # Packets interleave across each section's 16 interfaces round by round;
    # the file keeps section 1 fully before section 2, so the expected
    # sequence is built in the same order.
    for sec_no, configs, endian in ((1, configs1, '<'), (2, configs2, '>')):
        body = b''
        for round_no in range(ROUNDS):
            for i in range(INTERFACES_PER_SECTION):
                link, snap, resolution = configs[i]
                key = (sec_no, i)
                ticks = counters[key]
                if round_no in identical.get(key, ()):
                    # Reuse the first identical round's ticks and payload.
                    first = min(identical[key])
                    ticks = counters[key] - (round_no - first) * steps[resolution]
                    data = identical_payload[key]
                else:
                    data = _payload(n, 31_000 + (n * 37) % 5_000)
                counters[key] += steps[resolution]
                original = len(data) + (500 if n % 9 == 4 else 0)
                body += packet(endian, i, ticks, data, original=original)
                if sec_no == 1 and n % 97 == 40:
                    body += block('<', 3, struct.pack('<I', 4) + b'spbp')
                if sec_no == 2 and n % 131 == 60:
                    body += block('>', 0x7777, b'UNKN')
                timestamp = Fraction(ticks, ticks_per_second[resolution])
                sequence.append((sec_no, i, link, timestamp, original, data))
                total_ns = timestamp * 10**9
                assert total_ns.denominator == 1
                sec, nsec = divmod(total_ns.numerator, 10**9)
                name = f's{sec_no}-i{i}.pcap'
                volume = volumes.setdefault(name, (link, snap, []))
                volume[2].append((sec, nsec, original, data))
                n += 1
        bodies[sec_no] = body

    capture = (section('<', len(body1) + len(bodies[1])) + body1 + bodies[1]
               + section('>', -1) + body2 + bodies[2])
    return capture, sequence, volumes


def read_volume_records(path):
    """Independent classic PCAP reader: (link, snap, [(sec, nsec, orig, data)])."""
    raw = Path(path).read_bytes()
    magic, major, minor, _tz, _sig, snap, network = struct.unpack_from('<IHHIIII', raw, 0)
    _check((magic, major, minor) == (0xA1B23C4D, 2, 4),
           f'{path.name}: bad global header')
    records = []
    pos = 24
    while pos < len(raw):
        sec, nsec, incl, orig = struct.unpack_from('<IIII', raw, pos)
        records.append((sec, nsec, orig, raw[pos + 16:pos + 16 + incl]))
        pos += 16 + incl
    return network, snap, records


def read_output_comments(path):
    """Per-EPB opt_comment (or None) of the recycled PCAPNG, in file order."""
    raw = Path(path).read_bytes()
    comments = []
    endian = '<'
    pos = 0
    while pos < len(raw):
        if raw[pos:pos + 4] == b'\x0a\x0d\x0d\x0a':
            bom = raw[pos + 8:pos + 12]
            endian = '<' if bom == b'\x4d\x3c\x2b\x1a' else '>'
            kind = 0x0A0D0D0A
            size = struct.unpack_from(endian + 'I', raw, pos + 4)[0]
        else:
            kind, size = struct.unpack_from(endian + 'II', raw, pos)
        body = raw[pos + 8:pos + size - 4]
        if kind == 6:
            _if, _hi, _lo, cap, _orig = struct.unpack_from(endian + 'IIIII', body, 0)
            offset = 20 + ((cap + 3) & ~3)
            comment = None
            while offset < len(body):
                code, length = struct.unpack_from(endian + 'HH', body, offset)
                if code == 0:
                    break
                if code == 1:
                    comment = body[offset + 4:offset + 4 + length]
                offset += 4 + ((length + 3) & ~3)
            comments.append(comment)
        pos += size
    return comments


def fingerprint(directory):
    return {name: hashlib.sha256((directory / name).read_bytes()).hexdigest()
            for name in sorted(os.listdir(directory))}


class ForwardSource:
    """Forward-only short-read stream over the handover bytes."""

    def __init__(self, data, chunk=65536):
        self._data = data
        self._chunk = chunk
        self._pos = 0

    def read(self, size=-1):
        if size is None or size < 0 or size > self._chunk:
            size = self._chunk
        part = self._data[self._pos:self._pos + size]
        self._pos += len(part)
        return part


def run_scenario(root=None):
    resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
    if root is None:
        root = Path(tempfile.mkdtemp(prefix='legacy-scn-', dir='/tmp'))
    else:
        root = Path(root)
        os.makedirs(root, exist_ok=True)
    print(f'[scenario] work dir: {root}')

    capture, sequence, volumes = build_handover()
    total = len(capture)
    _check(total > 24 * MI, f'handover is only {total} bytes')
    print(f'[scenario] handover: {total} bytes, {len(sequence)} packets, '
          f'{len(volumes)} interfaces in 2 sections')

    bundle = root / 'handover-bundle'
    dest = root / 'recycled.pcapng'

    # ---- 1. Pack under the fd and heap budgets ------------------------------
    gc.collect()
    tracemalloc.start()
    try:
        pack_legacy(ForwardSource(capture), bundle)
        _cur, pack_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    print(f'[scenario] pack_legacy heap peak: {pack_peak} bytes '
          f'({pack_peak / MI:.2f} MiB)')
    _check(pack_peak <= HEAP_BUDGET, f'pack peak {pack_peak} exceeds 16 MiB')

    # ---- 2. Independent verification of the classic PCAP volumes ------------
    names = sorted(name for name in os.listdir(bundle) if name != 'manifest.json')
    _check(names == sorted(volumes), f'volume set mismatch: {names}')
    for name, (link, snap, records) in sorted(volumes.items()):
        got_link, got_snap, got_records = read_volume_records(bundle / name)
        _check((got_link, got_snap) == (link, snap), f'{name}: header mismatch')
        _check(got_records == records, f'{name}: record mismatch')
    print(f'[scenario] {len(names)} volumes verified independently '
          f'(times, link types, original lengths, payloads)')

    # ---- 3. Reversed-order marks on identical packets ------------------------
    marks = [
        ('s2-i0.pcap', ROUNDS, 'last packet of s2-i0'),
        ('s2-i5.pcap', 8, 'dup2 third occurrence'),
        ('s2-i5.pcap', 7, 'dup2 second occurrence'),
        ('s2-i5.pcap', 6, 'dup2 first occurrence'),
        ('s1-i2.pcap', 12, 'dup1 later occurrence'),
        ('s1-i2.pcap', 11, 'dup1 earlier occurrence'),
        ('s1-i0.pcap', 1, 'very first packet'),
    ]
    expected_comments = {}
    for name, index, text in marks:
        expected_comments[(name, index)] = text.encode('ascii')

    gc.collect()
    tracemalloc.start()
    try:
        annotate_legacy(bundle, marks, dest)
        _cur, annotate_peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    print(f'[scenario] annotate_legacy heap peak: {annotate_peak} bytes '
          f'({annotate_peak / MI:.2f} MiB)')
    _check(annotate_peak <= HEAP_BUDGET, f'annotate peak {annotate_peak} exceeds 16 MiB')

    # ---- 4. Recycled sequence and exact comment positions --------------------
    with open(dest, 'rb') as fh:
        recycled = [(p.section, p.interface, p.link_type, p.timestamp,
                     p.original_size, p.data) for p in packets(fh)]
    _check(recycled == sequence, 'recycled packet sequence differs from handover')

    counters = {}
    wanted_comments = []
    for sec_no, i, _link, _ts, _orig, _data in sequence:
        key = (sec_no, i)
        counters[key] = counters.get(key, 0) + 1
        wanted_comments.append(
            expected_comments.get((f's{sec_no}-i{i}.pcap', counters[key])))
    got_comments = read_output_comments(dest)
    _check(got_comments == wanted_comments, 'comment positions differ')
    marked = sum(1 for c in got_comments if c is not None)
    print(f'[scenario] recycled sequence matches; {marked} comments at exact '
          f'positions (identical packets distinguished)')

    bundle_state = fingerprint(bundle)
    first_output = dest.read_bytes()

    # ---- 5. Corrupt an unannotated volume: refuse, destination untouched -----
    victim = bundle / 's1-i9.pcap'  # no mark points into this volume
    original_bytes = victim.read_bytes()
    broken = bytearray(original_bytes)
    broken[len(broken) // 2] ^= 0xFF
    victim.write_bytes(bytes(broken))
    try:
        annotate_legacy(bundle, marks, dest)
    except CaptureError as exc:
        print(f'[scenario] corrupted unannotated volume rejected: {exc}')
    else:
        raise ScenarioError('corrupted unannotated volume was not rejected')
    _check(dest.read_bytes() == first_output, 'destination changed on failure')
    _check(fingerprint(bundle) != bundle_state, 'corruption not visible?')

    # ---- 6. Restore the volume: identical annotated result -------------------
    victim.write_bytes(original_bytes)
    _check(fingerprint(bundle) == bundle_state, 'bundle did not restore')
    annotate_legacy(bundle, marks, dest)
    _check(dest.read_bytes() == first_output,
           'restored recycle differs from the first result')
    print('[scenario] restored volume recycles to the identical result')

    print(f'[scenario] peaks: pack={pack_peak} annotate={annotate_peak} '
          f'(budget {HEAP_BUDGET})')
    print('[scenario] SCENARIO PASS')
    return pack_peak, annotate_peak


if __name__ == '__main__':
    target = sys.argv[1] if len(sys.argv) > 1 else None
    run_scenario(target)
