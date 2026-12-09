"""Acceptance tests for capture.export_selected (range-isolated PCAPNG export).

Run with:  python3 -B -m unittest -v
Synthetic archives are built with the helpers in sample.py.
"""
import gc
import io
import struct
import tempfile
import tracemalloc
import unittest
from fractions import Fraction
from pathlib import Path

from capture import export_selected, packets
from sample import iface, packet, section

F = Fraction
MI = 1024 * 1024
W_START = F(1, 2)
W_STOP = F(2)
ALLOWED = [(1, 0), (1, 1), (2, 0), (2, 1), (3, 0), (3, 1)]


class ShortReadCounting(io.BytesIO):
    """Binary stream that returns at most ``chunk`` bytes and counts them."""

    def __init__(self, data, chunk=3):
        super().__init__(data)
        self.chunk = chunk
        self.bytes_read = 0

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.getvalue()) - self.tell()
        part = super().read(min(size, self.chunk))
        self.bytes_read += len(part)
        return part


class ReadFailure(io.BytesIO):
    def __init__(self, data, fail_on_call=3):
        super().__init__(data)
        self.fail_on_call = fail_on_call
        self.calls = 0

    def read(self, size=-1):
        self.calls += 1
        if self.calls >= self.fail_on_call:
            raise OSError('injected read failure')
        return super().read(size)


def main_archive(corrupt_middle=True):
    """Three contiguous registered ranges.

    1: little-endian section with two interfaces and boundary-heavy packets;
    2: middle section whose final block trailer is optionally corrupted;
    3: healthy big-endian section reusing local interface numbers 0/1.
    """
    r1_body = (
        iface('<', 147, limit=256, resolution=9)
        + iface('<', 148, limit=256, resolution=0x83, offset=-1)
        + packet('<', 0, 250_000_000, b'before-start')
        + packet('<', 0, 500_000_000, b'at-start')
        + packet('<', 1, 12, b'edge-mid', original=16)
        + packet('<', 0, 1_500_000_000, b'r1-late')
        + packet('<', 0, 2_000_000_000, b'at-stop')
    )
    r1 = section('<', len(r1_body)) + r1_body

    r2_body = (
        iface('<', 147, resolution=6)
        + iface('<', 149, resolution=9)
        + packet('<', 0, 1_000_000, b'bad-a')
        + packet('<', 1, 1_234_000_000, b'bad-b')
        + packet('<', 0, 1_500_000, b'bad-c')
    )
    r2 = bytearray(section('<', len(r2_body)) + r2_body)
    if corrupt_middle:
        r2[-1] ^= 0x01
    r2 = bytes(r2)

    r3_body = (
        iface('>', 147, resolution=9)
        + iface('>', 150, resolution=6)
        + packet('>', 0, 600_000_000, b'r3-be-a')
        + packet('>', 0, 1_900_000_000, b'r3-be-b')
        + packet('>', 1, 750_000, b'r3-if1')
        + packet('>', 0, 2_000_000_000, b'r3-stop')
    )
    r3 = section('>', -1) + r3_body

    archive = r1 + r2 + r3
    ranges = [
        (0, len(r1)),
        (len(r1), len(r1) + len(r2)),
        (len(r1) + len(r2), len(r1) + len(r2) + len(r3)),
    ]
    return archive, ranges


def payloads(path):
    with open(path, 'rb') as fh:
        return list(packets(fh))


class ExportSelectedTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='qd365-test-')
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_corrupt_middle_range_isolated_with_renumbering(self):
        archive, ranges = main_archive(corrupt_middle=True)
        dest = self.tmp / 'broken.pcapng'
        dest.write_bytes(b'old destination')
        source = ShortReadCounting(archive, chunk=3)

        bad = export_selected(source, ranges, ALLOWED, W_START, W_STOP, dest)
        self.assertEqual(bad, (2,))
        registered = sum(hi - lo for lo, hi in ranges)
        self.assertLessEqual(source.bytes_read, 2 * registered)
        self.assertEqual(dest.read_bytes()[:4], b'\x0a\x0d\x0d\x0a')

        records = payloads(dest)
        self.assertEqual([p.data for p in records],
                         [b'at-start', b'edge-mid', b'r1-late',
                          b'r3-be-a', b'r3-be-b', b'r3-if1'])
        self.assertEqual([p.interface for p in records], [0, 1, 0, 2, 2, 3])
        self.assertEqual(
            [(p.interface, p.link_type, p.timestamp, p.original_size) for p in records],
            [(0, 147, F(1, 2), 8),
             (1, 148, F(1, 2), 16),
             (0, 147, F(3, 2), 7),
             (2, 147, F(3, 5), 7),
             (2, 147, F(19, 10), 7),
             (3, 150, F(3, 4), 6)])
        self.assertTrue(all(p.section == 1 for p in records))
        self.assertFalse(any(b'bad-' in p.data for p in records))

        # Exactly four IDB blocks in the output.
        data = dest.read_bytes()
        pos, idbs = 28, 0
        shb_size = struct.unpack_from('<I', data, 4)[0]
        self.assertEqual(shb_size, 28)
        pos = shb_size
        while pos < len(data):
            kind, size = struct.unpack_from('<II', data, pos)
            self.assertEqual(struct.unpack_from('<I', data, pos + size - 4)[0], size)
            if kind == 1:
                idbs += 1
            pos += size
        self.assertEqual(idbs, 4)

    def test_repaired_tail_full_order_and_boundaries(self):
        archive, ranges = main_archive(corrupt_middle=False)
        dest = self.tmp / 'fixed.pcapng'
        source = ShortReadCounting(archive, chunk=3)

        bad = export_selected(source, ranges, ALLOWED, W_START, W_STOP, dest)
        self.assertEqual(bad, ())
        registered = sum(hi - lo for lo, hi in ranges)
        self.assertLessEqual(source.bytes_read, 2 * registered)

        records = payloads(dest)
        self.assertEqual([p.data for p in records],
                         [b'at-start', b'edge-mid', b'r1-late',
                          b'bad-a', b'bad-b', b'bad-c',
                          b'r3-be-a', b'r3-be-b', b'r3-if1'])
        self.assertEqual([p.interface for p in records], [0, 1, 0, 2, 3, 2, 4, 4, 5])
        times = {
            b'at-start': F(1, 2), b'edge-mid': F(1, 2), b'r1-late': F(3, 2),
            b'bad-a': F(1), b'bad-b': F(1234000000, 10**9), b'bad-c': F(3, 2),
            b'r3-be-a': F(3, 5), b'r3-be-b': F(19, 10), b'r3-if1': F(3, 4),
        }
        for record in records:
            self.assertEqual(record.timestamp, times[record.data])
        edge = next(p for p in records if p.data == b'edge-mid')
        self.assertEqual((edge.original_size, edge.data), (16, b'edge-mid'))

        # Integer window: [1, 2) includes exactly t=1 and excludes t=2.
        body = iface('<', 147, resolution=6) + packet('<', 0, 1_000_000, b't-one') \
            + packet('<', 0, 2_000_000, b't-two')
        one = section('<', len(body)) + body
        d2 = self.tmp / 'int-bounds.pcapng'
        self.assertEqual(export_selected(io.BytesIO(one), [(0, len(one))],
                                        [(1, 0)], 1, 2, d2), ())
        self.assertEqual([p.data for p in payloads(d2)], [b't-one'])

    def test_two_sections_in_one_range_is_rejected_alone(self):
        body_a = iface('<', 147) + packet('<', 0, 100_000_000, b'sec-a')
        sec_a = section('<', len(body_a)) + body_a
        body_b = iface('>', 148) + packet('>', 0, 250_000, b'sec-b')
        sec_b = section('>', -1) + body_b
        double = sec_a + sec_b
        healthy_body = iface('<', 147) + packet('<', 0, 500_000, b'healthy')
        healthy = section('<', len(healthy_body)) + healthy_body
        archive = double + healthy
        ranges = [(0, len(double)), (len(double), len(double) + len(healthy))]
        dest = self.tmp / 'double.pcapng'

        bad = export_selected(io.BytesIO(archive), ranges,
                              [(1, 0), (1, 1), (2, 0)], F(0), F(100), dest)
        self.assertEqual(bad, (1,))
        self.assertEqual([p.data for p in payloads(dest)], [b'healthy'])

    def test_truncation_and_clean_boundary_eof(self):
        body = iface('<', 147) + packet('<', 0, 500_000, b'x')
        full = section('<', len(body)) + body
        dest = self.tmp / 'trunc.pcapng'
        bad = export_selected(io.BytesIO(full[:-17]), [(0, len(full) + 50)],
                              [(1, 0)], F(0), F(100), dest)
        self.assertEqual(bad, (1,))
        self.assertEqual(payloads(dest), [])

        idb_only = section('<', len(body)) + iface('<', 147)
        d2 = self.tmp / 'clean.pcapng'
        bad2 = export_selected(io.BytesIO(idb_only), [(0, len(full))],
                               [(1, 0)], F(0), F(100), d2)
        self.assertEqual(bad2, (1,))

        # A length=-1 SHB + IDB section whose registered span matches exactly
        # is a healthy (packet-less) range.
        open_idb_only = section('<', -1) + iface('<', 147)
        d3 = self.tmp / 'exact.pcapng'
        bad3 = export_selected(io.BytesIO(open_idb_only), [(0, len(open_idb_only))],
                               [(1, 0)], F(0), F(100), d3)
        self.assertEqual(bad3, ())
        self.assertEqual(payloads(d3), [])

    def test_empty_selection_still_writes_valid_section(self):
        archive, ranges = main_archive(corrupt_middle=False)
        dest = self.tmp / 'empty.pcapng'
        bad = export_selected(io.BytesIO(archive), ranges, ALLOWED,
                               F(100), F(200), dest)
        self.assertEqual(bad, ())
        data = dest.read_bytes()
        self.assertEqual(len(data), 28)
        self.assertEqual(list(packets(io.BytesIO(data))), [])

        dest2 = self.tmp / 'empty-allowed.pcapng'
        self.assertEqual(export_selected(io.BytesIO(archive), ranges, [],
                                         0, F(100), dest2), ())
        self.assertEqual(payloads(dest2), [])

    def test_argument_validation(self):
        archive, ranges = main_archive()
        dest = self.tmp / 'x.pcapng'
        base = dict(source=io.BytesIO(archive), ranges=ranges, allowed=ALLOWED,
                    start=F(0), stop=F(10), destination=str(dest))

        def must_raise(**over):
            kwargs = dict(base)
            kwargs.update(over)
            with self.assertRaises(ValueError):
                export_selected(**kwargs)

        must_raise(ranges=[])
        must_raise(ranges=[ranges[0]] * 65)
        must_raise(ranges=[(0, 10), (5, 20)])
        must_raise(ranges=[(1, 10)])
        must_raise(ranges=[(0, 0)])
        must_raise(ranges=[(0, 128 * MI + 1)])
        must_raise(ranges='nope')
        must_raise(allowed=[(1, 0)] * 257)
        must_raise(allowed=[(1, 0), (1, 0)])
        must_raise(allowed=[(0, 0)])
        must_raise(allowed=[(4, 0)])
        must_raise(allowed=[(1, -1)])
        must_raise(allowed=[(1, 256)])
        must_raise(allowed='nope')
        for start, stop in [(1.0, 2), ('1', 2), (None, 2), (1, 1), (2, 1), (0, 0)]:
            must_raise(start=start, stop=stop)

        # Maximum legal cardinalities.
        sections = [section('<', -1) for _ in range(64)]
        rr, off = [], 0
        for sec in sections:
            rr.append((off, off + len(sec)))
            off += len(sec)
        d = self.tmp / 'limits.pcapng'
        self.assertEqual(
            export_selected(io.BytesIO(b''.join(sections)), rr,
                            [(1, i) for i in range(256)], 0, F(10), d), ())

    def test_oserror_preserves_destination_and_source_open(self):
        archive, ranges = main_archive()
        dest = self.tmp / 'keep.pcapng'
        sentinel = b'SENTINEL' * 8
        dest.write_bytes(sentinel)

        source = ReadFailure(archive, fail_on_call=3)
        with self.assertRaises(OSError):
            export_selected(source, ranges, ALLOWED, W_START, W_STOP, dest)
        self.assertEqual(dest.read_bytes(), sentinel)
        self.assertFalse(source.closed)

        missing_parent = self.tmp / 'no-such-dir' / 'out.pcapng'
        with self.assertRaises(OSError):
            export_selected(io.BytesIO(archive), ranges, ALLOWED,
                            W_START, W_STOP, missing_parent)

        source_path = self.tmp / 'source.pcapng'
        source_path.write_bytes(archive)
        out = self.tmp / 'from-file.pcapng'
        with open(source_path, 'rb') as fh:
            bad = export_selected(fh, ranges, ALLOWED, W_START, W_STOP, out)
            self.assertFalse(fh.closed)
            fh.seek(0)
            self.assertEqual(fh.read(4), b'\x0a\x0d\x0d\x0a')
        self.assertEqual(bad, (2,))

    def test_large_candidate_memory_and_read_budget(self):
        big_payload = b'Q' * (25 * MI + 123)
        big_body = iface('<', 147, limit=0, resolution=9) + packet('<', 0, 0, big_payload)
        r_big = section('<', len(big_body)) + big_body
        small_body = iface('<', 147, limit=0, resolution=9) \
            + packet('<', 0, 1_000_000_000, b'small')
        r_small = section('<', len(small_body)) + small_body
        archive = r_small + r_big
        registered = len(archive)
        ranges = [(0, len(r_small)), (len(r_small), registered)]
        dest = self.tmp / 'big.pcapng'
        source = ShortReadCounting(archive, chunk=4096)

        gc.collect()
        tracemalloc.start()
        try:
            bad = export_selected(source, ranges, [(1, 0), (2, 0)], 0, F(10), dest)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(bad, (2,))  # oversized block fails the original block check
        self.assertLessEqual(peak, 24 * MI)
        self.assertLessEqual(source.bytes_read, 2 * registered)
        self.assertEqual([p.data for p in payloads(dest)], [b'small'])

        # A near-cap block round-trips through short reads; the two passes stay
        # within the 2x byte budget and the traced heap stays under 24 MiB.
        payload = b'P' * (1 * MI - 64)
        body = iface('<', 147, limit=0, resolution=9) \
            + packet('<', 0, 1_000_000_000, payload)
        stress = section('<', len(body)) + body
        d2 = self.tmp / 'stress.pcapng'
        s2 = ShortReadCounting(stress, chunk=64)
        gc.collect()
        tracemalloc.start()
        try:
            bad2 = export_selected(s2, [(0, len(stress))], [(1, 0)], 0, F(10), d2)
            _cur, peak2 = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(bad2, ())
        self.assertLessEqual(peak2, 24 * MI)
        self.assertLessEqual(s2.bytes_read, 2 * len(stress))
        records = payloads(d2)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].data, payload)


if __name__ == '__main__':
    unittest.main()
