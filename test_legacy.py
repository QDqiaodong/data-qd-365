"""Acceptance and unit tests for capture.pack_legacy / capture.annotate_legacy.

Run with:  python3 -B -m unittest -v
Synthetic captures are built with the helpers in sample.py; classic PCAP
volumes and recycled PCAPNG comments are verified with independent readers.
The heavy acceptance narrative (32 interleaved interfaces, > 24 MiB,
RLIMIT_NOFILE=16, heap peaks, corrupt/restore) lives in legacy_scenario.py
and is driven here as a subprocess.
"""
import gc
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from fractions import Fraction
from pathlib import Path

from capture import CaptureError, annotate_legacy, pack_legacy, packets
from sample import block, iface, packet, section

F = Fraction
MI = 1024 * 1024
PROJECT = Path(__file__).resolve().parent


class ShortReads(io.BytesIO):
    """Binary stream that returns at most ``chunk`` bytes per read."""

    def __init__(self, data, chunk=3):
        super().__init__(data)
        self.chunk = chunk

    def read(self, size=-1):
        if size is None or size < 0:
            size = len(self.getvalue()) - self.tell()
        return super().read(min(size, self.chunk))


class ForwardOnly:
    """Non-seekable forward-only stream with short reads."""

    def __init__(self, data, chunk=5):
        self._buffer = io.BytesIO(data)
        self._chunk = chunk
        self.closed = False

    def read(self, size=-1):
        if size is None or size < 0:
            size = self._chunk
        return self._buffer.read(min(size, self._chunk))

    def seek(self, *args):
        raise OSError('forward-only stream')

    def tell(self):
        raise OSError('forward-only stream')

    def close(self):
        self.closed = True


class FailingRead(io.BytesIO):
    def read(self, size=-1):
        raise OSError('injected source failure')


def read_volume(path):
    """Independent little-endian nanosecond classic PCAP reader.

    Returns ``(link_type, snap_length, [(sec, nsec, original, data), ...])``.
    """
    raw = Path(path).read_bytes()
    magic, major, minor, _tz, _sig, snap, network = struct.unpack_from('<IHHIIII', raw, 0)
    assert (magic, major, minor) == (0xA1B23C4D, 2, 4), 'not LE nsec PCAP 2.4'
    records = []
    pos = 24
    while pos < len(raw):
        sec, nsec, incl, orig = struct.unpack_from('<IIII', raw, pos)
        records.append((sec, nsec, orig, raw[pos + 16:pos + 16 + incl]))
        pos += 16 + incl
    return network, snap, records


def read_comments(path):
    """Per-EPB opt_comment (or None) of a PCAPNG file, plus the block kinds."""
    raw = Path(path).read_bytes()
    comments = []
    kinds = []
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
        kinds.append(kind)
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
    return kinds, comments


def mixed_capture():
    """Two sections of opposite byte order with interleaved interfaces.

    Section 1 ('<', declared length): iface 0 link 147 res 9, iface 1 link 148
    res 6 snap 100, iface 2 identical config to iface 0, iface 3 packet-less.
    Section 2 ('>', unspecified length): iface 0 link 150 res 9.
    """
    body1 = (
        iface('<', 147, limit=0, resolution=9)
        + iface('<', 148, limit=100, resolution=6)
        + iface('<', 147, limit=0, resolution=9)
        + iface('<', 151, limit=0, resolution=9)
        + packet('<', 0, 1_000_000_000, b'a0')
        + packet('<', 1, 2_500_000, b'a1x', original=10)
        + block('<', 3, struct.pack('<I', 4) + b'spbp')  # simple packet: skipped
        + packet('<', 2, 1_500_000_000, b'a2')
        + block('<', 0x7777, b'UNKN')                     # unknown: skipped
        + packet('<', 0, 1_000_000_001, b'a0b')
    )
    sec1 = section('<', len(body1)) + body1
    body2 = iface('>', 150, limit=0, resolution=9) + packet('>', 0, 2_000_000_000, b'b0')
    sec2 = section('>', -1) + body2
    return sec1 + sec2


EXPECTED_SEQUENCE = [
    (1, 0, 147, F(1), 2, b'a0'),
    (1, 1, 148, F(5, 2), 10, b'a1x'),
    (1, 2, 147, F(3, 2), 2, b'a2'),
    (1, 0, 147, F(1_000_000_001, 10**9), 3, b'a0b'),
    (2, 0, 150, F(2), 2, b'b0'),
]

EXPECTED_VOLUMES = {
    's1-i0.pcap': (147, 0, [(1, 0, 2, b'a0'), (1, 1, 3, b'a0b')]),
    's1-i1.pcap': (148, 100, [(2, 500_000_000, 10, b'a1x')]),
    's1-i2.pcap': (147, 0, [(1, 500_000_000, 2, b'a2')]),
    's2-i0.pcap': (150, 0, [(2, 0, 2, b'b0')]),
}


def sequence_of(path_or_bytes):
    if isinstance(path_or_bytes, (bytes, bytearray)):
        raw = bytes(path_or_bytes)
    else:
        raw = Path(path_or_bytes).read_bytes()
    return [(p.section, p.interface, p.link_type, p.timestamp, p.original_size, p.data)
            for p in packets(io.BytesIO(raw))]


class LegacyBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='legacy-test-')
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def make_bundle(self, data=None):
        bundle = self.tmp / 'bundle'
        pack_legacy(io.BytesIO(data if data is not None else mixed_capture()), bundle)
        return bundle


class PackTests(LegacyBase):
    def test_volumes_and_manifest(self):
        bundle = self.make_bundle()
        names = sorted(os.listdir(bundle))
        self.assertEqual(names, ['manifest.json', 's1-i0.pcap', 's1-i1.pcap',
                                 's1-i2.pcap', 's2-i0.pcap'])
        # Identically configured interfaces still get their own volumes.
        for name, (link, snap, records) in EXPECTED_VOLUMES.items():
            got_link, got_snap, got_records = read_volume(bundle / name)
            self.assertEqual((got_link, got_snap), (link, snap), name)
            self.assertEqual(got_records, records, name)

        manifest = json.loads((bundle / 'manifest.json').read_text())
        self.assertEqual(manifest['format'], 'capture-legacy-bundle')
        self.assertEqual(manifest['version'], 1)
        self.assertEqual(len(manifest['sections']), 2)
        self.assertEqual(len(manifest['order']), 5)
        interfaces = manifest['sections'][0]['interfaces']
        self.assertEqual([e['link_type'] for e in interfaces], [147, 148, 147, 151])
        self.assertEqual(interfaces[3]['volume'], None)  # packet-less interface
        self.assertEqual(interfaces[3]['packets'], 0)

    def test_pack_is_deterministic(self):
        first = self.tmp / 'one'
        second = self.tmp / 'two'
        pack_legacy(io.BytesIO(mixed_capture()), first)
        pack_legacy(io.BytesIO(mixed_capture()), second)
        for name in sorted(os.listdir(first)):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())

    def test_forward_only_short_reads(self):
        stream = ForwardOnly(mixed_capture())
        bundle = self.tmp / 'fwd'
        pack_legacy(stream, bundle)
        self.assertFalse(stream.closed)
        self.assertEqual(sorted(os.listdir(bundle)),
                         ['manifest.json', 's1-i0.pcap', 's1-i1.pcap',
                          's1-i2.pcap', 's2-i0.pcap'])
        # A forward-only stream that starts mid-capture fails validation.
        data = mixed_capture()
        with self.assertRaises(CaptureError):
            pack_legacy(ForwardOnly(data[len(data) // 3:]), self.tmp / 'mid')

    def test_reads_from_current_position_not_zero(self):
        prefix_body = iface('<', 147, limit=0, resolution=9) + packet('<', 0, 0, b'pre')
        prefix = section('<', len(prefix_body)) + prefix_body
        main = mixed_capture()
        stream = io.BytesIO(prefix + main)
        stream.seek(len(prefix))
        bundle = self.tmp / 'rest'
        pack_legacy(stream, bundle)
        self.assertEqual(sorted(os.listdir(bundle)),
                         ['manifest.json', 's1-i0.pcap', 's1-i1.pcap',
                          's1-i2.pcap', 's2-i0.pcap'])

    def test_source_stays_open_and_oserror_propagates(self):
        stream = ShortReads(mixed_capture())
        bundle = self.tmp / 'short'
        pack_legacy(stream, bundle)
        self.assertFalse(stream.closed)
        self.assertTrue((bundle / 'manifest.json').is_file())

        failing = self.tmp / 'failing'
        with self.assertRaises(OSError):
            pack_legacy(FailingRead(mixed_capture()), failing)
        self.assertFalse(failing.exists())
        self.assertEqual(list(self.tmp.glob('.capture-pack-*')), [])

    def test_bundle_must_not_preexist(self):
        existing = self.tmp / 'exists'
        existing.mkdir()
        with self.assertRaises(ValueError):
            pack_legacy(io.BytesIO(mixed_capture()), existing)
        file_path = self.tmp / 'a-file'
        file_path.write_bytes(b'x')
        with self.assertRaises(ValueError):
            pack_legacy(io.BytesIO(mixed_capture()), file_path)

    def test_pack_bundle_parent_oserror(self):
        missing_parent = self.tmp / 'no-such-dir' / 'bundle'
        with self.assertRaises(OSError):
            pack_legacy(io.BytesIO(mixed_capture()), missing_parent)
        self.assertFalse((self.tmp / 'no-such-dir').exists())

    def test_failure_leaves_no_bundle(self):
        broken = bytearray(mixed_capture())
        broken[-1] ^= 1  # corrupt the final block trailer
        bundle = self.tmp / 'broken'
        with self.assertRaises(CaptureError):
            pack_legacy(io.BytesIO(bytes(broken)), bundle)
        self.assertFalse(bundle.exists())
        self.assertEqual(list(self.tmp.glob('.capture-pack-*')), [])

    def test_empty_and_garbage_input(self):
        for data in (b'', b'not a capture at all'):
            with self.subTest(data=data):
                with self.assertRaises(CaptureError):
                    pack_legacy(io.BytesIO(data), self.tmp / 'nope')

    def test_section_interface_and_packet_limits(self):
        seventeen = b''.join(section('<', -1) + iface('<', 147) for _ in range(17))
        with self.assertRaisesRegex(CaptureError, 'section limit'):
            pack_legacy(io.BytesIO(seventeen), self.tmp / 'sections')

        thirty_three = section('<', -1) + b''.join(iface('<', 147) for _ in range(33))
        with self.assertRaisesRegex(CaptureError, 'interface description limit'):
            pack_legacy(io.BytesIO(thirty_three), self.tmp / 'ifaces')

        many = (section('<', -1) + iface('<', 147, limit=0, resolution=9)
                + b''.join(packet('<', 0, n, b'x') for n in range(32769)))
        with self.assertRaisesRegex(CaptureError, 'enhanced packet limit'):
            pack_legacy(io.BytesIO(many), self.tmp / 'packets')

    def test_captured_length_limit(self):
        body = (iface('<', 147, limit=0, resolution=9)
                + packet('<', 0, 0, b'Q' * (MI + 1)))
        with self.assertRaisesRegex(CaptureError, '1 MiB'):
            pack_legacy(io.BytesIO(section('<', -1) + body), self.tmp / 'big')
        # Exactly 1 MiB is accepted.
        ok = iface('<', 147, limit=0, resolution=9) + packet('<', 0, 0, b'Q' * MI)
        bundle = self.tmp / 'ok'
        pack_legacy(io.BytesIO(section('<', -1) + ok), bundle)
        self.assertEqual((bundle / 's1-i0.pcap').stat().st_size, 24 + 16 + MI)

    def test_input_size_limit(self):
        filler = block('<', 0x7777, b'Q' * (4 * MI - 12))
        data = section('<', -1) + filler * 24  # 96 MiB of blocks + section header
        self.assertGreater(len(data), 96 * MI)
        with self.assertRaisesRegex(CaptureError, '96 MiB'):
            pack_legacy(io.BytesIO(data), self.tmp / 'huge')

    def test_unrepresentable_times(self):
        negative = (section('<', -1) + iface('<', 147, resolution=6, offset=-2)
                    + packet('<', 0, 1_000_000, b'x'))
        with self.assertRaisesRegex(CaptureError, 'classic PCAP range'):
            pack_legacy(io.BytesIO(negative), self.tmp / 'neg')

        fraction = (section('<', -1) + iface('<', 147, resolution=0x80 | 30)
                    + packet('<', 0, 1, b'x'))  # 1/2**30 s is not a whole ns
        with self.assertRaisesRegex(CaptureError, 'exact number of nanoseconds'):
            pack_legacy(io.BytesIO(fraction), self.tmp / 'frac')

        too_late = (section('<', -1) + iface('<', 147, resolution=0)
                    + packet('<', 0, 1 << 32, b'x'))  # 2**32 seconds
        with self.assertRaisesRegex(CaptureError, 'classic PCAP range'):
            pack_legacy(io.BytesIO(too_late), self.tmp / 'late')

        # The largest legal time: 2**32 - 1 seconds plus 999999999 ns.
        edge = (section('<', -1) + iface('<', 147, resolution=9)
                + packet('<', 0, (1 << 32) * 10**9 - 1, b'x'))
        bundle = self.tmp / 'edge'
        pack_legacy(io.BytesIO(edge), bundle)
        _link, _snap, records = read_volume(bundle / 's1-i0.pcap')
        self.assertEqual(records[0][:2], ((1 << 32) - 1, 999_999_999))


class AnnotateTests(LegacyBase):
    def test_roundtrip_and_comment_positions(self):
        bundle = self.make_bundle()
        dest = self.tmp / 'out.pcapng'
        marks = [('s1-i0.pcap', 2, 'second a0 packet'),
                 ('s2-i0.pcap', 1, 'big endian packet'),
                 ('s1-i1.pcap', 1, 'truncated capture')]
        annotate_legacy(bundle, marks, dest)
        self.assertEqual(sequence_of(dest), EXPECTED_SEQUENCE)
        kinds, comments = read_comments(dest)
        self.assertEqual(comments, [None, b'truncated capture', None,
                                    b'second a0 packet', b'big endian packet'])
        # Only SHB/IDB/EPB blocks are emitted; nothing unknown is preserved.
        self.assertEqual(set(kinds), {0x0A0D0D0A, 1, 6})

    def test_empty_marks_and_tuple_marks(self):
        bundle = self.make_bundle()
        dest = self.tmp / 'empty.pcapng'
        annotate_legacy(bundle, [], dest)
        self.assertEqual(sequence_of(dest), EXPECTED_SEQUENCE)
        _kinds, comments = read_comments(dest)
        self.assertEqual(comments, [None] * 5)

        dest2 = self.tmp / 'tuple.pcapng'
        annotate_legacy(bundle, (('s1-i2.pcap', 1, 'x' * 64),), dest2)
        _k, comments2 = read_comments(dest2)
        self.assertEqual(comments2, [None, None, b'x' * 64, None, None])

    def test_recycle_is_deterministic_and_bundle_is_untouched(self):
        bundle = self.make_bundle()
        marks = [('s1-i0.pcap', 1, 'first'), ('s2-i0.pcap', 1, 'last')]
        before = {name: (bundle / name).read_bytes() for name in os.listdir(bundle)}
        d1, d2 = self.tmp / 'd1.pcapng', self.tmp / 'd2.pcapng'
        annotate_legacy(bundle, marks, d1)
        annotate_legacy(bundle, marks, d2)
        self.assertEqual(d1.read_bytes(), d2.read_bytes())
        after = {name: (bundle / name).read_bytes() for name in os.listdir(bundle)}
        self.assertEqual(before, after)

    def test_marks_structural_validation(self):
        bundle = self.make_bundle()
        dest = self.tmp / 'out.pcapng'

        def must_raise(marks):
            with self.assertRaises(ValueError, msg=repr(marks)[:80]):
                annotate_legacy(bundle, marks, dest)

        must_raise('nope')
        must_raise([('s1-i0.pcap', 1)])
        must_raise([('s1-i0.pcap', 1, 'ok', 'extra')])
        must_raise([(1, 1, 'x')])
        must_raise([('s1-i0.pcap', 0, 'x')])
        must_raise([('s1-i0.pcap', -1, 'x')])
        must_raise([('s1-i0.pcap', True, 'x')])
        must_raise([('s1-i0.pcap', '1', 'x')])
        must_raise([('s1-i0.pcap', 1, '')])
        must_raise([('s1-i0.pcap', 1, 'x' * 65)])
        must_raise([('s1-i0.pcap', 1, 'bad\nnewline')])
        must_raise([('s1-i0.pcap', 1, 'bad\ttab')])
        must_raise([('s1-i0.pcap', 1, 'café')])
        must_raise([('s1-i0.pcap', 1, b'bytes')])
        must_raise([('s1-i0.pcap', 1, 'a'), ('s1-i0.pcap', 1, 'b')])
        must_raise([('s1-i0.pcap', n, 'x') for n in range(1, 32770)])
        # The boundary characters are legal.
        annotate_legacy(bundle, [('s1-i0.pcap', 1, ' ~')], dest)

    def test_marks_to_nonexistent_packets(self):
        bundle = self.make_bundle()
        dest = self.tmp / 'out.pcapng'
        with self.assertRaises(ValueError):
            annotate_legacy(bundle, [('s9-i9.pcap', 1, 'x')], dest)
        with self.assertRaises(ValueError):
            annotate_legacy(bundle, [('s1-i0.pcap', 3, 'x')], dest)  # only 2 packets
        with self.assertRaises(ValueError):
            annotate_legacy(bundle, [('s1-i3.pcap', 1, 'x')], dest)  # packet-less
        self.assertFalse(dest.exists())

    def test_bundle_damage_is_capture_error(self):
        bundle = self.make_bundle()
        marks = [('s1-i0.pcap', 1, 'x')]
        dest = self.tmp / 'out.pcapng'

        counter = iter(range(100))

        def damaged(mutate):
            clone = self.tmp / f'clone-{next(counter)}'
            pack_legacy(io.BytesIO(mixed_capture()), clone)
            mutate(clone)
            with self.assertRaises(CaptureError):
                annotate_legacy(clone, marks, dest)
            self.assertFalse(dest.exists())

        damaged(lambda b: (b / 'manifest.json').write_bytes(b'{not json'))
        damaged(lambda b: (b / 'manifest.json').write_bytes(
            json.dumps({'format': 'other', 'version': 1}).encode()))

        def bad_count(b):
            manifest = json.loads((b / 'manifest.json').read_text())
            manifest['sections'][0]['interfaces'][0]['packets'] = 1
            (b / 'manifest.json').write_text(json.dumps(manifest))
        damaged(bad_count)

        def bad_digest(b):
            manifest = json.loads((b / 'manifest.json').read_text())
            digest = manifest['sections'][0]['interfaces'][0]['sha256']
            manifest['sections'][0]['interfaces'][0]['sha256'] = \
                ('0' if digest[0] != '0' else '1') + digest[1:]
            (b / 'manifest.json').write_text(json.dumps(manifest))
        damaged(bad_digest)

        damaged(lambda b: (b / 's1-i1.pcap').unlink())          # missing volume
        damaged(lambda b: (b / 's7-i7.pcap').write_bytes(b'x'))  # extra volume

        def flip_byte(b):
            raw = bytearray((b / 's1-i0.pcap').read_bytes())
            raw[-1] ^= 0x01
            (b / 's1-i0.pcap').write_bytes(bytes(raw))
        damaged(flip_byte)                                       # rewritten volume
        damaged(lambda b: (b / 's1-i0.pcap').write_bytes(
            (b / 's1-i0.pcap').read_bytes()[:30]))               # truncated volume

    def test_bundle_failure_beats_nonexistent_packet(self):
        bundle = self.make_bundle()
        (bundle / 'manifest.json').write_bytes(b'{broken')
        with self.assertRaises(CaptureError):  # not ValueError
            annotate_legacy(bundle, [('s9-i9.pcap', 99, 'x')], self.tmp / 'o.pcapng')

    def test_missing_bundle_and_manifest_oserror(self):
        with self.assertRaises(OSError):
            annotate_legacy(self.tmp / 'no-such-bundle', [], self.tmp / 'o.pcapng')
        empty = self.tmp / 'empty-bundle'
        empty.mkdir()
        with self.assertRaises(OSError):
            annotate_legacy(empty, [], self.tmp / 'o.pcapng')

    def test_destination_untouched_on_failure(self):
        bundle = self.make_bundle()
        dest = self.tmp / 'keep.pcapng'
        sentinel = b'SENTINEL' * 8
        dest.write_bytes(sentinel)

        volume = bundle / 's2-i0.pcap'
        original = volume.read_bytes()
        broken = bytearray(original)
        broken[30] ^= 0xFF
        volume.write_bytes(bytes(broken))
        with self.assertRaises(CaptureError):
            annotate_legacy(bundle, [], dest)
        self.assertEqual(dest.read_bytes(), sentinel)

        # Restored bundle recycles again and overwrites the sentinel atomically.
        volume.write_bytes(original)
        annotate_legacy(bundle, [], dest)
        self.assertEqual(sequence_of(dest), EXPECTED_SEQUENCE)

    def test_destination_oserror_propagates(self):
        bundle = self.make_bundle()
        missing_parent = self.tmp / 'no-such-dir' / 'out.pcapng'
        with self.assertRaises(OSError):
            annotate_legacy(bundle, [], missing_parent)

        # A destination that is a directory fails the replace; the staging
        # temp file is cleaned up and the bundle is untouched.
        with self.assertRaises(OSError):
            annotate_legacy(bundle, [], self.tmp)
        self.assertEqual(list(self.tmp.glob('.capture-legacy-*')), [])

    def test_restore_then_recycle_matches(self):
        bundle = self.make_bundle()
        marks = [('s1-i0.pcap', 2, 'marked')]
        good = self.tmp / 'good.pcapng'
        annotate_legacy(bundle, marks, good)

        volume = bundle / 's1-i1.pcap'  # an unannotated volume
        original = volume.read_bytes()
        broken = bytearray(original)
        broken[-2] ^= 0x40
        volume.write_bytes(bytes(broken))
        with self.assertRaises(CaptureError):
            annotate_legacy(bundle, marks, self.tmp / 'again.pcapng')
        self.assertFalse((self.tmp / 'again.pcapng').exists())

        volume.write_bytes(original)
        again = self.tmp / 'again.pcapng'
        annotate_legacy(bundle, marks, again)
        self.assertEqual(again.read_bytes(), good.read_bytes())

    def test_packetless_interfaces_keep_output_numbering(self):
        bundle = self.make_bundle()
        dest = self.tmp / 'out.pcapng'
        annotate_legacy(bundle, [], dest)
        # Section 1 must still describe all four interfaces (numbering kept).
        kinds, _comments = read_comments(dest)
        self.assertEqual(kinds.count(1), 5)  # 4 IDBs in section 1 + 1 in section 2
        self.assertEqual(sequence_of(dest), EXPECTED_SEQUENCE)

    def test_zero_length_packet_roundtrip(self):
        body = (iface('<', 147, limit=0, resolution=9)
                + packet('<', 0, 5, b'')
                + packet('<', 0, 6, b'nonempty'))
        data = section('<', -1) + body
        bundle = self.tmp / 'zero-bundle'
        pack_legacy(io.BytesIO(data), bundle)
        dest = self.tmp / 'zero.pcapng'
        annotate_legacy(bundle, [('s1-i0.pcap', 1, 'empty payload')], dest)
        self.assertEqual(sequence_of(dest),
                         [(1, 0, 147, F(5, 10**9), 0, b''),
                          (1, 0, 147, F(6, 10**9), 8, b'nonempty')])
        _kinds, comments = read_comments(dest)
        self.assertEqual(comments, [b'empty payload', None])


class HeapBudgetTests(LegacyBase):
    def test_max_packet_count_heap_budget(self):
        """32768 packets across 32 interfaces, every packet marked."""
        per_iface = 1024
        body = b''.join(iface('<', 147, limit=0, resolution=9) for _ in range(32))
        body += b''.join(
            packet('<', n % 32, 1_000_000_000 + n, b'P' * 200)
            for n in range(per_iface * 32))
        data = section('<', -1) + body
        marks = [(f's1-i{n % 32}.pcap', n // 32 + 1, f'mark {n}')
                 for n in range(per_iface * 32)]
        self.assertEqual(len(marks), 32768)

        bundle = self.tmp / 'max-bundle'
        gc.collect()
        tracemalloc.start()
        try:
            pack_legacy(io.BytesIO(data), bundle)
            _cur, pack_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLessEqual(pack_peak, 16 * MI)

        dest = self.tmp / 'max-out.pcapng'
        gc.collect()
        tracemalloc.start()
        try:
            annotate_legacy(bundle, marks, dest)
            _cur, annotate_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLessEqual(annotate_peak, 16 * MI)

        result = list(packets(io.BytesIO(dest.read_bytes())))
        self.assertEqual(len(result), 32768)
        _kinds, comments = read_comments(dest)
        self.assertEqual(comments[0], b'mark 0')
        self.assertEqual(comments[-1], b'mark 32767')
        self.assertTrue(all(comments))

    def test_large_input_heap_budget(self):
        """92 MiB of near-maximum packets stay under the heap budget."""
        body = iface('<', 147, limit=0, resolution=9)
        payload = b'Q' * MI
        body += b''.join(packet('<', 0, n * 1_000_000, payload) for n in range(92))
        data = section('<', -1) + body
        self.assertLess(len(data), 96 * MI)

        bundle = self.tmp / 'big-bundle'
        gc.collect()
        tracemalloc.start()
        try:
            pack_legacy(ShortReads(data, chunk=65536), bundle)
            _cur, pack_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLessEqual(pack_peak, 16 * MI)

        dest = self.tmp / 'big-out.pcapng'
        gc.collect()
        tracemalloc.start()
        try:
            annotate_legacy(bundle, [('s1-i0.pcap', 92, 'tail packet')], dest)
            _cur, annotate_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLessEqual(annotate_peak, 16 * MI)

        result = list(packets(io.BytesIO(dest.read_bytes())))
        self.assertEqual(len(result), 92)
        self.assertEqual(result[-1].data, payload)
        _kinds, comments = read_comments(dest)
        self.assertEqual(comments, [None] * 91 + [b'tail packet'])


class AcceptanceScenarioTests(unittest.TestCase):
    """The task's acceptance narrative under RLIMIT_NOFILE=16 (subprocess)."""

    def test_legacy_acceptance_scenario(self):
        proc = subprocess.run(
            [sys.executable, '-B', str(PROJECT / 'legacy_scenario.py')],
            capture_output=True, text=True, timeout=900, cwd=str(PROJECT))
        self.assertEqual(proc.returncode, 0,
                         f'stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}')
        self.assertIn('SCENARIO PASS', proc.stdout)


if __name__ == '__main__':
    unittest.main()
