"""Tests for capture.Archive: reopenable circular PCAPNG segment warehouse.

Run with:  python3 -B -m unittest -v
The last test drives the full multi-process station scenario from
archive_scenario.py (FIFO-paused writer, SIGKILL recovery, cross-process
pins, eviction and holder release).
"""
import io
import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import capture
from capture import Archive, ArchiveFull, CaptureError, packets
from archive_worker import make_sized_segment
from sample import block, section

MI = 1024 * 1024


class ShortReads(io.BytesIO):
    """Binary stream that returns at most ``chunk`` bytes per read."""

    def __init__(self, data, chunk=3):
        super().__init__(data)
        self.chunk = chunk
        self.calls = 0

    def read(self, size=-1):
        self.calls += 1
        if size is None or size < 0:
            size = len(self.getvalue()) - self.tell()
        return super().read(min(size, self.chunk))


class SourceOSError(io.BytesIO):
    def read(self, size=-1):
        raise OSError('injected source failure')


def tiny_section(size):
    """A valid section of exactly ``size`` bytes (size multiple of 4, >= 40)."""
    return section('<', -1) + block('<', 0x7777, b'Q' * (size - 40))


class ArchiveBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix='arc-test-', dir='/tmp')
        self.tmp = Path(self._tmp.name)
        self.root = self.tmp / 'warehouse'

    def tearDown(self):
        self._tmp.cleanup()

    def archive(self, root=None):
        return Archive(root if root is not None else self.root)

    def fill(self, arc, sizes, tags=None):
        ids = []
        for index, size in enumerate(sizes):
            tag = (tags[index] if tags else f'seg-{index}'.encode())
            data = make_sized_segment(size, tag) if size >= 120 else tiny_section(size)
            ids.append(arc.append(io.BytesIO(data)))
        return ids


class CreationAndCatalogTests(ArchiveBase):
    def test_empty_directory_is_created_and_reopened(self):
        self.assertFalse(self.root.exists())
        arc = self.archive()
        self.assertTrue(self.root.is_dir())
        self.assertTrue((self.root / 'state.json').is_file())
        self.assertEqual(arc.catalog(), ())

        reopened = Archive(self.root)
        self.assertEqual(reopened.catalog(), ())
        # PathLike roots are accepted too.
        self.assertEqual(Archive(Path(self.root)).catalog(), ())

    def test_existing_non_archive_directory_becomes_archive(self):
        self.root.mkdir()
        (self.root / 'unrelated.txt').write_text('keep me')
        arc = Archive(self.root)
        self.assertEqual(arc.catalog(), ())
        self.assertTrue((self.root / 'unrelated.txt').exists())

    def test_append_assigns_consecutive_ids_and_catalog_order(self):
        arc = self.archive()
        first = tiny_section(40)
        second = tiny_section(44)
        self.assertEqual(arc.append(io.BytesIO(first)), 1)
        self.assertEqual(arc.append(io.BytesIO(second)), 2)
        self.assertEqual(arc.catalog(), ((1, 40), (2, 44)))
        self.assertIsInstance(arc.catalog(), tuple)
        self.assertTrue(all(isinstance(pair, tuple) for pair in arc.catalog()))

        reopened = Archive(self.root)
        self.assertEqual(reopened.catalog(), ((1, 40), (2, 44)))
        self.assertEqual((self.root / 'segments' / '00000001.pcapng').read_bytes(), first)
        self.assertEqual((self.root / 'segments' / '00000002.pcapng').read_bytes(), second)

    def test_raw_bytes_preserved_including_big_endian_and_unknown_blocks(self):
        arc = self.archive()
        le = make_sized_segment(256, b'little')
        be = make_sized_segment(256, b'big', endian='>')
        weird = section('<', -1) + block(
            '<', 0xABCDEF01, b'\x00\x01\x02\x03' * 4)
        for data in (le, be, weird):
            arc.append(io.BytesIO(data))
        for sid, data in ((1, le), (2, be), (3, weird)):
            with arc.pin([sid]) as view, view.open(sid) as stream:
                self.assertEqual(stream.read(), data)
        # The preserved bytes still parse with the original reader.
        records = list(packets(io.BytesIO(le)))
        self.assertEqual([p.data for p in records], [b'little'])
        records_be = list(packets(io.BytesIO(be)))
        self.assertEqual([p.data for p in records_be], [b'big'])
        self.assertEqual(records_be[0].section, 1)

    def test_short_read_source_is_accepted(self):
        arc = self.archive()
        data = make_sized_segment(512, b'short-reads')
        source = ShortReads(data, chunk=3)
        new_id = arc.append(source)
        self.assertEqual(new_id, 1)
        self.assertEqual(arc.catalog(), ((1, len(data)),))
        with arc.pin([1]) as view, view.open(1) as stream:
            self.assertEqual(stream.read(), data)
        self.assertGreater(source.calls, 1)

    def test_failed_append_does_not_consume_segment_number_or_change_catalog(self):
        arc = self.archive()
        arc.append(io.BytesIO(tiny_section(40)))
        before = arc.catalog()
        state_before = (self.root / 'state.json').read_bytes()

        corrupt_trailer = bytearray(tiny_section(40))
        corrupt_trailer[-1] ^= 0x01
        bad_inputs = [
            b'',
            b'not a pcapng at all',
            section('<', -1) + section('>', -1),          # two sections
            tiny_section(40)[:-5],                        # truncation
            bytes(corrupt_trailer),                      # bad block trailer
            make_sized_segment(capture.MAX_SEGMENT_BYTES + 4, b'too-big'),
        ]
        for bad in bad_inputs:
            with self.subTest(length=len(bad)):
                with self.assertRaises(CaptureError):
                    arc.append(io.BytesIO(bad))
                self.assertEqual(arc.catalog(), before)
                self.assertEqual((self.root / 'state.json').read_bytes(), state_before)
        self.assertEqual(list((self.root / 'staging').iterdir()), [])

        # The next successful append gets id 2 (the failed ones used no number).
        self.assertEqual(arc.append(io.BytesIO(tiny_section(44))), 2)
        self.assertEqual(arc.catalog(), ((1, 40), (2, 44)))

    def test_source_oserror_propagates_and_source_stays_open(self):
        arc = self.archive()
        source = SourceOSError(tiny_section(40))
        with self.assertRaises(OSError):
            arc.append(source)
        self.assertFalse(source.closed)
        self.assertEqual(arc.catalog(), ())
        self.assertEqual(list((self.root / 'staging').iterdir()), [])

        # A real file source is never closed by append().
        segment = tiny_section(40)
        path = self.tmp / 'source.pcapng'
        path.write_bytes(segment)
        with open(path, 'rb') as fh:
            self.assertEqual(arc.append(fh), 1)
            self.assertFalse(fh.closed)
            fh.seek(0)
            self.assertEqual(fh.read(), segment)


class PinViewTests(ArchiveBase):
    def setUp(self):
        super().setUp()
        self.arc = self.archive()
        self.data = [tiny_section(40), tiny_section(44), make_sized_segment(256, b'three')]
        for data in self.data:
            self.arc.append(io.BytesIO(data))

    def test_pin_and_open_return_original_bytes_from_start(self):
        with self.arc.pin([1, 2, 3]) as view:
            self.assertEqual(view.ids, (1, 2, 3))
            for sid, data in zip((1, 2, 3), self.data):
                with view.open(sid) as stream:
                    self.assertEqual(stream.read(), data)
        # View is released after the context; a fresh pin works again.
        with self.arc.pin([2]) as view:
            with view.open(2) as stream:
                self.assertEqual(stream.read(), self.data[1])

    def test_open_unpinned_id_raises_keyerror(self):
        with self.arc.pin([1]) as view:
            with self.assertRaises(KeyError):
                view.open(2)
            with self.assertRaises(KeyError):
                view.open(0)

    def test_pin_missing_segment_is_atomic_keyerror(self):
        with self.assertRaises(KeyError) as caught:
            self.arc.pin([1, 99])
        self.assertEqual(caught.exception.args[0], 99)
        with self.assertRaises(KeyError):
            self.arc.pin([7])
        # Existing segments remain usable and no partial view survives.
        with self.arc.pin([2, 3]) as view:
            with view.open(3) as stream:
                self.assertEqual(stream.read(), self.data[2])

    def test_pin_argument_validation(self):
        for bad in ([], [1] * 2, [1, 1, 2], [0], [-1], ['1'], [1.5], None, 123):
            # Note: a bare int is accepted as a single-id shortcut.
            if bad == 123:
                with self.assertRaises(KeyError):
                    self.arc.pin(bad)
                continue
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.arc.pin(bad)
        with self.assertRaises(ValueError):
            self.arc.pin([1] * 65)
        # The maximum legal cardinality is accepted when all exist.
        many = self.archive(self.tmp / 'many')
        for _ in range(64):
            many.append(io.BytesIO(tiny_section(40)))
        with many.pin(list(range(1, 65))) as view:
            self.assertEqual(len(view.ids), 64)

    def test_multiple_holders_same_segment_and_explicit_close(self):
        def read_through(view, sid=2):
            with view.open(sid) as stream:
                return stream.read()

        view_a = self.arc.pin([2])
        view_b = self.arc.pin([2])
        self.assertEqual(read_through(view_a), self.data[1])
        self.assertEqual(read_through(view_b), self.data[1])
        view_a.close()
        view_a.close()  # idempotent
        self.assertEqual(read_through(view_b), self.data[1])
        view_b.close()
        with self.assertRaises(RuntimeError):
            view_a.open(2)


class EvictionTests(ArchiveBase):
    @contextmanager
    def _limited(self, total_bytes=10_000, count=64, segment_bytes=capture.MAX_SEGMENT_BYTES):
        with mock.patch.object(capture, 'MAX_ARCHIVE_BYTES', total_bytes), \
                mock.patch.object(capture, 'MAX_ARCHIVE_SEGMENTS', count), \
                mock.patch.object(capture, 'MAX_SEGMENT_BYTES', segment_bytes):
            yield

    def test_evict_oldest_unprotected_just_enough(self):
        arc = self.archive()
        p1, p2, p3 = tiny_section(40), tiny_section(44), tiny_section(40)
        p4 = tiny_section(40)
        arc.append(io.BytesIO(p1))
        arc.append(io.BytesIO(p2))
        arc.append(io.BytesIO(p3))
        # Catalog total 124; cap 120: a new 40-byte segment needs 44 bytes.
        # Id 1 (40) alone frees too little, so ids 1 and 2 are removed together.
        with self._limited(total_bytes=120):
            new_id = arc.append(io.BytesIO(p4))
        self.assertEqual(new_id, 4)
        self.assertEqual(arc.catalog(), ((3, 40), (4, 40)))
        self.assertFalse((self.root / 'segments' / '00000001.pcapng').exists())
        self.assertFalse((self.root / 'segments' / '00000002.pcapng').exists())
        self.assertTrue((self.root / 'segments' / '00000003.pcapng').exists())
        self.assertEqual((self.root / 'segments' / '00000004.pcapng').read_bytes(), p4)

    def test_pinned_segments_are_skipped_at_commit(self):
        arc = self.archive()
        data = [tiny_section(40) for _ in range(4)]
        for d in data:
            arc.append(io.BytesIO(d))
        holder_oldest = arc.pin([1])  # protects the earliest candidate
        holder_middle = arc.pin([2])
        # Total 160 + new 40 - cap 120 = 80 bytes needed; the two protected
        # oldest segments are skipped and ids 3 and 4 (40 each) are removed.
        with self._limited(total_bytes=120):
            new_id = arc.append(io.BytesIO(tiny_section(40)))
        self.assertEqual(new_id, 5)
        self.assertEqual(arc.catalog(), ((1, 40), (2, 40), (5, 40)))
        self.assertTrue((self.root / 'segments' / '00000001.pcapng').exists())
        self.assertTrue((self.root / 'segments' / '00000002.pcapng').exists())
        self.assertFalse((self.root / 'segments' / '00000003.pcapng').exists())
        self.assertFalse((self.root / 'segments' / '00000004.pcapng').exists())
        with holder_oldest.open(1) as stream:
            self.assertEqual(stream.read(), data[0])
        with holder_middle.open(2) as stream:
            self.assertEqual(stream.read(), data[1])
        holder_oldest.close()
        holder_middle.close()

    def test_archive_full_rolls_back_without_consuming_id(self):
        arc = self.archive()
        for _ in range(3):
            arc.append(io.BytesIO(tiny_section(40)))
        holders = [arc.pin([i]) for i in (1, 2, 3)]
        state_before = (self.root / 'state.json').read_bytes()
        with self._limited(total_bytes=100):
            with self.assertRaises(ArchiveFull):
                arc.append(io.BytesIO(tiny_section(40)))
        self.assertEqual(arc.catalog(), ((1, 40), (2, 40), (3, 40)))
        self.assertEqual((self.root / 'state.json').read_bytes(), state_before)
        self.assertEqual(list((self.root / 'staging').iterdir()), [])
        self.assertFalse((self.root / 'segments' / '00000004.pcapng').exists())
        # Releasing one holder makes room: cap 100, current 120, new 40 ->
        # need 60; evicting the released 40-byte segment is still short, so
        # release two and the next append succeeds as id 4.
        holders[0].close()
        holders[1].close()
        with self._limited(total_bytes=100):
            new_id = arc.append(io.BytesIO(tiny_section(40)))
        self.assertEqual(new_id, 4)
        self.assertEqual(arc.catalog(), ((3, 40), (4, 40)))
        for holder in holders[2:]:
            holder.close()

    def test_segment_count_limit_evicts_by_slot(self):
        arc = self.archive()
        for _ in range(2):
            arc.append(io.BytesIO(tiny_section(40)))
        with self._limited(total_bytes=10**9, count=2):
            self.assertEqual(arc.append(io.BytesIO(tiny_section(40))), 3)
        self.assertEqual([sid for sid, _ in arc.catalog()], [2, 3])

        view = arc.pin([2])
        with self._limited(total_bytes=10**9, count=2):
            self.assertEqual(arc.append(io.BytesIO(tiny_section(40))), 4)
        self.assertEqual([sid for sid, _ in arc.catalog()], [2, 4])
        view.close()

        view2 = arc.pin([2])
        view4 = arc.pin([4])
        with self._limited(total_bytes=10**9, count=2):
            with self.assertRaises(ArchiveFull):
                arc.append(io.BytesIO(tiny_section(40)))
        self.assertEqual([sid for sid, _ in arc.catalog()], [2, 4])
        view2.close()
        view4.close()

    def test_directory_size_budget_with_small_segments(self):
        arc = self.archive()
        for _ in range(10):
            arc.append(io.BytesIO(tiny_section(40)))
        total = sum(
            os.stat(os.path.join(dp, f)).st_size
            for dp, _dn, names in os.walk(self.root) for f in names
            if os.path.isfile(os.path.join(dp, f)))
        self.assertLessEqual(total, 17 * MI)


class CrossProcessScenarioTests(unittest.TestCase):
    """The task's acceptance narrative, driven with real OS processes."""

    def test_full_narrative(self):
        import archive_scenario
        root, final_catalog = archive_scenario.run_scenario()
        # run_scenario cleans its root on success; the returned catalog is the
        # asserted final state.
        self.assertTrue(final_catalog)


if __name__ == '__main__':
    unittest.main(verbosity=2)
