from fractions import Fraction
from io import BytesIO
import unittest

from capture import CaptureError, packets
from sample import block, capture, iface, packet, section


class ShortReads(BytesIO):
    def read(self, size=-1):
        return super().read(min(size, 3))


class CaptureTests(unittest.TestCase):
    def test_interfaces_byte_order_and_exact_times(self):
        values = list(packets(ShortReads(capture())))
        self.assertEqual([(p.section, p.interface, p.link_type, p.timestamp, p.original_size, p.data) for p in values],
                         [(1, 1, 148, Fraction(3, 8), 6, b'edge'),
                          (1, 0, 147, Fraction(1000000023, 10**9), 3, b'lab'),
                          (2, 0, 147, Fraction(1, 2), 4, b'next')])

    def test_late_bad_trailer_preserves_delivered_prefix(self):
        broken = bytearray(capture())
        broken[-1] ^= 1
        cursor = packets(BytesIO(broken))
        self.assertEqual((next(cursor).data, next(cursor).data), (b'edge', b'lab'))
        with self.assertRaisesRegex(CaptureError, 'mismatched block trailer'):
            next(cursor)
        self.assertEqual(len(list(packets(BytesIO(capture())))), 3)

    def test_unknown_interface_and_truncated_packet(self):
        for bad, reason in ((packet('<', 1, 0, b'ab'), 'unknown packet interface'),
                            (packet('<', 0, 0, b'abc'), 'invalid captured packet length'),
                            (packet('<', 0, 0, b'a')[:-2], 'truncated block')):
            with self.subTest(reason=reason), self.assertRaisesRegex(CaptureError, reason):
                list(packets(BytesIO(section('<') + iface('<', limit=2) + bad)))

    def test_unknown_block_and_declared_section_boundary(self):
        unknown = block('>', 88, b'1234')
        self.assertEqual(list(packets(BytesIO(section('>', len(unknown)) + unknown))), [])
        with self.assertRaisesRegex(CaptureError, 'block exceeds'):
            list(packets(BytesIO(section('>', len(unknown) - 4) + unknown)))
        with self.assertRaisesRegex(CaptureError, 'capture ended'):
            list(packets(BytesIO(section('>', len(unknown) + 4) + unknown)))

    def test_stream_requires_a_section_header(self):
        for data in (b'', packet('<', 0, 0, b'ab')):
            with self.subTest(length=len(data)), self.assertRaisesRegex(CaptureError, 'expected a Section Header Block'):
                list(packets(BytesIO(data)))
