"""Synthetic PCAPNG 1.0 capture with opaque LINKTYPE_USER0/USER1 records."""
import struct


def pad(data):
    return data + bytes(-len(data) % 4)


def block(endian, kind, body):
    size = 12 + len(body)
    return struct.pack(endian + 'II', kind, size) + body + struct.pack(endian + 'I', size)


def section(endian, size=-1):
    return block(endian, 0x0a0d0d0a, struct.pack(endian + 'IHHq', 0x1a2b3c4d, 1, 0, size))


def iface(endian, link=147, limit=64, resolution=6, offset=0):
    options = struct.pack(endian + 'HH', 9, 1) + pad(bytes([resolution]))
    options += struct.pack(endian + 'HHqHH', 14, 8, offset, 0, 0)
    return block(endian, 1, struct.pack(endian + 'HHI', link, 0, limit) + options)


def packet(endian, index, ticks, data, original=None):
    original = len(data) if original is None else original
    body = struct.pack(endian + 'IIIII', index, ticks >> 32, ticks & 0xffffffff, len(data), original)
    return block(endian, 6, body + pad(data))


def capture():
    first = (iface('<', resolution=9) + iface('<', 148, resolution=0x83, offset=-1)
             + packet('<', 1, 11, b'edge', original=6) + packet('<', 0, 1000000023, b'lab'))
    second = iface('>') + packet('>', 0, 500000, b'next')
    return section('<', len(first)) + first + section('>') + second
