from pathlib import Path
from tempfile import TemporaryDirectory

from capture import CaptureError, packets
from sample import capture

with TemporaryDirectory() as temp:
    path = Path(temp) / 'lab.pcapng'
    raw = capture()
    path.write_bytes(raw)
    with path.open('rb') as stream:
        result = list(packets(stream))
    assert [record.data for record in result] == [b'edge', b'lab', b'next']
    for record in result:
        print(f'section {record.section}, interface {record.interface}, {record.timestamp}s: {record.data!r}')
    path.write_bytes(raw[:-1])
    with path.open('rb') as stream:
        try:
            for record in packets(stream):
                print(f'Validated prefix: {record.data!r}')
        except CaptureError as exc:
            print(f'Tail rejected: {exc}')
        else:
            raise AssertionError('truncated capture was accepted')
