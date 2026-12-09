"""Subprocess worker for the Archive cross-process acceptance scenario.

Commands (all paths are passed as arguments so the orchestrator stays in a
different process):

    fill ROOT
        Append the four canonical 3/2/3/4 MiB synthetic sections.
    catalog ROOT
        Print the catalog as a JSON list of [id, size] pairs.
    read ROOT ID OUT
        Pin one segment, dump its preserved raw bytes to OUT, exit.
    hold ROOT IDS READY RELEASE [CHECK OUTDIR]
        Pin comma-separated IDS and stay alive.  Touch READY once the rights
        are held.  If CHECK/OUTDIR are given, wait for CHECK to appear, then
        read every pinned segment through the live view into OUTDIR/<id>.raw
        and touch OUTDIR/DONE.  Exit (releasing all rights) once RELEASE exists.
    append-file ROOT FILE [RESULT]
        Append the complete section bytes stored in FILE as the source stream.
    append-fifo ROOT FIFO [RESULT]
        Append from a FIFO read end (the orchestrator feeds the write end and
        controls the pause/EOF).

Every append command writes a JSON result document (when RESULT is given) and
exits 0 even on CaptureError/ArchiveFull so the orchestrator can inspect the
failure class.  OSError from the source is reported the same way.
"""
import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from capture import Archive, ArchiveFull, CaptureError  # noqa: E402
from sample import block, iface, packet, section  # noqa: E402

MI = 1024 * 1024

# The canonical four-segment fill from the station scenario.  Segment 2 is
# big-endian to exercise byte-order-preserving storage.
FILL_SPEC = [
    (3 * MI, b'fill-seg-1', '<'),
    (2 * MI, b'fill-seg-2', '>'),
    (3 * MI, b'fill-seg-3', '<'),
    (4 * MI, b'fill-seg-4', '<'),
]


def make_sized_segment(size, tag=b'segment', endian='<'):
    """Build one exactly ``size``-byte valid PCAPNG 1.0 section.

    A SHB + IDB + one tagged EPB are followed by an unrecognized padding block
    whose body fills the remaining 4-byte-aligned space.  Unknown blocks are
    preserved verbatim and validated like every other block.
    """
    head = (
        section(endian, -1)
        + iface(endian, 147, limit=0, resolution=9)
        + packet(endian, 0, 0x12345678, tag)
    )
    fill_body = size - len(head) - 12  # 12 = unknown block header + trailer
    if fill_body < 0 or fill_body % 4:
        raise ValueError(f'cannot size a {size}-byte section (head={len(head)})')
    return head + block(endian, 0x9999, b'\x5a' * fill_body)


def write_json(path, payload):
    if not path:
        return
    Path(path).write_text(json.dumps(payload, sort_keys=True))


def wait_for_file(path, timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.02)
    raise TimeoutError(f'timed out waiting for {path}')


def cmd_catalog(root):
    print(json.dumps([list(pair) for pair in Archive(root).catalog()]))
    return 0


def cmd_fill(root):
    arc = Archive(root)
    ids = []
    for size, tag, endian in FILL_SPEC:
        data = make_sized_segment(size, tag, endian)
        import io
        ids.append(arc.append(io.BytesIO(data)))
    print(json.dumps({'ids': ids, 'catalog': [list(p) for p in arc.catalog()]}))
    return 0


def cmd_read(root, segment_id, out_path):
    arc = Archive(root)
    with arc.pin([int(segment_id)]) as view:
        data = view.open(int(segment_id)).read()
    Path(out_path).write_bytes(data)
    return 0


def cmd_hold(root, ids_text, ready_path, release_path, check_path=None, out_dir=None):
    ids = [int(part) for part in ids_text.split(',') if part]
    arc = Archive(root)
    with arc.pin(ids) as view:
        Path(ready_path).touch()
        if check_path is not None:
            wait_for_file(check_path)
            out = Path(out_dir)
            out.mkdir(parents=True, exist_ok=True)
            for sid in ids:
                with view.open(sid) as stream:
                    (out / f'{sid}.raw').write_bytes(stream.read())
            (out / 'DONE').touch()
        wait_for_file(release_path)
    return 0


def _run_append(root, source, result_path):
    arc = Archive(root)
    try:
        new_id = arc.append(source)
    except ArchiveFull as exc:
        write_json(result_path, {'ok': False, 'error': 'ArchiveFull', 'message': str(exc)})
        return 0
    except CaptureError as exc:
        write_json(result_path, {'ok': False, 'error': 'CaptureError', 'message': str(exc)})
        return 0
    except OSError as exc:
        write_json(result_path, {'ok': False, 'error': 'OSError', 'message': str(exc)})
        return 0
    write_json(result_path, {'ok': True, 'id': new_id,
                             'catalog': [list(p) for p in arc.catalog()]})
    return 0


def cmd_append_file(root, file_path, result_path=None):
    with open(file_path, 'rb') as source:
        return _run_append(root, source, result_path)


def cmd_append_fifo(root, fifo_path, result_path=None):
    # Opening the FIFO read end blocks until the orchestrator opens the write
    # end; append() then reads until the writer closes the pipe (EOF).
    with open(fifo_path, 'rb') as source:
        return _run_append(root, source, result_path)


def main(argv):
    if not argv:
        print(__doc__, file=sys.stderr)
        return 2
    command, args = argv[0], argv[1:]
    if command == 'catalog':
        return cmd_catalog(*args)
    if command == 'fill':
        return cmd_fill(*args)
    if command == 'read':
        return cmd_read(*args)
    if command == 'hold':
        return cmd_hold(*args)
    if command == 'append-file':
        return cmd_append_file(*args)
    if command == 'append-fifo':
        return cmd_append_fifo(*args)
    print(f'unknown command {command!r}', file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
