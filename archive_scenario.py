"""End-to-end station scenario for ``capture.Archive``.

Drives the exact acceptance narrative from the task using real OS processes
(``archive_worker.py``), a FIFO as the pausable writer source and SIGKILL for
the interrupted writer.  Run standalone::

    python3 -B archive_scenario.py [ROOT]

Without ROOT a fresh directory under /tmp is used (flock is fully supported on
the local overlay/tmpfs there).  Exits 0 and prints ``SCENARIO PASS`` when
every check holds; otherwise raises.  ``test_archive.py`` calls
:func:`run_scenario` as one unittest case.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT))

from archive_worker import FILL_SPEC, make_sized_segment  # noqa: E402

MI = 1024 * 1024
CAP_BYTES = 12 * MI
DIR_BUDGET = 17 * MI
TAIL = 4096


class ScenarioError(AssertionError):
    pass


def _logical_bytes(root):
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                if os.path.isfile(path):
                    total += os.stat(path).st_size
            except OSError:
                pass
    return total


def _wait_for(path, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise ScenarioError(f'timed out waiting for {path}')


def _wait_gone(path, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not os.path.exists(path):
            return
        time.sleep(0.02)
    raise ScenarioError(f'timed out waiting for removal of {path}')


def _worker(root_ctrl, *args, timeout=120):
    proc = subprocess.run(
        [sys.executable, '-B', str(PROJECT / 'archive_worker.py'), *map(str, args)],
        cwd=str(PROJECT), capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise ScenarioError(
            f'worker {args[0]} failed ({proc.returncode})\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}')
    return proc


def _start_worker(*args):
    return subprocess.Popen(
        [sys.executable, '-B', str(PROJECT / 'archive_worker.py'), *map(str, args)],
        cwd=str(PROJECT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def _catalog(root):
    proc = _worker(root, 'catalog', root)
    return [tuple(pair) for pair in json.loads(proc.stdout)]


def _read_segment(root, segment_id, out_path):
    _worker(root, 'read', root, segment_id, out_path)
    return Path(out_path).read_bytes()


def _append_file(root, segment_path, result_path):
    _worker(root, 'append-file', root, segment_path, result_path)
    return json.loads(Path(result_path).read_text())


def _start_fifo_writer(root, control, name):
    fifo = control / name
    if fifo.exists():
        fifo.unlink()
    os.mkfifo(fifo)
    result = control / (name + '.result.json')
    if result.exists():
        result.unlink()
    proc = _start_worker('append-fifo', root, fifo, result)
    # Opening the write end blocks until the worker opens the read end.
    writer = open(fifo, 'wb', buffering=0)
    return proc, writer, fifo, result


def _feed_prefix(writer, segment, tail=TAIL):
    prefix = segment[:-tail]
    for offset in range(0, len(prefix), 64 * 1024):
        writer.write(prefix[offset:offset + 64 * 1024])
    return len(prefix)


def _wait_staging_size(root, minimum, timeout=60):
    staging = Path(root) / 'staging'
    deadline = time.time() + timeout
    seen = None
    while time.time() < deadline:
        parts = list(staging.glob('.pending-*.part'))
        if parts:
            seen = max(parts, key=lambda p: p.stat().st_size)
            if seen.stat().st_size >= minimum - 128 * 1024:
                return seen
        time.sleep(0.02)
    raise ScenarioError(f'no staging file reached {minimum} bytes (last={seen})')


def _wait_process_exit(proc, timeout=30):
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise ScenarioError('holder process did not exit after release')
    try:
        proc.communicate(timeout=5)
    except Exception:
        pass


def run_scenario(root=None, keep=False):
    if root is None:
        root = Path(tempfile.mkdtemp(prefix='arc-scn-root-', dir='/tmp'))
    else:
        root = Path(root)
        root.mkdir(parents=True, exist_ok=True)
    control = Path(tempfile.mkdtemp(prefix='arc-scn-ctrl-', dir='/tmp'))
    print(f'[scenario] archive root: {root}')
    print(f'[scenario] control dir:  {control}')
    try:
        expected = {i + 1: make_sized_segment(size, tag, endian)
                    for i, (size, tag, endian) in enumerate(FILL_SPEC)}
        expected_sizes = {sid: len(data) for sid, data in expected.items()}
        expected[5] = make_sized_segment(4 * MI, b'new-seg-5')
        new5 = expected[5]

        # ---- 1. Fill the warehouse with 3, 2, 3, 4 MiB sections -------------
        fill = _worker(root, 'fill', root)
        filled = json.loads(fill.stdout)
        catalog = _catalog(root)
        assert catalog == [(i, expected_sizes[i]) for i in range(1, 5)], catalog
        assert _logical_bytes(root) <= DIR_BUDGET

        # ---- 2. Analyst holds segment 1 for the whole narrative --------------
        h1_ready, h1_release = control / 'h1.ready', control / 'h1.release'
        h1_check, h1_out = control / 'h1.check', control / 'h1.out'
        h1 = _start_worker('hold', root, '1', h1_ready, h1_release, h1_check, h1_out)
        _wait_for(h1_ready)

        # ---- 3. Writer process starts a new 4 MiB segment and pauses pre-EOF -
        w1, w1_fh, fifo1, result1 = _start_fifo_writer(root, control, 'write1.fifo')
        prefix_len = _feed_prefix(w1_fh, new5)
        _wait_staging_size(root, prefix_len)
        time.sleep(0.2)  # let the writer settle into its blocked read

        # Budget at the pause: 12 MiB confirmed + pending prefix <= 17 MiB.
        budget_pause1 = _logical_bytes(root)
        print(f'[scenario] pause-1 directory logical bytes: {budget_pause1}')
        assert budget_pause1 <= DIR_BUDGET, budget_pause1

        # ---- 4. Another process reopens, catalogs and pins segment 2 ---------
        catalog_during_pause = _catalog(root)
        assert catalog_during_pause == [(1, 3 * MI), (2, 2 * MI), (3, 3 * MI), (4, 4 * MI)]
        seg2_dump = control / 'seg2.during-pause.raw'
        got2 = _read_segment(root, 2, seg2_dump)
        assert got2 == expected[2], 'segment 2 bytes changed while writer paused'
        print('[scenario] cross-process pin+read of segment 2 during pause OK')

        # ---- 5. Kill the interrupted writer; reopen still has four segments --
        w1.kill()
        w1.wait(timeout=10)
        w1.communicate(timeout=10)  # drain/close the PIPE wrappers
        w1_fh.close()
        assert w1.returncode == -9, w1.returncode
        assert not result1.exists(), 'killed writer produced a commit result'
        # Give the kernel a moment to release the staging flock.
        time.sleep(0.2)
        catalog_after_kill = _catalog(root)  # this reopen reclaims dead staging
        assert catalog_after_kill == [(1, 3 * MI), (2, 2 * MI), (3, 3 * MI), (4, 4 * MI)], \
            catalog_after_kill
        staging_left = list((root / 'staging').glob('.pending-*.part'))
        assert staging_left == [], f'stale staging not reclaimed: {staging_left}'
        budget_after_kill = _logical_bytes(root)
        assert budget_after_kill <= DIR_BUDGET
        print('[scenario] after SIGKILL + reopen: four segments intact, staging reclaimed')

        # ---- 6. Second pause: re-acquire segment 2 during the pause ---------
        w2, w2_fh, fifo2, result2 = _start_fifo_writer(root, control, 'write2.fifo')
        prefix_len2 = _feed_prefix(w2_fh, new5)
        _wait_staging_size(root, prefix_len2)
        time.sleep(0.2)
        budget_pause2 = _logical_bytes(root)
        print(f'[scenario] pause-2 directory logical bytes: {budget_pause2}')
        assert budget_pause2 <= DIR_BUDGET, budget_pause2

        h2_ready, h2_release = control / 'h2.ready', control / 'h2.release'
        h2_check, h2_out = control / 'h2.check', control / 'h2.out'
        h2 = _start_worker('hold', root, '2', h2_ready, h2_release, h2_check, h2_out)
        _wait_for(h2_ready)
        print('[scenario] segment 2 re-pinned during second pause')

        # ---- 7. Release the writer: commit evicts only 3 and 4 ---------------
        w2_fh.write(new5[-(TAIL):])
        w2_fh.flush()
        w2_fh.close()
        _wait_for(result2, timeout=60)
        result = json.loads(result2.read_text())
        assert result == {'ok': True, 'id': 5,
                          'catalog': [[1, 3 * MI], [2, 2 * MI], [5, 4 * MI]]}, result
        _wait_process_exit(w2)

        catalog_committed = _catalog(root)
        assert catalog_committed == [(1, 3 * MI), (2, 2 * MI), (5, 4 * MI)], catalog_committed
        assert not (root / 'segments' / '00000003.pcapng').exists()
        assert not (root / 'segments' / '00000004.pcapng').exists()
        assert (root / 'segments' / '00000001.pcapng').exists()
        assert (root / 'segments' / '00000002.pcapng').exists()
        assert (root / 'segments' / '00000005.pcapng').exists()

        # Both long-lived views read their original bytes after the eviction.
        h1_check.touch()
        h2_check.touch()
        _wait_for(h1_out / 'DONE')
        _wait_for(h2_out / 'DONE')
        assert (h1_out / '1.raw').read_bytes() == expected[1]
        assert (h2_out / '2.raw').read_bytes() == expected[2]
        print('[scenario] commit evicted only 3/4; both held views verify originals')

        # ---- 8. Fill to 12 MiB and protect every segment ----------------------
        seg6 = make_sized_segment(2 * MI, b'fill-seg-6')
        seg7 = make_sized_segment(1 * MI, b'fill-seg-7')
        expected[6], expected[7] = seg6, seg7
        p6, p7 = control / 'seg6.pcapng', control / 'seg7.pcapng'
        p6.write_bytes(seg6)
        p7.write_bytes(seg7)
        r6 = control / 'r6.json'
        r7 = control / 'r7.json'
        assert _append_file(root, p6, r6)['id'] == 6
        assert _append_file(root, p7, r7)['id'] == 7
        assert _catalog(root) == [(1, 3 * MI), (2, 2 * MI), (5, 4 * MI),
                                   (6, 2 * MI), (7, 1 * MI)]
        assert sum(size for _id, size in _catalog(root)) == CAP_BYTES
        assert _logical_bytes(root) <= DIR_BUDGET

        h3_ready, h3_release = control / 'h3.ready', control / 'h3.release'
        h3 = _start_worker('hold', root, '5,6,7', h3_ready, h3_release)
        _wait_for(h3_ready)

        legal = make_sized_segment(1 * MI, b'legal-but-full')
        pfull = control / 'legal-full.pcapng'
        pfull.write_bytes(legal)
        rfull = control / 'rfull.json'
        t0 = time.time()
        full_result = _append_file(root, pfull, rfull)
        elapsed = time.time() - t0
        assert full_result['ok'] is False and full_result['error'] == 'ArchiveFull', full_result
        assert elapsed < 30, f'ArchiveFull took {elapsed:.1f}s (waited on readers?)'
        assert _catalog(root) == [(1, 3 * MI), (2, 2 * MI), (5, 4 * MI),
                                  (6, 2 * MI), (7, 1 * MI)]
        assert not (root / 'segments' / '00000008.pcapng').exists()
        print(f'[scenario] all protected -> legal segment rejected ArchiveFull '
              f'in {elapsed:.2f}s; state unchanged')

        # ---- 9. Two holders of segment 2; release one at a time --------------
        h2b_ready, h2b_release = control / 'h2b.ready', control / 'h2b.release'
        h2b = _start_worker('hold', root, '2', h2b_ready, h2b_release)
        _wait_for(h2b_ready)

        # Release the [5,6,7] view so those become reclaimable.
        h3_release.touch()
        _wait_process_exit(h3)

        seg8 = make_sized_segment(4 * MI, b'after-h3')
        expected[8] = seg8
        p8, r8 = control / 'seg8.pcapng', control / 'r8.json'
        p8.write_bytes(seg8)
        assert _append_file(root, p8, r8)['id'] == 8
        assert _catalog(root) == [(1, 3 * MI), (2, 2 * MI), (6, 2 * MI),
                                  (7, 1 * MI), (8, 4 * MI)]
        assert not (root / 'segments' / '00000005.pcapng').exists()
        # Segment 2 still has two holders (h2, h2b).

        # First seg-2 holder exits (h2b); h2 remains.
        h2b_release.touch()
        _wait_process_exit(h2b)

        seg9 = make_sized_segment(3 * MI, b'after-h2b')
        expected[9] = seg9
        p9, r9 = control / 'seg9.pcapng', control / 'r9.json'
        p9.write_bytes(seg9)
        assert _append_file(root, p9, r9)['id'] == 9
        # Need 3 MiB: seg1 protected (h1), seg2 still protected (h2), so 6+7 go.
        assert _catalog(root) == [(1, 3 * MI), (2, 2 * MI), (8, 4 * MI), (9, 3 * MI)]
        assert (root / 'segments' / '00000002.pcapng').exists(), 'seg2 evicted while h2 held'
        assert not (root / 'segments' / '00000006.pcapng').exists()
        assert not (root / 'segments' / '00000007.pcapng').exists()
        print('[scenario] after first seg2 holder exit, seg2 still protected')

        # Last seg-2 holder exits; the next commit must reclaim seg2 first.
        h2_release.touch()
        _wait_process_exit(h2)

        seg10 = make_sized_segment(2 * MI, b'after-h2-last')
        expected[10] = seg10
        p10, r10 = control / 'seg10.pcapng', control / 'r10.json'
        p10.write_bytes(seg10)
        assert _append_file(root, p10, r10)['id'] == 10
        assert _catalog(root) == [(1, 3 * MI), (8, 4 * MI), (9, 3 * MI), (10, 2 * MI)]
        assert not (root / 'segments' / '00000002.pcapng').exists()
        print('[scenario] after last seg2 holder exit, seg2 was evicted')

        # ---- 10. Continue with varied sizes; verify capacity + reopen ---------
        varied = [
            (64 * 1024, b'varied-tiny'),
            (1 * MI, b'varied-1m'),
            (512 * 1024, b'varied-half'),
            (2 * MI, b'varied-2m'),
        ]
        next_id = 11
        for size, tag in varied:
            data = make_sized_segment(size, tag)
            path = control / f'varied-{next_id}.pcapng'
            result = control / f'varied-{next_id}.json'
            path.write_bytes(data)
            outcome = _append_file(root, path, result)
            assert outcome['ok'] is True, outcome
            assert outcome['id'] == next_id, outcome
            expected[next_id] = data
            expected_sizes[next_id] = size
            next_id += 1
            cat = _catalog(root)
            assert sum(size for _id, size in cat) <= CAP_BYTES
            assert len(cat) <= 64
            assert _logical_bytes(root) <= DIR_BUDGET
            # Every catalog entry's file is readable and byte-identical.
            for sid, size in cat:
                dump = control / f'check-{sid}.raw'
                assert _read_segment(root, sid, dump) == expected[sid]
                assert dump.stat().st_size == size
            print(f'[scenario] varied append id={next_id - 1} size={size}: '
                  f'catalog={cat}')

        # Release the original segment-1 view; seg1 is now reclaimable.
        h1_release.touch()
        _wait_process_exit(h1)

        final_id = next_id  # 15: the four varied segments consumed 11..14
        seg_final = make_sized_segment(3 * MI, b'after-h1')
        p_final, r_final = control / 'seg-final.pcapng', control / 'r-final.json'
        p_final.write_bytes(seg_final)
        outcome_final = _append_file(root, p_final, r_final)
        assert outcome_final['ok'] is True, outcome_final
        assert outcome_final['id'] == final_id, outcome_final
        expected[final_id] = seg_final
        final_catalog = _catalog(root)
        assert sum(size for _id, size in final_catalog) <= CAP_BYTES
        assert len(final_catalog) <= 64
        assert 1 not in {sid for sid, _ in final_catalog}, final_catalog

        # Final reopen in a fresh process matches an in-process reopen and all
        # surviving bytes verify.
        reopened = _catalog(root)
        assert reopened == final_catalog
        from capture import Archive
        assert list(Archive(root).catalog()) == final_catalog
        for sid, size in final_catalog:
            dump = control / f'final-{sid}.raw'
            assert _read_segment(root, sid, dump) == expected[sid]
        assert _logical_bytes(root) <= DIR_BUDGET
        print(f'[scenario] final catalog after reopen: {final_catalog}')
        print('[scenario] SCENARIO PASS')
        return root, final_catalog
    finally:
        # Holders should be gone; clean up control dir always. Root is kept when
        # keep=True for inspection; otherwise removed by the unittest caller.
        shutil.rmtree(control, ignore_errors=True)
        if not keep:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == '__main__':
    target = sys.argv[1] if len(sys.argv) > 1 else None
    run_scenario(root=target, keep=bool(target))
