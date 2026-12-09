# PCAPNG capture reader

`capture.packets(binary_stream)` yields captured bytes, interface identity, exact timestamps in seconds and original packet size from PCAPNG 1.0 Enhanced Packet Blocks. The reader supports multiple sections and both byte orders. Each section has a fresh interface table. It respects interface timestamp resolution and offset as well as snap length, and checks block lengths and trailers. Unknown block types, including the Simple Packet Block, are skipped. Packet payloads remain opaque.

Use Python 3.11 standard library. The synthetic `LINKTYPE_USER0` and `LINKTYPE_USER1` records in `sample.py` provide one fixed capture. The reader limits blocks to 4 MiB and interfaces to 256 per section. A failure raises `CaptureError` and stops iteration after any previously yielded packets.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo shows `edge` from section 1/interface 1 at `3/8` seconds, `lab` from section 1/interface 0, and `next` from section 2 at `1/2` seconds. It then shortens the file and retains the two validated packets from the first section.

## Range-selected export

`capture.export_selected(source, ranges, allowed, start, stop, destination)` isolates the archive into the station-registered byte ranges and writes one filtered PCAPNG 1.0 section to `destination`.

- `ranges` is a list/tuple of 1–64 contiguous, non-empty `(start, end)` left-closed/right-open integer pairs starting at byte 0, ending at or before 128 MiB. Range numbers are 1-based in registration order; source interface numbers are 0-based as in the PCAPNG.
- `allowed` is at most 256 distinct `(range_number, interface_number)` pairs with `0 <= interface_number < 256`.
- `start`/`stop` are `int` or `Fraction` seconds with `start < stop`; packets are selected by exact `[start, stop)` timestamp comparison. Any invalid parameter raises `ValueError`.
- Each range must contain exactly one complete PCAPNG 1.0 section validated with the same block, trailer, option, section-length and byte-order checks as `packets()`. A second Section Header Block, a block/trailer failure or an early end of file condemns that whole range (including packets already seen); the other ranges are judged independently. The return value is the tuple of undeliverable range numbers in registration order (`()` when every range is healthy).
- The output is built in little-endian order in source order. Every source `(range, interface)` identity that actually contributes a packet gets its own output interface, numbered from 0 by first selection order; identical configurations of different source interfaces are never merged and no unused interface description is emitted. Timestamps are re-encoded with the source timestamp resolution/offset so `packets()` reproduces the exact time, link type, original length and payload bytes. With no selected packets the destination is still a legal empty section.
- The destination is written through a temporary file in its directory and atomically replaced only after the whole export succeeds; an `OSError` from reading the source or writing the destination propagates and leaves the previous destination bytes untouched. The caller's stream is never closed and its position is restored. The export parses block-by-block (no whole-range buffering) and makes at most two passes over the registered bytes.

`test_export.py` exercises range isolation, repair-and-renumber, time boundaries, the two-sections rejection, truncation, argument validation, failure preservation and the 24 MiB tracemalloc / 2× byte-read budgets with short-read streams.
