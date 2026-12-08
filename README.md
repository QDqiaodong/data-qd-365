# PCAPNG capture reader

`capture.packets(binary_stream)` yields captured bytes, interface identity, exact timestamps in seconds and original packet size from PCAPNG 1.0 Enhanced Packet Blocks. The reader supports multiple sections and both byte orders. Each section has a fresh interface table. It respects interface timestamp resolution and offset as well as snap length, and checks block lengths and trailers. Unknown block types, including the Simple Packet Block, are skipped. Packet payloads remain opaque.

Use Python 3.11 standard library. The synthetic `LINKTYPE_USER0` and `LINKTYPE_USER1` records in `sample.py` provide one fixed capture. The reader limits blocks to 4 MiB and interfaces to 256 per section. A failure raises `CaptureError` and stops iteration after any previously yielded packets.

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

The demo shows `edge` from section 1/interface 1 at `3/8` seconds, `lab` from section 1/interface 0, and `next` from section 2 at `1/2` seconds. It then shortens the file and retains the two validated packets from the first section.
