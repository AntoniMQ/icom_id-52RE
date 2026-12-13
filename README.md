# icom-id52-re

**Status: work in progress (WIP)**

Reverse-engineering notes and Ghidra-ready images for the Icom ID-52 firmware package `52E127` (EU / `52E127.dat`).

## Targets

| Image | CPU | Notes |
|-------|-----|-------|
| `extracted/main_rx71m_2MB.bin` | Renesas RX71M (R5F571MLDDBG) | Ghidra: `RX:BE:32:RXv2`, base `0xFFE00000` |
| `extracted/sub_stm32l051_32k.bin` | STM32L051 (ARM Cortex-M0+) | LE, base `0x08000000` |
| `extracted/dsp_tms320c5517_256k.bin` | TMS320C5517 (C55x) | Load address TBD |
| `extracted/res_ui_16MB.bin` | — | UI/assets data, not code |

Also included: per-section LZSS streams (`*_lzss_stream.bin`) and `decode_id52_dat.py` (round-trip verified).

## Docs

- [`ANALYSIS.md`](ANALYSIS.md) — container layout, codec, Ghidra prep, open questions

## Not included

- Original vendor `.dat` (you already have it)
- Duplicate re-verification copies

## License / notice

This repository contains reconstructed firmware images derived from proprietary Icom software. Treat redistribution carefully and keep this marked as research WIP.
