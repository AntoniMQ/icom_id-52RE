# ID-52 firmware container analysis — 52E127.dat

**Date:** 2026-12-13 (Europe/London)  
**File:** `/workspace/icom_id52/52E127/52E127.dat`  
**SHA256:** `e89a917dc934fcb975f1021babf449006901f464fd0816d8a2c564403b67c9ce`  
**Size:** 8,875,891 bytes (0x876F73)  
**`file`:** data (no standard signature)

## Executive summary

`52E127.dat` is a multi-image Icom update container (magic `33 88 66 77`), closely related to the IC-705/RZ/A1 family codec but with **big-endian header fields**, a **per-domain counter restart at 0x43**, and four sections: **Main (RX71M)**, **Sub (STM32L051)**, **DSP (TMS320C5517)**, and a **~16 MiB UI/resource blob**. Each section is protected by the same stacked transforms as other modern Icom `.dat` files — **autokey byte cipher → Okumura LZSS** — with an **unkeyed MD5** after each ciphertext. All four MD5s verify. Decoded images contain clear `ID-52` / `1.27-000` / `Icom Inc.` evidence; Sub has a textbook Cortex-M vector table.

## Header layout (0x00–0x5B)

| Offset | Size | Content |
|-------:|-----:|---------|
| 0x00 | 4 | Magic `33 88 66 77` (BE `0x33886677`) |
| 0x04 | 56 | ASCII banner: `4.01    3.02-E003.61-0001.80    3.31    1.00    1.00    ` (component versions; main image itself reports `1.27-000`) |
| 0x3C | 8 | Main: BE32 stored size `0x0015847C`, BE32 flash size `0x00200000` (2 MiB) |
| 0x44 | 8 | Sub:  stored `0x00004D66`, flash `0x00008000` (32 KiB) |
| 0x4C | 8 | DSP:  stored `0x000239E3`, flash `0x00040000` (256 KiB) |
| 0x54 | 8 | Res:  stored `0x006F6310`, flag `0x00000001` (not a flash size; decoded size is 16 MiB) |

## Payload map

Exact layout (header + 4×(payload+MD5) + 2-byte footer = file size):

| Section | File offset | Stored size | MD5 offset | Decoded size | Role (guess) | Entropy (stored) |
|---------|------------:|------------:|-----------:|-------------:|--------------|-----------------:|
| Header | 0x000000 | 0x5C | — | — | TOC + versions | low (ASCII) |
| **Main** | 0x00005C | 0x15847C (1,410,172) | 0x1584D8 | **0x200000 (2 MiB)** | Renesas RX71M app | ~8.0 |
| **Sub** | 0x1584E8 | 0x4D66 (19,814) | 0x15D24E | **0x8000 (32 KiB)** | STM32L051 | ~8.0 |
| **DSP** | 0x15D25E | 0x239E3 (145,891) | 0x180C41 | **0x40000 (256 KiB)** | TMS320C5517 | ~8.0 |
| **Res** | 0x180C51 | 0x6F6310 (7,299,856) | 0x876F61 | **0x1000000 (16 MiB)** | UI/graphics/resources | ~8.0 |
| Footer | 0x876F71 | 2 (`38 67` = `8g`) | — | — | literal trailer | — |

All four MD5s match `MD5(stored_payload)` (unkeyed), same integrity style as IC-705.

## Codec (confirmed)

Per MD5 domain (counter **restarts** at each section; do **not** carry absolute file offset across domains):

```
ctr starts at 0x43
plain[i] = stored[i] XOR ((prev + ctr) & 0xFF)
prev = plain[i]; ctr = (ctr + 1) & 0xFF
```

Initial `prev` is fixed by the known first plaintext LZSS flag `0xFF`:

```
prev0 = ((stored[0] XOR 0xFF) - 0x43) & 0xFF
```

Observed `prev0`: main=`0x43`, sub=`0x95`, dsp=`0x85`, res=`0x0A`.

Then **Okumura LZSS** (4096-byte ring, cursor `0xFEE`, LSB-first flags, `len=(hi&15)+3`, `index=lo|((hi&0xF0)<<4)`), output length = header flash size (or 16 MiB for res).

**Relation to IC-705:** same autokey+LZSS family; IC-705 uses LE header fields, magic `44 00 77 55`, domain counter start `0x4B`, and KEY/absolute-offset parameterization. ID-52 uses BE sizes, magic `33 88 66 77`, domain counter start `0x43`.

Whole-file Shannon entropy ≈ **7.9999** (ciphertext/compressed). After decode, main/sub/dsp show structure and strings; res is mostly low-entropy graphics-like data with large zero pads.

## Extracted binaries

Directory: `/workspace/icom_id52/52E127/extracted/`

| File | Size | Notes |
|------|-----:|-------|
| `main_rx71m_2MB.bin` | 2,097,152 | RX71M flash image |
| `sub_stm32l051_32k.bin` | 32,768 | STM32L051 flash image |
| `dsp_tms320c5517_256k.bin` | 262,144 | DSP image |
| `res_ui_16MB.bin` | 16,777,216 | Resource/UI blob |
| `*_lzss_stream.bin` | (varies) | Post-autokey, pre-LZSS streams (for debugging) |

Decoder: `/workspace/icom_id52/52E127/decode_id52_dat.py`

## Section validation highlights

### Main (RX71M)
- Decompressed head: `1.27-000\03.31    \0CTCSS AGC\0DX3867 V4.01`
- Strings: `ID-52`, `Icom Inc.`, `Firmware Update`, `MAIN CPU firmware.`, `SUB CPU firmware.`, `DSP firmware.`, `C:\\DX3867dsp.bin`, `IcomCloneFormat3`, zlib/libpng copyrights, many `C:\\ID-52\\...` paths
- **Big-endian** pointer table at file offset `0x29C1C` with many `0xFFE2xxxx` targets → load base **`0xFFE00000`** (2 MiB code flash)
- Fixed-vector region at image end (maps to `0xFFFFFF80`–`0xFFFFFFFF`): mostly `FF`, MDE-ish word `0x00000001`, reset word bytes `FF FF E2 81` → BE `0xFFFFE281` (odd; treat with care — relocatable `INTB` table is the better entry analysis target)
- ISA: **RXv2** (RX71M). Prefer Ghidra language `RX:BE:32:RXv2` (or RXv3 if that build is what you have) with base `0xFFE00000`

### Sub (STM32L051)
- Vector table at 0:
  - SP = `0x20002000` (top of 8 KiB SRAM)
  - Reset = `0x08001019` (Thumb)
  - Following IRQ handlers `0x08002001`, `0x0800200B`, … all Thumb, all in flash
- Reset stub bytes at `0x1018`: `09 48 80 f3 08 88 ...` (typical Cortex-M prologue)
- Ghidra: **ARM Cortex-M little-endian**, base **`0x08000000`**, entry `0x08001019`

### DSP (TMS320C5517)
- Clean 256 KiB decode, entropy ≈ 5.53, large `0xFF` padding (~86 KiB)
- Head looks like C55 boot/config words (`0xAA09`, etc.), not rich in ASCII
- Ghidra: TMS320C55x if available; load base **uncertain** (often `0x000000` or boot-configured) — needs confirmation from main’s DSP loader (`C:\\DX3867dsp.bin` / “Updating DSP” paths)

### Resources
- Header flash field = `1` (flag); decoded size **16 MiB** exactly consumes the stored stream
- Low/medium entropy with long zero runs (e.g. `0xD40000`–`0xEC0000`); likely fonts, bitmaps, voice/UI assets
- Not a CPU image — do not load as code

## Notable strings (main image, selected)

- `ID-52 Ver` / `1.27-000`
- `Icom Inc.` / `ICOM INC 2020.07`
- `Firmware Update` / `MAIN CPU firmware.` / `SUB CPU firmware.` / `DSP firmware.`
- `C:\\DX3867dsp.bin`, `DX3867 V4.01`, `DX3867 V3.17`
- `IcomCloneFormat3`, `Icom HEADSET`, `CI-V USB/Bluetooth`
- ` inflate 1.2.8` / `libpng version 1.6.12`

Raw container `strings` on the ciphertext are mostly noise; use the decoded main image.

## Recommended Ghidra next steps

1. **Main:** File → Import `main_rx71m_2MB.bin`  
   - Language: `RX:BE:32:RXv2` (module: [redballoonsecurity/rx-proc-ghidra](https://github.com/redballoonsecurity/rx-proc-ghidra) or jamchamb RX module)  
   - Base: `0xFFE00000`  
   - Run RX vector-table analyzer; also create functions from the BE pointer table at `0xFFE29C1C`  
   - Search strings `ID-52`, `Firmware Update`, DSP loader

2. **Sub:** Import `sub_stm32l051_32k.bin`  
   - Language: `ARM:LE:32:Cortex` (M0+)  
   - Base: `0x08000000`  
   - Entry: `0x08001019`  
   - SRAM: `0x20000000`–`0x20001FFF`

3. **DSP:** Import `dsp_tms320c5517_256k.bin` as TMS320C55x if the processor module is installed; otherwise raw + manual ISA. Confirm load address from main’s update routine referencing `DX3867dsp.bin`.

4. **Res:** Treat as data; carve graphics later if needed.

## Uncertainties / needs confirmation

- **Main reset vector** encoding at `0xFFFFFFFC` is odd-aligned if read as BE `0xFFFFE281`; chip may rely on relocatable `INTB` — confirm from reset stub / OFS docs for R5F571ML.
- **Exact RX Ghidra language** (RXv2 vs RXv3 build) for RX71M — RXv2 is the conservative choice.
- **DSP load address** not yet proven from vectors; infer from main.
- **Resource blob** internal format (TOC/partitions) not fully mapped; size 16 MiB inferred from LZSS full-consume (header only had flag `1`).
- Banner fields `4.01 / 3.02-E00 / 3.61-000 / 1.80 / 3.31 / 1.00 / 1.00` likely per-component versions; mapping to Main/Sub/DSP/BT/etc. not fully pinned (main body says `1.27-000` matching filename 52E127).
- No public ID-52-specific decoder was found prior to this work; IC-705 tools do **not** apply unchanged (different magic, endianness, counter start).

## Tooling notes

- `binwalk` pip package was incomplete in this environment; carving done with custom Python.
- Reference family docs: [sq6emm/ic705-ic9700-ic905-bring-your-own-firmware](https://github.com/sq6emm/ic705-ic9700-ic905-bring-your-own-firmware) (related codec, different parameters).
