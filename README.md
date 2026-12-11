# Launchkey 25 MK3 Sequencer Mod

[Support on Ko-fi](https://ko-fi.com/aveycole) | [Buy Me a Coffee](https://buymeacoffee.com/aveycole)

A custom, bare-metal ARM Thumb-2 firmware modification for the **Novation Launchkey 25 MK3** that adds a stock-feeling, onboard **16-track × 16-step MIDI sequencer** with multi-step **Ties**, per-track polymeters, and dual **`CTRL` / `CC`** knob modes — working over both **USB MIDI** and **5-pin DIN MIDI Out** (completely standalone, no computer required).

> **Hardware Compatibility:** Specifically built and hardware-verified for the **Novation Launchkey 25 MK3** running stock firmware **v1.2 (build `000228`)**.  
> Other Launchkey MK3 sizes (37 / 49 / 61 / 88) use different firmware images and control layouts and are **not** compatible with this patcher as-is.

---

## Features

- **16 Simultaneous Tracks × 16 Steps** (default MIDI Ch 1–16, independently configurable per track)
- **Live Note Entry** via **Hold Pad 1–16 + Piano Key** with full **Octave +/−** and **Scale Mode** support
- **Multi-Step Ties** via **Hold Pad 1–16 + `>`** (Yellow LED) — sustains notes seamlessly across consecutive tied steps without retriggering
- **Per-Track Polymeters & Directions**: Independent Step Length (`1–16`), Direction (`Fwd`, `Rev`, `PingPong`, `Rand`), MIDI Channel (`1–16`), Velocity (`1–127`), and Mute
- **Global Groove Controls**: BPM (`60–187`), Rate (`1/4`–`1/32`), Gate (`10–95%`), Swing (`0–50%`)
- **Dual Knob Modes (`CTRL` ↔ `CC`)**: Tap `Shift` to switch between Sequencer Controls and 8 reassignable MIDI CC knobs (`0–127`, sent on the current track's channel)
- **Native Stock-Style UI**: Clean 2×16 LCD dashboard (`T01 PLAY 120BPM` / `Ch01 CTRL 1/16`), flicker-free pad LEDs, Track Select overview (`Hold Shift`), and native control claiming with zero stray drum notes
- **Stock Features Preserved**: Scale Mode, Arp, Fixed Chord, Custom Modes, Record `●`, and Octave +/− all stay stock outside Sequencer Mode

📖 **Read the complete [User Manual (MANUAL.md)](MANUAL.md)** for full controls, LED color legend, and workflow tips.

---

## Quick Controls

| Control | Action |
| :--- | :--- |
| **Hold `Shift` + `>`** | Enter / Exit Sequencer Mode |
| **`>`** *(Scene Launch)* | Play / Stop |
| **`Stop/Solo/Mute`** | Stop (when playing) |
| **Hold Pad + Piano Key** | Program step note *(supports Octave +/− & Scale)* |
| **Hold Pad + `>`** | Set step to **Tie** *(Yellow LED)* |
| **Hold Pad + `Stop/Solo/Mute`** | Clear step to Rest |
| **Hold `Shift` + Pad 1–16** | Switch Track (1–16) |
| **Hold `Shift` + `Stop/Solo/Mute`** | Mute / Unmute current track |
| **Tap `Shift`** | Toggle Knob Mode (`CTRL` ↔ `CC`) |
| **Hold `Shift` + Knob 1–8** | Reassign Knob MIDI CC (`0–127`) |

---

## Building from Stock Firmware

For copyright reasons, this repository does **not** redistribute Novation's stock firmware `.syx` or `.bin` files. You supply your own copy of the stock **Launchkey 25 MK3 v1.2 (build `000228`)** SysEx image and patch it locally.

### Prerequisites

- Python 3.10+
- `capstone` (`pip install -r requirements.txt`)
- [`xkey`](https://github.com/spektre-audio/xkey) (or compatible Novation MK3 SysEx codec in `tools/xkey`) for encoding/decoding `.syx` ↔ `.bin`
- Your stock Launchkey 25 MK3 v1.2 (`000228`) firmware image placed in the repo root as `original.syx` (raw decoded SHA-256: `e5465cfe68535b4b00d9ec8d370df568dbc1fab72c97b450fd6f91cfcde53e5c`)

### Build

```bash
python build_sequencer.py
```

The builder automatically:
1. Verifies the stock firmware SHA-256 (`e5465cfe68535b4b00d9ec8d370df568dbc1fab72c97b450fd6f91cfcde53e5c`)
2. Assembles all Thumb / Thumb-2 sequencer blocks and verifies every instruction with Capstone
3. Asserts all preserved stock code, literal pools, and callback modules remain byte-identical
4. Encodes and round-trip verifies `build/launchkey25-mk3-sequencer.syx` (3,045 SysEx frames)

---

## Flashing (Windows)

> **Warning:** Flashing custom firmware is done at your own risk. The Launchkey 25 MK3's factory bootloader is never touched, so you can always recover via **Novation Components** in bootloader mode.

1. Unplug the Launchkey 25 MK3.
2. Hold **`Octave +`** and **`Octave −`** while plugging in USB to enter **Bootloader Mode** (`LKMK3 Bootloader`).
3. Verify the image (dry run):
   ```bash
   python flash_sysex.py
   ```
4. Flash to the device:
   ```bash
   python flash_sysex.py --send
   ```
5. Wait ~5–7 seconds after frame `3045/3045` for the Launchkey to validate and reboot into normal mode (`LKMK3 MIDI`).

On macOS / Linux, you can send `build/launchkey25-mk3-sequencer.syx` to `LKMK3 Bootloader` with any SysEx utility (e.g. SysEx Librarian or `amidi`) using a ~20 ms inter-frame delay.

---

## Technical Architecture

- **Reclaimed Flash Slots:** Replaces only *Strum*, *Vegas Mode (Idle Rainbow)*, *Boot Splash*, and *Mackie HUI*, plus verified zero-filled padding gaps. All live stock MIDI/DAW callbacks (`0x080148C8..0x08014AC8`), ROM tables, and literal pools are asserted untouched.
- **SRAM Layout:** 376 bytes of sequencer state in verified unreferenced high SRAM (`0x2000ED00..0x2000EE77`), with one-time boot initialization gated by a guaranteed-zero `.bss` flag (`0x20000418`).
- **Native Stock API Integration:**
  - Uses Novation's internal control claim/unclaim APIs (`0x0801648C` / `0x080164AE`) so pads, transport buttons, and knobs route cleanly without stray drum notes.
  - Queries the stock key note-table resolver (`0x08011D6E`) for exact Octave +/− and Scale Mode pitch mapping.
  - Sends true `0x80` MIDI Note Off and `0x90` Note On / `0xB0` CC simultaneously to both USB MIDI and 5-pin DIN MIDI outputs.

---

## License

MIT License — see [LICENSE](LICENSE).  
Not affiliated with or endorsed by Novation / Focusrite.

## Support
<p align="center">
  <img src="assets/cheddar-butt.jpg" width="260" alt="Gray and white cat yawning among dry oak leaves"><br>
  <em>Cheddar Butt</em>
</p>
<p align="center">
  <a href="https://ko-fi.com/aveycole">Support on Ko-fi</a> | <a href="https://buymeacoffee.com/aveycole">Buy Me a Coffee</a>
</p>
