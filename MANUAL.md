# Launchkey 25 MK3 Sequencer Mod — User Manual

> **Target Hardware:** Novation **Launchkey 25 MK3** (stock firmware **v1.2**, build `000228`)  
> **MIDI Output:** Simultaneous **USB MIDI** + **5-pin DIN MIDI Out** (works completely standalone with hardware synths or connected to a DAW)

---

## 1. Overview

This firmware modification adds a native, onboard **16-track × 16-step pad sequencer** directly to the Novation Launchkey 25 MK3. All 16 tracks play simultaneously on independent MIDI channels (default **Ch 1–16**), with per-track step length, direction, velocity, mute, multi-step **Ties**, and a dual-mode knob bank (**Sequencer Controls** and **MIDI CC**).

Outside of Sequencer Mode, the Launchkey 25 MK3 behaves like stock firmware (Scale Mode, Arp, Fixed Chord, Custom Modes, Octave +/−, Record `●`, etc. remain intact). Only four unused stock modules are replaced in flash to make room for the sequencer: *Strum*, *Vegas Mode (Idle Rainbow)*, *Boot Splash*, and *Mackie HUI*.

---

## 2. Quick Reference Card

### Entering & Exiting Sequencer Mode

| Action | Control |
| :--- | :--- |
| **Enter Sequencer Mode** | Hold **`Shift`** + Press **`>`** *(Scene Launch)* |
| **Exit Sequencer Mode** | Hold **`Shift`** + Press **`>`** *(stops playback, sends Note Off on all tracks, restores stock LCD & controls)* |

### Transport & Performance

| Action | Control |
| :--- | :--- |
| **Play / Stop** | Press **`>`** *(Scene Launch)* |
| **Stop** *(when playing)* | Press **`Stop/Solo/Mute`** |
| **Mute / Unmute current track** | Hold **`Shift`** + Press **`Stop/Solo/Mute`** |

### Programming Steps (Works Stopped or Live While Playing)

| Action | Control |
| :--- | :--- |
| **Enter / Change a Note** | Hold **Pad 1–16** + Play any **Piano Key** *(respects Octave +/− and Scale Mode!)* |
| **Set Step to Tie (Sustain)** | Hold **Pad 1–16** + Press **`>`** *(Scene Launch)* |
| **Clear Step (Rest)** | Hold **Pad 1–16** + Press **`Stop/Solo/Mute`** |

### Tracks & Knob Modes

| Action | Control |
| :--- | :--- |
| **Switch Track (1–16)** | Hold **`Shift`** + Press **Pad 1–16** |
| **Toggle Knob Mode (`CTRL` ↔ `CC`)** | Tap **`Shift`** *(press & release without pressing another pad/knob/button)* |
| **Reassign a Knob's MIDI CC (0–127)** | Hold **`Shift`** + Turn **Knob 1–8** |

---

## 3. LCD Dashboard

When idle in Sequencer Mode, the 2×16 LCD displays the live dashboard:

```text
T01 PLAY 120BPM
Ch01 CTRL 1/16
```

- **Row 1:**
  - `T01`–`T16`: Currently selected track (1–16).
  - `PLAY` / `STOP` / `MUTE`: Transport state (shows `MUTE` if the current track is muted).
  - `120BPM`: Global tempo (`60–187 BPM`).
- **Row 2:**
  - `Ch01`–`Ch16`: Current track's MIDI output channel.
  - `CTRL` / `CC`: Active knob bank (**Sequencer Controls** or **MIDI CC**).
  - `1/4`, `1/8`, `1/16`, `1/32`: Global clock division (Rate).

Turning a knob, holding a pad, or holding `Shift` temporarily shows contextual feedback on the LCD and automatically returns to the dashboard when you release.

---

## 4. Pad LED Color Guide

### Step View *(Default)*

The 16 pads represent **Steps 1–16** of the currently selected track:

| LED Color | Meaning |
| :--- | :--- |
| **Off** | Rest (empty step) or step beyond track's current step length |
| **Green** | Note step |
| **Yellow** | **Tie** step (sustains the previous note without retriggering) |
| **White** | Active playhead position *(while playing)* |
| **Cyan** | Pad currently being held for editing |

### Track View *(While Holding `Shift`)*

While holding **`Shift`**, the 16 pads switch to **Track Select** view (`T01`–`T16`):

| LED Color | Meaning |
| :--- | :--- |
| **Off** | Track is empty |
| **Blue** | Track has programmed notes/ties |
| **Red** | Track is muted |
| **Cyan** | Currently selected track |

---

## 5. Multi-Step Ties (Sustained Notes)

To hold a note across multiple steps (for long basslines, leads, or pads):

1. **Hold Pad 1** and press a **Piano Key** to store the starting note (Pad 1 lights **Green**).
2. **Hold Pad 2** and press **`>`** *(Scene Launch)* — Pad 2 lights **Yellow** and the LCD confirms `Tied`.
3. Repeat on **Pad 3**, **Pad 4**, etc. for as many consecutive steps as you want the note to sustain.
4. Press **`>`** to play. The note triggers on Step 1, holds seamlessly across all consecutive **Yellow** Tie steps without retriggering, and releases cleanly at the Gate point of the last tied step.

> **Tip:** To shorten or break a tie chain, **Hold Pad + `Stop/Solo/Mute`** to clear any tied step back to a Rest, or **Hold Pad + Piano Key** to replace it with a new note.

---

## 6. Dual Knob Modes (`CTRL` & `CC`)

Tap **`Shift`** at any time in Sequencer Mode to flip the 8 rotary knobs between **`CTRL`** and **`CC`** mode.

### `CTRL` Mode (Sequencer Parameters)

| Knob | Parameter | Range | Scope |
| :---: | :--- | :--- | :--- |
| **K1** | **BPM** | `60 – 187 BPM` | Global |
| **K2** | **Rate** | `1/4`, `1/8`, `1/16`, `1/32` | Global |
| **K3** | **Gate** | `10% – 95%` | Global |
| **K4** | **Swing** | `0% – 50%` | Global |
| **K5** | **Direction** | `Fwd`, `Rev`, `PingPong`, `Rand` | Per-Track |
| **K6** | **Steps (Length)** | `1 – 16` *(enables polymeters!)* | Per-Track |
| **K7** | **MIDI Channel** | `Ch 1 – 16` | Per-Track |
| **K8** | **Velocity** | `1 – 127` | Per-Track |

### `CC` Mode (Live Synth / DAW Control)

- **Knobs 1–8** send **MIDI CC** messages (`0–127`) over both USB MIDI and 5-pin DIN MIDI on the **current track's MIDI channel**.
- Default CC assignments on boot: **CC 21 – CC 28**.
- **Reassign any knob's CC:** Hold **`Shift`** + turn **Knob 1–8** to dial in any CC number (`0–127`).

---

## 7. Octave +/− & Scale Mode Integration

When entering notes via **Hold Pad + Piano Key**, the sequencer reads the Launchkey's live processed note table — meaning:

- **`Octave +` / `Octave −`** shift the recorded pitch across the full MIDI range (`0–127`).
- **`Scale` Mode** quantizes recorded notes to your active Launchkey scale automatically.
- You can play the keyboard live over your running sequence at any time without interfering with playback.

---

## 8. Standalone / Polymeter Workflow Tips

- **16-Track Multi-Timbral Setup:** By default, Tracks `T01`–`T16` map to MIDI Channels `1`–`16`, so you can sequence a groovebox, multi-timbral synth, or 16 DAW instruments simultaneously.
- **Polymeters & Polyrhythms:** Set Track 1 to `16` steps, Track 2 to `12` steps, and Track 3 to `7` steps using **K6 (Steps)** — each track loops independently at its own length and direction!
- **Note Persistence:** Patterns are stored in SRAM while the Launchkey is powered on (they clear on power-cycle).

---

## 9. Returning to Stock Firmware (Recovery)

The Launchkey 25 MK3's hardware bootloader is never modified by this firmware. To revert to 100% stock Novation firmware at any time:

1. Hold **`Octave +`** and **`Octave −`** while plugging in the USB cable to enter **Bootloader Mode** (`LKMK3 Bootloader`).
2. Open **Novation Components** (web or desktop) and run the standard firmware update — or flash your backup stock `original.syx` with `flash_sysex.py --file original.syx --send`.
