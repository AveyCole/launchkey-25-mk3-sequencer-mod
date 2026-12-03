"""Paced Windows WinMM SysEx flasher for Launchkey 25 MK3 custom firmware.

Dry-run by default. Pass --send only when the Launchkey 25 MK3 is visibly in
bootloader mode (hold Octave + and Octave - while plugging in USB).
Stops immediately on the first MIDI transport error.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import time
from ctypes import wintypes
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEFAULT_SYX = ROOT / "build" / "launchkey25-mk3-sequencer.syx"
FRAME_DELAY_SECONDS = 0.020
BUFFER_TIMEOUT_SECONDS = 5.0
MHDR_DONE = 0x00000001


class MidiCaps(ctypes.Structure):
    _fields_ = [
        ("wMid", wintypes.WORD),
        ("wPid", wintypes.WORD),
        ("vDriverVersion", wintypes.DWORD),
        ("szPname", wintypes.WCHAR * 32),
        ("wTechnology", wintypes.WORD),
        ("wVoices", wintypes.WORD),
        ("wNotes", wintypes.WORD),
        ("wChannelMask", wintypes.WORD),
        ("dwSupport", wintypes.DWORD),
    ]


class MidiHdr(ctypes.Structure):
    pass


MidiHdrPtr = ctypes.POINTER(MidiHdr)
MidiHdr._fields_ = [
    ("lpData", ctypes.c_void_p),
    ("dwBufferLength", wintypes.DWORD),
    ("dwBytesRecorded", wintypes.DWORD),
    ("dwUser", ctypes.c_size_t),
    ("dwFlags", wintypes.DWORD),
    ("lpNext", MidiHdrPtr),
    ("reserved", ctypes.c_size_t),
    ("dwOffset", wintypes.DWORD),
    ("dwReserved", ctypes.c_size_t * 8),
]


def sysex_frames(payload: bytes) -> list[bytes]:
    frames: list[bytes] = []
    offset = 0
    while offset < len(payload):
        if payload[offset] != 0xF0:
            raise ValueError(f"Expected F0 at SysEx offset {offset}")
        end = payload.find(b"\xF7", offset + 1)
        if end < 0:
            raise ValueError(f"Unterminated SysEx frame at offset {offset}")
        frame = payload[offset : end + 1]
        if any(byte > 0x7F for byte in frame[1:-1]):
            raise ValueError(f"Non-MIDI data byte in SysEx frame at offset {offset}")
        frames.append(frame)
        offset = end + 1
    return frames


def midi_error_text(winmm, code: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    fn = winmm.midiOutGetErrorTextW
    fn.argtypes = [wintypes.UINT, wintypes.LPWSTR, wintypes.UINT]
    fn.restype = wintypes.UINT
    if fn(code, buf, len(buf)) == 0:
        return buf.value
    return f"WinMM error {code}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--file",
        type=Path,
        default=DEFAULT_SYX,
        help=f"path to .syx firmware image (default: {DEFAULT_SYX.relative_to(ROOT)})",
    )
    parser.add_argument(
        "--send",
        action="store_true",
        help="send to the uniquely named LKMK3 Bootloader output",
    )
    args = parser.parse_args()

    syx_path: Path = args.file.resolve()
    if not syx_path.is_file():
        raise SystemExit(f"SysEx file not found: {syx_path}")

    syx_bytes = syx_path.read_bytes()
    frames = sysex_frames(syx_bytes)
    sha256 = hashlib.sha256(syx_bytes).hexdigest()
    print(f"File: {syx_path.name} ({len(syx_bytes)} bytes, {len(frames)} SysEx frames)")
    print(f"SHA256: {sha256}")

    if not args.send:
        print("Dry run only. Pass --send while the Launchkey 25 MK3 is in bootloader mode.")
        return 0

    winmm = ctypes.WinDLL("winmm")
    count = winmm.midiOutGetNumDevs()
    caps_fn = winmm.midiOutGetDevCapsW
    caps_fn.argtypes = [wintypes.UINT, ctypes.POINTER(MidiCaps), wintypes.UINT]
    caps_fn.restype = wintypes.UINT
    targets: list[int] = []
    for index in range(count):
        caps = MidiCaps()
        rc = caps_fn(index, ctypes.byref(caps), ctypes.sizeof(caps))
        if rc == 0 and caps.szPname == "LKMK3 Bootloader":
            targets.append(index)
    if len(targets) != 1:
        raise SystemExit(
            f"Expected exactly one 'LKMK3 Bootloader' MIDI output; found {len(targets)}. "
            "Hold Octave + and Octave - while plugging in USB, then retry."
        )
    device_index = targets[0]

    handle = wintypes.HANDLE()
    open_fn = winmm.midiOutOpen
    open_fn.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.UINT,
        ctypes.c_size_t,
        ctypes.c_size_t,
        wintypes.DWORD,
    ]
    open_fn.restype = wintypes.UINT
    rc = open_fn(ctypes.byref(handle), device_index, 0, 0, 0)
    if rc:
        raise SystemExit(f"midiOutOpen failed: {midi_error_text(winmm, rc)}")

    prepare = winmm.midiOutPrepareHeader
    prepare.argtypes = [wintypes.HANDLE, MidiHdrPtr, wintypes.UINT]
    prepare.restype = wintypes.UINT
    send = winmm.midiOutLongMsg
    send.argtypes = [wintypes.HANDLE, MidiHdrPtr, wintypes.UINT]
    send.restype = wintypes.UINT
    unprepare = winmm.midiOutUnprepareHeader
    unprepare.argtypes = [wintypes.HANDLE, MidiHdrPtr, wintypes.UINT]
    unprepare.restype = wintypes.UINT
    reset = winmm.midiOutReset
    reset.argtypes = [wintypes.HANDLE]
    reset.restype = wintypes.UINT
    close = winmm.midiOutClose
    close.argtypes = [wintypes.HANDLE]
    close.restype = wintypes.UINT

    sent = 0
    current_hdr: MidiHdr | None = None
    current_prepared = False
    try:
        for frame_index, frame in enumerate(frames):
            data = ctypes.create_string_buffer(frame)
            hdr = MidiHdr()
            hdr.lpData = ctypes.cast(data, ctypes.c_void_p)
            hdr.dwBufferLength = len(frame)
            hdr.dwBytesRecorded = 0
            hdr.dwFlags = 0
            rc = prepare(handle, ctypes.byref(hdr), ctypes.sizeof(hdr))
            if rc:
                raise RuntimeError(f"frame {frame_index}: prepare failed: {midi_error_text(winmm, rc)}")
            current_hdr = hdr
            current_prepared = True
            rc = send(handle, ctypes.byref(hdr), ctypes.sizeof(hdr))
            if rc:
                unprepare(handle, ctypes.byref(hdr), ctypes.sizeof(hdr))
                current_prepared = False
                current_hdr = None
                raise RuntimeError(f"frame {frame_index}: send failed: {midi_error_text(winmm, rc)}")
            deadline = time.monotonic() + BUFFER_TIMEOUT_SECONDS
            while not (hdr.dwFlags & MHDR_DONE):
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"frame {frame_index}: WinMM buffer did not complete")
                time.sleep(0.005)
            rc = unprepare(handle, ctypes.byref(hdr), ctypes.sizeof(hdr))
            if rc:
                raise RuntimeError(f"frame {frame_index}: unprepare failed: {midi_error_text(winmm, rc)}")
            current_prepared = False
            current_hdr = None
            sent += 1
            if sent % 100 == 0 or sent == len(frames):
                print(f"sent {sent}/{len(frames)} frames", flush=True)
            time.sleep(FRAME_DELAY_SECONDS)
    except Exception:
        reset(handle)
        if current_prepared and current_hdr is not None:
            deadline = time.monotonic() + BUFFER_TIMEOUT_SECONDS
            while not (current_hdr.dwFlags & MHDR_DONE) and time.monotonic() < deadline:
                time.sleep(0.005)
            if current_hdr.dwFlags & MHDR_DONE:
                unprepare(handle, ctypes.byref(current_hdr), ctypes.sizeof(current_hdr))
        raise
    finally:
        close(handle)

    print("All frames accepted by WinMM. Wait ~5-7 seconds for the Launchkey 25 MK3 to reboot.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
