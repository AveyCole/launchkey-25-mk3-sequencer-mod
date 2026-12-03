from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from xkey.cli import decode, encode
from xkey.sysex.novation.codec import crc32

STOCK = ROOT / "firmware.bin"
STOCK_SYX = ROOT / "original.syx"
BUILD_DIR = ROOT / "build"
RAW = BUILD_DIR / "launchkey25-mk3-sequencer.bin"
SYX = BUILD_DIR / "launchkey25-mk3-sequencer.syx"
EXPECTED_STOCK = "e5465cfe68535b4b00d9ec8d370df568dbc1fab72c97b450fd6f91cfcde53e5c"
BASE = 0x08008000


# --- Thumb / Thumb-2 Encoder (every block verified by Capstone) ---
def _h(v: int) -> bytes: return struct.pack("<H", v & 0xFFFF)
def _w(a: int, b: int) -> bytes: return struct.pack("<HH", a & 0xFFFF, b & 0xFFFF)

def push(regs: list[int], lr: bool = False) -> bytes: return _h(0xB400 | (0x100 if lr else 0) | sum(1 << r for r in regs))
def pop(regs: list[int], pc: bool = False) -> bytes: return _h(0xBC00 | (0x100 if pc else 0) | sum(1 << r for r in regs))
def sub_sp(w: int) -> bytes: return _h(0xB080 | w)
def add_sp(w: int) -> bytes: return _h(0xB000 | w)
def str_sp(rt: int, w: int) -> bytes: return _h(0x9000 | (rt << 8) | w)
def bx_lr() -> bytes: return _h(0x4770)
def mov(rd: int, rm: int) -> bytes: return _h(0x4600 | ((rd & 8) << 4) | ((rm & 0xF) << 3) | (rd & 7))
def movs_imm(rd: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255
    return _h(0x2000 | (rd << 8) | imm8)
def movw(rd: int, imm16: int) -> bytes:
    return _w(0xF240 | (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 0xF), (((imm16 >> 8) & 7) << 12) | (rd << 8) | (imm16 & 0xFF))
def movt(rd: int, imm16: int) -> bytes:
    return _w(0xF2C0 | (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 0xF), (((imm16 >> 8) & 7) << 12) | (rd << 8) | (imm16 & 0xFF))
def mov32(rd: int, val: int) -> bytes: return movw(rd, val & 0xFFFF) + movt(rd, (val >> 16) & 0xFFFF)
def cmp_imm(rn: int, imm8: int) -> bytes: return _h(0x2800 | (rn << 8) | imm8)
def cmp_reg(rn: int, rm: int) -> bytes: return _h(0x4280 | (rm << 3) | rn)
def adds_imm3(rd: int, rn: int, imm3: int) -> bytes: return _h(0x1C00 | (imm3 << 6) | (rn << 3) | rd)
def subs_imm3(rd: int, rn: int, imm3: int) -> bytes: return _h(0x1E00 | (imm3 << 6) | (rn << 3) | rd)
def adds_imm8(rd: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255, f"adds_imm8 overflow: {imm8}"
    return _h(0x3000 | (rd << 8) | imm8)
def subs_imm8(rd: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255, f"subs_imm8 overflow: {imm8}"
    return _h(0x3800 | (rd << 8) | imm8)
def adds_reg(rd: int, rn: int, rm: int) -> bytes: return _h(0x1800 | (rm << 6) | (rn << 3) | rd)
def subs_reg(rd: int, rn: int, rm: int) -> bytes: return _h(0x1A00 | (rm << 6) | (rn << 3) | rd)
def muls_reg(rdm: int, rn: int) -> bytes: return _h(0x4340 | (rn << 3) | rdm)
def udiv(rd: int, rn: int, rm: int) -> bytes: return _w(0xFBB0 | rn, 0xF0F0 | (rd << 8) | rm)
def lsls_imm(rd: int, rm: int, imm5: int) -> bytes: return _h(0x0000 | (imm5 << 6) | (rm << 3) | rd)
def lsrs_imm(rd: int, rm: int, imm5: int) -> bytes: return _h(0x0800 | (imm5 << 6) | (rm << 3) | rd)
def lsls_reg(rdn: int, rm: int) -> bytes: return _h(0x4080 | (rm << 3) | rdn)
def lsrs_reg(rdn: int, rm: int) -> bytes: return _h(0x40C0 | (rm << 3) | rdn)
def orrs_reg(rdn: int, rm: int) -> bytes: return _h(0x4300 | (rm << 3) | rdn)
def and_imm(rd: int, rn: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255
    return _w(0xF000 | rn, (rd << 8) | imm8)
def tst_imm(rn: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255
    return _w(0xF010 | rn, (0xF << 8) | imm8)
def bic_imm(rd: int, rn: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255
    return _w(0xF020 | rn, (rd << 8) | imm8)
def orr_imm(rd: int, rn: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255
    return _w(0xF040 | rn, (rd << 8) | imm8)
def eor_imm(rd: int, rn: int, imm8: int) -> bytes:
    assert 0 <= imm8 <= 255
    return _w(0xF080 | rn, (rd << 8) | imm8)
def add_w_imm(rd: int, rn: int, imm12: int) -> bytes:
    assert 0 <= imm12 <= 4095
    i = (imm12 >> 11) & 1
    imm3 = (imm12 >> 8) & 7
    imm8 = imm12 & 0xFF
    return _w(0xF200 | (i << 10) | rn, (imm3 << 12) | (rd << 8) | imm8)
def sub_w_imm(rd: int, rn: int, imm12: int) -> bytes:
    assert 0 <= imm12 <= 4095
    i = (imm12 >> 11) & 1
    imm3 = (imm12 >> 8) & 7
    imm8 = imm12 & 0xFF
    return _w(0xF2A0 | (i << 10) | rn, (imm3 << 12) | (rd << 8) | imm8)
def ldrb_w(rt: int, rn: int, imm12: int) -> bytes:
    assert 0 <= imm12 <= 4095
    return _w(0xF890 | rn, (rt << 12) | imm12)
def strb_w(rt: int, rn: int, imm12: int) -> bytes:
    assert 0 <= imm12 <= 4095
    return _w(0xF880 | rn, (rt << 12) | imm12)
def ldrh_w(rt: int, rn: int, imm12: int) -> bytes:
    assert 0 <= imm12 <= 4095
    return _w(0xF8B0 | rn, (rt << 12) | imm12)
def strh_w(rt: int, rn: int, imm12: int) -> bytes:
    assert 0 <= imm12 <= 4095
    return _w(0xF8A0 | rn, (rt << 12) | imm12)
def ldrb_imm(rt: int, rn: int, imm5: int) -> bytes: return _h(0x7800 | (imm5 << 6) | (rn << 3) | rt)
def strb_imm(rt: int, rn: int, imm5: int) -> bytes: return _h(0x7000 | (imm5 << 6) | (rn << 3) | rt)
def ldrb_reg(rt: int, rn: int, rm: int) -> bytes: return _h(0x5C00 | (rm << 6) | (rn << 3) | rt)
def strb_reg(rt: int, rn: int, rm: int) -> bytes: return _h(0x5400 | (rm << 6) | (rn << 3) | rt)
def ldr_imm(rt: int, rn: int, off: int) -> bytes: return _h(0x6800 | ((off // 4) << 6) | (rn << 3) | rt)
def str_imm(rt: int, rn: int, off: int) -> bytes: return _h(0x6000 | ((off // 4) << 6) | (rn << 3) | rt)

def bl(pc: int, target: int) -> bytes:
    delta = target - (pc + 4)
    assert delta % 2 == 0 and -(1 << 24) <= delta < (1 << 24)
    S, I1, I2 = (delta >> 24) & 1, (delta >> 23) & 1, (delta >> 22) & 1
    J1, J2 = (~(I1 ^ S)) & 1, (~(I2 ^ S)) & 1
    return _w(0xF000 | (S << 10) | ((delta >> 12) & 0x3FF), 0xD000 | (J1 << 13) | (J2 << 11) | ((delta >> 1) & 0x7FF))

def b_w(pc: int, target: int) -> bytes:
    delta = target - (pc + 4)
    assert delta % 2 == 0 and -(1 << 24) <= delta < (1 << 24)
    S, I1, I2 = (delta >> 24) & 1, (delta >> 23) & 1, (delta >> 22) & 1
    J1, J2 = (~(I1 ^ S)) & 1, (~(I2 ^ S)) & 1
    return _w(0xF000 | (S << 10) | ((delta >> 12) & 0x3FF), 0x9000 | (J1 << 13) | (J2 << 11) | ((delta >> 1) & 0x7FF))

COND = {"eq": 0, "ne": 1, "cs": 2, "hs": 2, "cc": 3, "lo": 3, "mi": 4, "pl": 5, "hi": 8, "ls": 9, "ge": 10, "lt": 11, "gt": 12, "le": 13}

def b_cond(cond: str, pc: int, target: int) -> bytes:
    delta = target - (pc + 4)
    assert delta % 2 == 0 and -256 <= delta <= 254, (cond, hex(pc), hex(target), delta)
    return _h(0xD000 | (COND[cond] << 8) | ((delta >> 1) & 0xFF))

def b_cond_w(cond: str, pc: int, target: int) -> bytes:
    delta = target - (pc + 4)
    assert delta % 2 == 0 and -(1 << 20) <= delta < (1 << 20)
    S = (delta >> 20) & 1
    J2 = (delta >> 19) & 1
    J1 = (delta >> 18) & 1
    imm6 = (delta >> 12) & 0x3F
    imm11 = (delta >> 1) & 0x7FF
    return _w(0xF000 | (S << 10) | (COND[cond] << 6) | imm6, 0x8000 | (J1 << 13) | (J2 << 11) | imm11)

def b_short(pc: int, target: int) -> bytes:
    delta = target - (pc + 4)
    assert delta % 2 == 0 and -2048 <= delta <= 2046, (hex(pc), hex(target), delta)
    return _h(0xE000 | ((delta >> 1) & 0x7FF))


class AsmBlock:
    def __init__(self, start: int):
        self.start = start
        self.items: list = []

    def emit(self, raw: bytes): self.items.append(("raw", raw)); return self
    def label(self, name: str): self.items.append(("label", name)); return self
    def branch(self, kind: str, target: str | int):
        size = 4 if (kind in ("bl", "b.w") or kind.endswith(".w")) else 2
        self.items.append(("branch", kind, target, size)); return self

    def assemble(self, ext_labels: dict[str, int] | None = None) -> tuple[bytes, dict[str, int]]:
        labels = dict(ext_labels or {})
        pc = self.start
        for it in self.items:
            if it[0] == "label": labels[it[1]] = pc
            elif it[0] == "raw": pc += len(it[1])
            else: pc += it[3]
        out = bytearray()
        pc = self.start
        for it in self.items:
            if it[0] == "label": continue
            elif it[0] == "raw": out += it[1]; pc += len(it[1])
            else:
                _, kind, tgt, size = it
                addr = labels[tgt] if isinstance(tgt, str) else tgt
                if kind == "bl": b = bl(pc, addr)
                elif kind == "b.w": b = b_w(pc, addr)
                elif kind == "b": b = b_short(pc, addr)
                elif kind.startswith("cbz"):
                    rn = int(kind[3:]); delta = addr - (pc + 4)
                    assert 0 <= delta <= 126 and delta % 2 == 0
                    b = _h(0xB100 | (((delta >> 6) & 1) << 9) | (((delta >> 1) & 0x1F) << 3) | rn)
                elif kind.endswith(".w"): b = b_cond_w(kind[1:-2], pc, addr)
                else: b = b_cond(kind[1:], pc, addr)
                assert len(b) == size
                out += b; pc += size
        return bytes(out), labels


# Stock addresses (build 000228)
STOCK_ELAPSED = 0x080081A8
STOCK_LCD_CLEAR = 0x080093F0
STOCK_LCD_HIDE3 = 0x08009404
STOCK_LCD_STR = 0x0800949E
STOCK_LCD_INT = 0x080094CC
STOCK_MIDI_SEND = 0x0800BEB4
STOCK_GET_KEY_NOTES = 0x08011D6E
STOCK_NOTE_ON = 0x0800D1A8
STOCK_CTRL_PRESS = 0x0800D2E8
STOCK_CTRL_RELEASE = 0x0800D366
STOCK_ROTARY = 0x0800D3AE
STOCK_PAD_LED = 0x0800DBB0
STOCK_ARP_DISP = 0x08015542
STOCK_ARP_LEDS = 0x080155B0
STOCK_ARP_EXIT = 0x08015786
STOCK_CTRL_CLAIM = 0x0801648C
STOCK_CTRL_UNCLAIM = 0x080164AE
STOCK_ARP_SET  = 0x08016C7C

# Safe SRAM layout:
TIMER_BASE = 0x2000EB28         # ONLY +4 (timer ptr) & +0x10 (timestamp) read by FUN_080081A8!
MIDI_OUTS_BASE = 0x2000EBCC     # +4 = USB MIDI out, +8 = 5-pin DIN MIDI out
BSS_INIT_FLAG = 0x20000418      # Inside .bss (guaranteed 0x00 on every boot; owned by disabled idle rainbow!)

# 16-Track x 16-Step Sequencer RAM in verified unreferenced SRAM (0x2000ED00..0x2000EE77 = 376B)
SEQ_RAM = 0x2000ED00
OFF_NOTES = 0x000               # 256B: notes[track*16 + step] = 0..127 or 0xFF (empty)
OFF_CH    = 0x100               # 16B:  trk_ch[0..15] (0..15 => Ch 1..16)
OFF_LEN   = 0x110               # 16B:  trk_len[0..15] (1..16)
OFF_STEP  = 0x120               # 16B:  trk_step[0..15] (0..15)
OFF_ACT   = 0x130               # 16B:  trk_act[0..15] (0..127 or 0xFF)
OFF_VEL   = 0x140               # 16B:  trk_vel[0..15] (1..127)
OFF_TCFG  = 0x150               # 16B:  bits0..1=dir(0Fwd,1Rev,2PP,3Rnd), bit2=pp_rev, bit3=muted
OFF_KCC   = 0x160               # 8B:   knob_cc[0..7] (0..127, init 21..28)
OFF_CTRK  = 0x168               # 1B:   cur_trk (0..15)
OFF_BPM   = 0x169               # 1B:   bpm (60..187, init 120)
OFF_RATE  = 0x16A               # 1B:   rate (0=1/4,1=1/8,2=1/16,3=1/32, init 2)
OFF_GATE  = 0x16B               # 1B:   gate (10..95 %, init 75)
OFF_SWING = 0x16C               # 1B:   swing (0..50 %, init 0)
OFF_FLAGS = 0x16D               # 1B:   b0=knob_mode(0CTRL,1CC), b1=up_held, b2=up_used, b3=odd, b4=playing, b5=pad_held, b6=seq_mode, b7=init
OFF_HSTEP = 0x16E               # 1B:   held_step (0..15)
OFF_PRNG  = 0x16F               # 1B:   prng (init 0x5A)
OFF_ACC   = 0x170               # 2B:   step_acc_ms (u16)

# String table packed cleanly in Boot Splash reclaimed block (0x0800D656..0x0800D6EC = 150B + 0x0800D714..0x0800D7A0 = 140B)!
STR_TABLE_BASE = 0x0800D65C
STRINGS_DEF = [
    # Pool 0 (0x0800D65C..0x0800D6EC = 144B): strings accessed via base-pointer + offset in A_KNOB and A_DRAW_TRK!
    ("CTRL_HDR",  b"Sequencer\0"),
    ("K1",        b"BPM: \0"),
    ("K2",        b"Rate: 1/\0"),
    ("K3",        b"Gate: \0"),
    ("K4",        b"Swing: \0"),
    ("K5",        b"Dir: \0"),
    ("K6",        b"Steps: \0"),
    ("K7",        b"MIDI Ch: \0"),
    ("K8",        b"Vel: \0"),
    ("DIR0",      b"Fwd\0"),
    ("DIR1",      b"Rev\0"),
    ("DIR2",      b"PingPong\0"),
    ("DIR3",      b"Rand\0"),
    ("DASH_R0",   b"T           BPM\0"),
    ("STOP_TAG",  b"STOP\0"),
    ("PLAY_TAG",  b"PLAY\0"),
    ("MUTE_TAG",  b"MUTE\0"),
    # Remaining pools:
    ("DASH_CTRL", b"Ch   CTRL 1/\0"),
    ("DASH_CC",   b"Ch   CC   1/\0"),
    ("TRK_PFX",   b"T\0"),
    ("STEP_PFX",  b" Step \0"),
    ("EDIT_HNT",  b"Key:Set >:Tie\0"),
    ("STORED",    b"Note Set\0"),
    ("CLEARED",   b"Cleared\0"),
    ("TIED",      b"Tied\0"),
    ("KNOB_CC",   b"MIDI CC\0"),
    ("SET_CC",    b"Assign CC\0"),
    ("CC_PFX",    b"CC \0"),
    ("VAL_PFX",   b"Val \0"),
    ("HNT_CC",    b"Pad:Tk Kn:CC\0"),
    ("TRK_VIEW",  b"Track Select\0"),
]

# Compute exact string addresses across verified free slots (zero external refs!):
STR_POOLS = [
    (0x0800D65C, 0x0800D6EC),   # 144B Boot Splash 1 (after 8B splash_ret at 0x0800D654..0x0800D65C)
    (0x0801E4EA, 0x0801E505),   # 27B  Zero gap
    (0x08015842, 0x08015858),   # 22B  Dead Strum tail (after 24B unclaim_all)
    (0x0800C55E, 0x0800C56C),   # 14B  Vegas 1 tail (after send_midi)
    (0x080147E4, 0x080147F0),   # 12B  HUI 2 tail (after 168B draw_trk)
    (0x0800C5B0, 0x0800C5BC),   # 12B  Vegas 2 tail (after 64B select)
    (0x0800A8DE, 0x0800A8E8),   # 10B  Zero gap tail (between tick_head & init_tbl)
    (0x0800C626, 0x0800C62E),   #  8B  Vegas 3 tail (after 102B release)
    (0x0801EC26, 0x0801EC2C),   #  6B  Zero gap tail (after 24B claim_all)
]
STR_ADDR: dict[str, int] = {}
STR_CHUNKS: list[tuple[int, bytes]] = []
pool_cur = [lo for lo, _ in STR_POOLS]
POOL0_NAMES = {"CTRL_HDR", "K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8", "DIR0", "DIR1", "DIR2", "DIR3",
               "DASH_R0", "STOP_TAG", "PLAY_TAG", "MUTE_TAG"}
p0_defs = [x for x in STRINGS_DEF if x[0] in POOL0_NAMES]
other_defs = sorted([x for x in STRINGS_DEF if x[0] not in POOL0_NAMES], key=lambda x: -len(x[1]))
for name, raw in p0_defs + other_defs:
    placed = False
    for idx, (lo, hi) in enumerate(STR_POOLS):
        if pool_cur[idx] + len(raw) <= hi:
            STR_ADDR[name] = pool_cur[idx]
            STR_CHUNKS.append((pool_cur[idx], raw))
            pool_cur[idx] += len(raw)
            placed = True
            break
    assert placed, f"String table overflowed at {name} ({len(raw)}B)"

# Verify Pool 0 strings are within 144B of STR_TABLE_BASE for compact add_w_imm!
for k in ("CTRL_HDR", "K1", "K2", "K3", "K4", "K5", "K6", "K7", "K8", "DIR0", "DIR1", "DIR2", "DIR3",
          "DASH_R0", "STOP_TAG", "PLAY_TAG", "MUTE_TAG"):
    assert 0 <= STR_ADDR[k] - STR_TABLE_BASE < 144, f"{k} spilled out of Pool 0!"

# Code block addresses (100% verified safe slots; 0x080148C8..0x080149A0 is UNTOUCHED!):
ADDR_LED_GATE = 0x08008168      # 28B zero gap (0x08008168..0x08008184)
ADDR_LED_HOOK = 0x0800C824      # 4B
ADDR_ENTRY = 0x0800C488         # 4B -> b.w ADDR_TICK_HEAD
ADDR_TICK_HEAD = 0x0800A8A8     # 80B zero gap (0x0800A8A8..0x0800A8F8): tick_head (~58B) + init_tbl (16B)
ADDR_INIT_TBL = 0x0800A8E8      # 16B constant init block for SEQ_RAM+0x160..0x16F (4-byte aligned!)

# Vegas 1 (0x0800C48C..0x0800C56C = 224B): advance (160B) + send_midi (50B) = 210B
A_ADVANCE = 0x0800C48C
A_SEND_MIDI = 0x0800C52C        # 50B -> <= 0x0800C56C!

# Vegas 2 (0x0800C570..0x0800C5BC = 76B): select (70B)
A_SELECT = 0x0800C570

# Vegas 3 (0x0800C5C0..0x0800C62E = 110B): release (84B) + press_down (24B) = 108B
ADDR_RELEASE = 0x0800C5C0
A_PRESS_DOWN = 0x0800C61C       # 16B -> <= 0x0800C62E!

# Vegas 4 (0x0800C634..0x0800C73C = 264B): tick_play (190B) + key (74B) = 264B
ADDR_TICK_PLAY = 0x0800C634
A_KEY = 0x0800C6F2              # 74B -> <= 0x0800C73C!

# Reclaimed Boot Splash 2 (0x0800D714..0x0800D834 = 288B): press (~284B)
ADDR_PRESS = 0x0800D714

# Reclaimed Idle Rainbow (0x0800D85C..0x0800D988 = 300B): bx lr + render_leds (198B) + knob_send (100B) = 300B
ADDR_RAINBOW_RET = 0x0800D85C   # 2B
A_RENDER_LEDS = 0x0800D85E      # 198B
A_KNOB_SEND_CC = 0x0800D924     # 100B -> <= 0x0800D988!

# Reclaimed HUI block 1 (0x08014584..0x0801473A = 438B): knob (352B) + draw_step (86B) = 438B
A_KNOB = 0x08014584
A_DRAW_STEP = 0x080146E4        # 86B -> <= 0x0801473A!

# Reclaimed HUI block 2 (0x0801473C..0x080147DE = 162B): draw_trk (162B)
A_DRAW_TRK = 0x0801473C

# Reclaimed HUI block 3 (0x080147F2..0x0801484E = 92B): init_seq (90B)
A_INIT_SEQ = 0x080147F2

# Reclaimed HUI block 4 (0x08014850..0x08014876 = 38B): draw2 (38B)
A_DRAW2 = 0x08014850

# Reclaimed HUI block 5 (0x08014890..0x080148C8 = 56B — STOPS BEFORE 0x080148C8!): knob_set (56B)
A_KNOB_SET_CC = 0x08014890

# Verified zero gaps: stop_all (76B), select_off (24B), claim_all (24B), unclaim_all (24B)
A_STOP_ALL = 0x0801EB68         # 76B -> <= 0x0801EBB4! (r0=0 force stop, r0=1 gate stop skipping 0xFE Ties!)
A_SELECT_OFF = 0x08008134       # 24B -> <= 0x0800814C!
A_CLAIM_ALL = 0x0801EC0E        # 24B -> <= 0x0801EC2C!
A_UNCLAIM_ALL = 0x0801582A      # 24B -> <= 0x08015844!

ADDR_SELECT_HOOK = 0x08015B0C   # 4B


def build_blocks():
    # --- HUI stubs (6 tiny entry points) ---
    hui_stubs = {
        "hui_init": (0x0801473A, 0x0801473C, bx_lr()),
        "hui_press": (0x080147F0, 0x080147F2, bx_lr()),
        "hui_rel": (0x0801484E, 0x08014850, bx_lr()),
        "hui_act1": (0x08014876, 0x0801487A, movs_imm(0, 0) + bx_lr()),
        "hui_act2": (0x0801487E, 0x08014882, movs_imm(0, 0) + bx_lr()),
        "hui_tick": (0x0801488E, 0x08014890, bx_lr()),
    }

    # --- A_SEND_MIDI(r0=status_with_ch, r1=d1, r2=d2) ---
    sm = AsmBlock(A_SEND_MIDI)
    sm.emit(push([4, 5, 6], lr=True))
    sm.emit(mov(4, 0)); sm.emit(mov(5, 1)); sm.emit(mov(6, 2))
    sm.emit(mov32(0, MIDI_OUTS_BASE)); sm.emit(ldr_imm(0, 0, 4))
    sm.emit(mov(1, 4)); sm.emit(mov(2, 5)); sm.emit(mov(3, 6))
    sm.branch("bl", STOCK_MIDI_SEND)
    sm.emit(mov32(0, MIDI_OUTS_BASE)); sm.emit(ldr_imm(0, 0, 8))
    sm.emit(mov(1, 4)); sm.emit(mov(2, 5)); sm.emit(mov(3, 6))
    sm.branch("bl", STOCK_MIDI_SEND)
    sm.emit(pop([4, 5, 6], pc=True))
    send_midi_bytes, _ = sm.assemble()

    # --- A_STOP_ALL(r0=0 force stop all / r0=1 gate stop: skip tracks whose next step is 0xFE Tie!) (76B) ---
    sa = AsmBlock(A_STOP_ALL)
    sa.emit(push([3, 4, 5, 6, 7], lr=True))
    sa.emit(mov(7, 0)); sa.emit(mov32(4, SEQ_RAM))
    sa.emit(add_w_imm(6, 4, OFF_LEN)); sa.emit(movs_imm(5, 15))
    sa.label("loop")
    sa.emit(adds_reg(3, 6, 5))         # r3 = SEQ_RAM + 0x110 + t (LEN=0, STEP=16, ACT=32)
    sa.emit(ldrb_w(1, 3, 32))          # r1 = trk_act[t]
    sa.emit(cmp_imm(1, 0xFF)); sa.branch("beq", "next")
    sa.branch("cbz7", "do_off")
    # Gate mode (r7=1): check if next step (step + 1) % len is 0xFE (Tie) -> skip Note Off!
    sa.emit(ldrb_imm(0, 3, 16)); sa.emit(adds_imm3(0, 0, 1))
    sa.emit(ldrb_imm(2, 3, 0)); sa.emit(cmp_reg(0, 2)); sa.branch("blo", "gok")
    sa.emit(movs_imm(0, 0))
    sa.label("gok")
    sa.emit(lsls_imm(2, 5, 4)); sa.emit(orrs_reg(2, 0)); sa.emit(ldrb_reg(0, 4, 2))
    sa.emit(cmp_imm(0, 0xFE)); sa.branch("beq", "next")
    sa.label("do_off")
    sa.emit(movs_imm(0, 0xFF)); sa.emit(strb_w(0, 3, 32))
    sa.emit(subs_imm8(3, 16)); sa.emit(ldrb_imm(0, 3, 0))   # r0 = trk_ch[t] (0..15)
    sa.emit(adds_imm8(0, 0x80)); sa.emit(movs_imm(2, 0))    # 0x80 | ch (Note Off!)
    sa.branch("bl", A_SEND_MIDI)
    sa.label("next")
    sa.emit(subs_imm3(5, 5, 1)); sa.branch("bpl", "loop")
    sa.emit(pop([3, 4, 5, 6, 7], pc=True))
    stop_all_bytes, _ = sa.assemble()

    # --- A_ADVANCE(r0=track 0..15): updates trk_step[t] per trk_cfg[t] dir & trk_len[t] ---
    av = AsmBlock(A_ADVANCE)
    av.emit(push([4, 5, 6, 7], lr=True))  # keep 8B aligned? Wait: {r4,r5,r6,r7,lr} is 5 regs -> use {r3,r4,r5,r6,r7,lr}!
    av.items.pop()
    av.emit(push([3, 4, 5, 6, 7], lr=True))
    av.emit(mov(7, 0))                 # r7 = track 0..15
    av.emit(mov32(4, SEQ_RAM))
    av.emit(add_w_imm(3, 4, OFF_LEN)); av.emit(ldrb_reg(5, 3, 7))   # r5 = length 1..16
    av.emit(add_w_imm(3, 4, OFF_STEP)); av.emit(ldrb_reg(0, 3, 7))  # r0 = cur_step (0xFF on first tick)
    av.emit(cmp_imm(0, 0xFF)); av.branch("beq", "zero_step")
    av.emit(subs_imm3(6, 5, 1))        # r6 = length - 1
    av.emit(cmp_imm(6, 0))
    av.branch("bne", "not1")
    av.label("zero_step")
    av.emit(movs_imm(0, 0)); av.branch("b", "store")
    av.label("not1")
    av.emit(add_w_imm(3, 4, OFF_TCFG)); av.emit(ldrb_reg(2, 3, 7))  # r2 = tcfg
    av.emit(and_imm(1, 2, 3))          # dir 0..3
    av.emit(cmp_imm(1, 0)); av.branch("beq", "fwd")
    av.emit(cmp_imm(1, 1)); av.branch("beq", "rev")
    av.emit(cmp_imm(1, 2)); av.branch("beq", "pp")
    # Rand (3)
    av.emit(ldrb_w(0, 4, OFF_PRNG))
    av.emit(lsls_imm(1, 0, 1))
    av.emit(cmp_imm(0, 0x80)); av.branch("blo", "nx"); av.emit(eor_imm(1, 1, 0x1D))
    av.label("nx")
    av.emit(and_imm(1, 1, 0xFF)); av.emit(strb_w(1, 4, OFF_PRNG))
    av.emit(udiv(2, 1, 5)); av.emit(muls_reg(2, 5)); av.emit(subs_reg(0, 1, 2))
    av.branch("b", "store")
    av.label("fwd")
    av.emit(adds_imm3(0, 0, 1)); av.emit(cmp_reg(0, 5)); av.branch("blo", "store")
    av.emit(movs_imm(0, 0)); av.branch("b", "store")
    av.label("rev")
    av.emit(cmp_imm(0, 0)); av.branch("bne", "rdec"); av.emit(mov(0, 6)); av.branch("b", "store")
    av.label("rdec"); av.emit(subs_imm3(0, 0, 1)); av.branch("b", "store")
    av.label("pp")
    av.emit(tst_imm(2, 4)); av.branch("bne", "pp_b")
    av.emit(adds_imm3(0, 0, 1)); av.emit(cmp_reg(0, 6)); av.branch("blo", "store")
    av.emit(mov(0, 6)); av.emit(orr_imm(2, 2, 4)); av.emit(strb_reg(2, 3, 7)); av.branch("b", "store")
    av.label("pp_b")
    av.emit(cmp_imm(0, 1)); av.branch("bhi", "pdec")
    av.emit(movs_imm(0, 0)); av.emit(bic_imm(2, 2, 4)); av.emit(strb_reg(2, 3, 7)); av.branch("b", "store")
    av.label("pdec"); av.emit(subs_imm3(0, 0, 1))
    av.label("store")
    av.emit(add_w_imm(3, 4, OFF_STEP)); av.emit(strb_reg(0, 3, 7))
    av.emit(pop([3, 4, 5, 6, 7], pc=True))
    advance_bytes, _ = av.assemble()

    # --- A_INIT_SEQ(): one-time init of all 16 tracks x 16 steps + defaults (~88B) ---
    ini = AsmBlock(A_INIT_SEQ)
    ini.emit(push([4, 5, 6], lr=True))
    ini.emit(mov32(4, SEQ_RAM))
    # Fill 256 note bytes with 0xFF (64 words)
    ini.emit(movs_imm(3, 0)); ini.emit(subs_imm3(3, 3, 1)); ini.emit(movs_imm(5, 0))
    ini.label("nloop")
    ini.emit(str_imm(3, 4, 0)); ini.emit(adds_imm8(4, 4)); ini.emit(adds_imm3(5, 5, 1))
    ini.emit(cmp_imm(5, 64)); ini.branch("blo", "nloop")
    # Now r4 = SEQ_RAM + 0x100! Preload constants: r1=16, r2=0, r3=0xFFFFFFFF, r6=100
    ini.emit(movs_imm(1, 16)); ini.emit(movs_imm(2, 0)); ini.emit(movs_imm(6, 100)); ini.emit(movs_imm(5, 0))
    ini.label("tloop")
    ini.emit(strb_imm(5, 4, 0))        # ch[t] = t (Ch 1..16)
    ini.emit(strb_imm(1, 4, 16))       # len[t] = 16
    ini.emit(strb_w(2, 4, 32))         # step[t] = 0
    ini.emit(strb_w(3, 4, 48))         # act[t] = 0xFF
    ini.emit(strb_w(6, 4, 64))         # vel[t] = 100
    ini.emit(strb_w(2, 4, 80))         # tcfg[t] = 0
    ini.emit(adds_imm3(4, 4, 1)); ini.emit(adds_imm3(5, 5, 1)); ini.emit(cmp_imm(5, 16)); ini.branch("blo", "tloop")
    # Now r4 = SEQ_RAM + 0x110; advance +0x50 -> SEQ_RAM + 0x160, copy 16B defaults from ADDR_INIT_TBL!
    ini.emit(adds_imm8(4, 0x50))
    ini.emit(mov32(1, ADDR_INIT_TBL)); ini.emit(movs_imm(5, 4))
    ini.label("gloop")
    ini.emit(ldr_imm(0, 1, 0)); ini.emit(str_imm(0, 4, 0))
    ini.emit(adds_imm8(1, 4)); ini.emit(adds_imm8(4, 4))
    ini.emit(subs_imm3(5, 5, 1)); ini.branch("bne", "gloop")
    ini.emit(str_imm(2, 4, 0))         # acc = 0 at SEQ_RAM + 0x170
    ini.emit(pop([4, 5, 6], pc=True))
    init_seq_bytes, _ = ini.assemble()

    # --- A_DRAW2(r0=row0_str, r1=row1_str) ---
    d2 = AsmBlock(A_DRAW2)
    d2.emit(push([4, 5, 6], lr=True))
    d2.emit(mov(4, 0)); d2.emit(mov(5, 1))
    d2.emit(movs_imm(0, 3)); d2.branch("bl", STOCK_LCD_CLEAR)
    d2.emit(movs_imm(0, 3)); d2.emit(movs_imm(1, 0)); d2.emit(movs_imm(2, 0)); d2.emit(mov(3, 4)); d2.branch("bl", STOCK_LCD_STR)
    d2.emit(movs_imm(0, 3)); d2.emit(movs_imm(1, 0)); d2.emit(movs_imm(2, 1)); d2.emit(mov(3, 5)); d2.branch("bl", STOCK_LCD_STR)
    d2.emit(pop([4, 5, 6], pc=True))
    draw2_bytes, _ = d2.assemble()

    # --- A_DRAW_TRK(): Stock-grade 2x16 dashboard! ---
    # Row 0: "T01 PLAY 120BPM" (or STOP / MUTE)
    # Row 1: "Ch01 CTRL  1/16" (or CC)
    # Split cleanly: A_DRAW_TRK (108B in Vegas 3) draws Row 0 + Ch01 + branches to A_DRAW_TRK2 (in Vegas 4 tail / HUI) — or fits in 154B?
    # Let's check exact size! Put A_DRAW_TRK in Vegas 3 (0x0800C5C0..0x0800C62E = 110B) + tail helper if needed.
    dt = AsmBlock(A_DRAW_TRK)
    dt.emit(push([3, 4, 5, 6, 7], lr=True))
    dt.emit(mov32(4, SEQ_RAM)); dt.emit(mov32(7, STR_TABLE_BASE))
    dt.emit(ldrb_w(5, 4, OFF_CTRK))    # r5 = cur_trk 0..15
    dt.emit(ldrb_w(6, 4, OFF_FLAGS))   # r6 = flags
    dt.emit(add_w_imm(0, 7, STR_ADDR["DASH_R0"] - STR_TABLE_BASE))
    dt.emit(mov32(1, STR_ADDR["DASH_CTRL"]))
    dt.emit(tst_imm(6, 1)); dt.branch("beq", "m_ok")
    dt.emit(mov32(1, STR_ADDR["DASH_CC"]))
    dt.label("m_ok")
    dt.branch("bl", A_DRAW2)
    dt.emit(sub_sp(2)); dt.emit(movs_imm(0, 0x82)); dt.emit(str_sp(0, 0))
    # Track number 01..16 at col 1, row 0
    dt.emit(movs_imm(0, 3)); dt.emit(movs_imm(1, 1)); dt.emit(movs_imm(2, 0)); dt.emit(adds_imm3(3, 5, 1)); dt.branch("bl", STOCK_LCD_INT)
    # Channel 01..16 at col 2, row 1
    dt.emit(add_w_imm(0, 4, OFF_CH)); dt.emit(ldrb_reg(3, 0, 5)); dt.emit(adds_imm3(3, 3, 1))
    dt.emit(movs_imm(0, 3)); dt.emit(movs_imm(1, 2)); dt.emit(movs_imm(2, 1)); dt.branch("bl", STOCK_LCD_INT)
    # BPM (unpadded width 3) at col 9, row 0
    dt.emit(movs_imm(0, 3)); dt.emit(str_sp(0, 0))
    dt.emit(movs_imm(1, 9)); dt.emit(movs_imm(2, 0)); dt.emit(ldrb_w(3, 4, OFF_BPM)); dt.branch("bl", STOCK_LCD_INT)
    # Rate (4/8/16/32) at col 12, row 1
    dt.emit(ldrb_w(2, 4, OFF_RATE)); dt.emit(movs_imm(3, 4)); dt.emit(lsls_reg(3, 2))
    dt.emit(movs_imm(0, 3)); dt.emit(movs_imm(1, 12)); dt.emit(movs_imm(2, 1)); dt.branch("bl", STOCK_LCD_INT)
    dt.emit(add_sp(2))
    # PLAY / STOP / MUTE at col 4, row 0
    dt.emit(add_w_imm(3, 7, STR_ADDR["STOP_TAG"] - STR_TABLE_BASE))
    dt.emit(add_w_imm(0, 4, OFF_TCFG)); dt.emit(ldrb_reg(0, 0, 5))
    dt.emit(tst_imm(0, 8)); dt.branch("bne", "is_mute")
    dt.emit(tst_imm(6, 0x10)); dt.branch("beq", "put_tag")
    dt.emit(adds_imm8(3, STR_ADDR["PLAY_TAG"] - STR_ADDR["STOP_TAG"])); dt.branch("b", "put_tag")
    dt.label("is_mute"); dt.emit(adds_imm8(3, STR_ADDR["MUTE_TAG"] - STR_ADDR["STOP_TAG"]))
    dt.label("put_tag")
    dt.emit(movs_imm(0, 3)); dt.emit(movs_imm(1, 4)); dt.emit(movs_imm(2, 0)); dt.branch("bl", STOCK_LCD_STR)
    dt.emit(pop([3, 4, 5, 6, 7], pc=True))
    draw_trk_bytes, _ = dt.assemble()

    # --- A_DRAW_STEP(r0=step 0..15, r1=row1_str): draws "T01 STEP 05" + row1_str ---
    ds = AsmBlock(A_DRAW_STEP)
    ds.emit(push([4, 5, 6], lr=True))
    ds.emit(adds_imm3(4, 0, 1)); ds.emit(mov(5, 1))
    ds.emit(mov32(0, STR_ADDR["TRK_PFX"])); ds.emit(mov(1, 5)); ds.branch("bl", A_DRAW2)
    ds.emit(mov32(6, SEQ_RAM)); ds.emit(ldrb_w(6, 6, OFF_CTRK)); ds.emit(adds_imm3(6, 6, 1))
    ds.emit(sub_sp(2)); ds.emit(movs_imm(0, 0x82)); ds.emit(str_sp(0, 0))
    ds.emit(movs_imm(0, 3)); ds.emit(movs_imm(1, 1)); ds.emit(movs_imm(2, 0)); ds.emit(mov(3, 6)); ds.branch("bl", STOCK_LCD_INT)
    ds.emit(movs_imm(0, 3)); ds.emit(movs_imm(1, 3)); ds.emit(movs_imm(2, 0)); ds.emit(mov32(3, STR_ADDR["STEP_PFX"])); ds.branch("bl", STOCK_LCD_STR)
    ds.emit(movs_imm(0, 3)); ds.emit(movs_imm(1, 9)); ds.emit(movs_imm(2, 0)); ds.emit(mov(3, 4)); ds.branch("bl", STOCK_LCD_INT)
    ds.emit(add_sp(2))
    ds.emit(pop([4, 5, 6], pc=True))
    draw_step_bytes, _ = ds.assemble()

    # --- A_SELECT: toggles seq_mode ON/OFF, claims/unclaims Pads 0..15 + > + Stop natively! ---
    s = AsmBlock(A_SELECT)
    s.emit(push([4], lr=True))
    s.emit(mov32(4, SEQ_RAM))
    s.emit(sub_w_imm(1, 4, SEQ_RAM - 0x2000EBF0)); s.emit(movs_imm(0, 0)); s.emit(str_imm(0, 1, 4))
    s.branch("bl", STOCK_ARP_EXIT)
    s.emit(ldrb_w(0, 4, OFF_FLAGS))
    s.emit(bic_imm(0, 0, 0x36))        # clear playing, pad_held, up_held, up_used
    s.emit(eor_imm(0, 0, 0x40))        # toggle seq_mode
    s.emit(strb_w(0, 4, OFF_FLAGS))
    s.emit(tst_imm(0, 0x40)); s.branch("beq.w", A_SELECT_OFF)
    s.emit(orr_imm(0, 0, 4))           # set up_used=1 so releasing Shift after Hold Shift+> stays in CTRL!
    s.emit(strb_w(0, 4, OFF_FLAGS))
    s.branch("bl", A_CLAIM_ALL)
    s.branch("bl", A_DRAW_TRK)
    s.emit(pop([4], pc=True))
    select_bytes, _ = s.assemble()

    # --- A_SELECT_OFF (0x08008134): entered from A_SELECT with {r4, lr} pushed, r4=SEQ_RAM ---
    so = AsmBlock(A_SELECT_OFF)
    so.emit(movs_imm(0, 0)); so.branch("bl", A_STOP_ALL)
    so.branch("bl", A_UNCLAIM_ALL)
    so.emit(sub_w_imm(4, 4, SEQ_RAM - 0x2000EAC4)); so.emit(movs_imm(0, 1)); so.emit(strb_imm(0, 4, 0))
    so.branch("bl", STOCK_LCD_HIDE3)
    so.emit(pop([4], pc=True))
    select_off_bytes, _ = so.assemble()

    # --- A_CLAIM_ALL / A_UNCLAIM_ALL (24B each): Pads 0..15 + > (0x10) + Stop (0x11) + Knobs 0x38..0x3F! ---
    def make_claim_loop(addr: int, target_fn: int) -> bytes:
        cl = AsmBlock(addr)
        cl.emit(push([4], lr=True))
        cl.emit(movs_imm(4, 0))
        cl.label("lp")
        cl.emit(mov(0, 4)); cl.branch("bl", target_fn)
        cl.emit(adds_imm3(4, 4, 1))
        cl.emit(cmp_imm(4, 18)); cl.branch("bne", "chk"); cl.emit(movs_imm(4, 0x38))
        cl.label("chk")
        cl.emit(cmp_imm(4, 0x40)); cl.branch("blo", "lp")
        cl.emit(pop([4], pc=True))
        return cl.assemble()[0]

    claim_all_bytes = make_claim_loop(A_CLAIM_ALL, STOCK_CTRL_CLAIM)
    unclaim_all_bytes = make_claim_loop(A_UNCLAIM_ALL, STOCK_CTRL_UNCLAIM)

    # --- A_KEY (installed at 0x0800D2B4): exact MIDI note via 0x08011D6E (with Octave +/- & Scale!) ---
    k = AsmBlock(A_KEY)
    k.emit(push([4, 5, 6], lr=True))
    k.emit(mov(4, 0)); k.emit(mov(6, 1))
    k.emit(cmp_imm(4, 0x80)); k.branch("blo", "pass")
    k.emit(mov32(5, SEQ_RAM))
    k.emit(ldrb_w(0, 5, OFF_FLAGS))
    k.emit(and_imm(0, 0, 0x60)); k.emit(cmp_imm(0, 0x60)); k.branch("bne", "pass")  # seq_mode & pad_held?
    k.emit(mov(0, 4)); k.branch("bl", STOCK_GET_KEY_NOTES)  # r0 -> key's 16B note table!
    k.emit(ldrb_imm(2, 0, 0))          # exact MIDI note 0..127 (C3=48..C5=72 + Octave +/- + Scale!)
    k.emit(ldrb_w(3, 5, OFF_CTRK))
    k.emit(lsls_imm(3, 3, 4))          # cur_trk * 16
    k.emit(ldrb_w(0, 5, OFF_HSTEP))    # held_step 0..15 (also arg0 for A_DRAW_STEP!)
    k.emit(orrs_reg(3, 0))             # index 0..255
    k.emit(strb_reg(2, 5, 3))          # notes[cur_trk][held_step] = note!
    k.emit(mov32(1, STR_ADDR["STORED"]))
    k.branch("bl", A_DRAW_STEP)
    k.label("pass")
    k.emit(mov(0, 4)); k.emit(mov(1, 6)); k.branch("bl", STOCK_NOTE_ON)
    k.emit(pop([4, 5, 6], pc=True))
    key_bytes, _ = k.assemble()

    # --- A_KNOB (0x08014584, installed at 0x0800D5A4): SEQ CTRL (8 knobs) + CC MODE + Hold ▲ SET CC! ---
    kn = AsmBlock(A_KNOB)
    kn.emit(mov32(2, SEQ_RAM))
    kn.emit(ldrb_w(2, 2, OFF_FLAGS))
    kn.emit(tst_imm(2, 0x40)); kn.branch("beq.w", "stock")
    kn.emit(sub_w_imm(2, 0, 0x38)); kn.emit(cmp_imm(2, 8)); kn.branch("bhs.w", "stock")
    kn.emit(push([4, 5, 6], lr=True))
    kn.emit(mov(4, 2)); kn.emit(lsrs_imm(5, 1, 9))      # r4=knob 0..7, r5=val 0..127
    kn.emit(mov32(6, SEQ_RAM))
    kn.emit(ldrb_w(0, 6, OFF_FLAGS))
    kn.emit(tst_imm(0, 2)); kn.branch("bne.w", A_KNOB_SET_CC)
    kn.emit(tst_imm(0, 1)); kn.branch("bne.w", A_KNOB_SEND_CC)
    # SEQ CTRL MODE (r7 = STR_TABLE_BASE for compact 4B string offsets!):
    kn.emit(push([3, 7], lr=False))
    kn.emit(mov32(7, STR_TABLE_BASE))
    kn.emit(cmp_imm(4, 0)); kn.branch("beq", "k_bpm")
    kn.emit(cmp_imm(4, 1)); kn.branch("beq", "k_rate")
    kn.emit(cmp_imm(4, 2)); kn.branch("beq", "k_gate")
    kn.emit(cmp_imm(4, 3)); kn.branch("beq", "k_swing")
    kn.emit(cmp_imm(4, 4)); kn.branch("beq", "k_dir")
    kn.emit(cmp_imm(4, 5)); kn.branch("beq", "k_len")
    kn.emit(cmp_imm(4, 6)); kn.branch("beq", "k_ch")
    # K8: Per-track Velocity (1..127)
    kn.emit(cmp_imm(5, 0)); kn.branch("bne", "vok"); kn.emit(movs_imm(5, 1))
    kn.label("vok")
    kn.emit(ldrb_w(0, 6, OFF_CTRK)); kn.emit(add_w_imm(1, 6, OFF_VEL)); kn.emit(strb_reg(5, 1, 0))
    kn.emit(add_w_imm(1, 7, STR_ADDR["K8"] - STR_TABLE_BASE)); kn.emit(movs_imm(4, 5)); kn.branch("b", "show_num")

    kn.label("k_bpm")
    kn.emit(adds_imm8(5, 60)); kn.emit(strb_w(5, 6, OFF_BPM))
    kn.emit(add_w_imm(1, 7, STR_ADDR["K1"] - STR_TABLE_BASE)); kn.emit(movs_imm(4, 5)); kn.branch("b", "show_num")

    kn.label("k_rate")
    kn.emit(lsrs_imm(5, 5, 5)); kn.emit(strb_w(5, 6, OFF_RATE))
    kn.emit(movs_imm(0, 4)); kn.emit(lsls_reg(0, 5)); kn.emit(mov(5, 0))
    kn.emit(add_w_imm(1, 7, STR_ADDR["K2"] - STR_TABLE_BASE)); kn.emit(movs_imm(4, 8)); kn.branch("b", "show_num")

    kn.label("k_gate")
    kn.emit(lsrs_imm(5, 5, 1)); kn.emit(adds_imm8(5, 10))
    kn.emit(cmp_imm(5, 95)); kn.branch("blo", "gok"); kn.emit(movs_imm(5, 95))
    kn.label("gok"); kn.emit(strb_w(5, 6, OFF_GATE))
    kn.emit(add_w_imm(1, 7, STR_ADDR["K3"] - STR_TABLE_BASE)); kn.emit(movs_imm(4, 6)); kn.branch("b", "show_num")

    kn.label("k_swing")
    kn.emit(lsrs_imm(5, 5, 2)); kn.emit(adds_reg(5, 5, 5))
    kn.emit(cmp_imm(5, 50)); kn.branch("bls", "swok"); kn.emit(movs_imm(5, 50))
    kn.label("swok"); kn.emit(strb_w(5, 6, OFF_SWING))
    kn.emit(add_w_imm(1, 7, STR_ADDR["K4"] - STR_TABLE_BASE)); kn.emit(movs_imm(4, 7)); kn.branch("b", "show_num")

    kn.label("k_dir")
    kn.emit(lsrs_imm(5, 5, 5))
    kn.emit(ldrb_w(0, 6, OFF_CTRK)); kn.emit(add_w_imm(1, 6, OFF_TCFG))
    kn.emit(ldrb_reg(2, 1, 0)); kn.emit(bic_imm(2, 2, 3)); kn.emit(orrs_reg(2, 5)); kn.emit(strb_reg(2, 1, 0))
    kn.emit(mov(0, 7)); kn.emit(add_w_imm(1, 7, STR_ADDR["K5"] - STR_TABLE_BASE)); kn.branch("bl", A_DRAW2)
    kn.emit(add_w_imm(3, 7, STR_ADDR["DIR0"] - STR_TABLE_BASE))
    kn.emit(cmp_imm(5, 1)); kn.branch("bne", "dd2"); kn.emit(add_w_imm(3, 7, STR_ADDR["DIR1"] - STR_TABLE_BASE))
    kn.label("dd2"); kn.emit(cmp_imm(5, 2)); kn.branch("bne", "dd3"); kn.emit(add_w_imm(3, 7, STR_ADDR["DIR2"] - STR_TABLE_BASE))
    kn.label("dd3"); kn.emit(cmp_imm(5, 3)); kn.branch("bne", "dgo"); kn.emit(add_w_imm(3, 7, STR_ADDR["DIR3"] - STR_TABLE_BASE))
    kn.label("dgo")
    kn.emit(movs_imm(0, 3)); kn.emit(movs_imm(1, 5)); kn.emit(movs_imm(2, 1)); kn.branch("bl", STOCK_LCD_STR)
    kn.emit(pop([3, 7], pc=False)); kn.emit(pop([4, 5, 6], pc=True))

    kn.label("k_len")
    kn.emit(lsrs_imm(5, 5, 3)); kn.emit(adds_imm3(5, 5, 1))
    kn.emit(ldrb_w(0, 6, OFF_CTRK)); kn.emit(add_w_imm(1, 6, OFF_LEN)); kn.emit(strb_reg(5, 1, 0))
    kn.emit(add_w_imm(1, 7, STR_ADDR["K6"] - STR_TABLE_BASE)); kn.emit(movs_imm(4, 7)); kn.branch("b", "show_num")

    kn.label("k_ch")
    kn.emit(lsrs_imm(5, 5, 3))
    kn.emit(ldrb_w(0, 6, OFF_CTRK)); kn.emit(add_w_imm(1, 6, OFF_CH)); kn.emit(strb_reg(5, 1, 0))
    kn.emit(adds_imm3(5, 5, 1))
    kn.emit(add_w_imm(1, 7, STR_ADDR["K7"] - STR_TABLE_BASE)); kn.emit(movs_imm(4, 9))

    kn.label("show_num")
    kn.emit(mov(0, 7)); kn.branch("bl", A_DRAW2)
    kn.emit(sub_sp(2)); kn.emit(movs_imm(0, 3)); kn.emit(str_sp(0, 0))
    kn.emit(movs_imm(0, 3)); kn.emit(mov(1, 4)); kn.emit(movs_imm(2, 1)); kn.emit(mov(3, 5)); kn.branch("bl", STOCK_LCD_INT)
    kn.emit(add_sp(2)); kn.emit(pop([3, 7], pc=False)); kn.emit(pop([4, 5, 6], pc=True))

    kn.label("stock")
    kn.branch("b.w", STOCK_ROTARY)
    knob_bytes, _ = kn.assemble()

    # --- A_KNOB_SET_CC (0x0800C6EC): entered from A_KNOB with {r4,r5,r6,lr} pushed ---
    ks = AsmBlock(A_KNOB_SET_CC)
    ks.emit(orr_imm(0, 0, 4)); ks.emit(strb_w(0, 6, OFF_FLAGS))
    ks.emit(add_w_imm(1, 6, OFF_KCC)); ks.emit(strb_reg(5, 1, 4))
    ks.emit(mov32(0, STR_ADDR["SET_CC"])); ks.emit(mov32(1, STR_ADDR["CC_PFX"])); ks.branch("bl", A_DRAW2)
    ks.emit(sub_sp(2)); ks.emit(movs_imm(0, 3)); ks.emit(str_sp(0, 0))
    ks.emit(movs_imm(0, 3)); ks.emit(movs_imm(1, 3)); ks.emit(movs_imm(2, 1)); ks.emit(mov(3, 5)); ks.branch("bl", STOCK_LCD_INT)
    ks.emit(add_sp(2)); ks.emit(pop([4, 5, 6], pc=True))
    knob_set_cc_bytes, _ = ks.assemble()

    # --- A_KNOB_SEND_CC (0x0800C5C0): entered from A_KNOB with {r4,r5,r6,lr} pushed ---
    kc = AsmBlock(A_KNOB_SEND_CC)
    kc.emit(add_w_imm(1, 6, OFF_KCC)); kc.emit(ldrb_reg(4, 1, 4))    # r4 = assigned CC
    kc.emit(ldrb_w(0, 6, OFF_CTRK)); kc.emit(add_w_imm(1, 6, OFF_CH)); kc.emit(ldrb_reg(0, 1, 0))
    kc.emit(orr_imm(0, 0, 0xB0)); kc.emit(mov(1, 4)); kc.emit(mov(2, 5)); kc.branch("bl", A_SEND_MIDI)
    kc.emit(mov32(0, STR_ADDR["KNOB_CC"])); kc.emit(mov32(1, STR_ADDR["CC_PFX"])); kc.branch("bl", A_DRAW2)
    kc.emit(sub_sp(2)); kc.emit(movs_imm(0, 3)); kc.emit(str_sp(0, 0))
    kc.emit(movs_imm(0, 3)); kc.emit(movs_imm(1, 3)); kc.emit(movs_imm(2, 1)); kc.emit(mov(3, 4)); kc.branch("bl", STOCK_LCD_INT)
    kc.emit(movs_imm(0, 3)); kc.emit(movs_imm(1, 7)); kc.emit(movs_imm(2, 1)); kc.emit(mov32(3, STR_ADDR["VAL_PFX"])); kc.branch("bl", STOCK_LCD_STR)
    kc.emit(movs_imm(0, 3)); kc.emit(movs_imm(1, 11)); kc.emit(movs_imm(2, 1)); kc.emit(mov(3, 5)); kc.branch("bl", STOCK_LCD_INT)
    kc.emit(add_sp(2)); kc.emit(pop([4, 5, 6], pc=True))
    knob_send_cc_bytes, _ = kc.assemble()

    # --- ADDR_LED_GATE (0x08008168): checks SEQ_RAM[OFF_FLAGS] bit 6 ---
    lg = AsmBlock(ADDR_LED_GATE)
    lg.emit(cmp_imm(0, 16)); lg.branch("bhs", "pass")
    lg.emit(mov32(2, SEQ_RAM)); lg.emit(ldrb_w(2, 2, OFF_FLAGS))
    lg.emit(tst_imm(2, 0x40)); lg.branch("bne", "skip")
    lg.label("pass"); lg.branch("b.w", STOCK_PAD_LED)
    lg.label("skip"); lg.emit(bx_lr())
    led_gate_bytes, _ = lg.assemble()
    led_hook_bytes, _ = AsmBlock(ADDR_LED_HOOK).branch("bl", ADDR_LED_GATE).assemble()

    entry_bytes, _ = AsmBlock(ADDR_ENTRY).branch("b.w", ADDR_TICK_HEAD).assemble()

    # --- ADDR_PRESS (0x0800C48C): Record stays stock! ---
    # In Seq mode:
    # - If up_held ('▲') & pad 0..15: SELECT TRACK 0..15 (up_used=1, cur_trk=pad, draw_trk)!
    # - If up_held ('▲') & Stop/Solo/Mute (0x11): TOGGLE MUTE on cur_trk (up_used=1, draw_trk)!
    # - Normal pad 0..15: set pad_held=1, held_step=pad, draw_step(pad, "Key=Set Stp=Clr") (works LIVE while playing too!)
    # - '>' (0x10): toggle Play/Stop (resets all 16 tracks to step 0 on Play!)
    # - 'Stop/Solo/Mute' (0x11): if pad_held -> Clear step on cur_trk; else if playing -> Stop!
    # - '▲' (0x22): set up_held=1, up_used=0, show Track View header!
    # - '▼' (0x23): Exit Seq Mode!
    # --- ADDR_PRESS (0x0800D714): Hold Shift (0x19) + > (0x10) toggles Seq Mode ON/OFF instantly! ---
    p = AsmBlock(ADDR_PRESS)
    p.emit(push([4, 5, 6], lr=True))
    p.emit(mov(4, 0)); p.emit(mov32(5, SEQ_RAM))
    p.emit(ldrb_w(6, 5, OFF_FLAGS))
    # Hold Shift (0x19, bit1) + > (0x10) works in BOTH normal mode (Enter!) and Seq mode (Exit!) with zero Arp baggage!
    p.emit(cmp_imm(4, 0x10)); p.branch("bne", "not_combo")
    p.emit(lsls_imm(0, 6, 30)); p.branch("bpl", "not_combo")
    p.branch("bl", A_SELECT); p.branch("b", "consume")
    p.label("not_combo")
    p.emit(lsls_imm(0, 6, 25)); p.branch("bmi", "in_seq")
    # Normal mode: track Shift (0x19) held state so Hold Shift + > can enter Seq Mode, still passes Shift to stock!
    p.emit(cmp_imm(4, 0x19)); p.branch("bne", "stock")
    p.emit(orr_imm(6, 6, 2)); p.emit(strb_w(6, 5, OFF_FLAGS))
    p.label("stock")
    p.emit(mov(0, 4)); p.branch("bl", STOCK_CTRL_PRESS)
    p.emit(pop([4, 5, 6], pc=True))
    p.label("in_seq")
    p.emit(cmp_imm(4, 0x10)); p.branch("bhs", "transport")
    # Pad 0..15 pressed!
    p.emit(lsls_imm(0, 6, 30)); p.branch("bpl", "edit_step")
    # Hold Shift + Pad -> Select Track 0..15!
    p.emit(orr_imm(6, 6, 4))
    p.emit(strb_w(4, 5, OFF_CTRK))
    p.branch("b", "draw_exit")
    p.label("edit_step")
    p.emit(orr_imm(6, 6, 0x20)); p.emit(strb_w(6, 5, OFF_FLAGS))
    p.emit(strb_w(4, 5, OFF_HSTEP))
    p.emit(mov(0, 4)); p.emit(mov32(1, STR_ADDR["EDIT_HNT"]))
    p.label("ds_exit")
    p.branch("bl", A_DRAW_STEP)
    p.branch("b", "consume")
    p.label("draw_exit")
    p.emit(strb_w(6, 5, OFF_FLAGS))
    p.branch("bl", A_DRAW_TRK)
    p.label("consume")
    p.emit(pop([4, 5, 6], pc=True))
    p.label("transport")
    p.emit(cmp_imm(4, 0x10)); p.branch("beq", "toggle_play")
    p.emit(cmp_imm(4, 0x11)); p.branch("beq", "stop_btn")
    p.emit(cmp_imm(4, 0x19)); p.branch("bne", "stock")
    p.label("up_press")
    p.emit(orr_imm(6, 6, 2)); p.emit(bic_imm(6, 6, 4)); p.emit(strb_w(6, 5, OFF_FLAGS))
    p.emit(mov32(0, STR_ADDR["TRK_VIEW"])); p.emit(mov32(1, STR_ADDR["HNT_CC"])); p.branch("bl", A_DRAW2)
    p.branch("b", "consume")
    p.label("toggle_play")
    p.emit(tst_imm(6, 0x20)); p.branch("beq", "not_tie")
    # Hold Pad + > -> Set step to TIE (0xFE)!
    p.emit(movs_imm(2, 0xFE)); p.emit(mov32(1, STR_ADDR["TIED"])); p.branch("b", "put_step")
    p.label("not_tie")
    p.emit(tst_imm(6, 0x10)); p.branch("bne", "do_stop")
    # Start all 16 tracks from step 0 (0xFF -> A_ADVANCE sets 0 on first tick, acc=0xFFFF triggers immediately)!
    p.emit(movs_imm(0, 0)); p.emit(subs_imm3(0, 0, 1)); p.emit(add_w_imm(1, 5, OFF_STEP))
    p.emit(str_imm(0, 1, 0)); p.emit(str_imm(0, 1, 4)); p.emit(str_imm(0, 1, 8)); p.emit(str_imm(0, 1, 12))
    p.emit(strh_w(0, 5, OFF_ACC))
    p.emit(orr_imm(6, 6, 0x10))
    p.branch("b", "draw_exit")
    p.label("stop_btn")
    p.emit(tst_imm(6, 2)); p.branch("beq", "not_mute")
    # Hold Shift + Stop -> Mute/Unmute cur_trk!
    p.emit(orr_imm(6, 6, 4))
    p.emit(ldrb_w(0, 5, OFF_CTRK)); p.emit(add_w_imm(1, 5, OFF_TCFG))
    p.emit(ldrb_reg(2, 1, 0)); p.emit(eor_imm(2, 2, 8)); p.emit(strb_reg(2, 1, 0))
    p.branch("b", "draw_exit")
    p.label("not_mute")
    p.emit(tst_imm(6, 0x20)); p.branch("beq", "chk_stp")
    # Hold Pad + Stop -> Clear step on cur_trk (0xFF)!
    p.emit(movs_imm(2, 0xFF)); p.emit(mov32(1, STR_ADDR["CLEARED"]))
    p.label("put_step")
    p.emit(ldrb_w(0, 5, OFF_CTRK)); p.emit(lsls_imm(0, 0, 4))
    p.emit(ldrb_w(3, 5, OFF_HSTEP)); p.emit(orrs_reg(0, 3))
    p.emit(strb_reg(2, 5, 0))
    p.emit(mov(0, 3)); p.branch("b", "ds_exit")
    p.label("chk_stp")
    p.emit(tst_imm(6, 0x10)); p.branch("beq", "consume")
    p.label("do_stop")
    p.emit(bic_imm(6, 6, 0x10))
    p.emit(movs_imm(0, 0)); p.branch("bl", A_STOP_ALL); p.branch("b", "draw_exit")
    press_bytes, _ = p.assemble()

    # --- ADDR_RELEASE + A_PRESS_DOWN (0x0800C5C0..0x0800C62E = 110B) ---
    r = AsmBlock(ADDR_RELEASE)
    r.emit(push([4, 5, 6], lr=True))
    r.emit(mov(4, 0)); r.emit(mov32(5, SEQ_RAM))
    r.emit(ldrb_w(6, 5, OFF_FLAGS))
    r.emit(cmp_imm(4, 0x19)); r.branch("beq", "up_rel")
    r.emit(tst_imm(6, 0x40)); r.branch("beq", "stock")
    r.emit(cmp_imm(4, 0x10)); r.branch("bhs", "stock")
    r.emit(ldrb_w(0, 5, OFF_HSTEP)); r.emit(cmp_reg(0, 4)); r.branch("bne", "consume")
    r.emit(bic_imm(6, 6, 0x20))
    r.label("save_rd")
    r.emit(strb_w(6, 5, OFF_FLAGS))
    r.label("redraw")
    r.branch("bl", A_DRAW_TRK)
    r.label("consume"); r.emit(pop([4, 5, 6], pc=True))
    r.label("up_rel")
    r.emit(mov(0, 4)); r.branch("bl", STOCK_CTRL_RELEASE)  # always release stock Shift cleanly!
    r.emit(tst_imm(6, 0x40)); r.branch("bne", "up_seq")
    r.emit(bic_imm(6, 6, 2)); r.emit(strb_w(6, 5, OFF_FLAGS)); r.branch("b", "consume")
    r.label("up_seq")
    r.branch("bl", A_CLAIM_ALL)  # re-claim pads + knobs after stock Shift release!
    r.emit(tst_imm(6, 4)); r.branch("bne", "up_done")
    r.emit(eor_imm(6, 6, 1))           # tap Shift -> toggle CTRL <-> CC
    r.label("up_done")
    r.emit(bic_imm(6, 6, 6)); r.branch("b", "save_rd")  # clear up_held (2) + up_used (4)
    r.label("stock")
    r.emit(mov(0, 4)); r.branch("bl", STOCK_CTRL_RELEASE)
    r.emit(pop([4, 5, 6], pc=True))
    release_bytes, _ = r.assemble()

    # --- ADDR_TICK_HEAD (0x0800A8A8): checks guaranteed-zero .bss BSS_INIT_FLAG (0x20000418) on boot! ---
    th = AsmBlock(ADDR_TICK_HEAD)
    th.emit(push([3, 4, 5, 6, 7], lr=True))
    th.emit(mov32(4, SEQ_RAM))
    th.emit(mov32(5, BSS_INIT_FLAG))
    th.emit(ldrb_imm(0, 5, 0))
    th.emit(cmp_imm(0, 0)); th.branch("bne", "ready")
    th.emit(movs_imm(0, 1)); th.emit(strb_imm(0, 5, 0))
    th.branch("bl", A_INIT_SEQ)
    th.label("ready")
    th.emit(mov32(5, TIMER_BASE))
    th.emit(add_w_imm(0, 5, 0x10)); th.emit(ldr_imm(1, 5, 4))
    th.branch("bl", STOCK_ELAPSED)
    th.branch("b.w", ADDR_TICK_PLAY)
    tick_head_bytes, _ = th.assemble()

    # --- ADDR_TICK_PLAY (0x0800C634): 16-track simultaneous playback + gate note-off -> A_RENDER_LEDS! ---
    tp = AsmBlock(ADDR_TICK_PLAY)
    # r0 = elapsed_ms, r4 = SEQ_RAM
    tp.emit(ldrb_w(1, 4, OFF_FLAGS))
    tp.emit(tst_imm(1, 0x10)); tp.branch("beq.w", "done_play")
    tp.emit(ldrh_w(6, 4, OFF_ACC)); tp.emit(adds_reg(6, 6, 0))       # r6 = acc_ms
    # dur_ms = (60000 / bpm >> rate) +/- swing
    tp.emit(movw(0, 60000)); tp.emit(ldrb_w(1, 4, OFF_BPM)); tp.emit(udiv(0, 0, 1))
    tp.emit(ldrb_w(1, 4, OFF_RATE)); tp.emit(lsrs_reg(0, 1))         # step_ms
    tp.emit(ldrb_w(2, 4, OFF_SWING)); tp.emit(mov(1, 0)); tp.emit(muls_reg(1, 2)); tp.emit(lsrs_imm(1, 1, 7))
    tp.emit(ldrb_w(2, 4, OFF_FLAGS)); tp.emit(tst_imm(2, 8)); tp.branch("bne", "sw_odd")
    tp.emit(adds_reg(7, 0, 1)); tp.branch("b", "chk_gate")
    tp.label("sw_odd"); tp.emit(subs_reg(7, 0, 1))
    tp.label("chk_gate")
    # Gate Note Off for tracks whose NEXT step is NOT 0xFE (Tie!) if acc >= dur_ms * gate / 100
    tp.emit(ldrb_w(2, 4, OFF_GATE)); tp.emit(mov(0, 7)); tp.emit(muls_reg(0, 2))
    tp.emit(movs_imm(2, 100)); tp.emit(udiv(0, 0, 2))
    tp.emit(cmp_reg(6, 0)); tp.branch("blo", "chk_step")
    tp.emit(movs_imm(0, 1)); tp.branch("bl", A_STOP_ALL)
    tp.label("chk_step")
    tp.emit(cmp_reg(6, 7)); tp.branch("blo", "save_acc")
    tp.emit(movs_imm(0, 1)); tp.branch("bl", A_STOP_ALL)
    tp.emit(movs_imm(6, 0))            # reset acc = 0
    tp.emit(ldrb_w(0, 4, OFF_FLAGS)); tp.emit(eor_imm(0, 0, 8)); tp.emit(strb_w(0, 4, OFF_FLAGS))
    # Loop all 16 tracks (r5 = 0..15): advance each track; if new step == 0xFE (Tie), sustain!
    tp.emit(movs_imm(5, 0))
    tp.label("trk_loop")
    tp.emit(mov(0, 5)); tp.branch("bl", A_ADVANCE)
    tp.emit(add_w_imm(3, 4, OFF_STEP)); tp.emit(ldrb_reg(0, 3, 5))   # step 0..15
    tp.emit(lsls_imm(1, 5, 4)); tp.emit(orrs_reg(1, 0))              # track*16 + step
    tp.emit(ldrb_reg(1, 4, 1))         # note 0..127, 0xFE (Tie), or 0xFF (Rest)
    tp.emit(cmp_imm(1, 0xFE)); tp.branch("beq", "adv_trk")           # TIE -> keep ringing!
    tp.emit(add_w_imm(3, 4, OFF_TCFG)); tp.emit(ldrb_reg(0, 3, 5))
    tp.emit(tst_imm(0, 8)); tp.branch("bne", "adv_trk")              # muted?
    tp.emit(cmp_imm(1, 0xFF)); tp.branch("beq", "adv_trk")           # rest?
    tp.emit(add_w_imm(3, 4, OFF_ACT)); tp.emit(strb_reg(1, 3, 5))    # trk_act[t] = note
    tp.emit(add_w_imm(3, 4, OFF_CH)); tp.emit(ldrb_reg(0, 3, 5)); tp.emit(orr_imm(0, 0, 0x90))
    tp.emit(add_w_imm(3, 4, OFF_VEL)); tp.emit(ldrb_reg(2, 3, 5))
    tp.branch("bl", A_SEND_MIDI)
    tp.label("adv_trk")
    tp.emit(adds_imm3(5, 5, 1)); tp.emit(cmp_imm(5, 16)); tp.branch("blo", "trk_loop")
    tp.label("save_acc")
    tp.emit(strh_w(6, 4, OFF_ACC))
    tp.label("done_play")
    tp.branch("b.w", A_RENDER_LEDS)
    tick_play_bytes, _ = tp.assemble()

    # --- A_RENDER_LEDS (0x0800D85E): Step View OR Hold-▲ Track View -> pops {r3..r7, pc}! ---
    rl = AsmBlock(A_RENDER_LEDS)
    rl.emit(ldrb_w(0, 4, OFF_FLAGS))
    rl.emit(tst_imm(0, 0x40)); rl.branch("beq.w", "exit")
    rl.emit(tst_imm(0, 2)); rl.branch("bne", "trk_view")
    # STEP VIEW for cur_trk:
    rl.emit(ldrb_w(5, 4, OFF_CTRK))    # r5 = cur_trk
    rl.emit(movs_imm(6, 0))            # r6 = pad/step 0..15
    rl.label("sloop")
    rl.emit(lsls_imm(0, 5, 4)); rl.emit(orrs_reg(0, 6))
    rl.emit(ldrb_reg(7, 4, 0))         # r7 = note (0..127 or 0xFF)
    rl.emit(movs_imm(1, 0))            # default OFF
    rl.emit(add_w_imm(2, 4, OFF_LEN)); rl.emit(ldrb_reg(2, 2, 5))
    rl.emit(cmp_reg(6, 2)); rl.branch("bhs", "put_s")  # >= length -> OFF
    rl.emit(cmp_imm(7, 0xFF)); rl.branch("beq", "chk_h")
    rl.emit(movw(1, 0xFF00))           # Green = set note
    rl.emit(cmp_imm(7, 0xFE)); rl.branch("bne", "chk_h")
    rl.emit(movt(1, 0x00FF))           # Yellow (0x00FFFF00) = Tied step!
    rl.label("chk_h")
    rl.emit(ldrb_w(2, 4, OFF_FLAGS))
    rl.emit(tst_imm(2, 0x20)); rl.branch("beq", "chk_p")
    rl.emit(ldrb_w(0, 4, OFF_HSTEP)); rl.emit(cmp_reg(0, 6)); rl.branch("bne", "chk_p")
    rl.emit(movw(1, 0xFFFF)); rl.branch("b", "put_s")  # Cyan = held pad
    rl.label("chk_p")
    rl.emit(tst_imm(2, 0x10)); rl.branch("beq", "put_s")
    rl.emit(add_w_imm(2, 4, OFF_STEP)); rl.emit(ldrb_reg(0, 2, 5))
    rl.emit(cmp_reg(0, 6)); rl.branch("bne", "put_s")
    rl.emit(cmp_imm(7, 0xFF)); rl.branch("beq", "ph_r")
    rl.emit(movs_imm(1, 0)); rl.emit(subs_imm3(1, 1, 1)); rl.branch("b", "put_s")  # White (0xFFFFFFFF -> 0x00FFFFFF)
    rl.label("ph_r"); rl.emit(movt(1, 0x00FF))  # Red (r1 is already 0 when r7==0xFF!)
    rl.label("put_s")
    rl.emit(mov(0, 6)); rl.branch("bl", STOCK_PAD_LED)
    rl.emit(adds_imm3(6, 6, 1)); rl.emit(cmp_imm(6, 16)); rl.branch("blo", "sloop")
    rl.branch("b", "exit")

    # TRACK VIEW (while holding ▲): Cyan = selected track, Red = muted, Blue = has notes, Off = empty!
    rl.label("trk_view")
    rl.emit(ldrb_w(5, 4, OFF_CTRK))
    rl.emit(movs_imm(6, 0))            # r6 = track 0..15
    rl.label("tvloop")
    rl.emit(movs_imm(1, 0))
    rl.emit(cmp_reg(6, 5)); rl.branch("bne", "tv_chk_m")
    rl.emit(movw(1, 0xFFFF)); rl.branch("b", "tv_put")      # Cyan = selected track
    rl.label("tv_chk_m")
    rl.emit(add_w_imm(2, 4, OFF_TCFG)); rl.emit(ldrb_reg(0, 2, 6))
    rl.emit(tst_imm(0, 8)); rl.branch("beq", "tv_has_n")
    rl.emit(movt(1, 0x0080)); rl.branch("b", "tv_put")      # Dim Red = muted (r1 is already 0!)
    rl.label("tv_has_n")
    # Check if any of the 16 steps on track r6 is != 0xFF
    rl.emit(lsls_imm(2, 6, 4)); rl.emit(movs_imm(7, 0))
    rl.label("scan_n")
    rl.emit(adds_reg(0, 2, 7)); rl.emit(ldrb_reg(0, 4, 0))
    rl.emit(cmp_imm(0, 0xFF)); rl.branch("bne", "has_one")
    rl.emit(adds_imm3(7, 7, 1)); rl.emit(cmp_imm(7, 16)); rl.branch("blo", "scan_n")
    rl.branch("b", "tv_put")
    rl.label("has_one")
    rl.emit(movs_imm(1, 0xFF))         # Blue = has notes!
    rl.label("tv_put")
    rl.emit(mov(0, 6)); rl.branch("bl", STOCK_PAD_LED)
    rl.emit(adds_imm3(6, 6, 1)); rl.emit(cmp_imm(6, 16)); rl.branch("blo", "tvloop")
    rl.label("exit")
    rl.emit(pop([3, 4, 5, 6, 7], pc=True))
    render_leds_bytes, _ = rl.assemble()

    sh_bytes, _ = AsmBlock(ADDR_SELECT_HOOK).branch("bl", A_SELECT).assemble()

    blocks = {
        **hui_stubs,
        "led_gate": (ADDR_LED_GATE, 0x08008184, led_gate_bytes),
        "led_hook": (ADDR_LED_HOOK, 0x0800C828, led_hook_bytes),
        "entry": (ADDR_ENTRY, 0x0800C48C, entry_bytes),
        "tick_head": (ADDR_TICK_HEAD, ADDR_INIT_TBL, tick_head_bytes),
        "advance": (A_ADVANCE, A_SEND_MIDI, advance_bytes),
        "send_midi": (A_SEND_MIDI, 0x0800C56C, send_midi_bytes),
        "select": (A_SELECT, 0x0800C5BC, select_bytes),
        "release": (ADDR_RELEASE, 0x0800C62E, release_bytes),
        "tick_play": (ADDR_TICK_PLAY, A_KEY, tick_play_bytes),
        "key": (A_KEY, 0x0800C73C, key_bytes),
        "splash_ret": (0x0800D654, 0x0800D65C, _h(0x492D) + movs_imm(0, 0) + strb_imm(0, 1, 0) + bx_lr()),
        "press": (ADDR_PRESS, 0x0800D834, press_bytes),
        "rainbow_act": (0x0800D84E, 0x0800D852, movs_imm(0, 0) + bx_lr()),
        "rainbow_ret": (ADDR_RAINBOW_RET, A_RENDER_LEDS, bx_lr()),
        "render_leds": (A_RENDER_LEDS, A_KNOB_SEND_CC, render_leds_bytes),
        "knob_send": (A_KNOB_SEND_CC, 0x0800D988, knob_send_cc_bytes),
        "knob": (A_KNOB, A_DRAW_STEP, knob_bytes),
        "draw_step": (A_DRAW_STEP, 0x0801473A, draw_step_bytes),
        "draw_trk": (A_DRAW_TRK, 0x080147E4, draw_trk_bytes),
        "init_seq": (A_INIT_SEQ, 0x0801484E, init_seq_bytes),
        "draw2": (A_DRAW2, 0x08014876, draw2_bytes),
        "knob_set": (A_KNOB_SET_CC, 0x080148C8, knob_set_cc_bytes),
        "stop_all": (A_STOP_ALL, 0x0801EBB4, stop_all_bytes),
        "select_off": (A_SELECT_OFF, 0x0800814C, select_off_bytes),
        "claim_all": (A_CLAIM_ALL, 0x0801EC2C, claim_all_bytes),
        "unclaim_all": (A_UNCLAIM_ALL, 0x08015844, unclaim_all_bytes),
        "select_hook": (ADDR_SELECT_HOOK, 0x08015B10, sh_bytes),
    }
    overflows = []
    for name, (start, limit, data) in blocks.items():
        end = start + len(data)
        flag = "  <-- OVERFLOW!" if end > limit else ""
        print(f"{name:12s}: 0x{start:08x}..0x{end:08x} ({len(data):3d}B / {limit - start:3d}B){flag}")
        if end > limit:
            overflows.append(f"{name}: 0x{end:08x} > 0x{limit:08x} (+{end - limit}B)")
    assert not overflows, "Block overflows: " + ", ".join(overflows)
    return blocks


def main():
    BUILD_DIR.mkdir(exist_ok=True)
    if not STOCK.is_file():
        assert STOCK_SYX.is_file(), (
            f"Missing stock firmware! Place Launchkey 25 MK3 v1.2 (build 000228) SysEx at {STOCK_SYX}"
        )
        assert decode(str(STOCK_SYX)) == 0
        Path(str(STOCK_SYX) + ".bin").replace(STOCK)
    stock = STOCK.read_bytes()
    assert hashlib.sha256(stock).hexdigest() == EXPECTED_STOCK
    image = bytearray(stock)

    assert set(stock[A_SELECT_OFF - BASE : 0x0800814C - BASE]) == {0}
    assert set(stock[ADDR_LED_GATE - BASE : 0x08008184 - BASE]) == {0}

    blocks = build_blocks()
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    allowed: set[int] = set()

    for name, (start, _, data) in blocks.items():
        off = start - BASE
        insns = list(md.disasm(data, start))
        assert sum(i.size for i in insns) == len(data), f"Capstone failed in {name}"
        image[off : off + len(data)] = data
        allowed.update(range(off, off + len(data)))

    for addr, raw in STR_CHUNKS:
        off = addr - BASE
        image[off : off + len(raw)] = raw
        allowed.update(range(off, off + len(raw)))

    init_tbl = struct.pack("<IIII", 0x18171615, 0x1C1B1A19, 0x4B027800, 0x5A008000)
    off = ADDR_INIT_TBL - BASE
    image[off : off + len(init_tbl)] = init_tbl
    allowed.update(range(off, off + len(init_tbl)))

    for addr, target in (
        (0x0800D59C, ADDR_PRESS | 1),
        (0x0800D5A0, ADDR_RELEASE | 1),
        (0x0800D5A4, A_KNOB | 1),
        (0x0800D2B4, A_KEY | 1),
    ):
        off = addr - BASE
        image[off : off + 4] = struct.pack("<I", target)
        allowed.update(range(off, off + 4))

    label_off = 0x0801C83A - BASE
    assert stock[label_off : label_off + 6] == b"Strum\0"
    image[label_off : label_off + 6] = b"Seq\0\0\0"
    allowed.update(range(label_off, label_off + 6))

    for lo, hi, desc in (
        (0x0800C56C, 0x0800C570, "startup literal 0x2000EB28"),
        (0x0800C5BC, 0x0800C5C0, "preserved 0x0800C5BC"),
        (0x0800C62E, 0x0800C634, "startup setter 0x0800C62E"),
        (0x0800C73C, 0x0800C740, "startup setter literal 0x20002214"),
        (0x0800D6EC, 0x0800D714, "stock literals 0x0800D6EC..0x0800D714"),
        (0x080148C8, 0x08014AC8, "live MIDI/DAW callback module 0x080148C8..0x08014AC8"),
        (0x0801F126, 0x0801F1A0, "ROM event classifier table"),
    ):
        assert image[lo - BASE : hi - BASE] == stock[lo - BASE : hi - BASE], f"CORRUPTED {desc}!"

    changed = {i for i, (a, b) in enumerate(zip(stock, image)) if a != b}
    assert changed <= allowed, f"unexpected bytes changed: {sorted(changed - allowed)[:10]}"

    RAW.write_bytes(image)
    raw_sha = hashlib.sha256(image).hexdigest()
    raw_crc = crc32(image)
    print(f"\nRAW: {RAW.name} size={len(image)} sha256={raw_sha} xkey_crc32=0x{raw_crc:08x} changed={len(changed)}")

    assert encode(str(RAW), "launchkey-mk3", 228) == 0
    gen_syx = Path(str(RAW) + ".syx")

    def split_frames(buf: bytes) -> list[bytes]:
        frames, pos = [], 0
        while pos < len(buf):
            assert buf[pos] == 0xF0
            end = buf.find(b"\xF7", pos)
            assert end >= 0
            frames.append(buf[pos : end + 1])
            pos = end + 1
        return frames

    cand_frames = split_frames(gen_syx.read_bytes())
    stock_frames = split_frames(STOCK_SYX.read_bytes())
    assert len(cand_frames) == len(stock_frames) == 3045
    assert cand_frames[-2][1:4] == stock_frames[-2][1:4]
    cand_frames[-2] = stock_frames[-2]
    SYX.write_bytes(b"".join(cand_frames))

    assert decode(str(SYX)) == 0
    decoded = Path(str(SYX) + ".bin").read_bytes()
    assert decoded == bytes(image)
    syx_sha = hashlib.sha256(SYX.read_bytes()).hexdigest()
    print(f"SYX: {SYX} size={SYX.stat().st_size} sha256={syx_sha} frames={len(cand_frames)}")
    print("ALL CHECKS PASSED: Launchkey 25 MK3 16-Track x 16-Step Sequencer + Ties + Dual Knob Modes!")


if __name__ == "__main__":
    main()
