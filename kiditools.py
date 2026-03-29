#!/usr/bin/env python3
"""
KidiTools - Combined KidiScan + KpaChecker
DX2 / DX3 firmware analysis + KPA file inspector

Tab 1: KidiScan  — analyze APP_DATA.BIN (strings, signatures, vector tables, entropy)
Tab 2: KpaChecker — parse .kpa files (header, payload, hex dump, strings, entropy)

Usage: python kiditools.py
"""

import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext
import struct
import os
import math
import threading


# ── Palette ───────────────────────────────────────────────────────────────────
BG       = "#0f0f1a"
BG2      = "#16213e"
BG3      = "#1a1a2e"
ACCENT   = "#e94560"
GREEN    = "#00ff88"
CYAN     = "#00ccff"
GRAY     = "#888899"
WHITE    = "#e0e0e0"
FONT_M   = ("Courier", 9)
FONT_B   = ("Courier", 9, "bold")
FONT_H   = ("Courier", 11, "bold")


# ── Helpers ───────────────────────────────────────────────────────────────────

def u32(data, off):
    if off + 4 > len(data): return 0
    return struct.unpack_from("<I", data, off)[0]

def u16(data, off):
    if off + 2 > len(data): return 0
    return struct.unpack_from("<H", data, off)[0]

def entropy(block):
    if not block: return 0.0
    counts = [0] * 256
    for b in block:
        counts[b] += 1
    n = len(block)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e / 8.0   # normalise 0-1

def hexdump(data, base=0, width=16, limit=None):
    lines = []
    data = data[:limit] if limit else data
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        asc_part = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        lines.append(f"{base+i:08X}  {hex_part:<{width*3-1}}  {asc_part}")
    return "\n".join(lines)

def extract_strings(data, min_len=5):
    results = []
    cur = []
    cur_off = 0
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7F:
            if not cur:
                cur_off = i
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                results.append((cur_off, "".join(cur)))
            cur = []
    if len(cur) >= min_len:
        results.append((cur_off, "".join(cur)))
    return results

def entropy_blocks(data, block_size=256):
    blocks = []
    for i in range(0, len(data), block_size):
        blk = data[i:i+block_size]
        blocks.append((i, entropy(blk)))
    return blocks


# ── Styled widgets ────────────────────────────────────────────────────────────

def make_text(parent, height=20, fg=GREEN):
    t = scrolledtext.ScrolledText(
        parent, bg="#0a0a1a", fg=fg, font=FONT_M,
        insertbackground=GREEN, relief=tk.FLAT,
        wrap=tk.NONE, height=height
    )
    t.vbar.configure(bg=BG, troughcolor="#0a0a1a")
    return t

def make_btn(parent, text, cmd, color=BG2):
    return tk.Button(parent, text=text, command=cmd,
                     bg=color, fg=WHITE, relief=tk.FLAT,
                     font=FONT_B, padx=10, pady=3, cursor="hand2",
                     activebackground=ACCENT, activeforeground=WHITE)

def make_label(parent, text, fg=GRAY, font=None):
    return tk.Label(parent, text=text, fg=fg, bg=BG3,
                    font=font or FONT_M)

def section_label(parent, text):
    f = tk.Frame(parent, bg=BG3)
    f.pack(fill=tk.X, pady=(8, 2))
    tk.Label(f, text=f"  {text}", fg=ACCENT, bg=BG2,
             font=FONT_B, anchor="w").pack(fill=tk.X, ipady=2)
    return f


# ══════════════════════════════════════════════════════════════════════════════
# KidiScan tab
# ══════════════════════════════════════════════════════════════════════════════

class KidiScanTab(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=BG3)
        self.data = None
        self.path = None
        self._build()

    def _build(self):
        # Top bar
        top = tk.Frame(self, bg=BG2, pady=6)
        top.pack(fill=tk.X)

        make_btn(top, "📂 Load APP_DATA.BIN", self._load).pack(side=tk.LEFT, padx=8)
        make_btn(top, "🔍 Analyze", self._analyze, color="#0f3460").pack(side=tk.LEFT, padx=4)
        make_btn(top, "💾 Save report", self._save).pack(side=tk.LEFT, padx=4)
        make_btn(top, "🔤 Full string dump", self._all_strings).pack(side=tk.LEFT, padx=4)

        self.file_var = tk.StringVar(value="No file loaded")
        tk.Label(top, textvariable=self.file_var, fg=GRAY, bg=BG2,
                 font=FONT_M).pack(side=tk.LEFT, padx=12)

        self.status_var = tk.StringVar(value="")
        tk.Label(top, textvariable=self.status_var, fg=GREEN, bg=BG2,
                 font=FONT_M).pack(side=tk.RIGHT, padx=10)

        # Sub-tabs
        nb = ttk.Notebook(self)
        nb.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        self.tabs = {}
        for name in ("Overview", "Signatures", "Vector tables", "Strings", "Entropy", "Hex"):
            f = tk.Frame(nb, bg=BG3)
            nb.add(f, text=f"  {name}  ")
            t = make_text(f, height=30)
            t.pack(fill=tk.BOTH, expand=True)
            self.tabs[name] = t

    def _load(self):
        path = filedialog.askopenfilename(
            title="Load APP_DATA.BIN",
            filetypes=[("Binary", "*.bin *.BIN"), ("All files", "*.*")]
        )
        if not path: return
        self.status_var.set("Loading...")
        self.update()
        try:
            with open(path, "rb") as f:
                self.data = f.read()
            self.path = path
            self.file_var.set(f"{os.path.basename(path)}  ({len(self.data):,} bytes)")
            self.status_var.set("Loaded — click Analyze")
        except Exception as ex:
            self.status_var.set(f"Error: {ex}")

    def _analyze(self):
        if not self.data:
            self.status_var.set("Load a file first")
            return
        self.status_var.set("Analyzing...")
        self.update()
        threading.Thread(target=self._run_analysis, daemon=True).start()

    def _run_analysis(self):
        d = self.data
        sz = len(d)

        # ── Overview ──────────────────────────────────────────────────────
        lines = []
        lines.append(f"File:  {self.path}")
        lines.append(f"Size:  {sz:,} bytes  ({sz/1024/1024:.2f} MB)")
        lines.append("")

        # First 64 bytes
        lines.append("=== First 64 bytes ===")
        lines.append(hexdump(d, limit=64))
        lines.append("")

        # SoC detection
        lines.append("=== SoC / device hints ===")
        hints = [
            (b"GPM4530", "Generalplus GPM4530A confirmed"),
            (b"GP_", "Generalplus symbol prefix"),
            (b"FreeRTOS", "FreeRTOS RTOS"),
            (b"vTaskDelay", "FreeRTOS task API"),
            (b"xTaskCreate", "FreeRTOS xTaskCreate"),
            (b"KIDIZOOM", "VTech KidiZoom string"),
            (b"DX2", "DX2 model string"),
            (b"DX3", "DX3 model string"),
            (b"AES", "AES crypto reference"),
            (b"RC4", "RC4 crypto reference"),
        ]
        found_any = False
        for sig, desc in hints:
            idx = d.find(sig)
            if idx != -1:
                lines.append(f"  0x{idx:08X}  {desc}")
                found_any = True
        if not found_any:
            lines.append("  None found")
        self._set_tab("Overview", "\n".join(lines))

        # ── Signatures ────────────────────────────────────────────────────
        lines = []
        sigs = {
            b"\x7FELF":              "ELF binary",
            b"MZ":                   "PE/DOS binary",
            b"VTKiDi":              "VTech KPA magic",
            b"VTECH":               "VTech header",
            b"\x00\x00\xA0\xE3":   "ARM NOP (MOV R0,R0)",
            b"\xFE\xFF\xFF\xEA":   "ARM infinite loop branch",
            b"\x18\xF0\x9F\xE5":   "ARM LDR PC,[PC,#0x18] (vector table)",
            b"PK\x03\x04":         "ZIP archive",
        }
        lines.append("=== Known binary signatures ===")
        for sig, name in sigs.items():
            off = d.find(sig)
            if off != -1:
                lines.append(f"  0x{off:08X}  {name}")

        lines.append("")
        lines.append("=== Mode / path strings ===")
        for target in ["wb", "rb", "w+b", "r+b", "VTE_DATA", ".KPA", ".kpa", ".bin"]:
            enc = target.encode() + b"\x00"
            off = 0
            while True:
                idx = d.find(enc, off)
                if idx == -1: break
                lines.append(f"  0x{idx:08X}  \"{target}\"")
                off = idx + 1
                if off > 0x2400000: break

        lines.append("")
        lines.append("=== BL targets near file-mode strings ===")
        mode_offsets = []
        for target in [b"wb\x00", b"rb\x00", b"w+b\x00"]:
            off = 0
            while True:
                idx = d.find(target, off)
                if idx == -1: break
                mode_offsets.append(idx)
                off = idx + 1
        shown = set()
        for base in mode_offsets[:10]:
            for j in range(-8, 24, 4):
                off = base + j
                if off < 0 or off + 4 > sz: continue
                instr = u32(d, off)
                if (instr >> 24) == 0xEB:
                    offset = (instr & 0xFFFFFF) << 2
                    if offset & 0x2000000: offset -= 0x4000000
                    target_addr = (off + 8 + offset) & 0xFFFFFFFF
                    if target_addr not in shown:
                        lines.append(f"  BL @ 0x{off:08X}  →  0x{target_addr:08X}  (near 'wb' @ 0x{base:08X})")
                        shown.add(target_addr)
        self._set_tab("Signatures", "\n".join(lines))

        # ── Vector tables ─────────────────────────────────────────────────
        lines = []
        lines.append("=== ARM7 vector table scan (LDR PC,[PC,#0x18] pattern) ===")
        lines.append("  Format: LDR PC = 0x18F09FE5")
        arm_vec = struct.pack("<I", 0xE59FF018)
        off = 0
        found = []
        while True:
            idx = d.find(arm_vec, off)
            if idx == -1: break
            # Need at least 4 consecutive entries
            count = 0
            for k in range(8):
                if u32(d, idx + k*4) == 0xE59FF018:
                    count += 1
            if count >= 4:
                found.append(idx)
                lines.append(f"\n  Vector table @ 0x{idx:08X}  ({count} LDR PC entries)")
                for k in range(8):
                    target = u32(d, idx + 0x20 + k*4)
                    names = ["Reset","Undefined","SWI","Prefetch Abort",
                             "Data Abort","Reserved","IRQ","FIQ"]
                    lines.append(f"    [{names[k]:<16}]  → 0x{target:08X}")
            off = idx + 4

        lines.append("")
        lines.append("=== Offset check table ===")
        for try_off in (0x00, 0x100, 0x200, 0x1000, 0x4000, 0x10000):
            sp = u32(d, try_off)
            rv = u32(d, try_off + 4)
            ok = "  <<<" if (0x20000000 <= sp <= 0x2001FFFF and 0 <= (rv&~1) <= 0x00FFFFFF) else ""
            lines.append(f"  offset 0x{try_off:06X}:  val0=0x{sp:08X}  val1=0x{rv:08X}{ok}")

        self._set_tab("Vector tables", "\n".join(lines))

        # ── Strings ───────────────────────────────────────────────────────
        lines = []
        lines.append("=== Printable strings (len >= 8, first 500) ===\n")
        strs = extract_strings(d, min_len=8)
        for off, s in strs[:500]:
            lines.append(f"  0x{off:08X}  {s}")
        lines.append(f"\n  Total: {len(strs)} strings found")
        self._set_tab("Strings", "\n".join(lines))

        # ── Entropy ───────────────────────────────────────────────────────
        lines = []
        lines.append("=== Entropy per 4KB block (0.0=flat, 1.0=random/encrypted) ===\n")
        BLOCK = 4096
        high_count = 0
        for i in range(0, min(sz, 0x2400000), BLOCK):
            blk = d[i:i+BLOCK]
            e = entropy(blk)
            bar = "█" * int(e * 40)
            flag = "  ← encrypted/compressed?" if e > 0.95 else ""
            lines.append(f"  0x{i:08X}  {e:.3f}  {bar}{flag}")
            if e > 0.95: high_count += 1
        lines.append(f"\n  High-entropy blocks (>0.95): {high_count}")
        self._set_tab("Entropy", "\n".join(lines))

        # ── Hex ───────────────────────────────────────────────────────────
        self._set_tab("Hex", hexdump(d, limit=1024) + "\n\n  (first 1KB shown)")

        self.status_var.set(f"Done — {len(strs)} strings, {len(found)} vector tables")

    def _set_tab(self, name, text):
        t = self.tabs[name]
        t.config(state=tk.NORMAL)
        t.delete("1.0", tk.END)
        t.insert(tk.END, text)
        t.config(state=tk.DISABLED)

    def _all_strings(self):
        if not self.data:
            self.status_var.set("Load a file first")
            return
        strs = extract_strings(self.data, min_len=4)
        lines = [f"0x{off:08X}  {s}" for off, s in strs]
        text = "\n".join(lines)
        self._set_tab("Strings", text)
        # Also save
        if self.path:
            out = self.path + ".strings.txt"
            with open(out, "w", encoding="utf-8") as f:
                f.write(text)
            self.status_var.set(f"Saved {len(strs)} strings → {os.path.basename(out)}")

    def _save(self):
        if not self.data:
            self.status_var.set("Nothing to save")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text", "*.txt"), ("All", "*.*")]
        )
        if not path: return
        lines = []
        for name, t in self.tabs.items():
            lines.append(f"\n{'='*60}\n{name}\n{'='*60}\n")
            lines.append(t.get("1.0", tk.END))
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        self.status_var.set(f"Saved → {os.path.basename(path)}")


# ══════════════════════════════════════════════════════════════════════════════
# KpaChecker tab
# ══════════════════════════════════════════════════════════════════════════════

KPA_MAGIC = b"VTKiDi"

class KpaCheckerTab(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=BG3)
        self.data = None
        self.path = None
        self._build()

    def _build(self):
        # Top bar
        top = tk.Frame(self, bg=BG2, pady=6)
        top.pack(fill=tk.X)

        make_btn(top, "📂 Load .KPA file", self._load).pack(side=tk.LEFT, padx=8)
        self.file_var = tk.StringVar(value="No file loaded")
        tk.Label(top, textvariable=self.file_var, fg=GRAY, bg=BG2,
                 font=FONT_M).pack(side=tk.LEFT, padx=10)
        self.status_var = tk.StringVar(value="")
        tk.Label(top, textvariable=self.status_var, fg=GREEN, bg=BG2,
                 font=FONT_M).pack(side=tk.RIGHT, padx=10)

        # Drop hint
        tk.Label(self, text="Drop a .KPA file or use the button above",
                 fg=GRAY, bg=BG3, font=FONT_M).pack(pady=(4,0))

        # Sub-tabs
        nb = ttk.Notebook(self)
        nb.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        self.tabs = {}
        for name in ("Header", "Payload info", "Hex dump", "Strings", "Entropy", "Raw header"):
            f = tk.Frame(nb, bg=BG3)
            nb.add(f, text=f"  {name}  ")
            t = make_text(f, height=30)
            t.pack(fill=tk.BOTH, expand=True)
            self.tabs[name] = t

        # Enable drag-and-drop (Windows only via TkDND if available, fallback to button)
        try:
            self.drop_target_register("DND_Files")
            self.dnd_bind("<<Drop>>", self._on_drop)
        except Exception:
            pass

    def _on_drop(self, event):
        path = event.data.strip("{}")
        self._load_path(path)

    def _load(self):
        path = filedialog.askopenfilename(
            title="Load KPA file",
            filetypes=[("KPA files", "*.kpa *.KPA"), ("All files", "*.*")]
        )
        if path:
            self._load_path(path)

    def _load_path(self, path):
        try:
            with open(path, "rb") as f:
                self.data = f.read()
            self.path = path
            self.file_var.set(f"{os.path.basename(path)}  ({len(self.data):,} bytes)")
            self.status_var.set("Parsing...")
            self.update()
            threading.Thread(target=self._parse, daemon=True).start()
        except Exception as ex:
            self.status_var.set(f"Error: {ex}")

    def _parse(self):
        d = self.data
        sz = len(d)

        # ── Header ────────────────────────────────────────────────────────
        lines = []
        has_magic = d[:6] == KPA_MAGIC
        lines.append(f"File:      {self.path}")
        lines.append(f"Size:      {sz:,} bytes  ({sz/1024:.1f} KB)")
        lines.append(f"Magic:     {'VTKiDi ✓  (valid KPA)' if has_magic else 'NOT FOUND — may not be a KPA'}")
        lines.append("")

        if has_magic:
            lines.append("=== Header bytes (first 64) ===")
            lines.append(hexdump(d, limit=64))
            lines.append("")

            # Try to decode header fields (format RE'd from kpachecker)
            lines.append("=== Decoded fields ===")
            lines.append(f"  [0x00] magic:       {d[0:6]!r}")
            if sz > 6:
                lines.append(f"  [0x06] byte6:       0x{d[6]:02X}")
            if sz > 7:
                lines.append(f"  [0x07] byte7:       0x{d[7]:02X}")
            if sz >= 10:
                lines.append(f"  [0x08] u16:         0x{u16(d,8):04X}  ({u16(d,8)})")
            if sz >= 12:
                lines.append(f"  [0x0A] u16:         0x{u16(d,10):04X}  ({u16(d,10)})")
            if sz >= 16:
                lines.append(f"  [0x0C] u32:         0x{u32(d,12):08X}  ({u32(d,12)})")
            if sz >= 20:
                payload_size = u32(d, 16)
                lines.append(f"  [0x10] payload_sz:  0x{payload_size:08X}  ({payload_size:,} bytes)")
            if sz >= 24:
                lines.append(f"  [0x14] u32:         0x{u32(d,20):08X}")
            if sz >= 28:
                lines.append(f"  [0x18] u32:         0x{u32(d,24):08X}")
            if sz >= 32:
                lines.append(f"  [0x1C] u32:         0x{u32(d,28):08X}")

            # Look for embedded strings in header
            header_strs = extract_strings(d[:256], min_len=3)
            if header_strs:
                lines.append("")
                lines.append("=== Strings in header region ===")
                for off, s in header_strs:
                    lines.append(f"  0x{off:04X}  {s!r}")
        else:
            lines.append("=== Raw first 64 bytes ===")
            lines.append(hexdump(d, limit=64))

        self._set_tab("Header", "\n".join(lines))

        # ── Payload info ──────────────────────────────────────────────────
        lines = []
        # Guess header size by looking for high-entropy boundary
        header_end = 0x40   # default guess
        if has_magic:
            for i in range(16, min(sz, 512), 4):
                e = entropy(d[i:i+64])
                if e > 0.7:
                    header_end = i
                    break

        payload = d[header_end:]
        lines.append(f"Estimated header size:  {header_end} bytes (0x{header_end:02X})")
        lines.append(f"Payload size:           {len(payload):,} bytes ({len(payload)/1024:.1f} KB)")
        lines.append("")

        avg_e = entropy(payload[:min(len(payload), 65536)])
        lines.append(f"Payload entropy:        {avg_e:.4f}  ({'likely encrypted/compressed' if avg_e > 0.9 else 'possibly plaintext ARM code' if avg_e < 0.7 else 'mixed'})")
        lines.append("")

        # Check for embedded KPA magic (nested)
        nested = 0
        off = 6
        while True:
            idx = payload.find(KPA_MAGIC, off)
            if idx == -1: break
            lines.append(f"Nested KPA magic @ payload+0x{idx:08X}")
            nested += 1
            off = idx + 1
        if not nested:
            lines.append("No nested KPA magic found in payload")

        # ARM code check
        lines.append("")
        lines.append("=== ARM code heuristic (first 64 bytes of payload) ===")
        arm_score = 0
        for i in range(0, min(64, len(payload)), 4):
            v = u32(payload, i)
            cond = (v >> 28) & 0xF
            if cond <= 0xE:
                arm_score += 1
        lines.append(f"  ARM instruction likelihood: {arm_score}/16 words look like valid ARM")
        lines.append(f"  {'Likely ARM code' if arm_score >= 10 else 'Encrypted/compressed or data'}")

        self._set_tab("Payload info", "\n".join(lines))

        # ── Hex dump ──────────────────────────────────────────────────────
        lines = ["=== Full hex dump (first 2KB) ===\n"]
        lines.append(hexdump(d, limit=2048))
        if sz > 2048:
            lines.append(f"\n  ... ({sz - 2048:,} bytes not shown)")
        self._set_tab("Hex dump", "\n".join(lines))

        # ── Strings ───────────────────────────────────────────────────────
        strs = extract_strings(d, min_len=5)
        lines = [f"=== Printable strings (len >= 5)  —  {len(strs)} found ===\n"]
        for off, s in strs:
            lines.append(f"  0x{off:08X}  {s}")
        self._set_tab("Strings", "\n".join(lines))

        # ── Entropy ───────────────────────────────────────────────────────
        lines = ["=== Entropy per 256-byte block ===\n",
                 "  0.0 = all same byte   1.0 = random (encrypted/compressed)\n"]
        blocks = entropy_blocks(d, 256)
        for off, e in blocks:
            bar = "█" * int(e * 32)
            lines.append(f"  0x{off:06X}  {e:.3f}  {bar}")
        self._set_tab("Entropy", "\n".join(lines))

        # ── Raw header ────────────────────────────────────────────────────
        lines = ["=== Raw header bytes (first 256) ===\n"]
        lines.append(hexdump(d, limit=min(256, sz)))
        self._set_tab("Raw header", "\n".join(lines))

        self.status_var.set(f"Parsed  —  {len(strs)} strings  —  entropy {avg_e:.3f}")

    def _set_tab(self, name, text):
        t = self.tabs[name]
        t.config(state=tk.NORMAL)
        t.delete("1.0", tk.END)
        t.insert(tk.END, text)
        t.config(state=tk.DISABLED)


# ══════════════════════════════════════════════════════════════════════════════
# Main app
# ══════════════════════════════════════════════════════════════════════════════

class KidiTools(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("KidiTools — KidiScan + KpaChecker")
        self.configure(bg=BG)
        self.geometry("1100x750")
        self.minsize(900, 600)

        self._style()
        self._build()

    def _style(self):
        style = ttk.Style(self)
        style.theme_use("default")
        style.configure("TNotebook",
                        background=BG3, borderwidth=0)
        style.configure("TNotebook.Tab",
                        background=BG2, foreground=GRAY,
                        font=FONT_B, padding=(8, 4),
                        borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", BG3)],
                  foreground=[("selected", ACCENT)])

    def _build(self):
        # Header
        hdr = tk.Frame(self, bg=BG2, pady=6)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text="  KIDI TOOLS", fg=ACCENT, bg=BG2,
                 font=("Courier", 14, "bold")).pack(side=tk.LEFT)
        tk.Label(hdr, text="DX2 / DX3 Firmware & KPA Inspector",
                 fg=GRAY, bg=BG2, font=FONT_M).pack(side=tk.LEFT, padx=12)
        tk.Label(hdr, text="KidiScan + KpaChecker",
                 fg=CYAN, bg=BG2, font=FONT_M).pack(side=tk.RIGHT, padx=12)

        # Main notebook
        nb = ttk.Notebook(self)
        nb.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        scan_tab = KidiScanTab(nb)
        nb.add(scan_tab, text="  🔬 KidiScan  ")

        kpa_tab = KpaCheckerTab(nb)
        nb.add(kpa_tab, text="  📦 KpaChecker  ")


def main():
    app = KidiTools()
    app.mainloop()


if __name__ == "__main__":
    main()
