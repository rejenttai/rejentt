#!/usr/bin/env python3
"""Exercise installed OpenTUI preview and chat using Windows' native pseudoconsole APIs."""

import argparse
import codecs
import ctypes as C
from ctypes import wintypes as W
from contextlib import ExitStack
import os
import re
from pathlib import Path
from queue import Empty, Full, Queue
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
from unicodedata import combining, east_asian_width

from tui_loopback_fixture import OllamaFixture

TIMEOUT = 12
CHUNK = 4096
PSEUDOCONSOLE = 0x00020016
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
WAIT_TIMEOUT = 258
ENABLE_PROCESSED_INPUT = 0x1
ENABLE_LINE_INPUT = 0x2
ENABLE_ECHO_INPUT = 0x4
LEFT_CTRL_PRESSED = 0x0008
SHIFT_PRESSED = 0x0010
THAI_OUTPUT_CONTROL = "host-probe:ก้:done"


class Coord(C.Structure):
    _fields_ = [("cols", W.SHORT), ("rows", W.SHORT)]


class StartupInfo(C.Structure):
    _fields_ = [
        ("cb", W.DWORD),
        ("reserved", W.LPWSTR), ("desktop", W.LPWSTR), ("title", W.LPWSTR),
        *[(name, W.DWORD) for name in
          ("x", "y", "xsize", "ysize", "xchars", "ychars", "fill", "flags")],
        ("show", W.WORD), ("reserved_size", W.WORD), ("reserved2", C.c_void_p),
        ("stdin", W.HANDLE), ("stdout", W.HANDLE), ("stderr", W.HANDLE),
    ]


class StartupInfoEx(C.Structure):
    _fields_ = [("startup", StartupInfo), ("attrs", C.c_void_p)]


class ProcessInfo(C.Structure):
    _fields_ = [("process", W.HANDLE), ("thread", W.HANDLE),
                ("pid", W.DWORD), ("tid", W.DWORD)]


class KeyRecord(C.Structure):
    # KEY_EVENT_RECORD uses fixed 32-bit BOOL and DWORD on Win32 and Win64.
    _fields_ = [("down", C.c_int32), ("repeat", C.c_uint16), ("vk", C.c_uint16),
                ("scan", C.c_uint16), ("char", C.c_uint16), ("state", C.c_uint32)]


class InputRecord(C.Structure):
    # The 16-byte INPUT_RECORD union is read as KEY_EVENT_RECORD only for
    # the KEY_EVENT tag; the other member types are not inspected.
    _fields_ = [("kind", C.c_uint16), ("key", KeyRecord)]


class ProcessEntry32(C.Structure):
    _fields_ = [
        ("size", W.DWORD), ("usage", W.DWORD), ("pid", W.DWORD),
        ("heap", C.c_size_t), ("module", W.DWORD), ("threads", W.DWORD),
        ("parent_pid", W.DWORD), ("priority", W.LONG), ("flags", W.DWORD),
        ("exe", W.WCHAR * 260),
    ]


def configure_kernel():
    kernel = C.WinDLL("kernel32", use_last_error=True)
    handle = W.HANDLE
    size = C.c_size_t
    ptr = C.c_void_p
    dword = W.DWORD
    flag = W.BOOL
    hd = C.POINTER(handle)
    pd = C.POINTER(dword)
    signatures = {
        "CreatePipe": (flag, hd, hd, ptr, dword),
        "CloseHandle": (flag, handle),
        "GetConsoleMode": (flag, handle, pd),
        "SetConsoleMode": (flag, handle, dword),
        "CreatePseudoConsole": (W.LONG, Coord, handle, handle, dword, hd),
        "ResizePseudoConsole": (W.LONG, handle, Coord),
        "ClosePseudoConsole": (None, handle),
        "InitializeProcThreadAttributeList": (flag, ptr, dword, dword, C.POINTER(size)),
        "UpdateProcThreadAttribute": (flag, ptr, dword, size, ptr, size, ptr, ptr),
        "DeleteProcThreadAttributeList": (None, ptr),
        "CreateProcessW": (flag, W.LPCWSTR, W.LPWSTR, ptr, ptr, flag, dword,
                           ptr, W.LPCWSTR, C.POINTER(StartupInfoEx), C.POINTER(ProcessInfo)),
        "ReadFile": (flag, handle, ptr, dword, pd, ptr),
        "WriteFile": (flag, handle, ptr, dword, pd, ptr),
        "ReadConsoleInputW": (flag, handle, C.POINTER(InputRecord), dword, pd),
        "WriteConsoleInputW": (flag, handle, C.POINTER(InputRecord), dword, pd),
        "WriteConsoleW": (flag, handle, W.LPCWSTR, dword, pd, ptr),
        "WaitForSingleObject": (dword, handle, dword),
        "GetExitCodeProcess": (flag, handle, pd),
        "GetProcessId": (dword, handle),
        "TerminateProcess": (flag, handle, W.UINT),
    }
    for name, (result, *args) in signatures.items():
        fn = getattr(kernel, name)
        fn.restype = result
        fn.argtypes = args
    return kernel


def require(value):
    if not value:
        raise C.WinError(C.get_last_error())


def hresult(value):
    if value < 0:
        raise RuntimeError(f"ConPTY API failed: HRESULT 0x{value & 0xffffffff:08x}")


class StatusScreen:
    """Replay visible cells so a cursor skip can retain an unchanged letter."""

    control = re.compile(r"\x1b\[([0-?]*)([ -/]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[78=>]")

    # A painted cell carries (text, revision, preceding right-edge revision).
    # The third field is nonzero only when this cell was painted by autowrap.
    empty = (" ", 0, 0)

    def __init__(self, cols, rows):
        self.cols, self.rows = cols, rows
        self.r = self.c = 1
        self.autowrap = True
        self.saved = (1, 1)
        self.top, self.bottom = 1, rows
        self.revision = 0
        self.cells = {}
        self.pending = ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def resize(self, cols, rows):
        if self.bottom == self.rows:
            self.bottom = rows
        self.cols, self.rows = cols, rows
        self.r = min(self.r, rows)
        self.c = min(self.c, cols)
        self.cells = {(r, c): cell for (r, c), cell in self.cells.items()
                      if r <= rows and c <= cols}

    def scroll(self, lines):
        cells = {}
        for (r, c), cell in self.cells.items():
            if self.top <= r <= self.bottom:
                new = r - lines
                if self.top <= new <= self.bottom:
                    cells[new, c] = cell
            else:
                cells[r, c] = cell
        self.cells = cells

    def linefeed(self):
        if self.r == self.bottom:
            self.scroll(1)
        else:
            self.r = min(self.rows, self.r + 1)
        self.c = min(self.c, self.cols)

    def feed(self, data):
        text = self.pending + self.decoder.decode(data)
        self.pending = ""
        i = 0
        while i < len(text):
            ch = text[i]
            i += 1
            if ch == "\x1b":
                match = self.control.match(text, i - 1)
                if match is None:
                    self.pending = text[i - 1:]
                    if len(self.pending) > 1024:
                        raise AssertionError("unexpected unbounded console control sequence")
                    return
                i = match.end()
                params, _, final = match.groups()
                if final is None:
                    if match[0] == "\x1b7":
                        self.saved = self.r, self.c
                    elif match[0] == "\x1b8":
                        self.r, self.c = self.saved
                    continue
                if final in "HfABCDGdeEFa`" and re.fullmatch(r"[0-9;]*", params):
                    args = [int(arg or "0") or 1 for arg in params.split(";")]
                    n = args[0]
                    if final in "Hf":
                        self.r, self.c = n, args[1] if len(args) > 1 else 1
                    elif final == "A":
                        self.r -= n
                    elif final in "Be":
                        self.r += n
                    elif final in "Ca":
                        self.c += n
                    elif final == "D":
                        self.c -= n
                    elif final in "G`":
                        self.c = n
                    elif final == "E":
                        self.r, self.c = self.r + n, 1
                    elif final == "F":
                        self.r, self.c = self.r - n, 1
                    else:
                        self.r = n
                    self.r = max(1, min(self.r, self.rows))
                    self.c = max(1, min(self.c, self.cols))
                if final == "s" and not params:
                    self.saved = self.r, self.c
                elif final == "u" and not params:
                    self.r, self.c = self.saved
                elif final in "hl" and params == "?7":
                    self.autowrap = final == "h"
                    self.c = min(self.c, self.cols)
                elif final in "ST" and re.fullmatch(r"[0-9]*", params):
                    n = int(params or "0") or 1
                    self.scroll(n if final == "S" else -n)
                elif final == "r" and re.fullmatch(r"[0-9;]*", params):
                    bounds = params.split(";")
                    top = int(bounds[0] or "1") or 1
                    bottom = (int(bounds[1] or "0") or self.rows) if len(bounds) > 1 else self.rows
                    if 1 <= top < bottom <= self.rows:
                        self.top, self.bottom = top, bottom
                        self.r = self.c = 1
                if final in "hl" and params == "?1049":
                    self.cells.clear()
                    self.top, self.bottom = 1, self.rows
                    self.r = self.c = 1
                elif final == "J" and params in ("", "0", "1", "2"):
                    if params == "2":
                        self.cells.clear()
                    elif params == "1":
                        self.cells = {key: val for key, val in self.cells.items()
                                      if key > (self.r, self.c)}
                    else:
                        self.cells = {key: val for key, val in self.cells.items()
                                      if key < (self.r, self.c)}
                if final in "KX" and re.fullmatch(r"[0-9]*", params):
                    n = int(params or "0")
                    start = 1 if final == "K" and n in (1, 2) else self.c
                    end = min(self.cols, self.c + max(n, 1) - 1) if final == "X" else (
                        self.c if n == 1 else self.cols)
                    for c in range(start, end + 1):
                        self.cells.pop((self.r, c), None)
            elif ch == "\r":
                self.c = 1
            elif ch in "\n\v\f":
                self.linefeed()
            elif ch == "\b":
                self.c = max(1, self.c - 1)
            elif ch == "\t":
                self.c = min(self.cols, ((self.c - 1) // 8 + 1) * 8 + 1)
            elif combining(ch):
                cell = self.cells.get((self.r, self.c - 1))
                if cell is not None:
                    self.revision += 1
                    self.cells[self.r, self.c - 1] = (cell[0] + ch, self.revision, cell[2])
            elif ch.isprintable():
                wrap_from = 0
                width = 2 if east_asian_width(ch) in ("W", "F") else 1
                if self.c + width - 1 > self.cols:
                    if self.autowrap:
                        if self.c > self.cols:
                            wrap_from = self.cells.get((self.r, self.cols), self.empty)[1]
                        self.c = 1
                        self.linefeed()
                    else:
                        self.c = max(1, self.cols - width + 1)
                self.revision += 1
                self.cells[self.r, self.c] = (ch, self.revision, wrap_from)
                if width == 2:
                    self.cells.pop((self.r, self.c + 1), None)
                self.c += width

    def text_tail(self):
        lines = [
            "".join(self.cells.get((r, c), self.empty)[0] for c in range(1, self.cols + 1)).rstrip()
            for r in range(1, self.rows + 1)
        ]
        return [line for line in lines if line.strip()][-12:]

    def rendered_lines(self, allow_wrap):
        line = []
        for r in range(1, self.rows + 1):
            row = [self.cells.get((r, c), self.empty) for c in range(1, self.cols + 1)]
            # Only join a real soft wrap whose two boundary cells still exist.
            # A newline, cursor jump, erase or repaint must not join unrelated rows.
            if line and not (allow_wrap and row[0][2] and row[0][2] == line[-1][1]):
                yield line
                line = []
            line.extend(row)
        if line:
            yield line

    def find_fresh(self, marker, after, *, allow_wrap=False):
        for line in self.rendered_lines(allow_wrap):
            text = "".join(ch for ch, _, _ in line)
            revisions = [rev for ch, rev, _ in line for _ in ch]
            for match in re.finditer(re.escape(marker), text):
                revision = max(revisions[match.start():match.end()])
                if revision > after:
                    return revision
        return None


class Output:
    """Consume each marker exactly once, even across a read boundary."""

    def __init__(self, cols, rows, *, replay_screen=False):
        self.chunks = Queue(maxsize=32)
        self.remaining = b""
        self.screen = StatusScreen(cols, rows) if replay_screen else None
        self.screen_seen = 0
        self.first_wire = bytearray()

    def expect(self, marker, timeout=TIMEOUT, *, allow_cursor_visibility=False, allow_cursor_advance=False, raw=False, also_visible=None, allow_wrap=False):
        deadline = monotonic() + timeout
        data = self.remaining
        # Native ConPTY can toggle cursor visibility between adjacent text bytes.
        # Ignore only those toggles, never movements that change the cells.
        pattern = (
            re.compile(rb"(?:\x1b\[\?25[hl])*".join(re.escape(bytes([byte])) for byte in marker))
            if allow_cursor_visibility else None
        )
        if allow_cursor_advance:
            parts = [
                rb"(?: |\x1b\[\d+C)" if byte == ord(" ") else re.escape(bytes([byte]))
                for byte in marker
            ]
            pattern = re.compile(
                rb"(?:\x1b\[\d+C)*".join(parts)
            )
        def evidence():
            if self.screen is not None and not raw:
                return (f"visible rows={self.screen.text_tail()!r}; "
                        f"cursor={(self.screen.r, self.screen.c)!r}; "
                        f"wire start={bytes(self.first_wire[:800])!r}; tail={data[-520:]!r}")
            return f"tail={data[-320:]!r}"

        while True:
            if self.screen is not None and not raw:
                revision = self.screen.find_fresh(marker.decode("utf-8"), self.screen_seen, allow_wrap=allow_wrap)
                companion = also_visible is None or self.screen.find_fresh(
                    also_visible.decode("utf-8"), 0
                ) is not None
                if revision is not None and companion:
                    self.screen_seen = revision
                    self.remaining = b""
                    return
                end = None
            elif pattern is None:
                index = data.find(marker)
                end = index + len(marker) if index >= 0 else None
            else:
                match = pattern.search(data)
                end = match.end() if match else None
            if end is not None:
                self.remaining = data[end:]
                return data[:end]
            try:
                chunk = self.chunks.get(timeout=max(0, deadline - monotonic()))
            except Empty:
                raise AssertionError(f"ConPTY did not show {marker!r}; {evidence()}") from None
            if chunk is None:
                raise AssertionError(f"ConPTY closed before showing {marker!r}; {evidence()}")
            if isinstance(chunk, OSError):
                raise chunk
            if self.screen:
                if len(self.first_wire) < 800:
                    self.first_wire.extend(chunk[:800 - len(self.first_wire)])
                self.screen.feed(chunk)
            data = (data[-CHUNK:] + chunk)
            if monotonic() >= deadline:
                raise AssertionError(f"Timed out waiting for {marker!r}; {evidence()}")

    def drain(self):
        while True:
            try:
                self.chunks.get_nowait()
            except Empty:
                return


class Console:
    def __init__(self, kernel, input_handle, console, process, output, detail_toggle_path=None):
        self.kernel = kernel
        self.input = input_handle
        self.handle = console
        self.process = process
        self.pid = kernel.GetProcessId(process)
        if not self.pid:
            raise C.WinError(C.get_last_error())
        self.output = output
        self.detail_toggle_path = detail_toggle_path

    def write(self, data):
        n = W.DWORD()
        require(self.kernel.WriteFile(self.input, data, len(data), C.byref(n), None))
        if n.value != len(data):
            raise AssertionError("incomplete ConPTY input write")

    def toggle_tool_details(self):
        if self.detail_toggle_path is None:
            raise AssertionError("native detail-key injection was not enabled for this ConPTY run")
        with self.detail_toggle_path.open("xb") as request:
            request.write(b"toggle")

    def resize(self, cols, rows):
        hresult(self.kernel.ResizePseudoConsole(self.handle, Coord(cols, rows)))
        if self.output.screen:
            self.output.screen.resize(cols, rows)

    def wait(self, milliseconds):
        result = self.kernel.WaitForSingleObject(self.process, milliseconds)
        if result == WAIT_TIMEOUT:
            return None
        if result != 0:
            raise C.WinError(C.get_last_error())
        n = W.DWORD()
        require(self.kernel.GetExitCodeProcess(self.process, C.byref(n)))
        return n.value


def exercise(c, *, verify_empty_draft=False):
    if verify_empty_draft:
        # Capability replies must never become text in the input editor.
        c.output.expect(b"preview", also_visible=b"Write a draft...")
    else:
        c.output.expect(b"preview")
    c.write(b"check windows\x0fsecondline")
    c.output.expect(b"lines)")
    c.write(b"\r")
    c.output.expect(b"scripted")
    c.write(b"\x03")
    c.output.expect(b"cancelled")
    c.resize(100, 30)
    c.write(b"another fixture\r")
    c.output.expect(b"succeeded")
    exit_with_escape(c)


def exercise_compact(c, *, verify_draft_cells=False):
    # Start small instead of relying on when Windows delivers a resize event.
    # These markers must come from this console, not the earlier wide session.
    c.output.expect(b"preview")
    c.write(b"compact success\r")
    c.output.expect(b"running")
    c.output.expect(b"succeeded")
    # In the compact composer, Ctrl+O starts a second draft line without
    # submitting. Moving up must reveal the first line again before Enter.
    # Use single tokens so a rendered space need not be a literal byte.
    c.write(b"firstdraft")
    c.output.expect(b"firstdraft", allow_cursor_visibility=True)
    c.write(b"\x0f")
    c.output.expect(b"lines)", allow_cursor_visibility=True)
    c.write(b"seconddraft")
    c.output.expect(b"seconddraft", allow_cursor_visibility=True)
    c.write(b"\x1b[A")
    if verify_draft_cells:
        # OpenTUI may leave both lines visible, so Up can be cursor-only.
        # A new prefix must be inserted in line one, not line two.
        c.write(b"\x1b[Hproof")
        c.output.expect(b"prooffirstdraft")
    else:
        # The single-line compatibility preview scrolls back to line one.
        c.output.expect(b"first", allow_cursor_visibility=True)
    c.write(b"\r")
    c.output.expect(b"running")
    c.write(b"\x03")
    c.output.expect(b"cancelled")
    exit_with_escape(c)


def exercise_compact_palette(c):
    c.output.expect(b"preview")
    c.write(b"draft")
    c.output.expect(b"draft", allow_cursor_visibility=True)
    c.write(b"\x1b[D\x1b[D\x10")
    c.output.expect(b"Ctrl+Home", allow_cursor_visibility=True)
    c.write(b"z")
    c.output.expect(b"matching", allow_cursor_visibility=True)
    # Enter on an empty result must leave the palette open. Ctrl+P then
    # closes it; if Enter closed it instead, Ctrl+P would reopen it and X
    # would go to search. The suffix also checks the original draft/caret.
    c.write(b"\r\x10X")
    c.output.expect(b"Xft", allow_cursor_visibility=True)
    c.write(b"\x1b[H" + b"\x1b[3~" * 6 + b"/help\r")
    c.output.expect(b"Ctrl+End", allow_cursor_visibility=True)
    c.write(b"l\r")
    # A real viewport action returns input to the same composer.
    c.write(b"freshpalette\r")
    c.output.expect(b"running")
    c.output.expect(b"succeeded")
    exit_with_escape(c)


def exercise_opentui_compact_palette(c):
    c.output.expect(b"preview")
    c.write(b"draft")
    c.output.expect(b"draft", allow_cursor_visibility=True)
    c.write(b"\x1b[D\x1b[D\x10")
    c.output.expect(b"Ctrl+Home", allow_cursor_visibility=True)
    c.write(b"z")
    c.output.expect(b"No results found", allow_cursor_visibility=True)
    c.write(b"\r\x10X")
    c.output.expect(b"Xft", allow_cursor_visibility=True)
    c.write(b"\x1b[H" + b"\x1b[3~" * 6 + b"/help\r")
    c.output.expect(b"Ctrl+Home", allow_cursor_visibility=True)
    c.write(b"End\r")
    c.write(b"freshpalette\r")
    c.output.expect(b"running")
    c.output.expect(b"succeeded")
    exit_with_escape(c)


def exercise_compact_thai(c):
    c.output.expect(b"preview")
    # Wait for the base to be painted before delivering the tone-mark key.
    c.write("Lก".encode("utf-8"))
    c.output.expect("ก".encode("utf-8"), allow_cursor_visibility=True)
    c.write("้R".encode("utf-8"))
    c.output.expect(b"R", allow_cursor_visibility=True)

    # Force a fresh paint of the composed cell at a different column.
    # Do not depend on ConPTY re-emitting a cell for an in-place mark.
    c.write(b"\x1b[HQ")
    c.output.expect("QLก้R".encode("utf-8"), allow_cursor_visibility=True)

    # The caret sits between Q and L, not at the end. Wait for a hint
    # that cannot fit at 32 columns before inserting the next character.
    c.resize(80, 24)
    c.output.expect(b"PgUp/PgDn:", allow_cursor_visibility=True)
    c.write(b"K")
    c.output.expect(b"K", allow_cursor_visibility=True)
    c.write(b"\x1b[HB")
    c.output.expect("BQKLก้R".encode("utf-8"), allow_cursor_visibility=True)

    # Go to the end, then Left to the boundary between the cluster and R.
    # After deleting the cluster and inserting X, shift the draft again to
    # repaint L and R; ConPTY can otherwise leave unchanged cells implicit.
    c.write(b"\x1b[F\x1b[D\x7fX")
    c.output.expect(b"X", allow_cursor_visibility=True)
    c.write(b"\x1b[H!")
    c.output.expect(b"!BQKLXR", allow_cursor_visibility=True)
    # No Enter: only the editable draft can satisfy the assertions above.
    exit_with_escape(c)


def exercise_compact_resize(c):
    c.output.expect(b"preview")
    c.write(b"JQ")
    c.output.expect(b"JQ", allow_cursor_visibility=True)
    # Wait for a visible insertion at the start before issuing the resize.
    # The input and resize travel separately; queuing Left alone is not enough.
    c.write(b"\x1b[HA")
    c.output.expect(b"AJQ", allow_cursor_visibility=True)

    c.resize(32, 5)
    c.write(b"X")
    c.output.expect(b"X", allow_cursor_visibility=True)
    # Shift the whole draft so unchanged cells cannot satisfy the assertion.
    # Inserting X after A proves that the pre-resize caret survived too.
    c.write(b"\x1b[HB")
    c.output.expect(b"BAXJQ", allow_cursor_visibility=True)

    c.resize(32, 9)
    c.write(b"K")
    c.output.expect(b"K", allow_cursor_visibility=True)
    c.write(b"\x1b[HC")
    c.output.expect(b"CBKAXJQ", allow_cursor_visibility=True)
    # Neither edit uses Enter; the exact markers have to come from the draft.
    exit_with_escape(c)


def exercise_session_chat(c):
    c.output.expect(b"Workspace captured", allow_wrap=True)
    c.output.expect(b"Recent sessions", allow_wrap=True)
    c.write("ภาษาไทย".encode("utf-8"))
    c.output.expect("ภาษาไทย".encode("utf-8"), allow_cursor_visibility=True)
    c.resize(48, 14)
    # The compact transcript follows its tail, so branding and intro rows may
    # scroll above the viewport. Keep the model readiness and recent-session
    # section visible after resize instead.
    c.output.expect(
        b"No model selected", allow_wrap=True, also_visible=b"Recent sessions"
    )
    c.write(b"\x03")
    if c.wait(5000) != 0:
        raise AssertionError("Windows interactive chat did not exit after Ctrl+C")


def exercise_live_chat(c):
    c.output.expect(b"fixture-model", allow_wrap=True)
    c.write(b"Windows native fixture\r")
    c.output.expect(b"Windows fixture succeeded", allow_wrap=True)
    c.write(b"\x03")
    if c.wait(5000) != 0:
        raise AssertionError("Windows streaming chat did not exit after Ctrl+C")


def exercise_model_picker(c):
    c.output.expect(b"Search models", allow_wrap=True)
    c.write(b"\x1b")
    c.output.expect(b"Workspace captured", allow_wrap=True)
    c.write(b"\x03")
    if c.wait(5000) != 0:
        raise AssertionError("Windows model picker did not return to shared chat")


def exercise_restored_chat(c):
    c.output.expect(b"Recent sessions", allow_wrap=True)
    c.write(b"/sessions\r")
    c.output.expect(b"Search recent sessions", allow_wrap=True)
    c.write(b"\r")
    c.output.expect(b"Windows fixture succeeded", allow_wrap=True)
    c.write(b"\x03")
    if c.wait(5000) != 0:
        raise AssertionError("Windows restored chat did not exit after Ctrl+C")


def exercise_cancelled_chat(c, streamed, release):
    c.output.expect(b"fixture-model", allow_wrap=True)
    c.write(b"Cancel Windows fixture\r")
    if not streamed.wait(timeout=8):
        raise AssertionError("Windows provider did not send its provisional frame")
    c.write(b"\x1b")
    c.output.expect(b"Cancelling", allow_wrap=True)
    release.set()
    c.output.expect(b"Cancelled", allow_wrap=True)
    c.write(b"\x03")
    if c.wait(5000) != 0:
        raise AssertionError("Windows cancelled chat did not restore its terminal")


def exercise_approval_denial(c):
    c.output.expect(b"fixture-model", allow_wrap=True)
    c.write(b"/mode\r")
    c.output.expect(b"Search modes", allow_wrap=True)
    c.write(b"\x1b[A\r")  # The default Plan row is below Build.
    c.write(b"/permissions\r")
    c.output.expect(b"Search permissions", allow_wrap=True)
    c.write(b"\x1b[A\r")  # Select Ask instead of the default Auto preference.
    c.write(b"Request a file change\r")
    c.output.expect(b"Approve workspace change?", allow_wrap=True)
    c.write(b"\x1b")
    c.output.expect(b"Failed", allow_wrap=True)
    c.write(b"\x03")
    if c.wait(5000) != 0:
        raise AssertionError("Windows approval denial did not restore its terminal")


def ping_process_ids(descendant_of=None):
    kernel = C.WinDLL("kernel32", use_last_error=True)
    kernel.CreateToolhelp32Snapshot.restype = W.HANDLE
    kernel.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
    for name in ("Process32FirstW", "Process32NextW"):
        function = getattr(kernel, name)
        function.restype = W.BOOL
        function.argtypes = [W.HANDLE, C.POINTER(ProcessEntry32)]
    kernel.CloseHandle.restype = W.BOOL
    kernel.CloseHandle.argtypes = [W.HANDLE]
    snapshot = kernel.CreateToolhelp32Snapshot(0x00000002, 0)
    if snapshot == W.HANDLE(-1).value:
        raise C.WinError(C.get_last_error())
    try:
        entry = ProcessEntry32()
        entry.size = C.sizeof(entry)
        entries = {}
        if not kernel.Process32FirstW(snapshot, C.byref(entry)):
            if C.get_last_error() == 18:  # no process records
                return set()
            raise C.WinError(C.get_last_error())
        while True:
            entries[int(entry.pid)] = (int(entry.parent_pid), entry.exe.casefold())
            entry.size = C.sizeof(entry)
            if not kernel.Process32NextW(snapshot, C.byref(entry)):
                if C.get_last_error() != 18:
                    raise C.WinError(C.get_last_error())
                break

        def is_descendant(pid):
            seen = {pid}
            parent = entries[pid][0]
            while parent:
                if parent == descendant_of:
                    return True
                if parent in seen or parent not in entries:
                    return False
                seen.add(parent)
                parent = entries[parent][0]
            return False

        return {
            pid for pid, (parent, name) in entries.items()
            if name == "ping.exe" and (
                descendant_of is None or is_descendant(pid)
            )
        }
    finally:
        require(kernel.CloseHandle(snapshot))


def exercise_cancelled_process(c, started_pids):
    c.output.expect(b"fixture-model", allow_wrap=True)
    c.write(b"/mode\r")
    c.output.expect(b"Search modes", allow_wrap=True)
    c.write(b"\x1b[A\r")  # Select Build instead of the default Plan mode.
    c.write(b"/permissions\r")
    c.output.expect(b"Search permissions", allow_wrap=True)
    c.write(b"\x1b[B")  # Move from the default Auto preference to Full Access.
    c.output.expect(b"Full runs without a sandbox", allow_wrap=True)
    c.write(b"\r")
    c.write(b"Cancel Windows process fixture\r")
    deadline = monotonic() + 8
    while monotonic() < deadline:
        started = ping_process_ids(descendant_of=c.pid)
        if started:
            if len(started) != 1:
                raise AssertionError(f"Windows fixture found multiple descendant ping processes: {started}")
            started_pids.append(next(iter(started)))
            break
        sleep(0.05)
    if not started_pids:
        raise AssertionError("Windows TUI did not start the explicitly authorized ping process")
    c.output.expect(b"Ctrl+Shift+D details", allow_wrap=True)
    c.toggle_tool_details()
    c.output.expect(b"TTL=", allow_wrap=True)
    c.write(b"\x1b")
    c.output.expect(b"Cancelling", allow_wrap=True)
    c.output.expect(b"Cancelled", allow_wrap=True)
    c.write(b"\x03")
    if c.wait(5000) != 0:
        raise AssertionError("Windows process cancellation did not restore its terminal")


def exit_with_escape(c):
    c.write(b"\x1b")
    if c.wait(5000) != 0:
        raise AssertionError("ConPTY child did not exit successfully after Escape")


def console_handle(fd):
    import msvcrt

    return msvcrt.get_osfhandle(fd)


def input_mode(kernel, handle):
    value = W.DWORD()
    require(kernel.GetConsoleMode(handle, C.byref(value)))
    return value.value


def write_console(k, output, text):
    written = W.DWORD()
    require(k.WriteConsoleW(output, text, len(text), C.byref(written), None))
    if written.value != len(text):
        raise AssertionError("short Win32 host control write")


def write_detail_toggle(k, source):
    # ConPTY's legacy VT input cannot encode Shift+Ctrl+D. Inject the equivalent
    # native console key event so the real Windows input decoder handles it.
    state = LEFT_CTRL_PRESSED | SHIFT_PRESSED
    records = (InputRecord * 2)()
    for record, down in zip(records, (1, 0)):
        record.kind = 1  # KEY_EVENT
        record.key.down = down
        record.key.repeat = 1
        record.key.vk = ord("D")
        record.key.scan = 0x20
        record.key.char = ord("d") if down else 0
        record.key.state = state
    written = W.DWORD()
    require(k.WriteConsoleInputW(source, records, len(records), C.byref(written)))
    if written.value != len(records):
        raise AssertionError("Win32 console did not accept the complete details shortcut")


def capture_thai_input(k, source, output, original):
    # Match the console flags used during TUI input without invoking it.
    raw = original & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT)
    require(k.SetConsoleMode(source, raw))
    try:
        write_console(k, output, "input-probe-ready\r\n")
        for label, scalar, sentinel in (("base", 0x0E01, "A"), ("mark", 0x0E49, "R")):
            for _ in range(64):
                record = InputRecord()
                read = W.DWORD()
                require(k.ReadConsoleInputW(source, C.byref(record), 1, C.byref(read)))
                if read.value != 1:
                    raise AssertionError("short Win32 input control read")
                if record.kind != 1:
                    continue
                key = record.key
                if key.char == scalar:
                    # Only fixed synthetic fixture characters reach logs.
                    write_console(k, output, f"{label}:{key.vk:04x}:{key.down}:{key.state:08x}\r\n")
                if key.char == ord(sentinel) and key.down:
                    break
            else:
                raise AssertionError("Win32 input control did not see its sentinel")
            write_console(k, output, f"{label}-probe-done\r\n")
    finally:
        require(k.SetConsoleMode(source, original))


def run_console_child(binary, *, child_args=(), no_echo=False, thai_control=False,
                      opentui_preview=False, default_entrypoint=False, detail_toggle_path=None):
    # A process can be attached to ConPTY while inheriting the CI runner's
    # redirected standard streams. Open the attached console devices explicitly
    # for the TUI; keep its production is_terminal() checks intact.
    flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
    with ExitStack() as devices:
        console_in = os.open("CONIN$", flags)
        devices.callback(os.close, console_in)
        console_out = os.open("CONOUT$", flags)
        devices.callback(os.close, console_out)
        kernel = configure_kernel()
        handle = console_handle(console_in)
        output_handle = console_handle(console_out)
        original_output = input_mode(kernel, output_handle) if opentui_preview else None
        original = input_mode(kernel, handle)
        expected = original
        if no_echo:
            expected = (original | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & ~ENABLE_ECHO_INPUT
            require(kernel.SetConsoleMode(handle, expected))
        detail_stop = Event()
        detail_errors = []
        detail_worker = None
        try:
            if thai_control:
                # Compare with the Win32 console API directly, without input
                # processing or the TUI renderer in the path.
                write_console(kernel, output_handle, THAI_OUTPUT_CONTROL + "\r\n")
                capture_thai_input(kernel, handle, output_handle, expected)
            if input_mode(kernel, handle) != expected:
                raise AssertionError("ConPTY input mode differs from the requested baseline")
            if detail_toggle_path is not None:
                request_path = Path(detail_toggle_path)

                def wait_for_detail_toggle():
                    while not detail_stop.wait(0.01):
                        try:
                            request_path.unlink()
                        except (FileNotFoundError, PermissionError):
                            continue
                        try:
                            write_detail_toggle(kernel, handle)
                        except Exception as error:
                            detail_errors.append(error)
                        return

                detail_worker = Thread(target=wait_for_detail_toggle, daemon=True)
                detail_worker.start()
            result = subprocess.run(
                [str(binary), *(() if default_entrypoint else ("--take-terminal",)), *child_args],
                stdin=console_in,
                stdout=console_out,
                stderr=console_out,
                timeout=55,
                check=False,
            )
            actual = input_mode(kernel, handle)
            if actual != expected:
                raise AssertionError(
                    f"ConPTY input mode changed after exit: expected {expected:#x}, got {actual:#x}"
                )
            if original_output is not None:
                actual_output = input_mode(kernel, output_handle)
                if actual_output != original_output:
                    raise AssertionError(
                        f"ConPTY output mode changed after exit: expected {original_output:#x}, got {actual_output:#x}"
                    )
            return result.returncode
        finally:
            detail_stop.set()
            if detail_worker is not None:
                detail_worker.join(timeout=1)
            if no_echo:
                require(kernel.SetConsoleMode(handle, original))
            if detail_worker is not None and detail_worker.is_alive():
                raise AssertionError("Win32 details-key watcher did not stop")
            if detail_errors:
                raise AssertionError(f"Win32 details-key injection failed: {detail_errors!r}")


def attach_process(k, binary, hpc, resources, *, child_args, no_echo, thai_control,
                   opentui_preview, default_entrypoint, detail_toggle_path=None):
    size = C.c_size_t()
    k.InitializeProcThreadAttributeList(None, 1, 0, C.byref(size))
    if not size.value:
        raise C.WinError(C.get_last_error())
    buf = C.create_string_buffer(size.value)
    require(k.InitializeProcThreadAttributeList(buf, 1, 0, C.byref(size)))
    resources.callback(k.DeleteProcThreadAttributeList, buf)
    # For PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, lpValue is the HPCON itself.
    require(k.UpdateProcThreadAttribute(buf, 0, PSEUDOCONSOLE,
                                       hpc, C.sizeof(hpc), None, None))
    startup = StartupInfoEx()
    startup.startup.cb = C.sizeof(startup)
    startup.attrs = C.cast(buf, C.c_void_p)
    proc = ProcessInfo()
    launcher = [sys.executable, str(Path(__file__).resolve()), "--console-child", str(binary)]
    for argument in child_args:
        launcher.append(f"--child-arg={argument}")
    if no_echo:
        launcher.append("--no-echo")
    if thai_control:
        launcher.append("--thai-console-control")
    if opentui_preview:
        launcher.append("--opentui-preview")
    if default_entrypoint:
        launcher.append("--default-entrypoint")
    if detail_toggle_path is not None:
        launcher.append(f"--console-detail-toggle={detail_toggle_path}")
    command = C.create_unicode_buffer(subprocess.list2cmdline(launcher))
    require(k.CreateProcessW(sys.executable, command, None, None, False,
                             EXTENDED_STARTUPINFO_PRESENT, None, None,
                             C.byref(startup), C.byref(proc)))
    k.CloseHandle(proc.thread)
    resources.callback(k.CloseHandle, proc.process)
    return proc.process


def drain_pipe(k, handle, output, draining):
    storage = C.create_string_buffer(CHUNK)
    n = W.DWORD()
    while (ok := k.ReadFile(handle, storage, len(storage), C.byref(n), None)):
        if not n.value:
            break
        if not draining.is_set():
            try:
                output.chunks.put_nowait(storage.raw[:n.value])
            except Full:
                # Preserve the first meaningful error and keep draining the pipe.
                output.drain()
                output.chunks.put_nowait(OSError("ConPTY output queue overflow"))
                draining.set()
    if not draining.is_set():
        err = C.get_last_error()
        if ok or err in (109, 232):  # broken pipe or pipe closing
            terminal = None
        else:
            terminal = C.WinError(err)
        try:
            output.chunks.put_nowait(terminal)
        except Full:
            output.drain()
            output.chunks.put_nowait(OSError("ConPTY output queue overflow at EOF"))


def run(binary, exercise_case=exercise, *, child_args=(), cols=80, rows=24, no_echo=False,
        thai_control=False, opentui_preview=False, default_entrypoint=False, detail_toggle=False):
    kernel = configure_kernel()
    output = Output(cols, rows, replay_screen=opentui_preview)
    draining = Event()
    with ExitStack() as resources:
        detail_toggle_path = None
        if detail_toggle:
            detail_dir = resources.enter_context(TemporaryDirectory(prefix="rejentt-tui-detail-input-"))
            detail_toggle_path = Path(detail_dir) / "toggle"

        def pipe():
            read, write = W.HANDLE(), W.HANDLE()
            require(kernel.CreatePipe(C.byref(read), C.byref(write), None, 0))
            for handle in (read, write):
                def close(h=handle):
                    if h.value:
                        kernel.CloseHandle(h)
                        h.value = None
                resources.callback(close)
            return read, write

        con_in, input_write = pipe()
        output_read, con_out = pipe()
        hpc = W.HANDLE()
        hresult(kernel.CreatePseudoConsole(Coord(cols, rows), con_in, con_out, 0, C.byref(hpc)))
        reader = Thread(target=drain_pipe, args=(kernel, output_read, output, draining), daemon=True)
        reader.start()
        console = None
        try:
            for copy in (con_in, con_out):
                kernel.CloseHandle(copy)
                copy.value = None
            process = attach_process(kernel, binary, hpc, resources, child_args=child_args,
                                     no_echo=no_echo, thai_control=thai_control,
                                     opentui_preview=opentui_preview,
                                     default_entrypoint=default_entrypoint,
                                     detail_toggle_path=detail_toggle_path)
            console = Console(kernel, input_write, hpc, process, output, detail_toggle_path)
            if thai_control:
                print(f"Windows ConPTY control: {sys.getwindowsversion()}", flush=True)
                output.expect(THAI_OUTPUT_CONTROL.encode("utf-8"), allow_cursor_visibility=True, raw=True)
                print("Windows ConPTY control: direct Win32 Thai mark rendered", flush=True)
                output.expect(b"input-probe-ready", raw=True)
                for keys, done in (("กA", b"base-probe-done"), ("้R", b"mark-probe-done")):
                    console.write(keys.encode("utf-8"))
                    observed = output.expect(done, raw=True)
                    records = re.findall(rb"(?:base|mark):[0-9a-f]{4}:[01]:[0-9a-f]{8}", observed)
                    print(f"Windows ConPTY input control VK/down/state: {done!r} {records!r}",
                          flush=True)
            exercise_case(console)
        finally:
            # Keep consuming output through pseudoconsole teardown to avoid a full
            # output pipe blocking ClosePseudoConsole on older Windows releases.
            draining.set()
            output.drain()
            try:
                if console is not None and console.wait(0) is None:
                    require(kernel.TerminateProcess(console.process, 1))
                    if console.wait(5000) is None:
                        raise AssertionError("ConPTY child did not terminate after cleanup")
            finally:
                kernel.ClosePseudoConsole(hpc)
                reader.join(timeout=5)
            if reader.is_alive():
                raise AssertionError("ConPTY output pipe did not close after teardown")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cli", type=Path, help="installed CLI beside the TUI")
    parser.add_argument("--keyboard-probe", type=Path)
    parser.add_argument("--opentui-preview", action="store_true", help="verify the isolated OpenTUI companion")
    parser.add_argument("--console-child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--console-detail-toggle", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--default-entrypoint", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--child-arg", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("--no-echo", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--thai-console-control", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("this test requires a native Windows runner")
    binary = args.binary.resolve(strict=True)
    if args.console_child:
        raise SystemExit(run_console_child(binary, child_args=args.child_arg, no_echo=args.no_echo,
                                           thai_control=args.thai_console_control,
                                           opentui_preview=args.opentui_preview,
                                           default_entrypoint=args.default_entrypoint,
                                           detail_toggle_path=args.console_detail_toggle))
    if args.keyboard_probe is not None:
        def check_keyboard_probe(c):
            c.output.expect(b"Windows keyboard records verified")
            if c.wait(5000) != 0:
                raise AssertionError("native keyboard probe failed")

        run(args.keyboard_probe.resolve(strict=True), check_keyboard_probe, no_echo=True)
        print("Windows Win32: Unicode, AltGr, shortcuts, and no duplicate key-up text verified")
    native = {"opentui_preview": args.opentui_preview}
    run(binary, lambda c: exercise(c, verify_empty_draft=args.opentui_preview), **native)
    print("Windows ConPTY: streaming, Ctrl+C cancellation, resize, and Escape exit verified")
    run(binary, lambda c: exercise_compact(c, verify_draft_cells=args.opentui_preview),
        cols=32, rows=9, no_echo=True, **native)
    print("Windows ConPTY 32x9: ready, running, succeeded, cancelled and Escape exit verified")
    print("Windows ConPTY 32x9: multiline draft stays editable before submission")
    print("Windows ConPTY: original default and echo-disabled input modes restored exactly")
    if args.opentui_preview:
        print("Windows ConPTY: original output mode restored exactly")
    palette = exercise_opentui_compact_palette if args.opentui_preview else exercise_compact_palette
    run(binary, palette, cols=32, rows=9, no_echo=True, **native)
    print("Windows ConPTY 32x9: palette filtering and draft/caret restoration verified")
    run(binary, exercise_compact_thai, cols=32, rows=9, no_echo=True, thai_control=True, **native)
    print("Windows ConPTY: Thai draft and caret survive widening before grapheme deletion")
    run(binary, exercise_compact_resize, cols=32, rows=9, no_echo=True, **native)
    print("Windows ConPTY 32x9: draft and caret preserved after shrinking to five rows and back")
    with TemporaryDirectory(prefix="rejentt-tui-chat-data-") as app_data:
        os.environ["APPDATA"] = app_data
        os.environ["LOCALAPPDATA"] = app_data
        with TemporaryDirectory(prefix="rejentt-tui-chat-workspace-") as workspace:
            run(binary, exercise_session_chat, child_args=("--chat", workspace), **native)
            run(binary, exercise_model_picker, child_args=("--pick-model",), **native)
            if args.cli is not None:
                run(args.cli.resolve(strict=True), exercise_session_chat,
                    child_args=("--chat", workspace), **native)
                run(args.cli.resolve(strict=True), exercise_session_chat,
                    default_entrypoint=True, **native)
    print("Windows ConPTY: installed interactive chat accepts Unicode, resize and Ctrl+C")
    if args.opentui_preview:
        with TemporaryDirectory(prefix="rejentt-tui-live-data-") as app_data, \
             TemporaryDirectory(prefix="rejentt-tui-live-workspace-") as workspace:
            for name in ("APPDATA", "LOCALAPPDATA", "HOME", "USERPROFILE"):
                os.environ[name] = app_data
            config = Path(workspace) / "model-config.toml"
            document = Path(workspace) / "fixture.txt"
            config.write_text('provider = "ollama"\nmodel = "fixture-model"\n', encoding="utf-8")
            document.write_text("Windows native read fixture", encoding="utf-8")
            os.environ["REJENTT_CONFIG"] = str(config)
            replies = [("read_file", {"path": document.name}),
                       ("complete_task", {"result": "Windows fixture succeeded"})]
            with OllamaFixture(replies, port=11434, expected_streaming=True,
                               expected_messages=[("Windows native fixture",),
                                                  ("Windows native read fixture",)]) as provider:
                errors = []
                def serve():
                    try:
                        provider.step(2, expected_metadata_requests=1)
                    except Exception as error:
                        errors.append(error)
                worker = Thread(target=serve, daemon=True)
                worker.start()
                run(binary, exercise_live_chat, child_args=("--chat", workspace), **native)
                worker.join(timeout=15)
                if worker.is_alive() or errors or provider.request_count != 2:
                    raise AssertionError(f"Windows streaming fixture failed: {errors!r}")
            run(binary, exercise_restored_chat, child_args=("--chat", workspace), **native)
            denied = Path(workspace) / "denied.txt"
            with OllamaFixture([("create_file", {"path": denied.name,
                                                 "contents": "must not be written"})],
                               port=11434, expected_streaming=True) as provider:
                errors = []
                def serve_approval():
                    try:
                        provider.step(1, expected_metadata_requests=1)
                    except Exception as error:
                        errors.append(error)
                worker = Thread(target=serve_approval, daemon=True)
                worker.start()
                run(binary, exercise_approval_denial, child_args=("--chat", workspace), **native)
                worker.join(timeout=15)
                if worker.is_alive() or errors or denied.exists():
                    raise AssertionError(f"Windows approval denial failed: {errors!r}")
            streamed, release = Event(), Event()
            with OllamaFixture([("complete_task", {"result": "must not settle"})],
                               port=11434, expected_streaming=True) as provider:
                provider.before_reply = lambda _: setattr(provider, "cancel_before_reply", lambda: None)
                def hold_stream_item():
                    streamed.set()
                    release.wait(timeout=20)
                provider.after_stream_item = hold_stream_item
                errors = []
                def serve_cancel():
                    try:
                        provider.step(1, expected_metadata_requests=1)
                    except Exception as error:
                        errors.append(error)
                worker = Thread(target=serve_cancel, daemon=True)
                worker.start()
                try:
                    run(binary, lambda c: exercise_cancelled_chat(c, streamed, release),
                        child_args=("--chat", workspace), **native)
                finally:
                    release.set()
                worker.join(timeout=15)
                if worker.is_alive() or errors:
                    raise AssertionError(f"Windows cancellation fixture failed: {errors!r}")
            started_pids = []
            with OllamaFixture(
                [("exec_command", {"executable": "ping.exe", "argv": ["-n", "30", "127.0.0.1"]})],
                port=11434,
                expected_streaming=True,
            ) as provider:
                errors = []

                def serve_process():
                    try:
                        provider.step(1, expected_metadata_requests=1)
                    except Exception as error:
                        errors.append(error)

                worker = Thread(target=serve_process, daemon=True)
                worker.start()
                run(binary, lambda c: exercise_cancelled_process(c, started_pids),
                    child_args=("--chat", workspace), detail_toggle=True, **native)
                worker.join(timeout=15)
                if worker.is_alive() or errors:
                    raise AssertionError(f"Windows process cancellation fixture failed: {errors!r}")
            process_id = started_pids[0]
            deadline = monotonic() + 8
            while process_id in ping_process_ids() and monotonic() < deadline:
                sleep(0.05)
            if process_id in ping_process_ids():
                raise AssertionError("cancelled Windows TUI process remained alive after session cleanup")
            if document.read_text(encoding="utf-8") != "Windows native read fixture":
                raise AssertionError("Windows read fixture changed")
        print("Windows ConPTY: installed chat streamed a read, restored history, denied an approval, cancelled a turn and cleaned up an authorized process")


if __name__ == "__main__":
    main()
