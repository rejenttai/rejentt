"""Unicode-aware replay of terminal frames emitted by the native OpenTUI renderer."""

import codecs
import re
from unicodedata import combining, east_asian_width


class StatusScreen:
    """Replay visible cells so a cursor skip can retain an unchanged letter."""

    control = re.compile(
        r"\x1b\[([0-?]*)([ -/]*)([@-~])"
        r"|\x1b\][\s\S]*?(?:\x07|\x1b\\)"
        r"|\x1b(?:P|_|\^|X)[\s\S]*?\x1b\\"
        r"|\x1b[78=>]"
    )
    max_control_string = 65536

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
                    if len(self.pending) > self.max_control_string:
                        raise AssertionError("unexpected unbounded console control sequence")
                    return
                i = match.end()
                params, _, final = match.groups()
                if final is None:
                    if len(match[0]) > self.max_control_string and match[0] not in ("\x1b7", "\x1b8", "\x1b=", "\x1b>"):
                        raise AssertionError("terminal control string exceeded its fixture limit")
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

    def row_text(self, row):
        return "".join(
            self.cells.get((row, column), self.empty)[0]
            for column in range(1, self.cols + 1)
        ).rstrip()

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
