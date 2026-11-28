"""A minimal PDF writer for text reports. No dependencies.

Supports headings, body text, monospaced lines (for hashes) and automatic page
breaks. Text is limited to Latin-1; anything else is replaced with '?', which is
fine for reports whose variable content is filenames, hashes and usernames.
"""

from dataclasses import dataclass, field

PAGE_WIDTH, PAGE_HEIGHT = 595, 842  # A4 in points
MARGIN = 50
_FONTS = {"body": ("F1", 10), "bold": ("F2", 10), "h1": ("F2", 16), "h2": ("F2", 12), "mono": ("F3", 8)}
# Rough average glyph widths as a fraction of font size, for wrapping.
_WIDTH_FACTOR = {"F1": 0.5, "F2": 0.55, "F3": 0.6}


def _escape(text: str) -> str:
    safe = text.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, font: str, size: int) -> list[str]:
    max_chars = max(10, int((PAGE_WIDTH - 2 * MARGIN) / (size * _WIDTH_FACTOR[font])))
    lines: list[str] = []
    for paragraph in text.split("\n"):
        line = ""
        for word in paragraph.split(" "):
            while len(word) > max_chars:  # hashes and long names: hard-break
                if line:
                    lines.append(line)
                    line = ""
                lines.append(word[:max_chars])
                word = word[max_chars:]
            candidate = f"{line} {word}" if line else word
            if len(candidate) > max_chars:
                lines.append(line)
                line = word
            else:
                line = candidate
        lines.append(line)
    return lines


@dataclass
class PdfDocument:
    title: str
    _pages: list[list[str]] = field(default_factory=lambda: [[]])
    _y: float = PAGE_HEIGHT - MARGIN

    def _ensure_room(self, height: float) -> None:
        if self._y - height < MARGIN + 20:
            self._pages.append([])
            self._y = PAGE_HEIGHT - MARGIN

    def text(self, value: str, style: str = "body", space_after: float = 4) -> None:
        font, size = _FONTS[style]
        leading = size * 1.35
        for line in _wrap(value, font, size):
            self._ensure_room(leading)
            self._y -= leading
            self._pages[-1].append(
                f"BT /{font} {size} Tf {MARGIN} {self._y:.1f} Td ({_escape(line)}) Tj ET"
            )
        self._y -= space_after

    def heading(self, value: str, level: int = 2) -> None:
        self._ensure_room(40)
        self._y -= 8
        self.text(value, "h1" if level == 1 else "h2", space_after=6)

    def rule(self) -> None:
        self._ensure_room(10)
        self._y -= 4
        self._pages[-1].append(
            f"0.7 G {MARGIN} {self._y:.1f} m {PAGE_WIDTH - MARGIN} {self._y:.1f} l S 0 G"
        )
        self._y -= 6

    def render(self) -> bytes:
        objects: list[bytes] = []

        def add(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        catalog = add(b"")  # filled in once the page tree number is known
        pages_obj = add(b"")
        fonts = {
            "F1": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"),
            "F2": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"),
            "F3": add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>"),
        }
        font_dict = " ".join(f"/{name} {num} 0 R" for name, num in fonts.items())
        page_numbers = []
        total = len(self._pages)
        for index, ops in enumerate(self._pages, start=1):
            footer = (
                f"BT /F1 8 Tf {MARGIN} 30 Td ({_escape(self.title)} - page {index} of {total}) Tj ET"
            )
            stream = "\n".join([*ops, footer]).encode("latin-1")
            content = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
            page_numbers.append(
                add(
                    (
                        f"<< /Type /Page /Parent {pages_obj} 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] "
                        f"/Resources << /Font << {font_dict} >> >> /Contents {content} 0 R >>"
                    ).encode()
                )
            )
        kids = " ".join(f"{n} 0 R" for n in page_numbers)
        objects[pages_obj - 1] = f"<< /Type /Pages /Kids [{kids}] /Count {total} >>".encode()
        objects[catalog - 1] = f"<< /Type /Catalog /Pages {pages_obj} 0 R >>".encode()
        info = add(f"<< /Title ({_escape(self.title)}) /Producer (ForensicVault) >>".encode())

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
        for offset in offsets:
            out += f"{offset:010d} 00000 n \n".encode()
        out += (
            f"trailer\n<< /Size {len(objects) + 1} /Root {catalog} 0 R /Info {info} 0 R >>\n"
            f"startxref\n{xref}\n%%EOF\n"
        ).encode()
        return bytes(out)
