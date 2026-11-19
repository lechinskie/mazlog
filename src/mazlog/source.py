"""The log being analyzed, read piece by piece.

A LogSource never holds the whole log as text. `scan` reads it once to find the encoding, count the lines
and note where every piece of about 64 KB starts; after that `blocks` reads it in sequence and `source[i]`
fetches single lines, which is how the Verifier and the evidence get the original text.
"""

from __future__ import annotations

import codecs
import os
from bisect import bisect_right
from pathlib import Path
from typing import BinaryIO, Iterator

PIECE = 1 << 16  # bytes read at a time
PIECES_CACHED = 64
LONG_LINE = 1 << 22  # characters without "\n" after which other line endings are looked for


class LogSource:
    """A log file, or log data already in memory (bytes)."""

    def __init__(self, data: bytes | str | os.PathLike):
        if isinstance(data, str):
            data = data.encode()
        self.data: bytes | None = data if isinstance(data, bytes) else None
        self.path: Path | None = None if isinstance(data, bytes) else Path(data)
        self.size = len(self.data) if self.path is None else self.path.stat().st_size
        self.encoding = "utf-8"
        self.lines = 0
        self._first_line: list[int] = []  # per piece: number of its first line (0-based) and byte offset
        self._offset: list[int] = []
        self._cache: dict[int, list[str]] = {}
        self._file: BinaryIO | None = None

    def start(self, n: int) -> bytes:
        """The first `n` bytes."""
        if self.data is not None:
            return self.data[:n]
        with self.path.open("rb") as fh:
            return fh.read(n)

    def _chunks(self) -> Iterator[bytes]:
        if self.data is not None:
            for i in range(0, len(self.data), PIECE):
                yield self.data[i:i + PIECE]
        else:
            with self.path.open("rb") as fh:
                while chunk := fh.read(PIECE):
                    yield chunk

    def _pieces(self) -> Iterator[tuple[int, list[str]]]:
        """(byte offset, lines) for consecutive runs of whole lines; splits exactly like str.splitlines."""
        decoder = codecs.getincrementaldecoder(self.encoding)()
        single_byte = self.encoding == "latin-1"
        offset, held, limit = 0, 0, LONG_LINE
        parts: list[str] = []  # text after the last line end found so far
        for chunk in self._chunks():
            new = decoder.decode(chunk)
            cut = new.rfind("\n") + 1
            if cut:
                whole, rest = "".join(parts) + new[:cut], new[cut:]
            else:
                parts.append(new)
                held += len(new)
                if held <= limit:
                    continue
                # no "\n" for a long stretch: the last line may be unfinished, the ones before it are whole
                text = "".join(parts)
                cut = len(text) - len(text.splitlines(keepends=True)[-1])
                if not cut:
                    parts, limit = [text], 2 * held
                    continue
                whole, rest = text[:cut], text[cut:]
            parts, held, limit = [rest], len(rest), LONG_LINE
            yield offset, whole.splitlines()
            offset += len(whole) if single_byte or whole.isascii() else len(whole.encode(self.encoding))
        tail = "".join(parts) + decoder.decode(b"", final=True)
        if tail:
            yield offset, tail.splitlines()

    def scan(self) -> None:
        """Find the encoding (UTF-8, or Latin-1 if any byte is not valid UTF-8), count the lines and index
        the pieces."""
        for encoding in ("utf-8", "latin-1"):
            self.encoding = encoding
            self.lines, self._first_line, self._offset = 0, [], []
            try:
                for offset, lines in self._pieces():
                    self._first_line.append(self.lines)
                    self._offset.append(offset)
                    self.lines += len(lines)
            except UnicodeDecodeError:
                continue
            return

    def head(self, n: int) -> list[str]:
        """The first `n` lines."""
        out: list[str] = []
        for _, lines in self._pieces():
            out += lines
            if len(out) >= n:
                break
        return out[:n]

    def blocks(self, size: int) -> Iterator[list[str]]:
        """The lines in order, `size` at a time."""
        block: list[str] = []
        total = 0
        for _, lines in self._pieces():
            total += len(lines)
            block += lines
            while len(block) >= size:
                yield block[:size]
                block = block[size:]
        if block:
            yield block
        if total != self.lines:
            raise OSError("the log changed while it was being analyzed")

    def __len__(self) -> int:
        return self.lines

    def __getitem__(self, i: int) -> str:
        if not 0 <= i < self.lines:
            raise IndexError(i)
        piece = bisect_right(self._first_line, i) - 1
        lines = self._cache.get(piece)
        if lines is None:
            if len(self._cache) >= PIECES_CACHED:
                self._cache.pop(next(iter(self._cache)))
            lines = self._cache[piece] = self._read_piece(piece)
        return lines[i - self._first_line[piece]]

    def _read_piece(self, piece: int) -> list[str]:
        start = self._offset[piece]
        end = self._offset[piece + 1] if piece + 1 < len(self._offset) else self.size
        if self.data is not None:
            raw = self.data[start:end]
        else:
            if self._file is None:
                self._file = self.path.open("rb")
            self._file.seek(start)
            raw = self._file.read(end - start)
        return raw.decode(self.encoding).splitlines()

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None


def is_gzip(path: os.PathLike) -> bool:
    """True if the file starts with the gzip magic number."""
    with open(path, "rb") as fh:
        return fh.read(2) == b"\x1f\x8b"


def gunzip(path: os.PathLike, target: os.PathLike, max_bytes: int) -> None:
    """Decompress the gzip file `path` into `target`. Raises ValueError when the result would exceed
    `max_bytes` or the file is not valid gzip."""
    import gzip
    import zlib

    written = 0
    try:
        with gzip.open(path, "rb") as src, open(target, "wb") as dst:
            while chunk := src.read(PIECE * 16):
                written += len(chunk)
                if written > max_bytes:
                    raise ValueError(f"the decompressed log is larger than {max_bytes // 1048576} MB")
                dst.write(chunk)
    except (OSError, EOFError, zlib.error) as err:
        raise ValueError(f"not a valid gzip file ({err})") from None
