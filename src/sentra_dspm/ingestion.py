"""Tier 0: Streaming CSV ingestion, delimiter/encoding handling, and column profiling."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

NULL_SENTINELS: frozenset[str] = frozenset(
    {"", "null", "none", "n/a", "na", "nan", "nil", "-", "--", "unknown"}
)


@dataclass
class ColumnStats:
    """Running statistics gathered while streaming a CSV file."""

    name: str
    index: int
    non_empty_count: int = 0
    total_char_length: int = 0
    max_char_length: int = 0
    multi_word_count: int = 0
    samples: list[str] = field(default_factory=list)

    @property
    def avg_char_length(self) -> float:
        if self.non_empty_count == 0:
            return 0.0
        return self.total_char_length / self.non_empty_count

    @property
    def is_likely_free_text(self) -> bool:
        """Heuristic: long average text or high multi-word length indicates free text."""
        if self.non_empty_count == 0:
            return False
        if self.avg_char_length >= 45.0:
            return True
        return self.max_char_length >= 80 and (self.multi_word_count / self.non_empty_count) >= 0.4


def is_null_like(value: str | None) -> bool:
    """Return True if a cell value is empty or a standard null placeholder."""
    if value is None:
        return True
    return value.strip().lower() in NULL_SENTINELS


def _detect_encoding(file_path: Path) -> str:
    """Try UTF-8 with BOM first, falling back to Latin-1 for messy real-world CSVs."""
    raw = file_path.read_bytes()[:65536]
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            raw.decode(enc)
            return enc
        except UnicodeDecodeError:
            continue
    return "latin-1"


def _sniff_dialect(sample_text: str) -> type[csv.Dialect] | csv.Dialect:
    """Detect CSV delimiter safely, defaulting to standard comma-separated."""
    try:
        sniffer = csv.Sniffer()
        return sniffer.sniff(sample_text, delimiters=",;\t|")
    except csv.Error:
        return csv.excel


def _normalize_headers(raw_headers: list[str]) -> list[str]:
    """Ensure every column has a unique, non-empty name."""
    seen: dict[str, int] = {}
    headers: list[str] = []
    for idx, h in enumerate(raw_headers):
        name = h.strip() if h and h.strip() else f"col_{idx}"
        if name in seen:
            seen[name] += 1
            name = f"{name}_{seen[name]}"
        else:
            seen[name] = 0
        headers.append(name)
    return headers


def iter_csv_chunks(
    file_path: str | Path,
    chunk_size: int = 5000,
) -> tuple[list[str], Iterator[list[tuple[int, list[str]]]]]:
    """Open a CSV file and return (headers, chunk_iterator).

    Each chunk yields tuples of (1-based data row_index, padded row values).
    """
    path = Path(file_path)
    encoding = _detect_encoding(path)

    with path.open("r", encoding=encoding, newline="") as probe:
        sample = probe.read(8192)
    dialect = _sniff_dialect(sample)

    # Peek header row
    with path.open("r", encoding=encoding, newline="") as f:
        reader = csv.reader(f, dialect)
        first_row = next(reader, None)
        if first_row is None:
            return [], iter([])
        headers = _normalize_headers(first_row)

    def _chunk_generator() -> Iterator[list[tuple[int, list[str]]]]:
        num_cols = len(headers)
        with path.open("r", encoding=encoding, newline="") as f:
            reader = csv.reader(f, dialect)
            next(reader, None)  # skip header
            chunk: list[tuple[int, list[str]]] = []
            for row_idx, row in enumerate(reader, start=1):
                if len(row) < num_cols:
                    row = row + [""] * (num_cols - len(row))
                elif len(row) > num_cols:
                    row = row[:num_cols]
                chunk.append((row_idx, row))
                if len(chunk) >= chunk_size:
                    yield chunk
                    chunk = []
            if chunk:
                yield chunk

    return headers, _chunk_generator()


def iter_csv_string_chunks(
    csv_text: str,
    chunk_size: int = 5000,
) -> tuple[list[str], Iterator[list[tuple[int, list[str]]]]]:
    """Convenience helper for scanning CSV content directly from an in-memory string."""
    dialect = _sniff_dialect(csv_text[:8192])
    reader = csv.reader(io.StringIO(csv_text), dialect)
    first_row = next(reader, None)
    if first_row is None:
        return [], iter([])
    headers = _normalize_headers(first_row)
    num_cols = len(headers)

    def _gen() -> Iterator[list[tuple[int, list[str]]]]:
        chunk: list[tuple[int, list[str]]] = []
        for row_idx, row in enumerate(reader, start=1):
            if len(row) < num_cols:
                row = row + [""] * (num_cols - len(row))
            elif len(row) > num_cols:
                row = row[:num_cols]
            chunk.append((row_idx, row))
            if len(chunk) >= chunk_size:
                yield chunk
                chunk = []
        if chunk:
            yield chunk

    return headers, _gen()
