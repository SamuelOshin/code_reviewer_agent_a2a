# app/utils/diff_chunker.py

"""Split a unified diff into prompt-sized chunks (P2-07).

The findings prompts hold at most `max_chars` of diff. Before P2-07 the diff was cut
at that size, so the LLM never saw most of a real PR. Now the diff is split into
chunks the LLM reviews one by one:

- whole files are packed together while they fit;
- a file that is too big is split at hunk (`@@`) boundaries, and each piece repeats
  the file's header lines so the model still knows which file it is reading;
- a hunk that is too big is split by lines, and a line that is too big by characters;
  each later piece of a split hunk gets a `@@ ... @@ (continued)` header with the
  right line numbers, so findings there still point at real lines.

`max_chunks` bounds the cost of one review. Whatever does not fit is reported, never
silently dropped: `chars_reviewed` counts the original diff text that went into a
chunk (repeated headers are not counted twice), and `files_not_fully_reviewed` counts
files that are missing all or part of their text.
"""

import re
from dataclasses import dataclass

from app.utils.rule_filters import is_doc_file, is_test_file

_FILE_START = "diff --git "
# Lines end at "\n" only, as in git. str.splitlines also breaks at U+2028, form
# feeds and lone "\r", which would shift continuation line numbers (P2-07).
_LINE_RE = re.compile(r"[^\n]*\n|[^\n]+")
_HUNK_RE = re.compile(r"^@@ -([0-9]+)(?:,[0-9]+)? \+([0-9]+)(?:,[0-9]+)? @@")
_DIFF_GIT_PATH_RE = re.compile(r"^diff --git a/.+? b/(.+)$")
_EVAL_DIR_NAMES: frozenset[str] = frozenset({"eval", "evals"})
# Room kept in each piece of a split hunk for its continuation header
_CONTINUED_RESERVE = 72


def _lines(text: str) -> list[str]:
    """Split text into lines that keep their "\n", breaking at "\n" only."""
    return _LINE_RE.findall(text)


@dataclass(frozen=True)
class DiffChunks:
    """The chunks to review and how much of the diff they cover."""

    chunks: list[str]
    chars_total: int
    chars_reviewed: int
    files_total: int
    files_not_fully_reviewed: int
    # How many chunks the whole diff needs; above len(chunks) when capped
    chunks_needed: int
    # Original diff characters in each chunk (repeated headers not counted)
    chunk_chars: list[int]
    # For each file wholly inside the kept chunks, the chunks that hold its text
    complete_file_chunks: list[frozenset[int]]

    @property
    def capped(self) -> bool:
        return self.chars_reviewed < self.chars_total

    def files_fully_reviewed(self, reviewed_chunks: set[int]) -> int:
        """Files whose whole text is in `reviewed_chunks` (indices into `chunks`)."""
        return sum(held <= reviewed_chunks for held in self.complete_file_chunks)


@dataclass(frozen=True)
class _Piece:
    """Part of one file: the text to send and how much original text it carries."""

    file_index: int
    text: str
    original_chars: int


def _split_files(diff: str) -> list[str]:
    """Split a diff into per-file sections, keeping every character exactly once."""
    lines = _lines(diff)
    files: list[list[str]] = []
    for line in lines:
        if line.startswith(_FILE_START) or not files:
            files.append([])
        files[-1].append(line)
    return ["".join(f) for f in files]


def _split_header(section: str) -> tuple[str, list[str]]:
    """Return the file header (before the first hunk) and the hunks, as text."""
    lines = _lines(section)
    header: list[str] = []
    hunks: list[list[str]] = []
    for line in lines:
        if line.startswith("@@"):
            hunks.append([])
        if hunks:
            hunks[-1].append(line)
        else:
            header.append(line)
    return "".join(header), ["".join(h) for h in hunks]


def _hard_split(text: str, size: int) -> list[str]:
    """Split text into parts of at most `size` chars, at line breaks where possible."""
    parts: list[str] = []
    current = ""
    for line in _lines(text):
        if len(line) > size:  # a single line longer than the budget (minified code)
            if current:
                parts.append(current)
                current = ""
            full = (len(line) - 1) // size  # whole fragments; the rest joins `current`
            parts.extend(line[i * size : (i + 1) * size] for i in range(full))
            line = line[full * size :]
        if len(current) + len(line) > size:
            parts.append(current)
            current = ""
        current += line
    if current:
        parts.append(current)
    return parts


def _split_hunk(hunk: str, budget: int) -> list[tuple[str, int]]:
    """Split an oversized hunk into (text, original chars) parts of at most `budget`.

    Every part after the first starts with a continuation header giving the old and
    new line numbers where it starts, counted from the hunk's own `@@` line (P2-07).
    Without it the model would have no basis for the line numbers it reports.
    """
    match = _HUNK_RE.match(hunk)
    if not match or budget <= 2 * _CONTINUED_RESERVE:
        return [(part, len(part)) for part in _hard_split(hunk, budget)]

    parts = _hard_split(hunk, budget - _CONTINUED_RESERVE)
    old, new = int(match[1]), int(match[2])  # line numbers of the next line to start
    open_kind: str | None = None  # kind of a line cut mid-way by the previous part
    out: list[tuple[str, int]] = []
    for k, part in enumerate(parts):
        start_old, start_new = old, new
        old_count = new_count = 0
        for idx, line in enumerate(_lines(part)):
            if k == 0 and idx == 0:
                continue  # the hunk's own @@ line
            continues = idx == 0 and open_kind is not None
            kind = open_kind if continues else line[:1]
            in_old = kind not in ("+", "\\")  # "\ No newline at end of file" is no line
            in_new = kind not in ("-", "\\")
            if not continues:
                old_count += in_old
                new_count += in_new
            if line.endswith("\n"):
                old += in_old
                new += in_new
                open_kind = None
            else:
                open_kind = kind
        header = (
            f"@@ -{start_old},{old_count} +{start_new},{new_count} @@ (continued)\n" if k else ""
        )
        if len(header) > _CONTINUED_RESERVE:  # absurd line numbers in a crafted diff
            header = ""
        out.append((header + part, len(part)))
    return out


def _file_pieces(index: int, section: str, max_chars: int) -> list[_Piece]:
    """One piece for a file that fits, else hunk-sized pieces with the header repeated."""
    if len(section) <= max_chars:
        return [_Piece(index, section, len(section))]

    header, hunks = _split_header(section)
    # Keep at least half the budget for code. A header longer than that (a huge path
    # or rename block) is cut in the repeats; the first piece still carries all of it.
    repeat = header if len(header) <= max_chars // 2 else header[: max_chars // 2]
    budget = max_chars - len(repeat)

    bodies: list[tuple[str, int]] = []  # (text to send, original chars it carries)
    for hunk in hunks:
        bodies.extend([(hunk, len(hunk))] if len(hunk) <= budget else _split_hunk(hunk, budget))

    pieces: list[_Piece] = []
    if len(header) > len(repeat):
        # The full header did not fit in a repeat, so send it on its own once
        pieces.extend(_Piece(index, part, len(part)) for part in _hard_split(header, max_chars))
        pieces.extend(_Piece(index, repeat + text, chars) for text, chars in bodies)
        return pieces

    # Pack consecutive hunks of this file under one copy of the header
    current: list[tuple[str, int]] = []
    size = 0
    first = True

    def flush() -> None:
        text = "".join(t for t, _ in current)
        chars = sum(c for _, c in current) + (len(header) if first else 0)
        pieces.append(_Piece(index, repeat + text, chars))

    for body in bodies:
        if current and len(repeat) + size + len(body[0]) > max_chars:
            flush()
            first = False
            current, size = [], 0
        current.append(body)
        size += len(body[0])
    if current or first:
        flush()
    return pieces


def _section_filename(section: str) -> str | None:
    """Extract the target file path from a unified diff file section."""
    if not section.startswith(_FILE_START):
        return None
    header, _ = _split_header(section)
    header_lines = _lines(header)
    for line in header_lines:
        clean = line.rstrip("\r\n")
        if clean.startswith("+++ b/"):
            return clean[6:]
    for line in header_lines:
        clean = line.rstrip("\r\n")
        if clean.startswith("rename to "):
            return clean[10:]
        if clean.startswith("--- a/"):
            return clean[6:]
    first = header_lines[0].rstrip("\r\n") if header_lines else ""
    match = _DIFF_GIT_PATH_RE.match(first)
    return match.group(1) if match else None


def _file_priority_tier(filename: str | None) -> int:
    """Priority tier for source-first ordering: 0 source/config, 1 tests/evals, 2 docs."""
    if not filename:
        return 0
    if is_doc_file(filename):
        return 2
    if is_test_file(filename):
        return 1
    normalized = filename.replace("\\", "/").strip()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    parts = [part for part in normalized.lstrip("/").split("/") if part]
    dirs_lower = {part.lower() for part in parts[:-1]}
    if dirs_lower & _EVAL_DIR_NAMES:
        return 1
    return 0


def _join_sections(sections: list[str]) -> str:
    """Join file sections without gluing a header onto a line missing trailing newline."""
    out: list[str] = []
    for section in sections:
        if out and out[-1] and not out[-1].endswith("\n"):
            out.append("\n")
        out.append(section)
    return "".join(out)


def _join_chunk_pieces(chunk: list[_Piece]) -> str:
    """Join packed pieces, separating distinct files when a file lacked trailing newline."""
    out: list[str] = []
    for idx, piece in enumerate(chunk):
        if (
            idx > 0
            and out[-1]
            and not out[-1].endswith("\n")
            and piece.file_index != chunk[idx - 1].file_index
        ):
            out.append("\n")
        out.append(piece.text)
    return "".join(out)


def annotate_diff_line_numbers(diff_text: str) -> str:
    """Prefix added (`+`) and context (` `) diff lines with `[L{new_ln}] `.

    Tracks the current new-file line number from each unified diff hunk header
    (`@@ -a,b +c,d @@`, including `(continued)` headers). Leaves file headers,
    hunk headers, `-` deleted lines, `\\ No newline at end of file`, and non-diff
    raw text without hunk headers unchanged.
    """
    if not diff_text:
        return diff_text

    out: list[str] = []
    in_hunk = False
    new_ln = 0
    for line in _lines(diff_text):
        if line.startswith(_FILE_START):
            in_hunk = False
            out.append(line)
            continue

        match = _HUNK_RE.match(line)
        if match:
            in_hunk = True
            new_ln = int(match[2])
            out.append(line)
            continue

        if in_hunk:
            if line.startswith(("+", " ")):
                out.append(f"[L{new_ln}] {line}")
                new_ln += 1
                continue
            if line.startswith(("-", "\\")):
                out.append(line)
                continue
        out.append(line)

    return "".join(out)


def chunk_diff(
    diff: str,
    max_chars: int,
    max_chunks: int,
    *,
    prioritize_files: bool = False,
) -> DiffChunks:
    """Split `diff` into at most `max_chunks` chunks of at most `max_chars` each."""
    if max_chars < 1 or max_chunks < 1:
        raise ValueError("max_chars and max_chunks must be at least 1")

    sections = _split_files(diff)
    if prioritize_files and len(sections) > 1:
        sections = sorted(sections, key=lambda s: _file_priority_tier(_section_filename(s)))

    if len(diff) <= max_chars:
        if not prioritize_files or len(sections) <= 1:
            # One prompt holds it all, including an empty diff (reviewed as before)
            return DiffChunks(
                [diff], len(diff), len(diff), len(sections), 0, 1, [len(diff)],
                [frozenset({0})] * len(sections),
            )
        reordered = _join_sections(sections)
        if len(reordered) <= max_chars:
            return DiffChunks(
                [reordered], len(diff), len(diff), len(sections), 0, 1, [len(diff)],
                [frozenset({0})] * len(sections),
            )

    pieces = [p for i, s in enumerate(sections) for p in _file_pieces(i, s, max_chars)]

    # Pack pieces in order: small files share a chunk, nothing is reordered further
    packed: list[list[_Piece]] = []
    packed_lens: list[int] = []
    for piece in pieces:
        if packed:
            prev = packed[-1][-1]
            sep = (
                1
                if prev.text and not prev.text.endswith("\n") and piece.file_index != prev.file_index
                else 0
            )
            if packed_lens[-1] + sep + len(piece.text) <= max_chars:
                packed[-1].append(piece)
                packed_lens[-1] += sep + len(piece.text)
                continue
        packed.append([piece])
        packed_lens.append(len(piece.text))

    kept = packed[:max_chunks]
    reviewed = sum(p.original_chars for chunk in kept for p in chunk)
    seen_chars: dict[int, int] = {}
    held_in: dict[int, set[int]] = {}
    for k, chunk in enumerate(kept):
        for p in chunk:
            seen_chars[p.file_index] = seen_chars.get(p.file_index, 0) + p.original_chars
            held_in.setdefault(p.file_index, set()).add(k)
    complete = [
        frozenset(held_in[i]) for i, seen in seen_chars.items() if seen == len(sections[i])
    ]
    not_fully = len(sections) - len(complete)
    return DiffChunks(
        chunks=[_join_chunk_pieces(chunk) for chunk in kept],
        chars_total=len(diff),
        chars_reviewed=reviewed,
        files_total=len(sections),
        files_not_fully_reviewed=not_fully,
        chunks_needed=len(packed),
        chunk_chars=[sum(p.original_chars for p in chunk) for chunk in kept],
        complete_file_chunks=complete,
    )
