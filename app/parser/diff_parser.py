"""Parse unified diffs into line-oriented file and hunk records."""

from dataclasses import dataclass
import re

from unidiff import PatchSet, UnidiffParseError

_HUNK_HEADER = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$"
)


@dataclass
class ParsedHunk:
    added_lines: list[tuple[int, str]]
    removed_lines: list[tuple[int, str]]


@dataclass
class ParsedFile:
    file_path: str
    is_new_file: bool
    is_deleted_file: bool
    added_lines: list[tuple[int, str]]
    removed_lines: list[tuple[int, str]]
    hunks: list[ParsedHunk]


def _normalize_hunk_counts(diff_text: str) -> str:
    """Recalculate hunk lengths from body lines in hand-edited patches."""
    lines = diff_text.splitlines(keepends=True)
    normalized: list[str] = []
    index = 0

    while index < len(lines):
        header_line = lines[index]
        match = _HUNK_HEADER.match(header_line.rstrip("\n"))
        normalized.append(header_line)
        index += 1
        if match is None:
            continue

        source_count = 0
        target_count = 0
        body_end = index
        while body_end < len(lines):
            line = lines[body_end]
            if line.startswith(("@@ ", "diff --git ")):
                break

            if line.startswith(" "):
                source_count += 1
                target_count += 1
            elif line.startswith("+"):
                target_count += 1
            elif line.startswith("-"):
                source_count += 1
            elif line.startswith("\\"):
                pass
            else:
                break
            body_end += 1

        source_start, _, target_start, _, section = match.groups()
        line_ending = "\n" if header_line.endswith("\n") else ""
        normalized[-1] = (
            f"@@ -{source_start},{source_count} +{target_start},{target_count} @@"
            f"{section}{line_ending}"
        )
        normalized.extend(lines[index:body_end])
        index = body_end

    return "".join(normalized)


def _parse_patch_set(diff_text: str) -> PatchSet:
    """Parse normalized diffs, retrying independent git file sections if needed."""
    normalized_text = _normalize_hunk_counts(diff_text)
    try:
        return PatchSet(normalized_text.splitlines(keepends=True))
    except UnidiffParseError as original_error:
        sections = re.split(r"(?=^diff --git )", normalized_text, flags=re.MULTILINE)
        if len(sections) <= 1:
            raise original_error

        parsed_files = PatchSet()
        try:
            for section in sections:
                if section.strip():
                    parsed_files.extend(
                        PatchSet(section.splitlines(keepends=True))
                    )
        except UnidiffParseError:
            raise original_error
        return parsed_files


def parse_diff(diff_text: str) -> list[ParsedFile]:
    """Parse a unified diff, rejecting empty or malformed patch input."""
    if not diff_text.strip():
        raise ValueError("Diff is empty.")

    normalized_diff = diff_text.replace("\r\n", "\n").replace("\r", "\n")
    try:
        patch_set = _parse_patch_set(normalized_diff)
    except UnidiffParseError as exc:
        raise ValueError(f"Malformed unified diff: {exc}") from exc

    if not patch_set:
        raise ValueError("Diff contains no valid file changes.")

    declared_hunks = len(re.findall(r"^@@", normalized_diff, flags=re.MULTILINE))
    parsed_hunks = sum(len(patched_file) for patched_file in patch_set)
    if declared_hunks != parsed_hunks:
        raise ValueError("Malformed unified diff: one or more hunks are invalid.")

    parsed_files: list[ParsedFile] = []
    for patched_file in patch_set:
        hunks: list[ParsedHunk] = []
        added_lines: list[tuple[int, str]] = []
        removed_lines: list[tuple[int, str]] = []

        for hunk in patched_file:
            hunk_added: list[tuple[int, str]] = []
            hunk_removed: list[tuple[int, str]] = []
            for line in hunk:
                text = line.value.rstrip("\r\n")
                if line.is_added:
                    if line.target_line_no is None:
                        raise ValueError("Malformed unified diff: added line has no target line number.")
                    hunk_added.append((line.target_line_no, text))
                elif line.is_removed:
                    if line.source_line_no is None:
                        raise ValueError("Malformed unified diff: removed line has no source line number.")
                    hunk_removed.append((line.source_line_no, text))

            added_lines.extend(hunk_added)
            removed_lines.extend(hunk_removed)
            hunks.append(ParsedHunk(added_lines=hunk_added, removed_lines=hunk_removed))

        parsed_files.append(
            ParsedFile(
                file_path=patched_file.path,
                is_new_file=patched_file.is_added_file,
                is_deleted_file=patched_file.is_removed_file,
                added_lines=added_lines,
                removed_lines=removed_lines,
                hunks=hunks,
            )
        )

    return parsed_files
