"""Line handling shared by source readers.

JavaScript line numbers are based on ``\n`` separators.  Python's
``str.splitlines`` also splits on characters such as U+0085, which can occur
inside minified JavaScript strings and would shift all following line numbers.
"""

from __future__ import annotations


def split_source_lines(text: str) -> list[str]:
    """Split source text exactly as a JavaScript parser counts lines."""
    return text.split("\n")


def display_line(line: str) -> str:
    """Remove the CR from CRLF without changing the line number."""
    return line[:-1] if line.endswith("\r") else line
