#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Daniel Gardiner
# SPDX-License-Identifier: Apache-2.0
"""Put the SPDX header on every file that can carry one.

The project follows the REUSE specification. A file that can hold a comment
carries its own copyright and licence tags; a file that cannot is listed in
REUSE.toml instead.

Run it from the root of the repository:

    python3 scripts/add-spdx-headers.py
"""

from __future__ import annotations

import sys
from pathlib import Path

COPYRIGHT = "SPDX-FileCopyrightText: 2026 Daniel Gardiner"
LICENSE = "SPDX-License-Identifier: Apache-2.0"

# The comment syntax each format uses.
PREFIX = {
    ".go": "//",
    ".sh": "#",
    ".ps1": "#",
    ".yaml": "#",
    ".yml": "#",
    ".toml": "#",
    ".mmd": "<!--",
    ".md": "<!--",
}

# Files the REUSE annotations cover, and the directories never to touch.
SKIP_NAMES = {"LICENSE", "REUSE.toml", ".mcp-schema-lock", ".mcp-safety-annotations-lock"}
SKIP_DIRS = {".git", "dist", "notes", "vendor"}


def header_for(suffix: str) -> str:
    mark = PREFIX[suffix]
    if suffix in (".md", ".mmd"):
        return f"<!--\n{COPYRIGHT}\n{LICENSE}\n-->\n"
    return f"{mark} {COPYRIGHT}\n{mark} {LICENSE}\n"


def append_header(suffix: str) -> str:
    """The header for a format whose parser reads the file from the top."""
    return f"\n%% {COPYRIGHT}\n%% {LICENSE}\n"


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    changed = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.name in SKIP_NAMES:
            continue
        suffix = path.suffix
        if suffix not in PREFIX:
            continue
        text = path.read_text(encoding="utf-8")
        if COPYRIGHT in text:
            continue
        if suffix == ".mmd":
            # The Mermaid parser reads the diagram from the first line, so the
            # header goes at the end.
            path.write_text(text.rstrip("\n") + "\n" + append_header(suffix), encoding="utf-8")
        else:
            path.write_text(header_for(suffix) + text, encoding="utf-8")
        changed += 1
        print(path.relative_to(root))
    print(f"{changed} file(s) updated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
