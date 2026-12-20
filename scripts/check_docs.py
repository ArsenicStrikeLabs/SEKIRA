#!/usr/bin/env python3
"""Validate documentation metadata, relative links, and stale doc paths."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = ROOT / "docs"

SKIP_DIRS = {
    ".git",
    ".venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "__pycache__",
    "dist",
    "node_modules",
    "sbom",
    "test-results",
}

TEXT_SUFFIXES = {
    ".md",
    ".py",
    ".ts",
    ".tsx",
    ".mjs",
    ".yaml",
    ".yml",
    ".toml",
    ".sh",
    ".example",
}

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
METADATA_FIELDS = ("**Status:**", "**Audience:**", "**Phase:**", "**Last verified:**")
STALE_PATHS = (
    "docs/internal/",
    "docs/implementation/",
    "docs/adr/",
    "docs/assets/",
    "0001-phase0-stack-deviations",
    "../internal/",
    "postgresql-data-model.md",
    "sse-spa-and-api.md",
    "sandbox-and-security.md",
)


def iter_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix in TEXT_SUFFIXES or path.name in {".env.example"}:
            files.append(path)
    return files


def check_metadata(errors: list[str]) -> None:
    for path in sorted(DOCS_DIR.rglob("*.md")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8")
        header = "\n".join(text.splitlines()[:12])
        missing = [field for field in METADATA_FIELDS if field not in header]
        if missing:
            rel = path.relative_to(ROOT)
            errors.append(f"metadata: {rel} missing {', '.join(missing)}")


def check_links(errors: list[str]) -> None:
    for path in sorted(ROOT.rglob("*.md")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        rel = path.relative_to(ROOT)
        for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for match in LINK_RE.finditer(line):
                target = match.group(1).strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = target.split("#", 1)[0]
                if not target:
                    continue
                resolved = (path.parent / target).resolve()
                if not resolved.exists():
                    errors.append(f"link: {rel}:{line_no} -> {match.group(1)}")


def check_stale_paths(errors: list[str]) -> None:
    script_path = Path(__file__).resolve()
    for path in sorted(iter_files()):
        if path.resolve() == script_path:
            continue
        rel = path.relative_to(ROOT)
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for stale in STALE_PATHS:
            if stale in text:
                errors.append(f"stale path: {rel} still references {stale!r}")


def main() -> int:
    errors: list[str] = []
    check_metadata(errors)
    check_links(errors)
    check_stale_paths(errors)
    if errors:
        print("Documentation check failed:")
        for error in errors:
            print(f"  - {error}")
        return 1
    markdown_count = len(list(DOCS_DIR.rglob("*.md")))
    print(f"Documentation check passed ({markdown_count} docs under docs/).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
