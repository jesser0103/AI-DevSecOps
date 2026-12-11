"""Source-file discovery shared by the deterministic and model layers."""

from __future__ import annotations

from pathlib import Path

EXCLUDED_DIRECTORIES = frozenset(
    {
        ".git",
        ".hg",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "venv",
    }
)


def iter_python_files(root: Path, max_file_bytes: int) -> list[Path]:
    """Return Python files below ``root`` in a stable order."""
    files: list[Path] = []
    for path in root.rglob("*.py"):
        relative = path.relative_to(root)
        if any(part in EXCLUDED_DIRECTORIES for part in relative.parts):
            continue
        try:
            if path.stat().st_size > max_file_bytes:
                continue
        except OSError:
            continue
        files.append(path)
    return sorted(files, key=lambda item: item.relative_to(root).as_posix())


__all__ = ["EXCLUDED_DIRECTORIES", "iter_python_files"]
