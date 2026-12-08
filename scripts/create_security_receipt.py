"""CLI wrapper for creating digest-backed security receipts."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from security_py.receipts.receipt import (
    create_main,
    create_security_receipt,
    file_digest,
    git_archive_digest,
)

_file_digest = file_digest
_git_archive_digest = git_archive_digest
main = create_main

__all__ = [
    "_file_digest",
    "_git_archive_digest",
    "create_main",
    "create_security_receipt",
    "main",
]

if __name__ == "__main__":
    raise SystemExit(main())
