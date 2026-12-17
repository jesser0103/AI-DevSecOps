"""CLI wrapper for creating digest-backed container image security receipts."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from security_py.receipts.image import (
    create_image_security_receipt,
    main,
)

__all__ = [
    "create_image_security_receipt",
    "main",
]

if __name__ == "__main__":
    raise SystemExit(main())
