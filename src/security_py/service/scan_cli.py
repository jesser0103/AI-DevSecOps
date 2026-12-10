"""Container entry point for one isolated scan.

The Docker sandbox mounts the checkout read-only and runs this module. It emits
exactly one deterministic JSON document on stdout; the worker validates and
re-derives the decision rather than trusting the container.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from .scanning import scan_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan one workspace inside a sandbox")
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--max-file-bytes", type=int, default=1_000_000)
    args = parser.parse_args(argv)

    try:
        root = args.root.resolve(strict=True)
    except OSError as exc:
        parser.error(f"workspace does not exist: {exc}")
    if not root.is_dir():
        parser.error("workspace is not a directory")

    outcome = scan_path(root, max_file_bytes=args.max_file_bytes)
    print(json.dumps(asdict(outcome), ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
