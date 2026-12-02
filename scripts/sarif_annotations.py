"""Emit GitHub Actions annotations from a SARIF report."""

import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote


def _escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value: str) -> str:
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def github_annotations(sarif: dict[str, Any]) -> Iterator[str]:
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            level = result.get("level", "warning")
            if level == "note":
                level = "notice"
            if level not in {"error", "warning", "notice"}:
                level = "warning"

            properties: list[str] = []
            locations = result.get("locations", [])
            if locations:
                physical_location = locations[0].get("physicalLocation", {})
                artifact_location = physical_location.get("artifactLocation", {})
                uri = artifact_location.get("uri")
                if isinstance(uri, str) and uri:
                    properties.append(f"file={_escape_property(unquote(uri))}")

                region = physical_location.get("region", {})
                line = region.get("startLine")
                if isinstance(line, int) and line > 0:
                    properties.append(f"line={line}")

            message = result.get("message", {}).get("text", "Security finding")
            property_text = f" {','.join(properties)}" if properties else ""
            yield f"::{level}{property_text}::{_escape_data(message)}"


def main() -> None:
    sarif_path = Path(sys.argv[1])
    with sarif_path.open(encoding="utf-8") as sarif_file:
        sarif = json.load(sarif_file)

    for annotation in github_annotations(sarif):
        print(annotation)


if __name__ == "__main__":
    main()
