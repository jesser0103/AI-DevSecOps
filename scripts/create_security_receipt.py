"""Create a digest-backed security receipt for CI-built distributions."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tomllib
from datetime import UTC, datetime
from pathlib import Path


def _file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source_file:
        for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return f"sha256:{digest.hexdigest()}"


def _git_archive_digest(*paths: str) -> str:
    archive = subprocess.run(
        ["git", "archive", "--format=tar", "HEAD", *paths],
        check=True,
        capture_output=True,
    )
    return f"sha256:{hashlib.sha256(archive.stdout).hexdigest()}"


def create_security_receipt(
    *,
    commit_sha: str,
    source_tree_digest: str,
    rule_bundle_digest: str,
    trivy_version: str,
    artifacts: list[Path],
    custom_sarif: Path,
    trivy_sarif: Path,
    sbom: Path,
) -> dict[str, object]:
    if not artifacts:
        raise ValueError("At least one distribution artifact is required.")

    project_version = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["project"][
        "version"
    ]

    return {
        "schema_version": "1.0",
        "commit_sha": commit_sha,
        "source_tree_digest": source_tree_digest,
        "scanner": {
            "version": f"security_py {project_version}; Trivy {trivy_version}",
            "rule_bundle_digest": rule_bundle_digest,
        },
        "model": {
            "name": "not-invoked",
            "digest": None,
            "policy_version": None,
        },
        "reports": {
            "sarif_digest": _file_digest(custom_sarif),
            "trivy_sarif_digest": _file_digest(trivy_sarif),
            "sbom_digest": _file_digest(sbom),
        },
        "artifacts": {
            artifact.name: _file_digest(artifact)
            for artifact in sorted(artifacts, key=lambda item: item.name)
        },
        "decision": "APPROVE",
        "overrides": [],
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--trivy-version", required=True)
    parser.add_argument("--artifact", action="append", type=Path, required=True)
    parser.add_argument("--custom-sarif", required=True, type=Path)
    parser.add_argument("--trivy-sarif", required=True, type=Path)
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    receipt = create_security_receipt(
        commit_sha=args.commit_sha,
        source_tree_digest=_git_archive_digest(),
        rule_bundle_digest=_git_archive_digest("src/security_py"),
        trivy_version=args.trivy_version,
        artifacts=args.artifact,
        custom_sarif=args.custom_sarif,
        trivy_sarif=args.trivy_sarif,
        sbom=args.sbom,
    )
    args.output.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
