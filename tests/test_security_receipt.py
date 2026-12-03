"""Tests for digest-backed security receipts."""

from hashlib import sha256

from scripts.create_security_receipt import create_security_receipt


def test_security_receipt_records_artifact_and_report_digests(tmp_path) -> None:
    artifacts = [tmp_path / "security_py.whl", tmp_path / "security_py.tar.gz"]
    custom_sarif = tmp_path / "custom.sarif"
    trivy_sarif = tmp_path / "trivy.sarif"
    sbom = tmp_path / "sbom.cdx.json"
    files = [*artifacts, custom_sarif, trivy_sarif, sbom]
    for path in files:
        path.write_text(path.name, encoding="utf-8")

    receipt = create_security_receipt(
        commit_sha="a" * 40,
        source_tree_digest="sha256:" + ("b" * 64),
        rule_bundle_digest="sha256:" + ("c" * 64),
        trivy_version="0.70.0",
        artifacts=artifacts,
        custom_sarif=custom_sarif,
        trivy_sarif=trivy_sarif,
        sbom=sbom,
    )

    assert receipt["schema_version"] == "1.0"
    assert receipt["scanner"]["rule_bundle_digest"] == "sha256:" + ("c" * 64)
    assert receipt["scanner"]["version"] == "security_py 1.0.0; Trivy 0.70.0"
    assert receipt["decision"] == "APPROVE"
    assert receipt["model"]["name"] == "not-invoked"
    assert receipt["reports"]["sarif_digest"] == (
        "sha256:" + sha256(custom_sarif.read_bytes()).hexdigest()
    )
    assert receipt["reports"]["trivy_sarif_digest"] == (
        "sha256:" + sha256(trivy_sarif.read_bytes()).hexdigest()
    )
    assert receipt["reports"]["sbom_digest"] == ("sha256:" + sha256(sbom.read_bytes()).hexdigest())
    assert receipt["artifacts"]["security_py.whl"] == (
        "sha256:" + sha256(artifacts[0].read_bytes()).hexdigest()
    )
