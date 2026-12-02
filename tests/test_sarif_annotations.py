"""Tests for converting SARIF results into GitHub Actions annotations."""

from scripts.sarif_annotations import github_annotations


def test_github_annotation_includes_location_and_escapes_values() -> None:
    sarif = {
        "runs": [
            {
                "results": [
                    {
                        "level": "error",
                        "message": {"text": "unsafe % value\r\ncontinued"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/a%20file.py"},
                                    "region": {"startLine": 8},
                                }
                            }
                        ],
                    }
                ]
            }
        ]
    }

    assert list(github_annotations(sarif)) == [
        "::error file=src/a file.py,line=8::unsafe %25 value%0D%0Acontinued"
    ]


def test_github_annotation_maps_sarif_note_to_notice() -> None:
    sarif = {"runs": [{"results": [{"level": "note", "message": {"text": "review"}}]}]}

    assert list(github_annotations(sarif)) == ["::notice::review"]
