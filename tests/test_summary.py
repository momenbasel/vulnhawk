import json
from unittest.mock import AsyncMock

import pytest
from click.testing import CliRunner

from tests.test_reporters import _sample_result
from vulnhawk.cli import main
from vulnhawk.models import ScanResult
from vulnhawk.reporters.summary import render


@pytest.fixture
def stub_scan(monkeypatch):
    result = _sample_result()
    result.errors = ["sensitive error"]
    scan = AsyncMock(return_value=result)
    monkeypatch.setattr("vulnhawk.cli._get_llm", lambda *args: object())
    monkeypatch.setattr("vulnhawk.scanner.engine.scan", scan)
    return scan


@pytest.mark.parametrize("output", ["terminal", "json", "markdown"])
def test_summary_excludes_private_data(stub_scan, tmp_path, output):
    args = ["scan", str(tmp_path), "--summary-only", "-o", output]
    run = CliRunner().invoke(main, args)
    assert run.exit_code == 1
    assert stub_scan.await_args.kwargs["show_progress"] is False
    result = stub_scan.return_value
    for private in [result.target, result.llm_backend, result.errors[0], str(tmp_path)]:
        assert private not in run.output
    for finding in result.findings:
        for field in [
            finding.title,
            finding.description,
            finding.file_path,
            finding.code_snippet,
            finding.fix_suggestion,
        ]:
            assert field not in run.output
    if output == "json":
        assert json.loads(run.output) == {
            "summary": {
                "files_scanned": 15,
                "chunks_analyzed": 42,
                "total_findings": 2,
                "errors": 1,
                "critical": 1,
                "high": 1,
                "medium": 0,
                "low": 0,
                "info": 0,
            }
        }
    else:
        assert "Incomplete scan" in run.output
        assert "Total findings: 2" in run.output
        assert "Critical" in run.output
        assert "\x1b" not in run.output


def test_summary_file_and_empty_result(stub_scan, tmp_path):
    result = ScanResult(target="private")
    stub_scan.return_value = result
    destination = tmp_path / "private.md"
    run = CliRunner().invoke(main, ["scan", str(tmp_path), "--summary-only", "-o", "markdown", "-f", str(destination)])
    assert run.exit_code == 0
    assert run.output.strip() == "Summary saved."
    assert destination.read_text() == render(result, "markdown")
    assert "| High | 0 |" in destination.read_text()


def test_write_error_is_actionable(stub_scan, tmp_path):
    run = CliRunner().invoke(main, ["scan", str(tmp_path), "--summary-only", "-f", str(tmp_path)])
    assert run.exit_code == 1
    assert "Cannot write report" in run.output
    assert str(tmp_path) not in run.output


def test_rejects_summary_sarif_before_scan(stub_scan, tmp_path):
    run = CliRunner().invoke(main, ["scan", str(tmp_path), "--summary-only", "-o", "sarif"])
    assert run.exit_code == 2
    assert "--summary-only" in run.output
    stub_scan.assert_not_called()
