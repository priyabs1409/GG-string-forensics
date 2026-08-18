import os
import pytest
from backend import report

def test_save_report(tmp_path):
    report_path = tmp_path / "report.txt"
    content = "Sample forensic report"
    saved_path = report.save_report(str(report_path), content)

    assert os.path.exists(saved_path)
    with open(saved_path, "r") as f:
        assert "Sample forensic report" in f.read()
