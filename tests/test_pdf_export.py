"""PDF export: the print-friendly HTML page and the canvas print view.

There is no PDF library on purpose. The PDF comes from the
browser print dialog (Save as PDF) over a print-friendly HTML
rendering whose content matches the markdown export section for
section. These tests pin that match on the Python side, and the
canvas side is pinned in test_canvas.py.
"""

from __future__ import annotations

import json
from pathlib import Path

from agent_threat_model import Architecture, build_threat_model
from agent_threat_model.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
SUPPORT = str(EXAMPLES / "support_agent.json")
HARDENED = str(EXAMPLES / "hardened_agent.json")
EM_DASH = "\u2014"


def _model(path: str):
    return build_threat_model(Architecture.from_json_file(path))


def test_html_is_a_standalone_print_friendly_page():
    page = _model(SUPPORT).to_html()
    assert page.startswith("<!DOCTYPE html>")
    assert page.rstrip().endswith("</html>")
    assert "@media print" in page
    assert "@page" in page
    assert "screen-note" in page


def test_html_content_matches_markdown_content():
    model = _model(SUPPORT)
    page = model.to_html()
    assert "<h1>Threat model: support-agent</h1>" in page
    assert model.summary_line() in page
    for dim in model.scorecard.dimensions:
        assert f"<td>{dim.name}</td><td>{dim.score}/100</td>" in page
    assert f"<strong>{model.scorecard.overall}/100</strong>" in page
    for threat in model.threats:
        assert f"<h3>{threat.id}: {threat.title}</h3>" in page
        assert threat.evidence in page
        assert threat.description in page
        for mitigation in threat.mitigations:
            assert mitigation in page
        for companion in threat.companions:
            assert f"{companion.repo}: {companion.helps}" in page


def test_html_threats_table_rows_match_markdown_rows():
    model = _model(SUPPORT)
    page = model.to_html()
    markdown = model.to_markdown()
    for threat in model.threats:
        row = (
            f"<td>{threat.id}</td><td>{threat.severity}</td>"
            f"<td>{threat.stride}</td><td>{threat.title}</td>"
        )
        assert row in page
        assert f"| {threat.id} | {threat.severity} | {threat.stride} |" in markdown


def test_html_clean_model_has_no_threats_line():
    page = _model(HARDENED).to_html()
    assert "No threats found for this spec." in page
    assert "<section" not in page


def test_html_escapes_spec_values(tmp_path):
    spec = json.loads(Path(SUPPORT).read_text(encoding="utf-8"))
    spec["name"] = "evil-<script>alert(1)</script>"
    spec["tools"][0]["name"] = "reader<iframe>"
    path = tmp_path / "evil.json"
    path.write_text(json.dumps(spec), encoding="utf-8")
    page = _model(str(path)).to_html()
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "reader<iframe>" not in page
    assert "reader&lt;iframe&gt;" in page


def test_html_has_no_em_dash():
    assert EM_DASH not in _model(SUPPORT).to_html()


def test_cli_analyze_html_format(capsys):
    assert main(["analyze", SUPPORT, "--format", "html"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("<!DOCTYPE html>")
    assert "ATM-012" in out


def test_cli_import_html_format(tmp_path, capsys):
    model_path = tmp_path / "model.json"
    assert main(["export", SUPPORT, "--output", str(model_path)]) == 0
    capsys.readouterr()
    assert main(["import", str(model_path), "--format", "html"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("<!DOCTYPE html>")
    assert "Threat model: support-agent" in out
