"""Threat model report: threats, scorecard, and summaries together."""

from __future__ import annotations

import html
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_threat_model.engine import SEVERITY_RANK, Threat, analyze
from agent_threat_model.models import Architecture, SpecError
from agent_threat_model.scorecard import Scorecard, score_architecture


@dataclass
class ThreatModel:
    architecture_name: str
    threats: list[Threat] = field(default_factory=list)
    scorecard: Scorecard = field(default_factory=Scorecard)
    # The canonical spec dict this model was built from, when known.
    # It rides along in the JSON export so the canvas (or another
    # engine run) can rebuild the exact same questionnaire state.
    # It is never used to recompute an imported model: an imported
    # model keeps the threats and scorecard it was exported with.
    source_spec: dict[str, Any] | None = None

    def counts_by_severity(self) -> dict[str, int]:
        counts = Counter(t.severity for t in self.threats)
        return {s: counts.get(s, 0) for s in ("critical", "high", "medium", "low")}

    def counts_by_stride(self) -> dict[str, int]:
        return dict(Counter(t.stride for t in self.threats))

    def summary_line(self) -> str:
        c = self.counts_by_severity()
        return (
            f"{len(self.threats)} threats: {c['critical']} critical, {c['high']} high, "
            f"{c['medium']} medium, {c['low']} low; overall score {self.scorecard.overall}/100"
        )

    def to_dict(self) -> dict:
        data: dict[str, Any] = {
            "architecture": self.architecture_name,
            "summary": self.summary_line(),
            "counts_by_severity": self.counts_by_severity(),
            "counts_by_stride": self.counts_by_stride(),
            "scorecard": self.scorecard.to_dict(),
            "threats": [t.to_dict() for t in self.threats],
        }
        if self.source_spec is not None:
            data["spec"] = self.source_spec
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2) + "\n"

    @classmethod
    def from_dict(cls, data: Any) -> ThreatModel:
        """Rebuild a finished model from its JSON export.

        The imported model keeps the exported threats and scorecard
        exactly as they were. It is not recomputed from the spec, so
        a model exported from the canvas, or edited by hand with
        care, imports as itself. Raises SpecError on a bad export.
        """
        if not isinstance(data, dict):
            raise SpecError(f"model: expected an object, got {type(data).__name__}")
        name = data.get("architecture") or data.get("architecture_name")
        if not isinstance(name, str) or not name:
            raise SpecError(f"model.architecture: expected a non-empty string, got {name!r}")
        threats_raw = data.get("threats")
        if not isinstance(threats_raw, list):
            raise SpecError("model.threats: expected a list")
        scorecard_raw = data.get("scorecard")
        if not isinstance(scorecard_raw, dict):
            raise SpecError("model.scorecard: expected an object")
        try:
            threats = [Threat.from_dict(item) for item in threats_raw]
            scorecard = Scorecard.from_dict(scorecard_raw)
        except (KeyError, TypeError, ValueError) as exc:
            raise SpecError(f"model: cannot parse exported threat or scorecard: {exc}") from exc
        source_spec = None
        spec_raw = data.get("spec")
        if spec_raw is not None:
            # Canonicalize through the spec parser so an imported
            # canvas state matches a Python-built one exactly.
            source_spec = Architecture.from_dict(spec_raw).to_dict()
        return cls(
            architecture_name=name,
            threats=threats,
            scorecard=scorecard,
            source_spec=source_spec,
        )

    @classmethod
    def from_json(cls, text: str) -> ThreatModel:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SpecError(f"model is not valid JSON: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def from_json_file(cls, path: str | Path) -> ThreatModel:
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise SpecError(f"cannot read model file {p}: {exc}") from exc
        return cls.from_json(text)

    def to_markdown(self) -> str:
        lines = [
            f"# Threat model: {self.architecture_name}",
            "",
            self.summary_line(),
            "",
            "## Scorecard",
            "",
            "| Dimension | Score | Grade |",
            "|---|---|---|",
        ]
        for d in self.scorecard.dimensions:
            lines.append(f"| {d.name} | {d.score}/100 | {d.grade} |")
        lines.append(f"| **overall** | **{self.scorecard.overall}/100** |  |")
        lines += ["", "## Threats", ""]
        if not self.threats:
            lines.append("No threats found for this spec.")
            lines.append("")
            return "\n".join(lines)
        lines += [
            "| ID | Severity | STRIDE | Threat | Evidence |",
            "|---|---|---|---|---|",
        ]
        for t in self.threats:
            lines.append(f"| {t.id} | {t.severity} | {t.stride} | {t.title} | {t.evidence} |")
        for t in self.threats:
            lines += ["", f"### {t.id}: {t.title}", ""]
            lines.append(f"Severity: {t.severity}. STRIDE: {t.stride}.")
            lines.append("")
            lines.append(t.description)
            lines.append("")
            lines.append(f"Evidence: {t.evidence}")
            lines.append("")
            lines.append("Mitigations:")
            for m in t.mitigations:
                lines.append(f"- {m}")
            if t.companions:
                lines.append("")
                lines.append("Companion tools:")
                for c in t.companions:
                    lines.append(f"- {c.repo}: {c.helps}")
        lines.append("")
        return "\n".join(lines)

    def to_html(self) -> str:
        """The report as one standalone, print-friendly HTML page.

        The content matches to_markdown() section for section:
        title, summary line, scorecard table, threats table, then
        one section per threat. Open the page in a browser and use
        Print, then Save as PDF, to get a PDF: the embedded print
        stylesheet keeps it black on white, gives tables borders,
        and tries not to split a threat across pages. There is no
        PDF library and no network call involved. Every value from
        the spec is HTML-escaped.
        """
        esc = _esc_text
        lines = [
            "<!DOCTYPE html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            f"<title>Threat model: {esc(self.architecture_name)}</title>",
            "<style>",
            _HTML_STYLE,
            "</style>",
            "</head>",
            "<body>",
            f"<h1>Threat model: {esc(self.architecture_name)}</h1>",
            f"<p>{esc(self.summary_line())}</p>",
            '<p class="screen-note">To save this report as a PDF, '
            "print this page from your browser and choose Save as PDF.</p>",
            "<h2>Scorecard</h2>",
            "<table>",
            "<thead><tr><th>Dimension</th><th>Score</th><th>Grade</th></tr></thead>",
            "<tbody>",
        ]
        for d in self.scorecard.dimensions:
            lines.append(
                f"<tr><td>{esc(d.name)}</td><td>{d.score}/100</td><td>{esc(d.grade)}</td></tr>"
            )
        lines.append(
            f"<tr><td><strong>overall</strong></td>"
            f"<td><strong>{self.scorecard.overall}/100</strong></td><td></td></tr>"
        )
        lines += ["</tbody>", "</table>", "<h2>Threats</h2>"]
        if not self.threats:
            lines.append("<p>No threats found for this spec.</p>")
            lines += ["</body>", "</html>"]
            return "\n".join(lines) + "\n"
        lines += [
            "<table>",
            "<thead><tr><th>ID</th><th>Severity</th><th>STRIDE</th>"
            "<th>Threat</th><th>Evidence</th></tr></thead>",
            "<tbody>",
        ]
        for t in self.threats:
            lines.append(
                f"<tr><td>{esc(t.id)}</td><td>{esc(t.severity)}</td>"
                f"<td>{esc(t.stride)}</td><td>{esc(t.title)}</td>"
                f"<td>{esc(t.evidence)}</td></tr>"
            )
        lines.append("</tbody>")
        lines.append("</table>")
        for t in self.threats:
            lines.append('<section class="threat">')
            lines.append(f"<h3>{esc(t.id)}: {esc(t.title)}</h3>")
            lines.append(f"<p>Severity: {esc(t.severity)}. STRIDE: {esc(t.stride)}.</p>")
            lines.append(f"<p>{esc(t.description)}</p>")
            lines.append(f"<p>Evidence: {esc(t.evidence)}</p>")
            lines.append("<p>Mitigations:</p>")
            lines.append("<ul>")
            for m in t.mitigations:
                lines.append(f"<li>{esc(m)}</li>")
            lines.append("</ul>")
            if t.companions:
                lines.append("<p>Companion tools:</p>")
                lines.append("<ul>")
                for c in t.companions:
                    lines.append(f"<li>{esc(c.repo)}: {esc(c.helps)}</li>")
                lines.append("</ul>")
            lines.append("</section>")
        lines += ["</body>", "</html>"]
        return "\n".join(lines) + "\n"

    def to_text(self) -> str:
        lines = [f"Threat model: {self.architecture_name}", self.summary_line(), ""]
        lines.append("Scorecard:")
        for d in self.scorecard.dimensions:
            lines.append(f"  {d.name}: {d.score}/100 ({d.grade})")
        lines.append(f"  overall: {self.scorecard.overall}/100")
        lines.append("")
        if not self.threats:
            lines.append("No threats found.")
        for t in self.threats:
            lines.append(f"{t.id} [{t.severity}] ({t.stride}) {t.title}")
            lines.append(f"  evidence: {t.evidence}")
            for m in t.mitigations:
                lines.append(f"  mitigation: {m}")
        return "\n".join(lines) + "\n"


def _esc_text(value: str) -> str:
    """Escape a value for HTML element text.

    Quotes are left alone: every interpolation in to_html() is
    element text, never an attribute, and keeping apostrophes
    readable keeps the page text identical to the markdown text.
    """
    return html.escape(value, quote=False)


_HTML_STYLE = """\
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  color: #111827; max-width: 52rem; margin: 2rem auto; padding: 0 1rem;
  line-height: 1.5; }
table { border-collapse: collapse; width: 100%; margin: 0.75rem 0 1.25rem; }
th, td { border: 1px solid #9ca3af; padding: 0.35rem 0.55rem;
  text-align: left; vertical-align: top; font-size: 0.92rem; }
section.threat { border-top: 1px solid #d1d5db; margin-top: 1.25rem; }
h3 { margin-bottom: 0.3rem; }
.screen-note { color: #4b5563; font-size: 0.88rem; }
@media print {
  body { margin: 0; max-width: none; }
  .screen-note { display: none; }
  section.threat { break-inside: avoid; }
  table { break-inside: auto; }
}
@page { margin: 18mm 15mm; }"""


def build_threat_model(arch: Architecture) -> ThreatModel:
    threats = analyze(arch)
    threats.sort(key=lambda t: (SEVERITY_RANK[t.severity], t.id))
    return ThreatModel(
        architecture_name=arch.name,
        threats=threats,
        scorecard=score_architecture(arch),
        source_spec=arch.to_dict(),
    )
