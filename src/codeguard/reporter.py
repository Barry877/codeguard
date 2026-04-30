"""Report generator - produces HTML, Markdown, SARIF, and terminal-rich output."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Template

from .token_tracker import get_session

SEVERITY_COLORS = {
    "critical": "#7B0000",
    "high": "#CF1322",
    "medium": "#D48806",
    "low": "#389E0D",
    "info": "#1677FF",
}

SEVERITY_ICONS = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🟢",
    "info": "🔵",
}

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CodeGuard Report - {{ report.meta.repository }}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; color: #262626; }
  .container { max-width: 1200px; margin: 0 auto; padding: 24px; }
  .header { background: linear-gradient(135deg, #1a1a2e, #16213e); color: white; padding: 40px; border-radius: 12px; margin-bottom: 24px; }
  .header h1 { font-size: 28px; margin-bottom: 8px; }
  .header p { opacity: 0.8; font-size: 14px; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .stat-card { background: white; border-radius: 8px; padding: 20px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); text-align: center; }
  .stat-card .value { font-size: 32px; font-weight: 700; }
  .stat-card .label { font-size: 12px; color: #8c8c8c; margin-top: 4px; text-transform: uppercase; }
  .section { background: white; border-radius: 8px; padding: 24px; margin-bottom: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
  .section h2 { font-size: 18px; margin-bottom: 16px; padding-bottom: 8px; border-bottom: 2px solid #f0f0f0; }
  .finding { border-left: 4px solid; padding: 16px; margin-bottom: 12px; background: #fafafa; border-radius: 0 8px 8px 0; }
  .finding.critical { border-color: #7B0000; }
  .finding.high { border-color: #CF1322; }
  .finding.medium { border-color: #D48806; }
  .finding.low { border-color: #389E0D; }
  .finding.info { border-color: #1677FF; }
  .finding .title { font-weight: 600; font-size: 15px; margin-bottom: 4px; }
  .finding .meta { font-size: 12px; color: #8c8c8c; margin-bottom: 8px; }
  .finding .desc { font-size: 13px; color: #595959; margin-bottom: 8px; }
  .finding .suggestion { font-size: 13px; background: #f6ffed; border: 1px solid #b7eb8f; padding: 8px 12px; border-radius: 4px; }
  .finding pre { background: #1e1e1e; color: #d4d4d4; padding: 12px; border-radius: 4px; overflow-x: auto; font-size: 12px; margin-top: 8px; }
  .heatmap-bar { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
  .heatmap-bar .bar { height: 20px; border-radius: 4px; min-width: 4px; transition: width 0.3s; }
  .heatmap-bar .file { font-size: 13px; flex: 1; min-width: 200px; font-family: monospace; }
  .heatmap-bar .score { font-size: 12px; width: 40px; text-align: right; }
  .footer { text-align: center; padding: 24px; color: #8c8c8c; font-size: 12px; }
  .token-summary { font-family: monospace; font-size: 13px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 600; color: white; }
  .badge.critical { background: #7B0000; }
  .badge.high { background: #CF1322; }
  .badge.medium { background: #D48806; }
  .badge.low { background: #389E0D; }
  .badge.info { background: #1677FF; }
  .cwe { font-family: monospace; font-size: 11px; color: #8c8c8c; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>CodeGuard Security & Quality Report</h1>
    <p>Repository: {{ report.meta.repository }} | Generated: {{ generated_at }} | Agents: {{ report.meta.agents | join(', ') }}</p>
    <p>Files: {{ report.meta.files_scanned }} | Lines: {{ "{:,}".format(report.meta.lines_scanned) }} | Languages: {{ report.meta.languages | join(', ') }}</p>
  </div>

  <div class="stats">
    {% for sev in ['critical', 'high', 'medium', 'low', 'info'] %}
    <div class="stat-card">
      <div class="value" style="color: {{ severity_colors.get(sev, '#000') }}">{{ report.summary.by_severity.get(sev, 0) }}</div>
      <div class="label">{{ sev }}</div>
    </div>
    {% endfor %}
    <div class="stat-card">
      <div class="value">{{ report.meta.total_findings }}</div>
      <div class="label">Total</div>
    </div>
  </div>

  <div class="section">
    <h2>Risk Heatmap</h2>
    {% for item in report.summary.risk_heatmap[:15] %}
    <div class="heatmap-bar">
      <span class="file">{{ item.file }}</span>
      <div class="bar" style="width: {{ item.avg_risk_score }}%; background: {% if item.level == 'critical' %}#7B0000{% elif item.level == 'high' %}#CF1322{% elif item.level == 'medium' %}#D48806{% else %}#389E0D{% endif %};"></div>
      <span class="score">{{ item.avg_risk_score }}</span>
      <span style="font-size: 12px; color: #8c8c8c;">{{ item.finding_count }} issues</span>
    </div>
    {% endfor %}
  </div>

  <div class="section">
    <h2>Findings ({{ report.meta.total_findings }})</h2>
    {% for f in report.findings %}
    <div class="finding {{ f.severity }}">
      <div class="title">
        <span class="badge {{ f.severity }}">{{ f.severity.upper() }}</span>
        {{ f.title }}
        {% if f.cwe_id %}<span class="cwe">{{ f.cwe_id }}</span>{% endif %}
      </div>
      <div class="meta">{{ f.file_path }} &bull; {{ f.line_range }} &bull; Risk Score: {{ f.get('risk_score', 'N/A') }} &bull; {% if f.get('source_agents') %}Sources: {{ f.get('source_agents', []) | join(', ') }}{% endif %}</div>
      <div class="desc">{{ f.description }}</div>
      {% if f.suggestion %}
      <div class="suggestion"><strong>Fix:</strong> {{ f.suggestion }}</div>
      {% endif %}
      {% if f.code_snippet %}
      <pre><code>{{ f.code_snippet }}</code></pre>
      {% endif %}
    </div>
    {% endfor %}
  </div>

  <div class="section">
    <h2>Token Usage</h2>
    <pre class="token-summary">{{ token_summary }}</pre>
  </div>

  <div class="footer">
    Generated by CodeGuard v1.0.0 — Multi-Agent AI Code Review System
  </div>
</div>
</body>
</html>"""


class ReportGenerator:
    """Generates audit reports in multiple formats."""

    def __init__(self, report: dict):
        self.report = report
        self.session = get_session()

    def to_html(self, output_path: str) -> str:
        template = Template(HTML_TEMPLATE)
        html = template.render(
            report=self.report,
            severity_colors=SEVERITY_COLORS,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            token_summary=self.session.summary(),
        )
        Path(output_path).write_text(html, encoding="utf-8")
        return output_path

    def to_markdown(self, output_path: str) -> str:
        lines = [
            f"# CodeGuard Audit Report",
            f"",
            f"**Repository:** `{self.report['meta']['repository']}`",
            f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Files Scanned:** {self.report['meta']['files_scanned']}",
            f"**Lines Scanned:** {self.report['meta']['lines_scanned']:,}",
            f"**Languages:** {', '.join(self.report['meta']['languages'])}",
            f"**Total Findings:** {self.report['meta']['total_findings']}",
            f"",
            f"## Summary",
            f"",
            f"| Severity | Count |",
            f"|----------|-------|",
        ]
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = self.report["summary"]["by_severity"].get(sev, 0)
            icon = SEVERITY_ICONS.get(sev, "")
            lines.append(f"| {icon} {sev} | {count} |")

        lines.extend([
            f"",
            f"## Risk Heatmap",
            f"",
            f"| File | Issues | Avg Risk | Max Risk |",
            f"|------|--------|----------|----------|",
        ])
        for item in self.report["summary"]["risk_heatmap"][:20]:
            lines.append(
                f"| `{item['file']}` | {item['finding_count']} | "
                f"{item['avg_risk_score']} | {item['max_risk_score']} |"
            )

        lines.extend([
            f"",
            f"## Findings",
            f"",
        ])
        for f in self.report["findings"]:
            icon = SEVERITY_ICONS.get(f.get("severity", "info"), "")
            lines.extend([
                f"### {icon} [{f.get('severity', 'N/A').upper()}] {f.get('title', 'Untitled')}",
                f"",
                f"- **File:** `{f.get('file_path', 'N/A')}`",
                f"- **Lines:** {f.get('line_range', 'N/A')}",
                f"- **Risk Score:** {f.get('risk_score', 'N/A')}/100",
                f"- **Category:** {f.get('category', 'N/A')}",
            ])
            if f.get("cwe_id"):
                lines.append(f"- **CWE:** {f['cwe_id']}")
            lines.extend([
                f"",
                f"{f.get('description', '')}",
                f"",
            ])
            if f.get("suggestion"):
                lines.extend([
                    f"**Fix Recommendation:**",
                    f"",
                    f"> {f['suggestion']}",
                    f"",
                ])
            if f.get("code_snippet"):
                lines.extend([
                    f"```",
                    f"{f['code_snippet']}",
                    f"```",
                    f"",
                ])
            lines.append("---")
            lines.append("")

        lines.extend([
            f"## Token Usage",
            f"",
            f"```",
            self.session.summary(),
            f"```",
        ])

        Path(output_path).write_text("\n".join(lines), encoding="utf-8")
        return output_path

    def to_sarif(self, output_path: str) -> str:
        """Generate SARIF 2.1.0 compatible JSON for CI/CD integration."""
        rules = []
        results = []
        rule_idx = {}

        for f in self.report["findings"]:
            rule_id = f"{f.get('category', 'GEN')}-{hash(f.get('title', '')) % 10000}"
            if rule_id not in rule_idx:
                rule_idx[rule_id] = len(rules)
                rules.append({
                    "id": rule_id,
                    "name": f.get("title", "Untitled"),
                    "shortDescription": {"text": f.get("description", "")[:200]},
                    "defaultConfiguration": {"level": self._sarif_level(f.get("severity", "info"))},
                })
            results.append({
                "ruleId": rule_id,
                "ruleIndex": rule_idx[rule_id],
                "level": self._sarif_level(f.get("severity", "info")),
                "message": {"text": f.get("description", "")},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.get("file_path", "")},
                        "region": self._parse_region(f.get("line_range", "L1")),
                    }
                }],
            })

        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "CodeGuard",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/user/codeguard",
                        "rules": rules,
                    }
                },
                "results": results,
            }],
        }
        Path(output_path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")
        return output_path

    @staticmethod
    def _sarif_level(severity: str) -> str:
        return {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "none"}.get(severity, "warning")

    @staticmethod
    def _parse_region(line_range: str) -> dict:
        """Parse 'L42-L45' into SARIF region."""
        import re
        m = re.match(r"L(\d+)(?:-L(\d+))?", line_range)
        if m:
            region = {"startLine": int(m.group(1))}
            if m.group(2):
                region["endLine"] = int(m.group(2))
            return region
        return {"startLine": 1}
