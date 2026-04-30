from __future__ import annotations

"""Orchestrator - coordinates multi-agent analysis with long-chain reasoning.

The orchestrator implements a 3-phase pipeline:

Phase 1 - Parallel Scan: Security, Quality, and Performance agents analyze each
    code chunk concurrently, producing independent findings.

Phase 2 - Cross-Validation: Findings are clustered by file and severity. The
    orchestrator constructs a synthesis prompt that asks the LLM to:
    - De-duplicate overlapping findings across agents
    - Escalate severity when multiple agents flag the same location
    - Resolve contradictory recommendations
    - Rank findings by overall risk score

Phase 3 - Report Assembly: Validated findings are merged into a structured report.
"""

import concurrent.futures
import os
from collections import defaultdict

from .scanner import RepositoryScanner, ScanResult, CodeChunk
from .agents.base import LLMClient
from .agents.security import SecurityAgent
from .agents.quality import QualityAgent
from .agents.performance import PerformanceAgent
from .agents.base import AgentFinding
from .token_tracker import get_session, record_usage


SYNTHESIS_SYSTEM_PROMPT = """You are a principal engineer synthesizing findings from three specialized code review agents
(Security, Quality, Performance). Your job is to produce a final, de-duplicated, ranked findings list.

Rules:
1. MERGE: If two agents flag the same code location for related reasons, merge into one finding.
   Keep the more specific description. Note which agents contributed.
2. ESCALATE: If Security says "medium" but Quality also flags the same pattern, consider
   escalating to "high" — cross-agent agreement signals higher risk.
3. RESOLVE: If agents give contradictory advice, pick the safer/more defensive recommendation
   and note the contradiction.
4. RANK: Sort all findings by risk: critical > high > medium > low > info.
   Within same severity, order by file path.
5. ADD RISK SCORE: Assign a numeric risk_score 0-100 for each finding.

Input format: JSON array of findings from all agents, each with an "agent" field.

Return ONLY a JSON array of merged/ranked findings with these fields:
- severity, category, title, description, file_path, line_range, suggestion,
  code_snippet, cwe_id, risk_score (int 0-100), source_agents (list of agent names)"""


class Orchestrator:
    """Coordinates multi-agent code analysis with cross-validation."""

    def __init__(self, repo_path: str, llm: LLMClient | None = None):
        self.repo_path = repo_path
        self.llm = llm or LLMClient()
        self.scanner = RepositoryScanner(repo_path)
        self.security = SecurityAgent(self.llm)
        self.quality = QualityAgent(self.llm)
        self.performance = PerformanceAgent(self.llm)
        self.max_concurrent = int(os.getenv("CODEGUARD_CONCURRENT_AGENTS", "3"))

    def run(self) -> dict:
        """Execute the full 3-phase multi-agent analysis pipeline."""
        scan_result = self.scanner.scan()
        session = get_session()
        session.repo_path = self.repo_path
        session.total_files_scanned = scan_result.total_files

        all_findings: list[AgentFinding] = []

        # Phase 1: Parallel multi-agent scan
        all_findings = self._phase1_parallel_scan(scan_result)

        # Phase 2: Cross-validate and synthesize
        validated = self._phase2_cross_validate(all_findings, scan_result)

        # Phase 3: Assemble final report structure
        report = self._phase3_assemble(validated, scan_result)

        session.total_issues_found = len(validated)
        return report

    def _phase1_parallel_scan(self, scan: ScanResult) -> list[AgentFinding]:
        """Run all three agents concurrently on each code chunk."""
        all_findings: list[AgentFinding] = []

        def analyze_chunk(chunk: CodeChunk) -> list[AgentFinding]:
            results: list[AgentFinding] = []
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=self.max_concurrent
            ) as pool:
                futures = {
                    pool.submit(self.security.analyze, chunk): "security",
                    pool.submit(self.quality.analyze, chunk): "quality",
                    pool.submit(self.performance.analyze, chunk): "performance",
                }
                for future in concurrent.futures.as_completed(futures):
                    try:
                        results.extend(future.result())
                    except Exception:
                        pass
            return results

        chunks = scan.chunks
        for i, chunk in enumerate(chunks):
            findings = analyze_chunk(chunk)
            all_findings.extend(findings)

        return all_findings

    def _phase2_cross_validate(
        self, findings: list[AgentFinding], scan: ScanResult
    ) -> list[dict]:
        """Cross-validate findings with LLM synthesis to deduplicate and rank."""
        if not findings:
            return []

        # Group findings by file to keep synthesis prompts focused
        by_file: dict[str, list[AgentFinding]] = defaultdict(list)
        for f in findings:
            by_file[f.file_path].append(f)

        validated: list[dict] = []

        for file_path, file_findings in by_file.items():
            raw_findings = [
                {
                    "agent": f.category,
                    "severity": f.severity,
                    "category": f.category,
                    "title": f.title,
                    "description": f.description,
                    "file_path": f.file_path,
                    "line_range": f.line_range,
                    "suggestion": f.suggestion,
                    "code_snippet": f.code_snippet,
                    "cwe_id": f.cwe_id,
                }
                for f in file_findings
            ]

            import json

            user_prompt = (
                f"Synthesize the following findings for file '{file_path}'.\n"
                f"Total findings to merge: {len(raw_findings)}\n\n"
                f"```json\n{json.dumps(raw_findings, indent=2)}\n```"
            )

            raw, prompt_tok, comp_tok = self.llm.chat(
                system_prompt=SYNTHESIS_SYSTEM_PROMPT,
                user_prompt=user_prompt,
            )
            record_usage(
                agent_name="orchestrator",
                prompt_tokens=prompt_tok,
                completion_tokens=comp_tok,
                duration_ms=0,
                model=self.llm.model,
            )

            try:
                merged = json.loads(self._clean_json(raw))
                validated.extend(merged)
            except json.JSONDecodeError:
                validated.extend(raw_findings)

        return validated

    def _phase3_assemble(
        self, findings: list[dict], scan: ScanResult
    ) -> dict:
        """Assemble the final structured report."""

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: (severity_order.get(f.get("severity", "info"), 99), f.get("file_path", "")))

        stats = {
            "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0,
        }
        categories: dict[str, int] = defaultdict(int)
        for f in findings:
            sev = f.get("severity", "info")
            stats[sev] = stats.get(sev, 0) + 1
            cat = f.get("category", "unknown")
            categories[cat] += 1

        return {
            "meta": {
                "repository": self.repo_path,
                "files_scanned": scan.total_files,
                "lines_scanned": scan.total_lines,
                "languages": sorted(scan.languages_found),
                "agents": ["security", "quality", "performance"],
                "total_findings": len(findings),
            },
            "summary": {
                "by_severity": stats,
                "by_category": dict(categories),
                "risk_heatmap": self._build_heatmap(findings),
            },
            "findings": findings,
        }

    def _build_heatmap(self, findings: list[dict]) -> list[dict]:
        """Build a file-level risk heatmap."""
        file_scores: dict[str, list[int]] = defaultdict(list)
        for f in findings:
            file_scores[f.get("file_path", "")].append(
                f.get("risk_score", 50)
            )
        heatmap = []
        for path, scores in sorted(file_scores.items()):
            avg = sum(scores) / len(scores)
            heatmap.append({
                "file": path,
                "finding_count": len(scores),
                "avg_risk_score": round(avg, 1),
                "max_risk_score": max(scores),
                "level": "critical" if avg >= 80 else "high" if avg >= 60 else "medium" if avg >= 40 else "low",
            })
        heatmap.sort(key=lambda h: h["avg_risk_score"], reverse=True)
        return heatmap

    @staticmethod
    def _clean_json(raw: str) -> str:
        raw = raw.strip()
        if raw.startswith("```"):
            lines = raw.split("\n")
            raw = "\n".join(lines[1:-1])
        return raw
