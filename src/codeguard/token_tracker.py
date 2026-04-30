"""Token usage tracker - monitors AI API consumption for cost analysis."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from collections import defaultdict


@dataclass
class TokenUsage:
    """Token usage for a single API call."""

    agent_name: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    duration_ms: float
    model: str
    timestamp: float = field(default_factory=time.time)

    @property
    def estimated_cost_usd(self) -> float:
        """Rough cost estimate based on common pricing tiers."""
        rates = {
            "gpt-4o": (2.50, 10.00),
            "gpt-4o-mini": (0.15, 0.60),
            "gpt-4-turbo": (10.00, 30.00),
            "claude-sonnet-4-6": (3.00, 15.00),
            "claude-opus-4-7": (15.00, 75.00),
            "claude-haiku-4-5": (0.80, 4.00),
            "mimo-v2.5": (0.50, 1.00),
        }
        input_rate, output_rate = rates.get(self.model, (1.00, 3.00))
        return (self.prompt_tokens / 1_000_000) * input_rate + (
            self.completion_tokens / 1_000_000
        ) * output_rate


@dataclass
class SessionReport:
    """Aggregated token usage across a full scan session."""

    usages: list[TokenUsage] = field(default_factory=list)
    start_time: float = field(default_factory=time.time)
    repo_path: str = ""
    total_files_scanned: int = 0
    total_issues_found: int = 0

    @property
    def total_prompt_tokens(self) -> int:
        return sum(u.prompt_tokens for u in self.usages)

    @property
    def total_completion_tokens(self) -> int:
        return sum(u.completion_tokens for u in self.usages)

    @property
    def total_tokens(self) -> int:
        return self.total_prompt_tokens + self.total_completion_tokens

    @property
    def total_cost_usd(self) -> float:
        return sum(u.estimated_cost_usd for u in self.usages)

    @property
    def total_duration_seconds(self) -> float:
        if not self.usages:
            return 0
        return time.time() - self.start_time

    @property
    def by_agent(self) -> dict[str, dict]:
        breakdown = defaultdict(lambda: {"calls": 0, "tokens": 0, "cost": 0.0})
        for u in self.usages:
            b = breakdown[u.agent_name]
            b["calls"] += 1
            b["tokens"] += u.total_tokens
            b["cost"] += u.estimated_cost_usd
        return dict(breakdown)

    def summary(self) -> str:
        lines = [
            "=" * 60,
            "  CodeGuard Token Usage Report",
            "=" * 60,
            f"  Repository:        {self.repo_path}",
            f"  Files Scanned:     {self.total_files_scanned}",
            f"  Issues Found:      {self.total_issues_found}",
            f"  Duration:          {self.total_duration_seconds:.1f}s",
            f"  Total API Calls:   {len(self.usages)}",
            f"  Total Tokens:      {self.total_tokens:,}",
            f"  - Prompt:          {self.total_prompt_tokens:,}",
            f"  - Completion:      {self.total_completion_tokens:,}",
            f"  Est. Cost:         ${self.total_cost_usd:.4f}",
            "=" * 60,
        ]
        if self.by_agent:
            lines.append("  Per-Agent Breakdown:")
            for name, stats in sorted(self.by_agent.items()):
                lines.append(
                    f"    {name:<20} {stats['calls']:>3} calls  "
                    f"{stats['tokens']:>10,} tokens  "
                    f"${stats['cost']:>8.4f}"
                )
            lines.append("=" * 60)
        return "\n".join(lines)


_session: SessionReport | None = None


def new_session(repo_path: str = "") -> SessionReport:
    global _session
    _session = SessionReport(repo_path=repo_path)
    return _session


def get_session() -> SessionReport:
    global _session
    if _session is None:
        _session = SessionReport()
    return _session


def record_usage(
    agent_name: str,
    prompt_tokens: int,
    completion_tokens: int,
    duration_ms: float,
    model: str = "unknown",
):
    session = get_session()
    session.usages.append(
        TokenUsage(
            agent_name=agent_name,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
            duration_ms=duration_ms,
            model=model,
        )
    )
