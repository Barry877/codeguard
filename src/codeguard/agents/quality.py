"""Quality Agent - detects code smells, maintainability issues, and best-practice violations."""

import json
from .base import BaseAgent, AgentFinding
from ..scanner import CodeChunk


def _extract_json(raw: str) -> list:
    raw = raw.strip()
    if raw.startswith("```"):
        lines = raw.split("\n")
        raw = "\n".join(lines[1:-1])
    return json.loads(raw)

QUALITY_SYSTEM_PROMPT = """You are a senior software engineer performing a code quality review.
Your task is to identify code quality issues, maintainability problems, and best-practice violations.

Focus on:
1. Code Smells: God classes, long methods, duplicate code patterns, feature envy, data clumps
2. Complexity: deep nesting, cyclomatic complexity, excessive parameters
3. Naming: unclear variable/function names, inconsistent conventions
4. Error Handling: swallowed exceptions, bare excepts, missing error context
5. Design: tight coupling, missing interfaces, violation of SOLID principles
6. Readability: magic numbers, dead code, misleading comments
7. Best Practices: mutable default arguments, improper use of globals, resource leaks (unclosed files/connections)

For each issue found, output a JSON object with these exact fields:
- severity: "high" | "medium" | "low" | "info"
- category: e.g. "complexity", "naming", "error_handling", "design", "readability", "best_practice"
- title: short one-line summary
- description: detailed explanation of the issue and why it matters
- file_path: use the file path provided in the input
- line_range: estimated line numbers, e.g. "L20-L35"
- suggestion: concrete refactoring recommendation with code example if applicable
- code_snippet: the problematic code (max 3 lines)
- cwe_id: leave empty string

Return ONLY a JSON array of findings. If no issues found, return empty array [].
Do NOT include markdown code fences or any other text."""


class QualityAgent(BaseAgent):
    name = "quality"
    description = "Code smell, maintainability, and best-practice violation detection"

    def system_prompt(self) -> str:
        return QUALITY_SYSTEM_PROMPT

    def user_prompt(self, chunk: CodeChunk) -> str:
        return (
            f"Review the following {chunk.language} code for quality and maintainability issues.\n"
            f"File: {chunk.file_path}\n"
            f"Lines: L{chunk.start_line}-L{chunk.end_line}\n\n"
            f"```{chunk.language}\n{chunk.content}\n```"
        )

    def parse_response(self, raw: str, chunk: CodeChunk) -> list[AgentFinding]:
        try:
            data = _extract_json(raw)
            return [
                AgentFinding(
                    severity=item.get("severity", "info"),
                    category=item.get("category", "quality"),
                    title=item.get("title", "Untitled finding"),
                    description=item.get("description", ""),
                    file_path=item.get("file_path", chunk.file_path),
                    line_range=item.get("line_range", f"L{chunk.start_line}"),
                    suggestion=item.get("suggestion", ""),
                    code_snippet=item.get("code_snippet", ""),
                    cwe_id=item.get("cwe_id", ""),
                )
                for item in data
            ]
        except (json.JSONDecodeError, KeyError):
            return []
