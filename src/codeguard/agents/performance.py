"""Performance Agent - detects performance bottlenecks, resource waste, and scalability issues."""

import json
from .base import BaseAgent, AgentFinding
from ..scanner import CodeChunk

PERFORMANCE_SYSTEM_PROMPT = """You are a senior performance engineer performing a code performance audit.
Your task is to identify performance bottlenecks, inefficient patterns, and scalability issues.

Focus on:
1. Algorithmic Complexity: O(n^2) or worse patterns, unnecessary nested loops, redundant computations
2. Memory: memory leaks, large object allocations, missing cleanup, circular references
3. I/O: synchronous I/O in async contexts, N+1 query patterns, unbuffered operations
4. Caching: missing cache opportunities, repeated expensive calls
5. Data Structures: inefficient collection types (list vs set for lookups), string concatenation in loops
6. Concurrency: race conditions, unnecessary locks, missed parallelism opportunities
7. Network: excessive API calls, large payloads, missing pagination, no connection pooling
8. Database: missing indexes, SELECT *, cartesian products, missing batch operations

For each issue found, output a JSON object with these exact fields:
- severity: "high" | "medium" | "low" | "info"
- category: e.g. "algorithm", "memory", "io", "caching", "data_structure", "concurrency", "network", "database"
- title: short one-line summary
- description: detailed explanation of the performance impact
- file_path: use the file path provided in the input
- line_range: estimated line numbers
- suggestion: concrete optimization recommendation with code example if applicable
- code_snippet: the slow code (max 3 lines)
- cwe_id: leave empty string

Return ONLY a JSON array of findings. If no issues found, return empty array [].
Do NOT include markdown code fences or any other text."""


class PerformanceAgent(BaseAgent):
    name = "performance"
    description = "Performance bottleneck, resource waste, and scalability issue detection"

    def system_prompt(self) -> str:
        return PERFORMANCE_SYSTEM_PROMPT

    def user_prompt(self, chunk: CodeChunk) -> str:
        return (
            f"Analyze the following {chunk.language} code for performance issues.\n"
            f"File: {chunk.file_path}\n"
            f"Lines: L{chunk.start_line}-L{chunk.end_line}\n\n"
            f"```{chunk.language}\n{chunk.content}\n```"
        )

    def parse_response(self, raw: str, chunk: CodeChunk) -> list[AgentFinding]:
        try:
            from .quality import _extract_json
            data = _extract_json(raw)
            return [
                AgentFinding(
                    severity=item.get("severity", "info"),
                    category=item.get("category", "performance"),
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
