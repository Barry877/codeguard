"""Security Agent - detects OWASP Top 10, CWE vulnerabilities, and security anti-patterns."""

import json
from .base import BaseAgent, AgentFinding
from ..scanner import CodeChunk

SECURITY_SYSTEM_PROMPT = """You are a senior application security engineer performing a thorough security audit.
Your task is to identify security vulnerabilities in the provided code.

Focus on:
1. OWASP Top 10 (2021): Broken Access Control, Cryptographic Failures, Injection, Insecure Design,
   Security Misconfiguration, Vulnerable Components, Auth Failures, Software/Data Integrity Failures,
   Logging/Monitoring Failures, SSRF
2. CWE Top 25: SQL injection, XSS, path traversal, command injection, hardcoded credentials, etc.
3. Common security anti-patterns: eval() usage, unsafe deserialization, missing input validation,
   exposed secrets, weak cryptography (MD5, SHA1, DES), insecure random generators

For each issue found, output a JSON object with these exact fields:
- severity: "critical" | "high" | "medium" | "low" | "info"
- category: e.g. "injection", "auth", "crypto", "exposure", "config"
- title: short one-line summary
- description: detailed explanation of the vulnerability and its impact
- file_path: use the file path provided in the input
- line_range: estimated line numbers, e.g. "L42-L45"
- suggestion: concrete fix recommendation with code example if applicable
- code_snippet: the vulnerable code (max 3 lines)
- cwe_id: CWE identifier if applicable, e.g. "CWE-89"

Return ONLY a JSON array of findings. If no issues found, return empty array [].
Do NOT include markdown code fences or any other text."""


class SecurityAgent(BaseAgent):
    name = "security"
    description = "OWASP Top 10, CWE vulnerability, and security anti-pattern detection"

    def system_prompt(self) -> str:
        return SECURITY_SYSTEM_PROMPT

    def user_prompt(self, chunk: CodeChunk) -> str:
        return (
            f"Analyze the following {chunk.language} code for security vulnerabilities.\n"
            f"File: {chunk.file_path}\n"
            f"Lines: L{chunk.start_line}-L{chunk.end_line}\n\n"
            f"```{chunk.language}\n{chunk.content}\n```"
        )

    def parse_response(self, raw: str, chunk: CodeChunk) -> list[AgentFinding]:
        try:
            data = self._extract_json(raw)
            return [
                AgentFinding(
                    severity=item.get("severity", "info"),
                    category=item.get("category", "security"),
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

    @staticmethod
    def _extract_json(raw: str) -> list:
        raw = raw.strip()
        if raw.startswith("```"):
            lines = raw.split("\n")
            raw = "\n".join(lines[1:-1])
        return json.loads(raw)
