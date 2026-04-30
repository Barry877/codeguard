"""Tests for CodeGuard scanner, agent modules, token tracker, and reporter."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from codeguard.scanner import RepositoryScanner, CodeChunk
from codeguard.agents.security import SecurityAgent
from codeguard.agents.quality import QualityAgent
from codeguard.agents.performance import PerformanceAgent
from codeguard.agents.base import LLMClient
from codeguard.token_tracker import new_session, get_session, record_usage
from codeguard.reporter import ReportGenerator

DEMO_PATH = Path(__file__).parent.parent / "demo"


class TestScanner:
    def test_scanner_finds_python_files(self):
        scanner = RepositoryScanner(str(DEMO_PATH))
        result = scanner.scan()
        assert result.total_files > 0
        assert "python" in result.languages_found

    def test_scanner_ignores_patterns(self):
        scanner = RepositoryScanner(str(DEMO_PATH), ignore_patterns=["*.py"])
        result = scanner.scan()
        assert result.total_files == 0

    def test_scanner_creates_chunks(self):
        scanner = RepositoryScanner(str(DEMO_PATH), max_chunk_lines=50)
        result = scanner.scan()
        for chunk in result.chunks:
            assert chunk.language == "python"
            assert chunk.content
            assert chunk.start_line >= 1


class TestAgents:
    @pytest.fixture
    def mock_llm(self):
        llm = MagicMock(spec=LLMClient)
        llm.model = "test-model"
        llm.chat.return_value = (
            json.dumps([
                {
                    "severity": "high",
                    "category": "test",
                    "title": "Test finding",
                    "description": "A test issue",
                    "file_path": "test.py",
                    "line_range": "L1-L5",
                    "suggestion": "Fix it",
                    "code_snippet": "print('test')",
                    "cwe_id": "CWE-100",
                }
            ]),
            100,
            50,
        )
        return llm

    @pytest.fixture
    def sample_chunk(self):
        return CodeChunk(
            file_path="test.py",
            language="python",
            content="import os\nos.system('rm -rf /')\n",
            start_line=1,
            end_line=2,
        )

    def test_security_agent_parses_response(self, mock_llm, sample_chunk):
        agent = SecurityAgent(mock_llm)
        findings = agent.analyze(sample_chunk)
        assert len(findings) == 1
        assert findings[0].severity == "high"
        assert findings[0].cwe_id == "CWE-100"

    def test_quality_agent_parses_response(self, mock_llm, sample_chunk):
        agent = QualityAgent(mock_llm)
        findings = agent.analyze(sample_chunk)
        assert len(findings) == 1

    def test_performance_agent_parses_response(self, mock_llm, sample_chunk):
        agent = PerformanceAgent(mock_llm)
        findings = agent.analyze(sample_chunk)
        assert len(findings) == 1

    def test_agent_handles_invalid_json(self, sample_chunk):
        llm = MagicMock(spec=LLMClient)
        llm.model = "test-model"
        llm.chat.return_value = ("not valid json", 50, 25)
        agent = SecurityAgent(llm)
        findings = agent.analyze(sample_chunk)
        assert findings == []

    def test_agent_handles_empty_response(self, sample_chunk):
        llm = MagicMock(spec=LLMClient)
        llm.model = "test-model"
        llm.chat.return_value = ("[]", 30, 5)
        agent = SecurityAgent(llm)
        findings = agent.analyze(sample_chunk)
        assert findings == []


class TestTokenTracker:
    def test_new_session(self):
        session = new_session("test-repo")
        assert session.repo_path == "test-repo"
        assert len(session.usages) == 0

    def test_record_usage(self):
        new_session("test")
        record_usage("security", 1000, 500, 2000.0, "gpt-4o")
        session = get_session()
        assert session.total_tokens == 1500
        assert len(session.by_agent) == 1

    def test_session_summary(self):
        new_session("test-repo")
        record_usage("security", 5000, 2000, 1000.0, "gpt-4o")
        record_usage("quality", 3000, 1000, 800.0, "gpt-4o")
        summary = get_session().summary()
        assert "test-repo" in summary
        assert "7,000" in summary


class TestReporter:
    @pytest.fixture
    def sample_report(self):
        return {
            "meta": {
                "repository": "/test/repo",
                "files_scanned": 10,
                "lines_scanned": 1000,
                "languages": ["python"],
                "agents": ["security", "quality", "performance"],
                "total_findings": 2,
            },
            "summary": {
                "by_severity": {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0},
                "by_category": {"injection": 1, "complexity": 1},
                "risk_heatmap": [
                    {"file": "app.py", "finding_count": 2, "avg_risk_score": 85.0, "max_risk_score": 90, "level": "critical"},
                ],
            },
            "findings": [
                {
                    "severity": "critical",
                    "category": "injection",
                    "title": "SQL Injection in login",
                    "description": "Unsanitized user input in SQL query.",
                    "file_path": "app.py",
                    "line_range": "L42-L45",
                    "suggestion": "Use parameterized queries.",
                    "code_snippet": 'cursor.execute(f"SELECT * FROM users WHERE id={user_id}")',
                    "cwe_id": "CWE-89",
                    "risk_score": 90,
                    "source_agents": ["security", "quality"],
                },
                {
                    "severity": "medium",
                    "category": "complexity",
                    "title": "Deep nesting in validate_order",
                    "description": "Function has 5 levels of nesting, making it hard to read and test.",
                    "file_path": "app.py",
                    "line_range": "L100-L130",
                    "suggestion": "Use early returns or extract helper functions.",
                    "code_snippet": "if order: if items: for item in items: if ...",
                    "cwe_id": "",
                    "risk_score": 50,
                    "source_agents": ["quality"],
                },
            ],
        }

    def test_to_sarif(self, sample_report, tmp_path):
        new_session("/test/repo")
        path = tmp_path / "report.sarif"
        ReportGenerator(sample_report).to_sarif(str(path))
        content = json.loads(path.read_text(encoding="utf-8"))
        assert content["version"] == "2.1.0"
        assert len(content["runs"][0]["results"]) == 2

    def test_to_markdown(self, sample_report, tmp_path):
        new_session("/test/repo")
        path = tmp_path / "report.md"
        ReportGenerator(sample_report).to_markdown(str(path))
        content = path.read_text(encoding="utf-8")
        assert "SQL Injection" in content
        assert "CWE-89" in content

    def test_to_html(self, sample_report, tmp_path):
        new_session("/test/repo")
        path = tmp_path / "report.html"
        ReportGenerator(sample_report).to_html(str(path))
        content = path.read_text(encoding="utf-8")
        assert "<html" in content
        assert "SQL Injection" in content
