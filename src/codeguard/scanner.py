"""Repository scanner - discovers and chunks source files for agent analysis."""

from __future__ import annotations

import os
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class CodeChunk:
    """A unit of code for an agent to analyze."""

    file_path: str
    language: str
    content: str
    start_line: int
    end_line: int


@dataclass
class ScanResult:
    """Result of scanning a repository."""

    root_path: str
    total_files: int
    total_lines: int
    chunks: list[CodeChunk] = field(default_factory=list)
    ignored_patterns: list[str] = field(default_factory=list)

    @property
    def languages_found(self) -> set[str]:
        return {c.language for c in self.chunks}


LANGUAGE_MAP = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".go": "go",
    ".java": "java",
    ".rs": "rust",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".swift": "swift",
    ".kt": "kotlin",
    ".scala": "scala",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".dockerfile": "dockerfile",
}

DEFAULT_IGNORE = [
    "node_modules",
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    ".tox",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "vendor",
    "target",
    "*.min.js",
    "*.min.css",
    "*.lock",
    "*.pyc",
    ".DS_Store",
    "*.egg-info",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    ".nyc_output",
]

MAX_CHUNK_LINES = 400
MAX_FILE_SIZE_BYTES = 200 * 1024  # 200KB


class RepositoryScanner:
    """Scans a repository and splits code into agent-ready chunks."""

    def __init__(
        self,
        root_path: str,
        ignore_patterns: list[str] | None = None,
        max_chunk_lines: int = MAX_CHUNK_LINES,
    ):
        self.root_path = Path(root_path).resolve()
        self.ignore_patterns = ignore_patterns or DEFAULT_IGNORE[:]
        self.max_chunk_lines = max_chunk_lines

    def _should_ignore(self, rel_path: str) -> bool:
        for pattern in self.ignore_patterns:
            if fnmatch.fnmatch(rel_path, pattern):
                return True
            if fnmatch.fnmatch(os.path.basename(rel_path), pattern):
                return True
        return False

    def _detect_language(self, file_path: str) -> str | None:
        ext = os.path.splitext(file_path)[1].lower()
        if ext in LANGUAGE_MAP:
            return LANGUAGE_MAP[ext]
        basename = os.path.basename(file_path).lower()
        if basename == "dockerfile":
            return "dockerfile"
        if basename == "makefile":
            return "makefile"
        return None

    def _read_and_chunk(self, file_path: Path, language: str) -> list[CodeChunk]:
        try:
            size = file_path.stat().st_size
            if size > MAX_FILE_SIZE_BYTES:
                return []
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except (OSError, UnicodeDecodeError):
            return []

        lines = content.split("\n")
        if len(lines) <= self.max_chunk_lines:
            return [
                CodeChunk(
                    file_path=str(file_path.relative_to(self.root_path)),
                    language=language,
                    content=content,
                    start_line=1,
                    end_line=len(lines),
                )
            ]

        chunks: list[CodeChunk] = []
        for i in range(0, len(lines), self.max_chunk_lines):
            chunk_lines = lines[i : i + self.max_chunk_lines]
            chunks.append(
                CodeChunk(
                    file_path=str(file_path.relative_to(self.root_path)),
                    language=language,
                    content="\n".join(chunk_lines),
                    start_line=i + 1,
                    end_line=i + len(chunk_lines),
                )
            )
        return chunks

    def scan(self) -> ScanResult:
        total_files = 0
        total_lines = 0
        all_chunks: list[CodeChunk] = []

        for root, dirs, files in os.walk(self.root_path):
            rel_root = os.path.relpath(root, self.root_path)
            if rel_root == ".":
                rel_root = ""

            dirs[:] = [
                d
                for d in dirs
                if not self._should_ignore(
                    os.path.join(rel_root, d) if rel_root else d
                )
            ]

            for fname in files:
                rel_path = os.path.join(rel_root, fname) if rel_root else fname
                if self._should_ignore(rel_path):
                    continue

                full_path = Path(root) / fname
                language = self._detect_language(fname)
                if language is None:
                    continue

                total_files += 1
                chunks = self._read_and_chunk(full_path, language)
                total_lines += sum(c.end_line - c.start_line + 1 for c in chunks)
                all_chunks.extend(chunks)

        return ScanResult(
            root_path=str(self.root_path),
            total_files=total_files,
            total_lines=total_lines,
            chunks=all_chunks,
            ignored_patterns=self.ignore_patterns,
        )
