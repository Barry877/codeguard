"""Base agent class providing LLM client abstraction and common utilities."""

from __future__ import annotations

import os
import time
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass

from openai import OpenAI

from ..scanner import CodeChunk
from ..token_tracker import record_usage


@dataclass
class AgentFinding:
    """A single finding from an agent's analysis."""

    severity: str  # critical, high, medium, low, info
    category: str
    title: str
    description: str
    file_path: str
    line_range: str
    suggestion: str
    code_snippet: str = ""
    cwe_id: str = ""


class LLMClient:
    """Unified LLM client supporting OpenAI, Anthropic, MiMo, and custom backends."""

    def __init__(self):
        self.backend = os.getenv("CODEGUARD_BACKEND", "openai")
        self.model = self._resolve_model()
        self.client = self._build_client()

    def _resolve_model(self) -> str:
        mapping = {
            "openai": ("OPENAI_MODEL", "gpt-4o"),
            "anthropic": ("ANTHROPIC_MODEL", "claude-sonnet-4-6"),
            "mimo": ("MIMO_MODEL", "mimo-v2.5"),
            "custom": ("CUSTOM_MODEL", "custom-model"),
        }
        env_key, default = mapping.get(self.backend, ("OPENAI_MODEL", "gpt-4o"))
        return os.getenv(env_key, default)

    def _build_client(self) -> OpenAI:
        configs = {
            "openai": (os.getenv("OPENAI_API_KEY"), os.getenv("OPENAI_BASE_URL")),
            "anthropic": (
                os.getenv("ANTHROPIC_API_KEY"),
                os.getenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com/v1"),
            ),
            "mimo": (
                os.getenv("MIMO_API_KEY"),
                os.getenv("MIMO_BASE_URL", "https://api.mimo.xiaomi.com/v1"),
            ),
            "custom": (
                os.getenv("CUSTOM_API_KEY"),
                os.getenv("CUSTOM_BASE_URL"),
            ),
        }
        api_key, base_url = configs.get(self.backend, configs["openai"])
        if not api_key:
            raise RuntimeError(
                f"No API key found for backend '{self.backend}'. "
                f"Set the appropriate environment variable."
            )
        kwargs = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        return OpenAI(**kwargs)

    def chat(
        self,
        system_prompt: str,
        user_prompt: str,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> tuple[str, int, int]:
        max_tokens = max_tokens or int(os.getenv("CODEGUARD_MAX_TOKENS_PER_AGENT", "8000"))
        temperature = temperature or float(os.getenv("CODEGUARD_TEMPERATURE", "0.1"))

        t0 = time.perf_counter()
        resp = self.client.chat.completions.create(
            model=self.model,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            max_tokens=max_tokens,
            temperature=temperature,
        )
        duration = (time.perf_counter() - t0) * 1000

        usage = resp.usage
        prompt_tokens = usage.prompt_tokens if usage else 0
        completion_tokens = usage.completion_tokens if usage else 0
        content = resp.choices[0].message.content or ""

        return content, prompt_tokens, completion_tokens


class BaseAgent(ABC):
    """Abstract base for all analysis agents."""

    name: str = "base"
    description: str = ""

    def __init__(self, llm: LLMClient | None = None):
        self.llm = llm or LLMClient()

    @abstractmethod
    def system_prompt(self) -> str: ...

    @abstractmethod
    def user_prompt(self, chunk: CodeChunk) -> str: ...

    @abstractmethod
    def parse_response(self, raw: str, chunk: CodeChunk) -> list[AgentFinding]: ...

    def analyze(self, chunk: CodeChunk) -> list[AgentFinding]:
        raw, prompt_tok, comp_tok = self.llm.chat(
            system_prompt=self.system_prompt(),
            user_prompt=self.user_prompt(chunk),
        )
        record_usage(
            agent_name=self.name,
            prompt_tokens=prompt_tok,
            completion_tokens=comp_tok,
            duration_ms=0,
            model=self.llm.model,
        )
        return self.parse_response(raw, chunk)
