"""Abstract LLM client interface and structured JSON parsing helpers."""

from abc import ABC, abstractmethod
import json
import re
from typing import Any


class LLMResponseError(Exception):
    """Raised when an LLM response cannot be parsed into expected structure."""


def parse_json_response(raw: str) -> dict[str, Any]:
    """Strip optional markdown code fences and parse JSON object from LLM output."""
    text = raw.strip()
    fence_match = re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
    if fence_match:
        text = fence_match.group(1).strip()

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMResponseError(f"Invalid JSON from LLM: {exc}") from exc

    if not isinstance(parsed, dict):
        raise LLMResponseError("Expected top-level JSON object from LLM.")
    return parsed


class LLMClient(ABC):
    """Provider-agnostic interface for text and JSON generation."""

    @abstractmethod
    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        """Generate a raw text completion given system and user prompts."""

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Generate and parse a JSON object response."""
        raw = self.generate_text(system_prompt, user_prompt)
        return parse_json_response(raw)
