"""Google Gemini LLM adapter using the google-genai SDK."""

import os

from google import genai
from google.genai import types

from autosecops.llm.base import LLMClient


class GeminiClient(LLMClient):
    """Gemini API implementation of LLMClient."""

    def __init__(
        self,
        api_key: str | None = None,
        model: str = "gemini-3.5-flash-lite",
    ) -> None:
        resolved_key = api_key or os.environ.get("GEMINI_API_KEY")
        if not resolved_key:
            raise ValueError(
                "GEMINI_API_KEY environment variable or api_key argument is required."
            )
        self.model = model
        self._client = genai.Client(api_key=resolved_key)

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        response = self._client.models.generate_content(
            model=self.model,
            contents=user_prompt,
            config=types.GenerateContentConfig(
                system_instruction=system_prompt,
                temperature=0.1,
            ),
        )
        return (response.text or "").strip()
