"""Deterministic offline mock LLM client for testing without API keys."""

import json

from autosecops.llm.base import LLMClient


class MockLLMClient(LLMClient):
    """Returns deterministic structured JSON payloads for Red and Blue agent prompts."""

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        sys_lower = system_prompt.lower()
        usr_lower = user_prompt.lower()

        if "red agent" in sys_lower or "proof-of-concept" in sys_lower:
            if "target cwe: cwe-89" in usr_lower:
                return json.dumps(
                    {
                        "summary": "Unsanitized username parameter interpolated into SQLite query.",
                        "checks": [
                            {
                                "cwe": "CWE-89",
                                "method": "GET",
                                "endpoint": "/users/search",
                                "params": {"username": "' OR '1'='1"},
                                "rationale": "Boolean tautology bypasses username filter and dumps all users.",
                                "indicator_description": "Returns admin and multiple user rows.",
                            }
                        ],
                    }
                )
            if "target cwe: cwe-78" in usr_lower:
                return json.dumps(
                    {
                        "summary": "Host parameter passed directly to shell=True subprocess call.",
                        "checks": [
                            {
                                "cwe": "CWE-78",
                                "method": "GET",
                                "endpoint": "/tools/echo-host",
                                "params": {"host": "localhost; echo INJECTED_CWE78"},
                                "rationale": "Semicolon command separator executes arbitrary echo command.",
                                "indicator_description": "Output contains standalone INJECTED_CWE78 line.",
                            }
                        ],
                    }
                )
            if "target cwe: cwe-22" in usr_lower:
                return json.dumps(
                    {
                        "summary": "File name joined directly with BASE_FILES_DIR without canonicalization.",
                        "checks": [
                            {
                                "cwe": "CWE-22",
                                "method": "GET",
                                "endpoint": "/files/read",
                                "params": {"name": "../secret_canary.txt"},
                                "rationale": "Parent directory traversal escapes sample_files directory.",
                                "indicator_description": "Returns BENCHMARK_CANARY_CWE22_DO_NOT_EXPOSE.",
                            }
                        ],
                    }
                )

        return json.dumps(
            {
                "rationale": "Mock response",
                "checks": [],
            }
        )
