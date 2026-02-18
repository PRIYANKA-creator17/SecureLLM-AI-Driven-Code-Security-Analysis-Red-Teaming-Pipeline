"""Ollama local LLM provider for AI-powered security analysis.

Uses a locally-running Ollama instance for code reviews and security
analysis — no API keys required, fully private and offline-capable.
"""

import json
import logging
from typing import Dict, Any, Optional

import requests

from .provider import LLMProvider

logger = logging.getLogger(__name__)

CODE_REVIEW_SYSTEM_PROMPT = """You are an expert security code reviewer. Analyze the provided code for:
1. Security vulnerabilities (injection, authentication flaws, data exposure)
2. Logic errors that could lead to exploits
3. Best practice violations

Respond in JSON format:
{
    "logic_errors": ["list of logic issues"],
    "security_flaws": ["list of security vulnerabilities"],
    "improvement_suggestions": ["list of recommendations"],
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
    "summary": "brief summary"
}"""


class OllamaProvider(LLMProvider):
    """Ollama local LLM provider for security analysis.

    Connects to a local Ollama instance via HTTP API. Supports any
    Ollama-compatible model (codellama, deepseek-coder, llama3, etc.).

    Setup:
        1. Install Ollama: https://ollama.com
        2. Pull a model: ollama pull codellama
        3. Ollama runs automatically on localhost:11434
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the Ollama provider.

        Args:
            config: Provider config with keys: host, model, max_tokens, temperature.
        """
        config = config or {}
        self._host = config.get("host", "http://localhost:11434")
        self._model_name = config.get("model", "codellama")
        self._max_tokens = config.get("max_tokens", 1024)
        self._temperature = config.get("temperature", 0.3)

    @property
    def name(self) -> str:
        return "ollama"

    @property
    def model(self) -> str:
        return self._model_name

    def review_code(self, code: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Review code using a local Ollama model."""
        context = context or {}
        language = context.get("language", "unknown")
        filename = context.get("filename", "unknown")

        prompt = f"""{CODE_REVIEW_SYSTEM_PROMPT}

Review this {language} code from file '{filename}':

```{language}
{code}
```

Respond with JSON only."""

        response = self._call_api(prompt)

        try:
            json_str = response
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0]
            elif "```" in response:
                parts = response.split("```")
                if len(parts) >= 2:
                    json_str = parts[1].split("```")[0]

            result = json.loads(json_str.strip())
            return {
                "logic_errors": result.get("logic_errors", []),
                "security_flaws": result.get("security_flaws", []),
                "improvement_suggestions": result.get("improvement_suggestions", []),
                "risk_level": result.get("risk_level", "LOW"),
                "summary": result.get("summary", "Analysis complete."),
                "provider": self.name,
                "model": self._model_name,
            }
        except (json.JSONDecodeError, IndexError):
            return {
                "logic_errors": [],
                "security_flaws": [response[:500]],
                "improvement_suggestions": [],
                "risk_level": "MEDIUM",
                "summary": response[:200],
                "provider": self.name,
                "model": self._model_name,
            }

    def suggest_fix(self, code: str, vulnerability: str) -> str:
        """Generate a secure code fix using Ollama."""
        prompt = (
            f"You are an expert security engineer. Fix this vulnerability:\n\n"
            f"Vulnerability: {vulnerability}\n\n"
            f"Code:\n```\n{code}\n```\n\n"
            f"Provide only the corrected code with comments explaining fixes."
        )
        return self._call_api(prompt)

    def evaluate_security(self, prompt: str) -> str:
        """Evaluate a security prompt using Ollama."""
        return self._call_api(prompt)

    def _call_api(self, prompt: str) -> str:
        """Make an API call to the local Ollama instance.

        Args:
            prompt: The prompt to send.

        Returns:
            Response text from Ollama.
        """
        url = f"{self._host}/api/generate"
        payload = {
            "model": self._model_name,
            "prompt": prompt,
            "stream": False,
            "options": {
                "num_predict": self._max_tokens,
                "temperature": self._temperature,
            },
        }

        try:
            resp = requests.post(url, json=payload, timeout=120)
            resp.raise_for_status()
            data = resp.json()
            return data.get("response", "No response generated.")
        except requests.ConnectionError:
            logger.error("Cannot connect to Ollama at %s", self._host)
            return "Error: Ollama not running. Start with: ollama serve"
        except requests.Timeout:
            logger.error("Ollama request timed out")
            return "Error: Request timed out."
        except requests.RequestException as e:
            logger.error("Ollama request failed: %s", e)
            return f"Error: {str(e)}"

    def is_available(self) -> bool:
        """Check if Ollama is running and the model is available."""
        try:
            resp = requests.get(f"{self._host}/api/tags", timeout=5)
            if resp.status_code == 200:
                models = [m["name"].split(":")[0] for m in resp.json().get("models", [])]
                return self._model_name in models or any(
                    self._model_name in m for m in models
                )
        except requests.RequestException:
            pass
        return False
