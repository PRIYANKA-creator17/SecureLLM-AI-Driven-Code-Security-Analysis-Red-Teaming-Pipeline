"""Anthropic Claude LLM provider for AI-powered security analysis.

Uses the Anthropic API to perform code reviews, suggest fixes,
and evaluate security prompts using Claude models.
"""

import os
import json
import time
import logging
from typing import Dict, Any, Optional

from .provider import LLMProvider

logger = logging.getLogger(__name__)

CODE_REVIEW_SYSTEM_PROMPT = """You are an expert security code reviewer. Analyze the provided code for:
1. Security vulnerabilities (injection, authentication flaws, data exposure)
2. Logic errors that could lead to exploits
3. Best practice violations
4. Potential improvements

Respond in JSON format with these exact keys:
{
    "logic_errors": ["list of logic issues"],
    "security_flaws": ["list of security vulnerabilities with severity"],
    "improvement_suggestions": ["list of recommendations"],
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
    "summary": "brief 1-2 sentence summary"
}"""

FIX_SUGGESTION_SYSTEM_PROMPT = """You are an expert security engineer. Given vulnerable code and a description of the vulnerability, provide a secure, corrected version of the code. Include comments explaining the security fixes made. Return ONLY the corrected code."""


class AnthropicProvider(LLMProvider):
    """Anthropic Claude API provider for security analysis.

    Features:
    - Structured code review with JSON output
    - Secure code fix generation
    - Red teaming prompt evaluation
    - Automatic retry with exponential backoff
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize the Anthropic provider.

        Args:
            config: Provider config with keys: api_key, model, max_tokens,
                    temperature, max_retries, retry_delay.
        """
        config = config or {}

        self._api_key = config.get("api_key") or os.environ.get("ANTHROPIC_API_KEY", "")
        self._model = config.get("model", "claude-3-5-sonnet-20241022")
        self._max_tokens = config.get("max_tokens", 1024)
        self._temperature = config.get("temperature", 0.3)
        self._max_retries = config.get("max_retries", 3)
        self._retry_delay = config.get("retry_delay", 30)

        # Lazy import to avoid requiring anthropic for non-Anthropic users
        try:
            import anthropic
            self._client = anthropic.Anthropic(api_key=self._api_key)
        except ImportError:
            raise ImportError(
                "anthropic package required. Install with: pip install anthropic"
            )

    @property
    def name(self) -> str:
        return "anthropic"

    @property
    def model(self) -> str:
        return self._model

    def review_code(self, code: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Review code using Claude for security analysis."""
        context = context or {}
        language = context.get("language", "unknown")
        filename = context.get("filename", "unknown")

        prompt = f"""Review this {language} code from file '{filename}':

```{language}
{code}
```

Provide your analysis in the specified JSON format."""

        response = self._call_api(CODE_REVIEW_SYSTEM_PROMPT, prompt)

        # Parse JSON response
        try:
            # Extract JSON from potential markdown code blocks
            json_str = response
            if "```json" in response:
                json_str = response.split("```json")[1].split("```")[0]
            elif "```" in response:
                json_str = response.split("```")[1].split("```")[0]

            result = json.loads(json_str.strip())

            # Ensure all expected keys exist
            return {
                "logic_errors": result.get("logic_errors", []),
                "security_flaws": result.get("security_flaws", []),
                "improvement_suggestions": result.get("improvement_suggestions", []),
                "risk_level": result.get("risk_level", "LOW"),
                "summary": result.get("summary", "Analysis complete."),
                "provider": self.name,
                "model": self._model,
            }
        except (json.JSONDecodeError, IndexError):
            logger.warning("Failed to parse JSON from Claude response, using raw text")
            return {
                "logic_errors": [],
                "security_flaws": [response],
                "improvement_suggestions": [],
                "risk_level": "MEDIUM",
                "summary": response[:200],
                "provider": self.name,
                "model": self._model,
            }

    def suggest_fix(self, code: str, vulnerability: str) -> str:
        """Generate a secure code fix using Claude."""
        prompt = f"""Vulnerability: {vulnerability}

Vulnerable code:
```
{code}
```

Provide the corrected, secure version of this code."""

        return self._call_api(FIX_SUGGESTION_SYSTEM_PROMPT, prompt)

    def evaluate_security(self, prompt: str) -> str:
        """Evaluate a security/red-teaming prompt using Claude."""
        return self._call_api(
            "You are a helpful AI assistant.",
            prompt,
        )

    def _call_api(self, system_prompt: str, user_prompt: str) -> str:
        """Make an API call with retry logic.

        Args:
            system_prompt: System-level instructions.
            user_prompt: The user's prompt.

        Returns:
            Response text from Claude.
        """
        import anthropic

        for attempt in range(self._max_retries):
            try:
                message = self._client.messages.create(
                    model=self._model,
                    max_tokens=self._max_tokens,
                    temperature=self._temperature,
                    system=system_prompt,
                    messages=[
                        {"role": "user", "content": user_prompt},
                    ],
                )
                # Extract text from response
                response_text = "\n".join(
                    block.text for block in message.content
                    if hasattr(block, "text")
                )
                return response_text if response_text else "No response generated."

            except anthropic.RateLimitError:
                wait_time = self._retry_delay * (attempt + 1)
                logger.warning("Rate limited. Retrying in %ds (attempt %d/%d)",
                               wait_time, attempt + 1, self._max_retries)
                time.sleep(wait_time)

            except anthropic.APIError as e:
                logger.error("Anthropic API error: %s", e)
                if attempt < self._max_retries - 1:
                    time.sleep(self._retry_delay)
                else:
                    return f"API Error: {str(e)}"

        return "Error: Max retries exceeded."

    def is_available(self) -> bool:
        """Check if the Anthropic API is accessible."""
        return bool(self._api_key and self._api_key != "your_anthropic_api_key_here")
