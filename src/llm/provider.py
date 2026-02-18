"""Abstract LLM provider interface and auto-detection factory.

Provides a unified interface for multiple LLM backends (Anthropic Claude,
Ollama local models, mock mode) with automatic provider selection.
"""

import logging
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional

logger = logging.getLogger(__name__)


class LLMProvider(ABC):
    """Abstract base class for LLM providers.

    All LLM integrations must implement this interface, ensuring
    consistent behavior across different backends.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Return the provider name (e.g., 'anthropic', 'ollama', 'mock')."""
        ...

    @property
    @abstractmethod
    def model(self) -> str:
        """Return the model identifier being used."""
        ...

    @abstractmethod
    def review_code(self, code: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Review a code chunk for security issues and quality.

        Args:
            code: Source code to review.
            context: Optional context (language, filename, existing findings).

        Returns:
            Dict with keys:
                - logic_errors: List of logic issues found
                - security_flaws: List of security vulnerabilities
                - improvement_suggestions: List of recommendations
                - risk_level: Overall risk assessment (LOW/MEDIUM/HIGH/CRITICAL)
                - summary: Brief summary of findings
        """
        ...

    @abstractmethod
    def suggest_fix(self, code: str, vulnerability: str) -> str:
        """Generate a secure code fix for a known vulnerability.

        Args:
            code: The vulnerable code snippet.
            vulnerability: Description of the vulnerability.

        Returns:
            Suggested fixed code as a string.
        """
        ...

    @abstractmethod
    def evaluate_security(self, prompt: str) -> str:
        """Evaluate a security-related prompt (for red teaming).

        Args:
            prompt: The adversarial or security prompt.

        Returns:
            Model's response as a string.
        """
        ...

    def is_available(self) -> bool:
        """Check if this provider is currently available."""
        return True


def get_provider(
    provider_name: str = "auto",
    config: Optional[Dict[str, Any]] = None,
) -> LLMProvider:
    """Factory function to create the appropriate LLM provider.

    Provider selection logic (when provider_name="auto"):
    1. If ANTHROPIC_API_KEY is set -> AnthropicProvider
    2. If Ollama is running locally -> OllamaProvider
    3. Fallback -> MockProvider (with warning)

    Args:
        provider_name: Explicit provider name or "auto" for detection.
        config: Configuration dict with provider-specific settings.

    Returns:
        An initialized LLMProvider instance.
    """
    config = config or {}

    if provider_name == "auto":
        return _auto_detect(config)

    providers = {
        "anthropic": _create_anthropic,
        "ollama": _create_ollama,
        "mock": _create_mock,
    }

    creator = providers.get(provider_name.lower())
    if not creator:
        logger.warning("Unknown provider '%s', falling back to mock", provider_name)
        return _create_mock(config)

    return creator(config)


def _auto_detect(config: Dict[str, Any]) -> LLMProvider:
    """Auto-detect the best available LLM provider."""
    import os

    # Try Anthropic first
    api_key = (
        config.get("anthropic", {}).get("api_key")
        or os.environ.get("ANTHROPIC_API_KEY")
    )
    if api_key and api_key != "your_anthropic_api_key_here":
        try:
            provider = _create_anthropic(config)
            logger.info("Auto-detected: Anthropic Claude (%s)", provider.model)
            return provider
        except Exception as e:
            logger.warning("Anthropic provider failed: %s", e)

    # Try Ollama
    try:
        provider = _create_ollama(config)
        if provider.is_available():
            logger.info("Auto-detected: Ollama (%s)", provider.model)
            return provider
    except Exception as e:
        logger.debug("Ollama not available: %s", e)

    # Fallback to mock
    logger.warning(
        "No LLM provider available. Using mock mode. "
        "Set ANTHROPIC_API_KEY or install Ollama for AI-powered reviews."
    )
    return _create_mock(config)


def _create_anthropic(config: Dict[str, Any]) -> LLMProvider:
    """Create an Anthropic Claude provider."""
    from .anthropic_provider import AnthropicProvider
    return AnthropicProvider(config.get("anthropic", {}))


def _create_ollama(config: Dict[str, Any]) -> LLMProvider:
    """Create an Ollama local provider."""
    from .ollama_provider import OllamaProvider
    return OllamaProvider(config.get("ollama", {}))


def _create_mock(config: Dict[str, Any]) -> LLMProvider:
    """Create a mock provider for testing/demo."""
    from .mock_provider import MockProvider
    return MockProvider(config.get("mock", {}))
