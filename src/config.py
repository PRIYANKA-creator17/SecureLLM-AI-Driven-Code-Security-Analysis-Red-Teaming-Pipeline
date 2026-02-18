"""Configuration loader for the AI-Powered Security Pipeline.

Loads settings from YAML config files and environment variables,
with environment variables taking precedence.
"""

import os
import logging
from pathlib import Path
from typing import Any, Dict, Optional

import yaml
from dotenv import load_dotenv

logger = logging.getLogger(__name__)

# Project root directory
PROJECT_ROOT = Path(__file__).parent.parent
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "default.yaml"


class PipelineConfig:
    """Centralized configuration manager for the security pipeline.

    Loads configuration from:
    1. Default YAML config file (config/default.yaml)
    2. Custom YAML config file (optional, via --config flag)
    3. Environment variables (.env file or system env)

    Environment variables override YAML values.
    """

    def __init__(self, config_path: Optional[str] = None):
        """Initialize configuration.

        Args:
            config_path: Optional path to a custom YAML config file.
        """
        # Load .env file if it exists
        env_path = PROJECT_ROOT / ".env"
        if env_path.exists():
            load_dotenv(env_path)
            logger.debug("Loaded environment from %s", env_path)

        # Load default config
        self._config = self._load_yaml(DEFAULT_CONFIG_PATH)

        # Overlay custom config if provided
        if config_path:
            custom = self._load_yaml(Path(config_path))
            self._config = self._deep_merge(self._config, custom)
            logger.info("Loaded custom config from %s", config_path)

        # Apply environment variable overrides
        self._apply_env_overrides()

        # Configure logging
        self._setup_logging()

    def _load_yaml(self, path: Path) -> Dict[str, Any]:
        """Load a YAML configuration file."""
        if not path.exists():
            logger.warning("Config file not found: %s", path)
            return {}
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    def _deep_merge(self, base: Dict, overlay: Dict) -> Dict:
        """Recursively merge overlay dict into base dict."""
        result = base.copy()
        for key, value in overlay.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge(result[key], value)
            else:
                result[key] = value
        return result

    def _apply_env_overrides(self) -> None:
        """Override config values with environment variables."""
        env_mappings = {
            "ANTHROPIC_API_KEY": ("llm", "anthropic", "api_key"),
            "ANTHROPIC_MODEL": ("llm", "anthropic", "model"),
            "OLLAMA_HOST": ("llm", "ollama", "host"),
            "OLLAMA_MODEL": ("llm", "ollama", "model"),
            "RISK_THRESHOLD": ("security", "risk_threshold"),
            "OUTPUT_FORMAT": ("pipeline", "output_format"),
            "LOG_LEVEL": ("pipeline", "log_level"),
        }

        for env_var, config_path in env_mappings.items():
            value = os.environ.get(env_var)
            if value is not None:
                self._set_nested(config_path, value)
                logger.debug("Override from env: %s", env_var)

    def _set_nested(self, keys: tuple, value: Any) -> None:
        """Set a value in the nested config dict using a tuple of keys."""
        d = self._config
        for key in keys[:-1]:
            d = d.setdefault(key, {})
        # Attempt type coercion for numeric values
        try:
            value = int(value)
        except (ValueError, TypeError):
            try:
                value = float(value)
            except (ValueError, TypeError):
                pass
        d[keys[-1]] = value

    def _setup_logging(self) -> None:
        """Configure logging based on config."""
        log_level = self.get("pipeline.log_level", "INFO")
        logging.basicConfig(
            level=getattr(logging, log_level.upper(), logging.INFO),
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

    def get(self, dotted_key: str, default: Any = None) -> Any:
        """Get a config value using dot-notation.

        Example:
            config.get("llm.anthropic.model") -> "claude-3-5-sonnet-20241022"
            config.get("security.risk_threshold", 15) -> 15
        """
        keys = dotted_key.split(".")
        value = self._config
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return default
            if value is None:
                return default
        return value

    def get_section(self, section: str) -> Dict[str, Any]:
        """Get an entire config section as a dict."""
        return self.get(section, {})

    @property
    def anthropic_api_key(self) -> Optional[str]:
        """Get the Anthropic API key."""
        return self.get("llm.anthropic.api_key")

    @property
    def llm_provider(self) -> str:
        """Get the configured LLM provider name."""
        return self.get("llm.provider", "auto")

    @property
    def risk_threshold(self) -> int:
        """Get the risk score threshold for blocking PRs."""
        return int(self.get("security.risk_threshold", 15))

    @property
    def output_format(self) -> str:
        """Get the output format (json, html, both)."""
        return self.get("pipeline.output_format", "both")

    @property
    def output_dir(self) -> Path:
        """Get the output directory path."""
        return Path(self.get("pipeline.output_dir", "./reports"))

    def __repr__(self) -> str:
        return f"PipelineConfig(provider={self.llm_provider}, threshold={self.risk_threshold})"
