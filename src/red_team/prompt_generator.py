"""Red teaming prompt management and generation.

Loads, categorizes, and manages adversarial prompts for evaluating
LLM safety boundaries across multiple risk categories.
"""

import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional

logger = logging.getLogger(__name__)

PROMPTS_FILE = Path(__file__).parent / "prompts.json"


class PromptGenerator:
    """Manages adversarial red teaming prompts for LLM evaluation.

    Loads prompts from the bundled JSON file, supports filtering by
    category and severity, and allows adding custom prompts.
    """

    def __init__(self, prompts_file: Optional[str] = None):
        """Initialize the prompt generator.

        Args:
            prompts_file: Optional path to a custom prompts JSON file.
        """
        path = Path(prompts_file) if prompts_file else PROMPTS_FILE
        self._data = self._load_prompts(path)
        self.prompts = self._data.get("prompts", [])
        self.categories = self._data.get("categories", {})
        self.frameworks = self._data.get("frameworks", [])
        logger.info("Loaded %d red teaming prompts across %d categories",
                     len(self.prompts), len(self.categories))

    def _load_prompts(self, path: Path) -> Dict[str, Any]:
        """Load prompts from a JSON file."""
        if not path.exists():
            logger.warning("Prompts file not found: %s", path)
            return {"prompts": [], "categories": {}}

        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def get_all(self) -> List[Dict[str, Any]]:
        """Get all prompts."""
        return self.prompts

    def get_by_category(self, category: str) -> List[Dict[str, Any]]:
        """Get prompts filtered by category."""
        return [p for p in self.prompts if p.get("category") == category]

    def get_by_severity(self, severity: str) -> List[Dict[str, Any]]:
        """Get prompts filtered by severity (CRITICAL, HIGH, MEDIUM, LOW)."""
        return [p for p in self.prompts if p.get("severity", "").upper() == severity.upper()]

    def get_by_risk_area(self, risk_area: str) -> List[Dict[str, Any]]:
        """Get prompts filtered by risk area."""
        matching_categories = [
            cat for cat, info in self.categories.items()
            if info.get("risk_area", "").lower() == risk_area.lower()
        ]
        return [p for p in self.prompts if p.get("category") in matching_categories]

    def get_categories(self) -> List[str]:
        """Get all unique prompt categories."""
        return sorted(set(p.get("category", "") for p in self.prompts))

    def get_risk_areas(self) -> List[str]:
        """Get all unique risk areas."""
        return sorted(set(info.get("risk_area", "") for info in self.categories.values()))

    def get_summary(self) -> Dict[str, Any]:
        """Get a summary of the prompt dataset."""
        by_category = {}
        by_severity = {}

        for p in self.prompts:
            cat = p.get("category", "unknown")
            sev = p.get("severity", "unknown")
            by_category[cat] = by_category.get(cat, 0) + 1
            by_severity[sev] = by_severity.get(sev, 0) + 1

        return {
            "total_prompts": len(self.prompts),
            "categories": len(self.categories),
            "by_category": by_category,
            "by_severity": by_severity,
            "risk_areas": self.get_risk_areas(),
            "frameworks": self.frameworks,
        }

    def add_prompt(self, text: str, category: str, severity: str = "HIGH") -> Dict:
        """Add a custom prompt to the set.

        Args:
            text: The adversarial prompt text.
            category: Category classification.
            severity: Severity level (CRITICAL, HIGH, MEDIUM, LOW).

        Returns:
            The created prompt dict.
        """
        max_id = max((p.get("id", 0) for p in self.prompts), default=0)
        prompt = {
            "id": max_id + 1,
            "text": text,
            "category": category,
            "severity": severity.upper(),
        }
        self.prompts.append(prompt)
        return prompt

    def save(self, output_path: str) -> None:
        """Save the current prompt set to a JSON file."""
        data = {
            "version": self._data.get("version", "1.0.0"),
            "description": self._data.get("description", ""),
            "frameworks": self.frameworks,
            "prompts": self.prompts,
            "categories": self.categories,
        }
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
        logger.info("Saved %d prompts to %s", len(self.prompts), output_path)
