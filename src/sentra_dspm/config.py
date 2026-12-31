"""Configuration for the Sentra DSPM PII Detector.

IMPORTANT: Environment API keys (GEMINI_API_KEY) are strictly scoped to Tier 3
(`src/sentra_dspm/ai/llm_client.py`) and are never used by Tier 0, 1, or 2.
"""

from __future__ import annotations

import os
from datetime import date

from dotenv import load_dotenv
from pydantic import BaseModel, Field


class ScanConfig(BaseModel):
    """Runtime configuration for scanning CSV files."""

    # Tier 1 deterministic settings
    strict_ssa: bool = Field(
        default=False,
        description=(
            "If True, also reject known advertising/test SSNs like 123-45-6789. "
            "Structural invalid SSA ranges (000, 666, 900-999, group 00, serial 0000) "
            "are always rejected."
        ),
    )
    default_phone_region: str = "US"
    min_birth_year: int = 1900
    max_birth_year: int = Field(default_factory=lambda: date.today().year)

    # Tier 0 streaming & memory bounds
    chunk_size: int = Field(default=5000, ge=1)
    max_cell_findings: int = Field(default=10_000, ge=100)

    # Tier 2 thresholds
    column_majority_threshold: float = Field(default=0.60, ge=0.0, le=1.0)
    gray_zone_low: float = Field(default=0.35, ge=0.0, le=1.0)
    gray_zone_high: float = Field(default=0.78, ge=0.0, le=1.0)

    # Tier 3 LLM escalation settings (disabled by default for 100% offline/free runs)
    enable_llm: bool = False
    llm_provider: str = "none"
    gemini_model: str = "gemini-2.5-flash-lite"
    gemini_fallback_models: list[str] = Field(
        default_factory=lambda: ["gemini-2.5-flash", "gemini-2.0-flash-lite"]
    )
    llm_timeout_seconds: float = 15.0
    max_sample_cells_for_llm: int = 8
    max_sample_char_length: int = 150

    @classmethod
    def from_env(cls, enable_llm: bool | None = None) -> ScanConfig:
        """Load optional Tier 3 settings from environment / .env file."""
        load_dotenv(override=False)
        provider = os.getenv("SENTRA_DSPM_LLM_PROVIDER", "").strip().lower()
        gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        model = os.getenv("SENTRA_DSPM_GEMINI_MODEL", "gemini-2.5-flash-lite").strip()
        fallbacks_raw = os.getenv(
            "SENTRA_DSPM_GEMINI_FALLBACK_MODELS",
            "gemini-2.5-flash,gemini-2.0-flash-lite",
        )
        fallbacks = [m.strip() for m in fallbacks_raw.split(",") if m.strip()]

        if not provider or provider == "none":
            provider = "gemini" if gemini_key else "none"

        should_enable = (
            enable_llm
            if enable_llm is not None
            else (provider == "gemini" and bool(gemini_key))
        )

        return cls(
            enable_llm=should_enable,
            llm_provider=provider if should_enable else "none",
            gemini_model=model or "gemini-2.5-flash-lite",
            gemini_fallback_models=fallbacks,
        )
