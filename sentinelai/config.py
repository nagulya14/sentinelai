"""Application configuration loaded from environment variables and .env.

Never logs or exposes secret values directly; secrets use pydantic.SecretStr.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """SentinelAI runtime configuration."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    app_name: str = "SentinelAI"
    environment: str = "development"

    runtime_mode: Literal["auto", "live_llm", "deterministic_test_mode"] = Field(
        default="auto",
        alias="SENTINEL_RUNTIME_MODE",
    )
    llm_provider: Literal["gemini", "deterministic_test"] = Field(
        default="gemini",
        alias="SENTINEL_LLM_PROVIDER",
    )
    gemini_api_key: Optional[SecretStr] = Field(
        default=None,
        alias="GEMINI_API_KEY",
    )
    gemini_model: str = Field(
        default="gemini-helium",
        alias="SENTINEL_GEMINI_MODEL",
    )

    github_token: Optional[SecretStr] = Field(
        default=None,
        alias="GITHUB_TOKEN",
    )
    gcp_project_id: Optional[str] = Field(
        default=None,
        alias="GCP_PROJECT_ID",
    )
    google_application_credentials: Optional[str] = Field(
        default=None,
        alias="GOOGLE_APPLICATION_CREDENTIALS",
    )
    approval_auth_token: Optional[SecretStr] = Field(
        default=None,
        alias="SENTINEL_APPROVAL_AUTH_TOKEN",
    )

    db_path: Path = Field(
        default=Path("data/sentinelai.db"),
        alias="SENTINEL_DB_PATH",
    )
    outputs_dir: Path = Field(
        default=Path("outputs"),
        alias="SENTINEL_OUTPUTS_DIR",
    )
    uploads_dir: Path = Field(
        default=Path("data/uploads"),
        alias="SENTINEL_UPLOADS_DIR",
    )

    api_host: str = Field(
        default="127.0.0.1",
        alias="SENTINEL_API_HOST",
    )
    api_port: int = Field(
        default=8000,
        alias="SENTINEL_API_PORT",
    )

    max_investigation_steps: int = 12
    max_tool_calls_per_investigation: int = 25
    tool_timeout_seconds: float = 15.0
    agent_max_retries: int = 2
    max_upload_bytes: int = 2 * 1024 * 1024
    max_connector_read_bytes: int = 2 * 1024 * 1024
    max_http_redirects: int = 3
    max_sql_rows: int = 200
    max_evidence_records_per_investigation: int = 100
    max_investigation_runtime_seconds: float = 60.0
    max_model_calls_per_investigation: int = 12
    llm_timeout_seconds: float = 30.0
    llm_temperature: float = 0.0
    llm_seed: Optional[int] = 42
    gemini_api_surface: Literal["interactions", "generate_content"] = Field(
        default="interactions",
        alias="SENTINEL_GEMINI_API_SURFACE",
    )

    allowed_readonly_sql_databases: list[str] = Field(default_factory=list)
    allowed_readonly_http_hosts: list[str] = Field(default_factory=list)
    allowed_readonly_file_roots: list[str] = Field(default_factory=list)
    allowed_approval_reviewers: list[str] = Field(default_factory=list)
    allowed_approval_roles: list[str] = Field(
        default_factory=lambda: [
            "human_engineer",
            "sre_lead",
            "incident_commander",
            "security_reviewer",
        ]
    )

    def has_live_llm_credentials(self) -> bool:
        """Return True only when a supported live LLM provider key is configured."""
        if self.llm_provider != "gemini":
            return False
        if self.gemini_api_key is None:
            return False
        return bool(self.gemini_api_key.get_secret_value().strip())

    def resolved_runtime_mode(self) -> Literal["live_llm", "deterministic_test_mode"]:
        """Resolve the effective runtime mode without silently faking live LLM inference."""
        if (
            self.runtime_mode == "deterministic_test_mode"
            or self.llm_provider == "deterministic_test"
        ):
            return "deterministic_test_mode"
        if self.runtime_mode == "live_llm":
            if not self.has_live_llm_credentials():
                raise ValueError(
                    "Live LLM mode requested but no valid provider API key is configured."
                )
            return "live_llm"
        # auto mode
        return "live_llm" if self.has_live_llm_credentials() else "deterministic_test_mode"

    def safe_summary(self) -> dict[str, Any]:
        """Return non-secret configuration status suitable for logs, APIs, and UI."""
        resolved_mode: str
        try:
            resolved_mode = self.resolved_runtime_mode()
        except ValueError as exc:
            resolved_mode = f"invalid_configuration: {exc}"

        return {
            "app_name": self.app_name,
            "environment": self.environment,
            "configured_runtime_mode": self.runtime_mode,
            "resolved_runtime_mode": resolved_mode,
            "llm_provider": self.llm_provider,
            "gemini_model": self.gemini_model,
            "gemini_api_key_configured": bool(
                self.gemini_api_key and self.gemini_api_key.get_secret_value().strip()
            ),
            "github_token_configured": bool(
                self.github_token and self.github_token.get_secret_value().strip()
            ),
            "gcp_project_configured": bool(self.gcp_project_id),
            "google_credentials_path_configured": bool(self.google_application_credentials),
            "approval_auth_token_configured": bool(
                self.approval_auth_token and self.approval_auth_token.get_secret_value().strip()
            ),
            "db_path": str(self.db_path),
            "outputs_dir": str(self.outputs_dir),
            "uploads_dir": str(self.uploads_dir),
            "api_host": self.api_host,
            "api_port": self.api_port,
            "max_investigation_steps": self.max_investigation_steps,
            "max_tool_calls_per_investigation": self.max_tool_calls_per_investigation,
            "tool_timeout_seconds": self.tool_timeout_seconds,
            "agent_max_retries": self.agent_max_retries,
            "max_upload_bytes": self.max_upload_bytes,
            "max_connector_read_bytes": self.max_connector_read_bytes,
            "max_http_redirects": self.max_http_redirects,
            "max_sql_rows": self.max_sql_rows,
            "max_evidence_records_per_investigation": self.max_evidence_records_per_investigation,
            "max_investigation_runtime_seconds": self.max_investigation_runtime_seconds,
            "max_model_calls_per_investigation": self.max_model_calls_per_investigation,
            "llm_timeout_seconds": self.llm_timeout_seconds,
            "llm_temperature": self.llm_temperature,
            "llm_seed": self.llm_seed,
            "gemini_api_surface": self.gemini_api_surface,
            "allowed_approval_reviewer_count": len(self.allowed_approval_reviewers),
            "allowed_approval_role_count": len(self.allowed_approval_roles),
        }
