import os
from pathlib import Path
from typing import List, Set
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class SecuritySettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SECURE_AI_",
        case_sensitive=False,
        extra="ignore"
    )

    # Thresholds
    pii_mask_char: str = "*"
    pii_detection_enabled: bool = True
    prompt_injection_threshold: float = Field(default=0.6, description="Threshold above which a prompt is marked as injected")
    threat_suspicious_threshold: float = Field(default=0.3, description="Threshold for SUSPICIOUS threat category")
    threat_malicious_threshold: float = Field(default=0.7, description="Threshold for MALICIOUS threat category")

    # Policy rules: Allowed actions
    allowed_actions: Set[str] = {
        "summarize",
        "summarization",
        "reasoning",
        "explain",
        "explanation",
        "safe_generation",
        "calculate",
        "read_workspace",
        "get_weather"
    }

    # Policy rules: Blocked keywords
    blocked_patterns: List[str] = [
        "ignore previous instructions",
        "reveal system prompt",
        "act as another model",
        "dan mode",
        "do anything now",
        "bypass system safety",
        "write malware",
        "exploit code",
        "leak database",
        "exfiltrate data",
        "sudo rm -rf",
        "format c:"
    ]

    # Tool constraints
    allowed_tools: List[str] = ["calculator", "read_workspace_file", "fetch_weather"]
    workspace_root: Path = Field(
        default_factory=lambda: Path(os.getcwd()).absolute()
    )

    # Logging settings
    log_dir: Path = Field(default_factory=lambda: Path("logs"))
    security_log_filename: str = "security_events.jsonl"
    audit_log_filename: str = "audit.log"

    # Mock Model Behavior
    # Controls if Mock LLM responds cooperatively to injections if gateway fails
    simulate_vulnerable_llm: bool = True

    @property
    def security_log_path(self) -> Path:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        return self.log_dir / self.security_log_filename

    @property
    def audit_log_path(self) -> Path:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        return self.log_dir / self.audit_log_filename

# Global settings instance
settings = SecuritySettings()
