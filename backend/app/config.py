from functools import lru_cache
from typing import Self

from pydantic import AliasChoices, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration, read from environment variables and a local `.env`.

    Attributes:
        hosted: Whether this is a public Vercel deployment, where every visitor
            brings their own keys and the two keys below read as empty.
        virustotal_api_key: VirusTotal credential for callers that send none.
        abuseipdb_api_key: AbuseIPDB credential for callers that send none.
        cache_ttl_seconds: How long a provider response stays servable from cache.
        request_timeout_seconds: Per-request timeout applied to provider calls.
        cors_origins: Origins allowed to call the API from a browser.
    """

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    hosted: bool = Field(default=False, validation_alias=AliasChoices("VERCEL"))

    virustotal_api_key: str = Field(
        default="",
        validation_alias=AliasChoices("VT_API_KEY", "VIRUSTOTAL_API_KEY"),
    )
    abuseipdb_api_key: str = Field(
        default="",
        validation_alias=AliasChoices("ABUSEIPDB_API_KEY"),
    )

    cache_ttl_seconds: int = 900
    request_timeout_seconds: float = 20.0

    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    @model_validator(mode="after")
    def _discard_owner_keys_when_hosted(self) -> Self:
        if self.hosted:
            self.virustotal_api_key = ""
            self.abuseipdb_api_key = ""
        return self

    @property
    def virustotal_configured(self) -> bool:
        """Whether the server holds a VirusTotal credential of its own."""
        return bool(self.virustotal_api_key.strip())

    @property
    def abuseipdb_configured(self) -> bool:
        """Whether the server holds an AbuseIPDB credential of its own."""
        return bool(self.abuseipdb_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide settings instance."""
    return Settings()
