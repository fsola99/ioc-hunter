from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Header, Query

from .config import Settings, get_settings
from .credentials import Credentials
from .errors import ProviderAuthError
from .ioc import ClassifiedIoC, classify
from .services.intel import IntelService

_service: IntelService | None = None


def get_service(settings: Annotated[Settings, Depends(get_settings)]) -> IntelService:
    """Return the process-wide intelligence service."""
    global _service
    if _service is None:
        _service = IntelService(settings)
    return _service


def get_credentials(
    settings: Annotated[Settings, Depends(get_settings)],
    x_virustotal_key: Annotated[str, Header(description="Your VirusTotal API key.")] = "",
    x_abuseipdb_key: Annotated[str, Header(description="Your AbuseIPDB API key.")] = "",
) -> Credentials:
    """Return the provider keys for this request, preferring the caller's over the server's.

    Raises:
        ProviderAuthError: If a supplied key holds characters no provider key uses.
    """
    return Credentials(
        virustotal=_supplied_key(x_virustotal_key, "VirusTotal") or settings.virustotal_api_key,
        abuseipdb=_supplied_key(x_abuseipdb_key, "AbuseIPDB") or settings.abuseipdb_api_key,
    )


def _supplied_key(value: str, provider: str) -> str:
    key = value.strip()
    if key and not (key.isascii() and key.isalnum()):
        raise ProviderAuthError(
            f"That does not look like a {provider} API key. Copy it again from your account page.",
            provider=provider,
        )
    return key


def get_indicator(
    indicator: Annotated[
        str,
        Query(
            min_length=1,
            max_length=2048,
            description="A hash, IP address, domain or URL. Defanged input is accepted.",
        ),
    ],
) -> ClassifiedIoC:
    """Return the classified indicator named by the `indicator` query parameter.

    Raises:
        UnrecognizedIoCError: If the value matches no supported indicator type.
    """
    return classify(indicator)


ServiceDep = Annotated[IntelService, Depends(get_service)]
CredentialsDep = Annotated[Credentials, Depends(get_credentials)]
IndicatorDep = Annotated[ClassifiedIoC, Depends(get_indicator)]
