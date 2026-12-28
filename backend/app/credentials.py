from __future__ import annotations

import hashlib
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Credentials:
    """The provider API keys one request is served with.

    Attributes:
        virustotal: Credential for VirusTotal. Empty when none is available.
        abuseipdb: Credential for AbuseIPDB. Empty when none is available.
    """

    virustotal: str = field(default="", repr=False)
    abuseipdb: str = field(default="", repr=False)

    @property
    def cache_scope(self) -> str:
        """A one-way digest of the VirusTotal key, identifying whose quota paid for a response."""
        return hashlib.sha256(self.virustotal.encode()).hexdigest()
