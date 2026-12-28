from app.config import Settings


def settings_from(monkeypatch, **environment: str) -> Settings:
    """Return the settings a process started with `environment` reads."""
    monkeypatch.delenv("VERCEL", raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    return Settings(_env_file=None)


class TestSettings:
    """Contract of `app.config.Settings`."""

    def test_a_self_hosted_server_uses_its_own_virustotal_key(self, monkeypatch):
        settings = settings_from(monkeypatch, VT_API_KEY="owner")
        assert settings.virustotal_api_key == "owner"

    def test_a_self_hosted_server_uses_its_own_abuseipdb_key(self, monkeypatch):
        settings = settings_from(monkeypatch, ABUSEIPDB_API_KEY="owner")
        assert settings.abuseipdb_api_key == "owner"

    def test_a_vercel_deployment_holds_no_virustotal_key(self, monkeypatch):
        settings = settings_from(monkeypatch, VERCEL="1", VT_API_KEY="owner")
        assert settings.virustotal_api_key == ""

    def test_a_vercel_deployment_holds_no_abuseipdb_key(self, monkeypatch):
        settings = settings_from(monkeypatch, VERCEL="1", ABUSEIPDB_API_KEY="owner")
        assert settings.abuseipdb_api_key == ""
