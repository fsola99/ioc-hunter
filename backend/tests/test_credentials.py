from app.credentials import Credentials


class TestCredentials:
    """Contract of `app.credentials.Credentials`."""

    def test_the_printed_form_keeps_the_virustotal_key_private(self):
        assert repr(Credentials(virustotal="secret")) == "Credentials()"

    def test_the_printed_form_keeps_the_abuseipdb_key_private(self):
        assert repr(Credentials(abuseipdb="secret")) == "Credentials()"

    def test_one_key_always_maps_to_the_same_cache_scope(self):
        assert Credentials("a").cache_scope == Credentials("a").cache_scope

    def test_different_keys_map_to_different_cache_scopes(self):
        assert Credentials("a").cache_scope != Credentials("b").cache_scope

    def test_the_cache_scope_keeps_the_key_private(self):
        assert "secret" not in Credentials("secret").cache_scope
