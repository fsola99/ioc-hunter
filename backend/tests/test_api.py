import httpx
import pytest
import respx
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.dependencies import get_service
from app.main import app
from app.services.intel import IntelService

from .conftest import (
    BEHAVIOUR_SUMMARY,
    DOMAIN_ATTRIBUTES,
    FILE_ATTRIBUTES,
    IP_ATTRIBUTES,
    MITRE_TREES,
)

VT = "https://www.virustotal.com/api/v3"
ABUSEIPDB = "https://api.abuseipdb.com/api/v2"
EICAR_MD5 = "44d88612fea8a8f36de82e1278abb02f"


def make_settings(**overrides: object) -> Settings:
    """Build settings that ignore any local `.env`, so tests read the same anywhere."""
    values: dict[str, object] = {"VT_API_KEY": "", "ABUSEIPDB_API_KEY": ""}
    values.update(overrides)
    return Settings(_env_file=None, **values)


@pytest.fixture
def settings() -> Settings:
    """Settings with a VirusTotal credential and caching enabled."""
    return make_settings(VT_API_KEY="test-key", cache_ttl_seconds=300)


@pytest.fixture
def client(settings) -> TestClient:
    """A client whose service is isolated to a single test."""
    service = IntelService(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_service] = lambda: service
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture
def keyless_client() -> TestClient:
    """A client of a server that holds no provider keys of its own."""
    settings = make_settings(cache_ttl_seconds=300)
    service = IntelService(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_service] = lambda: service
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def vt_object(attributes: dict) -> httpx.Response:
    return httpx.Response(200, json={"data": {"attributes": attributes}})


class TestHealthEndpoint:
    """Contract of `GET /api/health`."""

    def test_a_configured_service_reports_itself_healthy(self, client):
        assert client.get("/api/health").json()["status"] == "ok"

    def test_virustotal_is_reported_as_configured_when_a_key_is_present(self, client):
        providers = {p["name"]: p for p in client.get("/api/health").json()["providers"]}
        assert providers["VirusTotal"]["configured"] is True

    def test_abuseipdb_is_reported_as_unconfigured_without_a_key(self, client):
        providers = {p["name"]: p for p in client.get("/api/health").json()["providers"]}
        assert providers["AbuseIPDB"]["configured"] is False

    def test_a_service_without_keys_of_its_own_is_healthy(self, keyless_client):
        assert keyless_client.get("/api/health").json()["status"] == "ok"

    def test_virustotal_is_reported_as_unconfigured_without_a_server_key(self, keyless_client):
        providers = {p["name"]: p for p in keyless_client.get("/api/health").json()["providers"]}
        assert providers["VirusTotal"]["configured"] is False


class TestApiDocs:
    """Contract of the interactive documentation."""

    def test_the_interactive_docs_are_served_under_the_api_prefix(self, client):
        assert client.get("/api/docs").status_code == 200

    def test_the_schema_the_docs_load_describes_the_lookup_endpoint(self, client):
        assert "/api/lookup" in client.get("/api/openapi.json").json()["paths"]


class TestLookupEndpoint:
    """Contract of `GET /api/lookup`."""

    @respx.mock
    def test_a_known_file_hash_returns_its_report(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=vt_object(FILE_ATTRIBUTES))
        assert client.get("/api/lookup", params={"indicator": EICAR_MD5}).status_code == 200

    @respx.mock
    def test_a_known_file_hash_is_reported_as_malicious(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=vt_object(FILE_ATTRIBUTES))
        body = client.get("/api/lookup", params={"indicator": EICAR_MD5}).json()
        assert body["verdict"] == "malicious"

    @respx.mock
    def test_a_defanged_domain_is_looked_up_in_its_refanged_form(self, client):
        route = respx.get(f"{VT}/domains/example.com").mock(
            return_value=vt_object(DOMAIN_ATTRIBUTES)
        )
        client.get("/api/lookup", params={"indicator": "example[.]com"})
        assert route.called

    @respx.mock
    def test_a_lookup_costs_exactly_one_upstream_request(self, client):
        route = respx.get(f"{VT}/files/{EICAR_MD5}").mock(
            return_value=vt_object(FILE_ATTRIBUTES)
        )
        client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert route.call_count == 1

    @respx.mock
    def test_a_repeated_lookup_is_served_without_a_second_upstream_request(self, client):
        route = respx.get(f"{VT}/files/{EICAR_MD5}").mock(
            return_value=vt_object(FILE_ATTRIBUTES)
        )
        client.get("/api/lookup", params={"indicator": EICAR_MD5})
        client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert route.call_count == 1

    @respx.mock
    def test_a_repeated_lookup_is_flagged_as_cached(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=vt_object(FILE_ATTRIBUTES))
        client.get("/api/lookup", params={"indicator": EICAR_MD5})
        body = client.get("/api/lookup", params={"indicator": EICAR_MD5}).json()
        assert body["cached"] is True

    @respx.mock
    def test_an_indicator_unknown_to_virustotal_returns_not_found(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=httpx.Response(404, json={}))
        response = client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert response.status_code == 404

    @respx.mock
    def test_an_exhausted_quota_returns_too_many_requests(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=httpx.Response(429, json={}))
        response = client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert response.status_code == 429

    @respx.mock
    def test_an_exhausted_quota_explains_the_free_tier_limit(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=httpx.Response(429, json={}))
        detail = client.get("/api/lookup", params={"indicator": EICAR_MD5}).json()["detail"]
        assert "4 lookups per minute" in detail

    @respx.mock
    def test_a_rejected_credential_asks_the_caller_to_check_their_key(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=httpx.Response(401, json={}))
        detail = client.get("/api/lookup", params={"indicator": EICAR_MD5}).json()["detail"]
        assert detail == "VirusTotal rejected the API key. Check it and save it again."

    @respx.mock
    def test_an_unreachable_provider_returns_bad_gateway(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(side_effect=httpx.ConnectError("down"))
        response = client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert response.status_code == 502

    def test_an_unrecognised_indicator_returns_unprocessable_content(self, client):
        response = client.get("/api/lookup", params={"indicator": "hello world"})
        assert response.status_code == 422

    @respx.mock
    def test_a_rejected_credential_returns_unauthorized(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=httpx.Response(401, json={}))
        response = client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert response.status_code == 401

    def test_a_missing_virustotal_key_returns_unauthorized(self, keyless_client):
        response = keyless_client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert response.status_code == 401


class TestCallerSuppliedKeys:
    """Contract of the `X-VirusTotal-Key` and `X-AbuseIPDB-Key` request headers."""

    def sent_virustotal_key(self, client: TestClient, headers: dict[str, str]) -> str:
        """Return the key VirusTotal receives when a lookup carries `headers`."""
        route = respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=vt_object(FILE_ATTRIBUTES))
        client.get("/api/lookup", params={"indicator": EICAR_MD5}, headers=headers)
        return route.calls.last.request.headers["x-apikey"]

    @respx.mock
    def test_virustotal_is_queried_with_the_key_the_caller_sent(self, keyless_client):
        assert self.sent_virustotal_key(keyless_client, {"X-VirusTotal-Key": "mine"}) == "mine"

    @respx.mock
    def test_a_caller_key_takes_precedence_over_the_server_key(self, client):
        assert self.sent_virustotal_key(client, {"X-VirusTotal-Key": "mine"}) == "mine"

    @respx.mock
    def test_surrounding_whitespace_is_trimmed_from_a_caller_key(self, keyless_client):
        assert self.sent_virustotal_key(keyless_client, {"X-VirusTotal-Key": " mine "}) == "mine"

    @respx.mock
    def test_a_blank_caller_key_falls_back_to_the_server_key(self, client):
        assert self.sent_virustotal_key(client, {"X-VirusTotal-Key": "  "}) == "test-key"

    @pytest.mark.parametrize(
        "key",
        [
            b"has space",
            b"has-dash",
            "contrase\u00f1a".encode(),  # non-ASCII
        ],
    )
    def test_a_malformed_key_returns_unauthorized(self, keyless_client, key):
        response = keyless_client.get(
            "/api/lookup", params={"indicator": EICAR_MD5}, headers={"X-VirusTotal-Key": key}
        )
        assert response.status_code == 401

    def test_a_malformed_abuseipdb_key_names_its_provider(self, keyless_client):
        response = keyless_client.get(
            "/api/lookup",
            params={"indicator": "8.8.8.8"},
            headers={"X-VirusTotal-Key": "mine", "X-AbuseIPDB-Key": "not a key"},
        )
        assert response.json()["provider"] == "AbuseIPDB"

    @respx.mock
    def test_abuseipdb_is_queried_with_the_key_the_caller_sent(self, keyless_client):
        respx.get(f"{VT}/ip_addresses/8.8.8.8").mock(return_value=vt_object(IP_ATTRIBUTES))
        route = respx.get(f"{ABUSEIPDB}/check").mock(
            return_value=httpx.Response(200, json={"data": {"abuseConfidenceScore": 7}})
        )
        keyless_client.get(
            "/api/lookup",
            params={"indicator": "8.8.8.8"},
            headers={"X-VirusTotal-Key": "mine", "X-AbuseIPDB-Key": "abuse"},
        )
        assert route.calls.last.request.headers["key"] == "abuse"

    @respx.mock
    def test_an_ip_report_without_an_abuseipdb_key_omits_its_section(self, keyless_client):
        respx.get(f"{VT}/ip_addresses/8.8.8.8").mock(return_value=vt_object(IP_ATTRIBUTES))
        body = keyless_client.get(
            "/api/lookup", params={"indicator": "8.8.8.8"}, headers={"X-VirusTotal-Key": "mine"}
        ).json()
        assert body["detail"]["abuseipdb"] is None

    @respx.mock
    def test_a_report_fetched_with_one_key_is_fetched_again_for_another(self, keyless_client):
        route = respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=vt_object(FILE_ATTRIBUTES))
        for key in ("first", "second"):
            keyless_client.get(
                "/api/lookup", params={"indicator": EICAR_MD5}, headers={"X-VirusTotal-Key": key}
            )
        assert [call.request.headers["x-apikey"] for call in route.calls] == ["first", "second"]

    @respx.mock
    def test_a_cached_report_still_requires_a_key(self, keyless_client):
        respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=vt_object(FILE_ATTRIBUTES))
        keyless_client.get(
            "/api/lookup", params={"indicator": EICAR_MD5}, headers={"X-VirusTotal-Key": "mine"}
        )
        response = keyless_client.get("/api/lookup", params={"indicator": EICAR_MD5})
        assert response.status_code == 401

    @respx.mock
    def test_relations_are_queried_with_the_key_the_caller_sent(self, keyless_client):
        route = respx.get(f"{VT}/files/{EICAR_MD5}/contacted_domains").mock(
            return_value=httpx.Response(200, json={"data": []})
        )
        keyless_client.get(
            "/api/relations", params={"indicator": EICAR_MD5}, headers={"X-VirusTotal-Key": "mine"}
        )
        assert route.calls.last.request.headers["x-apikey"] == "mine"


class TestBehaviourEndpoint:
    """Contract of `GET /api/behaviour`."""

    @respx.mock
    def test_a_file_hash_returns_its_sandbox_behaviour(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}/behaviour_summary").mock(
            return_value=httpx.Response(200, json={"data": BEHAVIOUR_SUMMARY})
        )
        respx.get(f"{VT}/files/{EICAR_MD5}/behaviour_mitre_trees").mock(
            return_value=httpx.Response(200, json={"data": MITRE_TREES})
        )
        response = client.get("/api/behaviour", params={"indicator": EICAR_MD5})
        assert response.json()["processes_created"] == ["C:\\Windows\\system32\\cmd.exe"]

    @respx.mock
    def test_observed_techniques_carry_their_attack_mitigations(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}/behaviour_summary").mock(
            return_value=httpx.Response(200, json={"data": BEHAVIOUR_SUMMARY})
        )
        respx.get(f"{VT}/files/{EICAR_MD5}/behaviour_mitre_trees").mock(
            return_value=httpx.Response(200, json={"data": MITRE_TREES})
        )
        body = client.get("/api/behaviour", params={"indicator": EICAR_MD5}).json()
        technique = body["mitre"][0]["tactics"][0]["techniques"][0]
        assert technique["mitigations"]

    @respx.mock
    def test_a_file_without_attack_trees_still_returns_its_behaviour(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}/behaviour_summary").mock(
            return_value=httpx.Response(200, json={"data": BEHAVIOUR_SUMMARY})
        )
        respx.get(f"{VT}/files/{EICAR_MD5}/behaviour_mitre_trees").mock(
            return_value=httpx.Response(404, json={})
        )
        response = client.get("/api/behaviour", params={"indicator": EICAR_MD5})
        assert response.json()["services_started"] == ["WinDefend"]

    @respx.mock
    def test_an_exhausted_quota_is_reported_instead_of_an_empty_behaviour(self, client):
        respx.get(url__startswith=f"{VT}/files/{EICAR_MD5}/").mock(
            return_value=httpx.Response(429, json={})
        )
        response = client.get("/api/behaviour", params={"indicator": EICAR_MD5})
        assert response.status_code == 429

    def test_a_missing_key_is_reported_instead_of_an_empty_behaviour(self, keyless_client):
        response = keyless_client.get("/api/behaviour", params={"indicator": EICAR_MD5})
        assert response.status_code == 401

    def test_an_ip_address_is_rejected_as_having_no_sandbox_behaviour(self, client):
        response = client.get("/api/behaviour", params={"indicator": "8.8.8.8"})
        assert response.status_code == 400


class TestRelationsEndpoint:
    """Contract of `GET /api/relations`."""

    @respx.mock
    def test_a_file_returns_the_domains_it_contacted(self, client):
        respx.get(f"{VT}/files/{EICAR_MD5}/contacted_domains").mock(
            return_value=httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "id": "c2.example",
                            "attributes": {"last_analysis_stats": {"malicious": 9}},
                        }
                    ]
                },
            )
        )
        body = client.get("/api/relations", params={"indicator": EICAR_MD5}).json()
        assert body["items"][0]["indicator"] == "c2.example"

    @respx.mock
    def test_a_domain_returns_its_observed_resolutions(self, client):
        respx.get(f"{VT}/domains/example.com/resolutions").mock(
            return_value=httpx.Response(
                200, json={"data": [{"id": "r", "attributes": {"ip_address": "1.2.3.4"}}]}
            )
        )
        body = client.get("/api/relations", params={"indicator": "example.com"}).json()
        assert body["items"][0]["indicator"] == "1.2.3.4"

    def test_a_url_reports_that_it_has_no_relation_to_follow(self, client):
        body = client.get(
            "/api/relations", params={"indicator": "https://example.com/a"}
        ).json()
        assert body["relation"] == "none"


class TestExportEndpoint:
    """Contract of `POST /api/export.csv`."""

    @pytest.fixture
    def report(self, client) -> dict:
        """A file report exactly as the lookup endpoint returns it."""
        with respx.mock:
            respx.get(f"{VT}/files/{EICAR_MD5}").mock(return_value=vt_object(FILE_ATTRIBUTES))
            return client.get("/api/lookup", params={"indicator": EICAR_MD5}).json()

    def test_the_export_is_served_as_a_csv_attachment(self, client, report):
        response = client.post("/api/export.csv", json=[report])
        assert response.headers["content-disposition"] == (
            'attachment; filename="ioc-hunter-export.csv"'
        )

    def test_a_looked_up_report_is_exported_as_a_row(self, client, report):
        rows = client.post("/api/export.csv", json=[report]).text.splitlines()
        assert rows[1].startswith(f"{EICAR_MD5},md5,malicious")

    def test_fifty_reports_are_exported_together(self, client, report):
        rows = client.post("/api/export.csv", json=[report] * 50).text.splitlines()
        assert len(rows) == 51

    def test_more_than_fifty_reports_are_rejected(self, client, report):
        assert client.post("/api/export.csv", json=[report] * 51).status_code == 422

    def test_an_empty_export_is_rejected(self, client):
        assert client.post("/api/export.csv", json=[]).status_code == 422


class TestClassifyEndpoint:
    """Contract of `GET /api/classify`."""

    def test_a_hash_is_reported_with_its_digest_type(self, client):
        body = client.get("/api/classify", params={"indicator": EICAR_MD5}).json()
        assert body["ioc_type"] == "md5"

    def test_a_hash_is_reported_as_belonging_to_the_file_family(self, client):
        body = client.get("/api/classify", params={"indicator": EICAR_MD5}).json()
        assert body["family"] == "file"

    def test_a_defanged_url_is_reported_in_its_refanged_form(self, client):
        body = client.get(
            "/api/classify", params={"indicator": "hxxps://evil[.]com/a"}
        ).json()
        assert body["indicator"] == "https://evil.com/a"

    def test_classification_reaches_no_provider(self, client):
        with respx.mock:
            client.get("/api/classify", params={"indicator": EICAR_MD5})
            assert not respx.calls
