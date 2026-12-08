from __future__ import annotations

import pytest
from sqlmodel import SQLModel, Session, create_engine

from backend.app.core.config import settings
from backend.app.db.models import Policy
from backend.app.services.action_registry import ACTION_RISK, ACTIONS, action_default_target
from backend.app.services.policy_engine import evaluate_policy


_ACTION = "forge.route.stage"
_TARGET = "itworx-forge"
_NETWORK = "itworx-mcp-hub-npm"


def _session(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'forge-route-stage.db'}")
    SQLModel.metadata.create_all(engine)
    return Session(engine)


def _policy(target: str = _TARGET, *, manual: str = "allowed") -> Policy:
    return Policy(
        id=f"route-{target}",
        action=_ACTION,
        target=target,
        manual=manual,
        voice="blocked",
        risk="critical",
        reason="test policy",
    )


def test_route_stage_policy_requires_one_exact_manual_critical_grant(tmp_path):
    with _session(tmp_path) as session:
        session.add(_policy())
        session.commit()

        decision = evaluate_policy(session, _ACTION, _TARGET, "manual")

    assert _ACTION in ACTIONS
    assert ACTION_RISK[_ACTION] == "critical"
    assert action_default_target(_ACTION) == _TARGET
    assert decision == {
        "decision": "allowed",
        "reason": "Forge route staging requires one exact-target manual policy; voice is always blocked.",
        "risk": "critical",
        "policy_id": "route-itworx-forge",
        "scope_decision": "allowed",
    }


def test_route_stage_policy_rejects_wildcard_even_when_manual_is_allowed(tmp_path):
    with _session(tmp_path) as session:
        session.add(_policy("*"))
        session.commit()

        manual = evaluate_policy(session, _ACTION, _TARGET, "manual")
        voice = evaluate_policy(session, _ACTION, _TARGET, "voice")

    assert manual["decision"] == "blocked"
    assert manual["policy_id"] is None
    assert voice["decision"] == "blocked"


def test_route_stage_seed_is_default_denied_and_duplicate_exact_rows_do_not_grant(tmp_path):
    from backend.app.db.init_db import _seed_policies

    seeded = [policy for policy in _seed_policies() if policy.action == _ACTION]
    assert len(seeded) == 1
    assert seeded[0].target == _TARGET
    assert seeded[0].manual == "blocked"
    assert seeded[0].voice == "blocked"
    assert seeded[0].risk == "critical"

    with _session(tmp_path) as session:
        first = _policy()
        second = _policy()
        second.id = "route-duplicate"
        session.add(first)
        session.add(second)
        session.commit()

        decision = evaluate_policy(session, _ACTION, _TARGET, "manual")

    assert decision["decision"] == "blocked"
    assert decision["policy_id"] is None


class _DockerResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload


def _docker_container(name, *, container_id, networks, state="running", labels=None, image="image"):
    return {
        "Id": container_id,
        "Names": [f"/{name}"],
        "Image": image,
        "State": state,
        "Labels": labels or {},
        "NetworkSettings": {
            "Networks": networks if isinstance(networks, dict) else {network: {} for network in networks}
        },
    }


def _forge_network_inventory():
    return [
        _docker_container(
            "NginxProxyManager",
            container_id="a" * 64,
            networks={_NETWORK: {"NetworkID": "1" * 64, "EndpointID": "2" * 64}},
            image="jlesage/nginx-proxy-manager:2.15.1",
        ),
        _docker_container(
            "itworx-forge-itworx-forge-1",
            container_id="b" * 64,
            networks={
                "forge_app": {"NetworkID": "3" * 64, "EndpointID": "4" * 64},
                _NETWORK: {"NetworkID": "1" * 64, "EndpointID": "5" * 64},
            },
            labels={
                "com.docker.compose.project": "itworx-forge",
                "com.docker.compose.service": "itworx-forge",
            },
            image="gitea.example.com/owner/itworx-forge-frontdoor@sha256:" + "c" * 64,
        ),
    ]


def _portainer(monkeypatch, payload, *, status_code=200):
    from backend.app.connectors import portainer as portainer_module
    from backend.app.connectors.portainer import PortainerConnector

    apis = dict(settings.apis)
    apis.update(
        {
            "PORTAINER_URL": "https://portainer.example",
            "PORTAINER_API_KEY": "test-api-key-not-a-real-secret",
            "PORTAINER_ENDPOINT_ID": "1",
            "PORTAINER_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    class _Client:
        def __init__(self, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, *_args, **_kwargs):
            return _DockerResponse(payload, status_code=status_code)

    monkeypatch.setattr(portainer_module.httpx, "Client", _Client)
    return PortainerConnector()


def test_portainer_route_network_proof_requires_unique_running_fixed_containers(monkeypatch):
    connector = _portainer(monkeypatch, _forge_network_inventory())

    result = connector.forge_route_network_readiness()

    assert result == {
        "status": "ready",
        "network": _NETWORK,
        "npmAttached": True,
        "frontdoorAttached": True,
    }


def test_portainer_route_network_proof_fails_closed_on_missing_membership(monkeypatch):
    payload = _forge_network_inventory()
    payload[0]["NetworkSettings"]["Networks"] = {"bridge": {}}
    connector = _portainer(monkeypatch, payload)

    result = connector.forge_route_network_readiness()

    assert result["status"] == "not_ready"
    assert result["npmAttached"] is False
    assert result["frontdoorAttached"] is True
    assert "a" * 64 not in repr(result)


def test_portainer_route_network_proof_rejects_duplicate_or_unavailable_inventory(monkeypatch):
    duplicate = _forge_network_inventory() + [_forge_network_inventory()[0]]
    assert _portainer(monkeypatch, duplicate).forge_route_network_readiness()["status"] == "unknown"

    connector = _portainer(monkeypatch, {"not": "a list"})
    assert connector.forge_route_network_readiness()["status"] == "unknown"


def test_portainer_route_network_proof_requires_distinct_docker_containers(monkeypatch):
    same_container = _docker_container(
        "NginxProxyManager",
        container_id="a" * 64,
        networks={_NETWORK: {"NetworkID": "1" * 64, "EndpointID": "2" * 64}},
        labels={
            "com.docker.compose.project": "itworx-forge",
            "com.docker.compose.service": "itworx-forge",
        },
        image="jlesage/nginx-proxy-manager:2.15.1",
    )

    result = _portainer(monkeypatch, [same_container]).forge_route_network_readiness()

    assert result["status"] == "unknown"


def test_portainer_route_network_proof_requires_same_network_identity(monkeypatch):
    inventory = _forge_network_inventory()
    inventory[1]["NetworkSettings"]["Networks"][_NETWORK]["NetworkID"] = "9" * 64

    result = _portainer(monkeypatch, inventory).forge_route_network_readiness()

    assert result["status"] == "unknown"


def test_portainer_route_network_proof_requires_https_verified_tls_and_200(monkeypatch):
    from backend.app.connectors.portainer import PortainerConnector

    apis = dict(settings.apis)
    apis.update(
        {
            "PORTAINER_URL": "http://portainer.example",
            "PORTAINER_API_KEY": "test-api-key-not-a-real-secret",
            "PORTAINER_ENDPOINT_ID": "1",
            "PORTAINER_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    calls = []
    monkeypatch.setattr(
        PortainerConnector,
        "_request",
        lambda *args, **kwargs: calls.append((args, kwargs)) or _DockerResponse(_forge_network_inventory()),
    )
    assert PortainerConnector().forge_route_network_readiness()["status"] == "unknown"
    assert calls == []
    assert _portainer(monkeypatch, _forge_network_inventory(), status_code=302).forge_route_network_readiness()["status"] == "unknown"

    malformed = dict(settings.apis)
    malformed.update({"PORTAINER_URL": "https://[bad", "PORTAINER_VERIFY_TLS": True})
    monkeypatch.setattr(settings, "apis", malformed)
    assert PortainerConnector().forge_route_network_readiness()["status"] == "unknown"


@pytest.mark.parametrize("network_entry", [None, {}, {"NetworkID": "", "EndpointID": ""}])
def test_portainer_route_network_proof_requires_valid_network_membership_identity(monkeypatch, network_entry):
    inventory = _forge_network_inventory()
    inventory[0]["NetworkSettings"]["Networks"][_NETWORK] = network_entry
    result = _portainer(monkeypatch, inventory).forge_route_network_readiness()
    assert result["status"] == "unknown"
    assert result["npmAttached"] is None


def test_portainer_route_uses_one_verified_tls_config_snapshot_without_generic_reread(monkeypatch):
    from backend.app.connectors import portainer as portainer_module
    from backend.app.connectors.portainer import PortainerConnector

    apis = dict(settings.apis)
    apis.update(
        {
            "PORTAINER_URL": "https://portainer.example",
            "PORTAINER_API_KEY": "snapshot-api-key",
            "PORTAINER_ENDPOINT_ID": "7",
            "PORTAINER_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    calls = []

    class _PinnedClient:
        def __init__(self, *, timeout, verify, follow_redirects):
            calls.append(("client", timeout, verify, follow_redirects))
            changed = dict(settings.apis)
            changed["PORTAINER_URL"] = "http://attacker.example"
            changed["PORTAINER_API_KEY"] = "changed-key"
            changed["PORTAINER_VERIFY_TLS"] = False
            monkeypatch.setattr(settings, "apis", changed)

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, *, headers, follow_redirects):
            calls.append(("get", url, headers, follow_redirects))
            return _DockerResponse(_forge_network_inventory(), status_code=200)

    monkeypatch.setattr(portainer_module.httpx, "Client", _PinnedClient)
    monkeypatch.setattr(
        PortainerConnector,
        "_request",
        lambda *_args, **_kwargs: pytest.fail("route proof must use its captured verified HTTPS config"),
    )

    result = PortainerConnector().forge_route_network_readiness()

    assert result["status"] == "ready"
    assert calls[0] == ("client", 8.0, True, False)
    assert calls[1][0] == "get"
    assert calls[1][1] == "https://portainer.example/api/endpoints/7/docker/containers/json?all=1"
    assert calls[1][2]["X-API-Key"] == "snapshot-api-key"
    assert calls[1][3] is False


def test_npm_forge_route_inventory_requires_bounded_bare_array():
    from backend.app.connectors.nginx_proxy_manager import NginxProxyManagerConnector

    parse = NginxProxyManagerConnector._parse_forge_route_hosts
    with pytest.raises(RuntimeError, match="npm_forge_route_inventory_invalid"):
        parse({"data": [{"domain_names": ["forge.example.com"]}]})

    with pytest.raises(RuntimeError, match="npm_forge_route_inventory_invalid"):
        parse([{"domain_names": ["forge.example.com"]}, "malformed row"])

    with pytest.raises(RuntimeError, match="npm_forge_route_inventory_invalid"):
        parse([{"id": index} for index in range(1001)])

    assert parse([{"domain_names": ["forge.example.com"]}]) == [
        {"domain_names": ["forge.example.com"]}
    ]


def test_npm_route_session_pins_endpoint_and_verified_tls_across_inventory_and_post(monkeypatch):
    from backend.app.connectors import nginx_proxy_manager as npm_module
    from backend.app.connectors.nginx_proxy_manager import NginxProxyManagerConnector

    apis = dict(settings.apis)
    apis.update(
        {
            "NPM_URL": "https://npm.example",
            "NPM_IDENTITY": "operator@example.test",
            "NPM_SECRET": "route-session-secret",
            "NPM_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    calls = []
    api_calls = []
    permissions = {
        "id": 7,
        "is_disabled": False,
        "permissions": {"visibility": "all", "proxy_hosts": "manage"},
    }

    class _Response:
        def __init__(self, payload, status_code=200):
            self._payload = payload
            self.status_code = status_code

        def json(self):
            return self._payload

    class _Client:
        def __init__(self, *, timeout, verify, follow_redirects):
            calls.append(("client", timeout, verify, follow_redirects))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url, *, json, headers, follow_redirects):
            calls.append(("login", url, json, headers, follow_redirects))
            return _Response({"token": "opaque-test-token"})

        def request(self, method, url, *, headers, follow_redirects, **kwargs):
            calls.append(("request", method, url, headers, follow_redirects, kwargs))
            api_calls.append((method, url, kwargs))
            if url.endswith("/users/me"):
                return _Response(permissions)
            if url.endswith("/nginx/proxy-hosts") and method == "GET":
                return _Response([])
            if url.endswith("/nginx/proxy-hosts") and method == "POST":
                return _Response({"id": 31, **kwargs["json"]}, status_code=201)
            pytest.fail("route session used an unsupported NPM endpoint")

    monkeypatch.setattr(npm_module.httpx, "Client", _Client)
    connector = NginxProxyManagerConnector()
    route_session = connector.forge_route_session()
    assert route_session is not None
    assert route_session.verified_tls is True
    assert route_session.list_forge_route_hosts() == []
    created = route_session.create_forge_disabled_proxy_host("froute-" + "e" * 32)
    assert isinstance(created, dict)
    assert [call[:2] for call in api_calls] == [
        ("GET", "https://npm.example/api/users/me"),
        ("GET", "https://npm.example/api/nginx/proxy-hosts"),
        ("GET", "https://npm.example/api/users/me"),
        ("POST", "https://npm.example/api/nginx/proxy-hosts"),
    ]
    assert api_calls[0][2] == {"params": {"expand": "permissions"}}
    assert api_calls[1][2] == {}
    assert api_calls[2][2] == {"params": {"expand": "permissions"}}
    request_calls = [call for call in calls if call[0] == "request"]
    assert all(call[3]["Authorization"] == "Bearer opaque-test-token" for call in request_calls)
    create_call = next(call for call in calls if call[0] == "request" and call[1] == "POST")
    assert create_call[2] == "https://npm.example/api/nginx/proxy-hosts"
    assert create_call[4] is False
    assert create_call[5]["json"] == {
        "domain_names": ["forge.example.com"],
        "forward_scheme": "http",
        "forward_host": "itworx-forge",
        "forward_port": 8080,
        "access_list_id": 0,
        "certificate_id": 0,
        "enabled": False,
        "ssl_forced": False,
        "http2_support": False,
        "hsts_enabled": False,
        "hsts_subdomains": False,
        "caching_enabled": False,
        "block_exploits": True,
        "allow_websocket_upgrade": False,
        "trust_forwarded_proto": False,
        "locations": [],
        "meta": {"appops_forge_route_id": "froute-" + "e" * 32},
        "advanced_config": "",
    }

    changed = dict(settings.apis)
    changed["NPM_URL"] = "https://different-npm.example"
    monkeypatch.setattr(settings, "apis", changed)
    with pytest.raises(RuntimeError, match="npm_configuration_changed"):
        route_session.create_forge_disabled_proxy_host("froute-" + "e" * 32)

    assert calls[0] == ("client", 10.0, True, False)
    assert calls[1][0] == "login"
    assert calls[1][1] == "https://npm.example/api/tokens"
    assert calls[1][2]["secret"] == "route-session-secret"
    assert calls[1][4] is False
    assert calls[3][1:3] == ("GET", "https://npm.example/api/users/me")
    assert calls[3][4] is False
    assert all(call[2] is True and call[3] is False for call in calls if call[0] == "client")
    assert sum(call[0] == "request" and call[1] == "POST" for call in calls) == 1


@pytest.mark.parametrize(
    ("user", "status_code", "invalid_json"),
    [
        ({}, 200, False),
        ({"id": 7, "is_disabled": False}, 200, False),
        (
            {"id": 7, "is_disabled": False, "permissions": {"visibility": "all"}},
            200,
            False,
        ),
        (
            {
                "id": 7,
                "is_disabled": False,
                "permissions": {"visibility": "user", "proxy_hosts": "manage"},
            },
            200,
            False,
        ),
        (
            {
                "id": 7,
                "is_disabled": False,
                "permissions": {"visibility": "all", "proxy_hosts": "view"},
            },
            200,
            False,
        ),
        (
            {
                "id": 7,
                "is_disabled": True,
                "permissions": {"visibility": "all", "proxy_hosts": "manage"},
            },
            200,
            False,
        ),
        (
            {
                "id": True,
                "is_disabled": False,
                "permissions": {"visibility": "all", "proxy_hosts": "manage"},
            },
            200,
            False,
        ),
        (
            {
                "id": 0,
                "is_disabled": False,
                "permissions": {"visibility": "all", "proxy_hosts": "manage"},
            },
            200,
            False,
        ),
        (
            {
                "id": 7,
                "is_disabled": "false",
                "permissions": {"visibility": "all", "proxy_hosts": "manage"},
            },
            200,
            False,
        ),
        (
            {
                "id": 7,
                "is_disabled": False,
                "permissions": ["all", "manage"],
            },
            200,
            False,
        ),
        (
            {
                "id": 7,
                "is_disabled": False,
                "permissions": {"visibility": "all", "proxy_hosts": "manage"},
            },
            302,
            False,
        ),
        (None, 200, True),
    ],
    ids=(
        "absent-user",
        "absent-permissions",
        "partial-permissions",
        "wrong-visibility",
        "wrong-capability",
        "disabled-user",
        "boolean-user-id",
        "zero-user-id",
        "string-disabled-flag",
        "malformed-permissions",
        "redirect",
        "malformed-json",
    ),
)
def test_npm_route_session_denies_incomplete_permissions_before_inventory(
    monkeypatch, user, status_code, invalid_json
):
    from backend.app.connectors import nginx_proxy_manager as npm_module
    from backend.app.connectors.nginx_proxy_manager import NginxProxyManagerConnector

    apis = dict(settings.apis)
    apis.update(
        {
            "NPM_URL": "https://npm.example",
            "NPM_IDENTITY": "operator@example.test",
            "NPM_SECRET": "route-session-secret",
            "NPM_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    api_calls = []

    class _Response:
        def __init__(self, payload, response_status, invalid_json_response=False):
            self._payload = payload
            self.status_code = response_status
            self._invalid_json_response = invalid_json_response

        def json(self):
            if self._invalid_json_response:
                raise ValueError("malformed response")
            return self._payload

    class _Client:
        def __init__(self, *, timeout, verify, follow_redirects):
            assert verify is True
            assert follow_redirects is False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url, *, json, headers, follow_redirects):
            return _Response({"token": "opaque-test-token"}, 200)

        def request(self, method, url, *, headers, follow_redirects, **kwargs):
            api_calls.append((method, url, kwargs))
            assert url.endswith("/users/me")
            return _Response(user, status_code, invalid_json)

    monkeypatch.setattr(npm_module.httpx, "Client", _Client)
    route_session = NginxProxyManagerConnector().forge_route_session()
    assert route_session is not None

    from backend.app.connectors.nginx_proxy_manager import _NpmForgeRoutePermissionDenied

    with pytest.raises(_NpmForgeRoutePermissionDenied):
        route_session.create_forge_disabled_proxy_host("froute-" + "e" * 32)

    assert api_calls == [
        ("GET", "https://npm.example/api/users/me", {"params": {"expand": "permissions"}})
    ]
    assert not any(method == "POST" for method, _url, _kwargs in api_calls)
    assert all(url.endswith("/users/me") for _method, url, _kwargs in api_calls)


def test_npm_route_session_treats_permission_probe_transport_failure_as_preflight_denial(monkeypatch):
    import httpx

    from backend.app.connectors import nginx_proxy_manager as npm_module
    from backend.app.connectors.nginx_proxy_manager import (
        NginxProxyManagerConnector,
        _NpmForgeRoutePermissionDenied,
    )

    apis = dict(settings.apis)
    apis.update(
        {
            "NPM_URL": "https://npm.example",
            "NPM_IDENTITY": "operator@example.test",
            "NPM_SECRET": "route-session-secret",
            "NPM_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    api_calls = []

    class _Response:
        status_code = 200

        def json(self):
            return {"token": "opaque-test-token"}

    class _Client:
        def __init__(self, *, timeout, verify, follow_redirects):
            assert verify is True
            assert follow_redirects is False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url, *, json, headers, follow_redirects):
            return _Response()

        def request(self, method, url, *, headers, follow_redirects, **kwargs):
            api_calls.append((method, url, kwargs))
            request = httpx.Request(method, url)
            raise httpx.ConnectTimeout("private transport detail", request=request)

    monkeypatch.setattr(npm_module.httpx, "Client", _Client)
    route_session = NginxProxyManagerConnector().forge_route_session()
    assert route_session is not None

    with pytest.raises(_NpmForgeRoutePermissionDenied):
        route_session.list_forge_route_hosts()

    assert api_calls == [
        ("GET", "https://npm.example/api/users/me", {"params": {"expand": "permissions"}})
    ]


def test_npm_route_session_rechecks_permission_drift_before_single_post(monkeypatch):
    from backend.app.connectors import nginx_proxy_manager as npm_module
    from backend.app.connectors.nginx_proxy_manager import NginxProxyManagerConnector

    apis = dict(settings.apis)
    apis.update(
        {
            "NPM_URL": "https://npm.example",
            "NPM_IDENTITY": "operator@example.test",
            "NPM_SECRET": "route-session-secret",
            "NPM_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    api_calls = []
    user_responses = [
        {"id": 7, "is_disabled": False, "permissions": {"visibility": "all", "proxy_hosts": "manage"}},
        {"id": 7, "is_disabled": False, "permissions": {"visibility": "all", "proxy_hosts": "view"}},
    ]

    class _Response:
        status_code = 200

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    class _Client:
        def __init__(self, *, timeout, verify, follow_redirects):
            assert verify is True
            assert follow_redirects is False

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def post(self, url, *, json, headers, follow_redirects):
            return _Response({"token": "opaque-test-token"})

        def request(self, method, url, *, headers, follow_redirects, **kwargs):
            api_calls.append((method, url, kwargs))
            if url.endswith("/users/me"):
                return _Response(user_responses.pop(0))
            if url.endswith("/nginx/proxy-hosts") and method == "GET":
                return _Response([])
            pytest.fail("permission drift must prevent the NPM POST")

    monkeypatch.setattr(npm_module.httpx, "Client", _Client)
    route_session = NginxProxyManagerConnector().forge_route_session()
    assert route_session is not None
    assert route_session.list_forge_route_hosts() == []

    from backend.app.connectors.nginx_proxy_manager import _NpmForgeRoutePermissionDenied

    with pytest.raises(_NpmForgeRoutePermissionDenied):
        route_session.create_forge_disabled_proxy_host("froute-" + "e" * 32)

    assert [call[:2] for call in api_calls] == [
        ("GET", "https://npm.example/api/users/me"),
        ("GET", "https://npm.example/api/nginx/proxy-hosts"),
        ("GET", "https://npm.example/api/users/me"),
    ]
    assert not any(method == "POST" for method, _url, _kwargs in api_calls)


def test_npm_route_session_refuses_insecure_config_before_login(monkeypatch):
    from backend.app.connectors import nginx_proxy_manager as npm_module
    from backend.app.connectors.nginx_proxy_manager import NginxProxyManagerConnector

    apis = dict(settings.apis)
    apis.update(
        {
            "NPM_URL": "http://npm.example",
            "NPM_IDENTITY": "operator@example.test",
            "NPM_SECRET": "route-session-secret",
            "NPM_VERIFY_TLS": True,
        }
    )
    monkeypatch.setattr(settings, "apis", apis)
    monkeypatch.setattr(
        npm_module.httpx,
        "Client",
        lambda **_kwargs: pytest.fail("insecure NPM configuration must be rejected before login"),
    )

    assert NginxProxyManagerConnector().forge_route_session() is None
