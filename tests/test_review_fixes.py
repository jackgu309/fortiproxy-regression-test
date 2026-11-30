"""Regression tests for the Standards/Spec review findings."""

import base64
import inspect
import os
import subprocess
import sys
import tempfile
import types
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

import pytest

from fortiproxy_regression import checks, settings, suite, transport
from fortiproxy_regression.auth import ProxyAuthenticator, ProxyResponse
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.executor import execute_case
from fortiproxy_regression.policyid import TimeWindow

CASE_01 = settings.CASES[settings.CASE_01_SSL_INTERCEPTION_NON_AUTH]
CASE_02 = settings.CASES[settings.CASE_02_SSL_INTERCEPTION_AUTH]
BYPASS_TARGET = next(
    target
    for target in settings.CASE_TARGETS_BY_ID[
        settings.CASE_04_SSL_INTERCEPTION_BYPASS
    ]
    if target.auth_mode is None
)
BYPASS_AUTH_TARGET = next(
    target
    for target in settings.CASE_TARGETS_BY_ID[
        settings.CASE_04_SSL_INTERCEPTION_BYPASS
    ]
    if target.auth_mode is not None
)
WINDOW = TimeWindow(
    start=datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc),
    end=datetime(2026, 11, 30, 10, 5, tzinfo=timezone.utc),
)


def _fake_response(url, status_code=200):
    response = types.SimpleNamespace(
        status_code=status_code,
        headers={"content-type": "text/html"},
        text="<html>fake evidence</html>",
        content=b"<html>fake evidence</html>",
        url=url,
    )
    return response


def test_resolve_case_target_is_shared_with_executor(monkeypatch):
    calls = []
    original = settings.resolve_case_target

    def _recording_resolver(*args, **kwargs):
        calls.append((args, kwargs))
        return original(*args, **kwargs)

    monkeypatch.setattr(settings, "resolve_case_target", _recording_resolver)

    execute_case(
        CASE_01.case_id,
        CASE_01.node,
        CASE_01.port,
        collector=lambda case: Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
        ),
    )

    assert calls == [((CASE_01.case_id, CASE_01.node, CASE_01.port), {})]


def test_execute_case_accepts_case_target_object():
    seen = []

    def _collect(case):
        seen.append(case)
        return Evidence(
            case_id=case.case_id,
            node=case.node,
            port=case.port,
            target_url=case.target_url,
        )

    execute_case(CASE_01, collector=_collect)

    assert seen == [CASE_01]


def test_transport_handshake_helpers_share_connect_seam(monkeypatch):
    calls = []

    @contextmanager
    def _fake_connect(case, authorization, *, strict):
        calls.append((case, authorization, strict))
        response = types.SimpleNamespace(
            status=407,
            headers={"Proxy-Authenticate": 'Basic realm="proxy"'},
            status_line="HTTP/1.1 407 Proxy Authentication Required",
        )
        yield object(), case.target_url, response

    monkeypatch.setattr(transport, "_connect_tunnel", _fake_connect)
    monkeypatch.setattr(
        transport, "_openssl_chain_issuers", lambda sock, host: ("Leaf CA", "Root CA")
    )

    assert transport.probe_proxy_challenge(CASE_02, "Negotiate token") == (
        407,
        {"Proxy-Authenticate": 'Basic realm="proxy"'},
    )
    assert transport.fetch_leaf_issuer(CASE_02) == "Leaf CA"
    assert len(calls) == 2
    assert {call[2] for call in calls} == {False, True}


def test_proxy_settings_are_centralized(monkeypatch):
    seen = []

    def _fake_proxy_proxies(case):
        seen.append(case)
        return {"http": "http://fake-proxy", "https": "http://fake-proxy"}

    monkeypatch.setattr(settings, "proxy_proxies", _fake_proxy_proxies)
    monkeypatch.setattr(
        transport.requests,
        "get",
        lambda url, **kwargs: _fake_response(url),
    )
    monkeypatch.setattr(
        transport, "fetch_leaf_issuer", lambda case, proxy_authorization=None: "Leaf CA"
    )

    downloader = transport._proxy_downloader(BYPASS_TARGET)
    downloader("https://example.test/file.exe")
    transport._collect_non_auth(
        BYPASS_TARGET,
        Evidence(
            case_id=BYPASS_TARGET.case_id,
            node=BYPASS_TARGET.node,
            port=BYPASS_TARGET.port,
            target_url=BYPASS_TARGET.target_url,
        ),
    )

    assert seen == [BYPASS_TARGET, BYPASS_TARGET]


def test_proxy_target_helpers_do_not_take_auth_ports():
    assert "auth_ports" not in inspect.signature(settings._user_proxy_targets).parameters
    assert "auth_ports" not in inspect.signature(settings._app_proxy_targets).parameters


def test_case_rules_are_single_classification_source():
    rules = settings.CASE_RULES_BY_ID

    assert set(rules) == set(settings.CASE_TARGETS_BY_ID)
    assert rules[settings.CASE_04_SSL_INTERCEPTION_BYPASS].requires_full_chain is True
    assert (
        rules[settings.CASE_05_CATEGORY_FILTERING_BAD].assertion
        is settings.AssertionKind.BAD_CATEGORY
    )
    assert (
        rules[settings.CASE_09_BANNED_FILE_BLOCK].collector
        is settings.CollectorKind.DOWNLOAD
    )


def test_suite_dispatch_uses_case_rule_mapping(monkeypatch):
    good_case_id = settings.CASE_04_CATEGORY_FILTERING_GOOD
    target = settings.CASES[good_case_id]
    evidence = suite.offline_collector(target)
    bypass_rule = settings.CASE_RULES_BY_ID[
        settings.CASE_04_SSL_INTERCEPTION_BYPASS
    ]
    monkeypatch.setitem(settings.CASE_RULES_BY_ID, good_case_id, bypass_rule)

    with pytest.raises(AssertionError) as error:
        suite.check_evidence(evidence)

    assert "certificate chain" in str(error.value)


def test_auth_status_and_detected_type_are_enums():
    from fortiproxy_regression.evidence import FileType
    from fortiproxy_regression.policyid import VerificationStatus

    assert settings.AuthMode.NEGOTIATE.value == "negotiate"
    assert VerificationStatus.SKIPPED.value == "skipped"
    assert FileType.PDF.value == "pdf"


def test_report_text_uses_enum_values():
    from fortiproxy_regression.evidence import DownloadArtifact, FileType
    from fortiproxy_regression.policyid import VerificationStatus

    evidence = Evidence(
        case_id=CASE_01.case_id,
        node=CASE_01.node,
        port=CASE_01.port,
        target_url=CASE_01.target_url,
        auth_mode=settings.AuthMode.NEGOTIATE,
        download=DownloadArtifact(
            filename="guide.pdf",
            extension=".pdf",
            size=4,
            detected_type=FileType.PDF,
            content=b"%PDF",
        ),
        policyid_verification=types.SimpleNamespace(
            format_text=lambda: "policyid=29 status=skipped"
        ),
    )

    text = evidence.format_text()
    assert "auth_mode='negotiate'" in text
    assert "download_detected_type='pdf'" in text
    assert "status=skipped" in text
    assert VerificationStatus.PASSED.value == "passed"
    assert VerificationStatus.FAILED.value == "failed"


def test_checks_use_expected_auth_mode_recorded_on_evidence():
    evidence = Evidence(
        case_id="synthetic-case",
        node="synthetic-node",
        port=1,
        target_url="https://example.test",
        status_code=200,
        final_url="https://example.test",
        certificate_issuer="Expected CA",
        expected_issuer="Expected CA",
        expected_auth_mode=settings.AuthMode.NEGOTIATE,
    )

    with pytest.raises(AssertionError, match="auth_mode"):
        checks.check_ssl_interception_case(evidence)


def test_scenario_helpers_derive_from_canonical_mapping(monkeypatch):
    monkeypatch.setattr(
        suite,
        "SCENARIO_CASE_IDS",
        {"scenario-review": (settings.CASE_01_SSL_INTERCEPTION_NON_AUTH,)},
    )

    assert suite.scenario_ids() == ("scenario-review",)
    assert suite.scenario_for_case(settings.CASE_01_SSL_INTERCEPTION_NON_AUTH) == (
        "scenario-review"
    )


def test_bad_category_assertion_rejects_other_blocked_cases():
    bad = suite.offline_collector(
        settings.CASES[settings.CASE_05_CATEGORY_FILTERING_BAD]
    )
    blocklist = suite.offline_collector(
        settings.CASES[settings.CASE_07_CUSTOMIZED_BLOCKLIST_USER]
    )

    checks.check_bad_category_case(bad)
    with pytest.raises(AssertionError, match="bad category"):
        checks.check_bad_category_case(blocklist)


def test_splunk_adapter_callable_can_be_registered(monkeypatch):
    from fortiproxy_regression import splunk_adapter

    monkeypatch.setenv(settings.SPLUNK_ENABLED_ENV, "1")
    calls = []

    def _adapter(marker, policyid, time_window):
        calls.append((marker, policyid, time_window))
        return [policyid]

    splunk_adapter.register_policyid_adapter(_adapter)
    try:
        observed = splunk_adapter.query_policyid(
            "frt=run-42-case", "29", WINDOW
        )
    finally:
        splunk_adapter.reset_policyid_adapter()

    assert observed == ("29",)
    assert calls == [("frt=run-42-case", "29", WINDOW)]


def test_splunk_adapter_callable_can_be_injected_by_env(monkeypatch):
    from fortiproxy_regression import splunk_adapter

    module = types.ModuleType("frt_review_adapter")
    calls = []

    def _adapter(marker, policyid, time_window):
        calls.append((marker, policyid, time_window))
        return [policyid]

    module.query = _adapter
    monkeypatch.setitem(sys.modules, "frt_review_adapter", module)
    monkeypatch.setenv(settings.SPLUNK_ADAPTER_ENV, "frt_review_adapter:query")
    monkeypatch.setenv(settings.SPLUNK_ENABLED_ENV, "1")
    splunk_adapter.reset_policyid_adapter()

    observed = splunk_adapter.query_policyid("frt=run-42-case", "29", WINDOW)

    assert observed == ("29",)
    assert calls == [("frt=run-42-case", "29", WINDOW)]


def test_unbound_splunk_adapter_explains_injection_options(monkeypatch):
    from fortiproxy_regression import splunk_adapter

    monkeypatch.setenv(settings.SPLUNK_ENABLED_ENV, "1")
    monkeypatch.delenv(settings.SPLUNK_ADAPTER_ENV, raising=False)
    splunk_adapter.reset_policyid_adapter()

    with pytest.raises(splunk_adapter.SplunkAdapterUnavailableError) as error:
        splunk_adapter.query_policyid("frt=run-42-case", "29", WINDOW)

    assert settings.SPLUNK_ADAPTER_ENV in str(error.value)
    assert "register_policyid_adapter" in str(error.value)
    assert "usage example" in str(error.value)


def test_requirements_pin_pywin32_and_openssl():
    requirements = (Path(__file__).resolve().parents[1] / "requirements.txt").read_text(
        encoding="utf-8"
    )

    assert "pywin32==" in requirements
    assert "pyOpenSSL==" in requirements


def test_fetch_certificate_chain_rejects_unavailable_chain(monkeypatch):
    monkeypatch.setattr(
        transport.requests, "get", lambda url, **kwargs: _fake_response(url)
    )
    monkeypatch.setattr(
        transport, "fetch_certificate_chain", lambda case, authorization=None: ()
    )

    evidence = transport.collect_evidence(BYPASS_TARGET)

    assert "chain" in (evidence.error or "").lower()
    with pytest.raises(AssertionError):
        checks.check_ssl_interception_bypass_case(evidence)


def test_inspection_ca_in_intermediate_from_transport_fails(monkeypatch):
    inspection_ca = settings.INSPECTION_CA_BY_NODE[BYPASS_TARGET.node]
    chain = ("DigiCert Origin CA", inspection_ca, "Origin Root CA")
    monkeypatch.setattr(
        transport.requests, "get", lambda url, **kwargs: _fake_response(url)
    )
    monkeypatch.setattr(
        transport,
        "fetch_certificate_chain",
        lambda case, authorization=None: chain,
    )

    evidence = transport.collect_evidence(BYPASS_TARGET)

    assert evidence.certificate_chain_issuers == chain
    with pytest.raises(AssertionError) as error:
        checks.check_ssl_interception_bypass_case(evidence)
    assert inspection_ca in str(error.value)
    assert "Inspection CA" in str(error.value)


def test_authenticated_exchange_can_inject_full_chain_provider():
    inspection_ca = settings.INSPECTION_CA_BY_NODE[BYPASS_AUTH_TARGET.node]
    chain = ("DigiCert Origin CA", inspection_ca, "Origin Root CA")
    sessions = []

    def _session_factory():
        session = types.SimpleNamespace(
            mounted={},
            trust_env=True,
            calls=[],
        )

        def _mount(prefix, adapter):
            session.mounted[prefix] = adapter

        def _get(url, **kwargs):
            session.calls.append((url, kwargs))
            return _fake_response(url)

        session.mount = _mount
        session.get = _get
        sessions.append(session)
        return session

    exchange = transport.RequestsProxyExchange(
        session_factory=_session_factory,
        challenge_probe=lambda case, authorization: None,
        chain_provider=lambda case, authorization: chain,
    )

    response = exchange.request(BYPASS_AUTH_TARGET, "Negotiate token")

    assert response.certificate_chain_issuers == chain
    assert len(sessions) == 1


def test_negotiate_multistep_tokens_are_retried_until_success():
    server_tokens = [b"server-challenge-1", b"server-challenge-2"]
    contexts = []

    class ScriptedContext:
        def __init__(self):
            self.seen = []
            self.step_count = 0

        def step(self, token):
            if token is not None:
                self.seen.append(token)
            self.step_count += 1
            return f"client-token-{self.step_count}".encode("ascii")

    def _context_factory(targetspn):
        context = ScriptedContext()
        contexts.append(context)
        return context

    attempts = []

    class MultiStepExchange:
        def request(self, case, authorization, url=None):
            attempts.append(authorization)
            index = len(attempts) - 1
            if index < len(server_tokens):
                challenge = "Negotiate " + base64.b64encode(
                    server_tokens[index]
                ).decode("ascii")
                return ProxyResponse(
                    status_code=407,
                    headers={"Proxy-Authenticate": challenge},
                    body="",
                    final_url=case.target_url,
                )
            return ProxyResponse(
                status_code=200,
                headers={"content-type": "text/html"},
                body="<html>fake evidence</html>",
                final_url=case.target_url,
                certificate_issuer=settings.INSPECTION_CA_BY_NODE[case.node],
            )

    authenticator = ProxyAuthenticator(
        environ={},
        credential_store=lambda case: None,
        negotiate_context_factory=_context_factory,
    )

    evidence = execute_case(
        CASE_02.case_id,
        CASE_02.node,
        CASE_02.port,
        exchange=MultiStepExchange(),
        authenticator=authenticator,
    )

    assert attempts == [
        "Negotiate " + base64.b64encode(b"client-token-1").decode("ascii"),
        "Negotiate " + base64.b64encode(b"client-token-2").decode("ascii"),
        "Negotiate " + base64.b64encode(b"client-token-3").decode("ascii"),
    ]
    assert contexts[0].seen == server_tokens
    assert evidence.auth_mode == settings.AuthMode.NEGOTIATE
    assert evidence.status_code == 200


def test_adapter_exception_still_writes_evidence_to_html_report():
    repo_root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(dir=repo_root) as probe_dir:
        probe = Path(probe_dir) / "test_adapter_failure_probe.py"
        report = Path(probe_dir) / "failure-report.html"
        probe.write_text(
            '''from datetime import datetime, timezone

from fortiproxy_regression import settings
from fortiproxy_regression.evidence import Evidence
from fortiproxy_regression.policyid import make_query_marker


def test_adapter_raises(assert_policyid):
    case = settings.CASES[settings.CASE_01_SSL_INTERCEPTION_NON_AUTH]
    evidence = Evidence(
        case_id=case.case_id,
        node=case.node,
        port=case.port,
        target_url=case.target_url,
        status_code=200,
        body_excerpt="adapter-boom-evidence-marker",
        requested_at=datetime.now(timezone.utc),
        query_marker=make_query_marker("run-42", case.case_id),
    )

    def _boom(marker, policyid, time_window):
        raise RuntimeError("adapter-boom-exception")

    assert_policyid(
        evidence,
        adapter=_boom,
        splunk=settings.SplunkSettings(enabled=True, time_window_minutes=5),
    )
''',
            encoding="utf-8",
        )
        env = dict(os.environ)
        env.pop(settings.SPLUNK_ENABLED_ENV, None)
        env.pop(settings.CONCURRENCY_ENV, None)

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-o",
                "addopts=",
                "--html",
                str(report),
                "--self-contained-html",
                str(probe),
            ],
            cwd=repo_root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        output = result.stdout + result.stderr

        assert result.returncode != 0
        assert "adapter-boom-exception" in output
        html = report.read_text(encoding="utf-8")
        assert "Evidence:" in html
        assert "adapter-boom-evidence-marker" in html
