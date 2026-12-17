"""Exercise the unmodified upstream OAuth implementation with an offline HTTP transport."""
import base64
import io
import json
import socket
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "protocol"))
import runner
from test_protocol import EMAIL, SECRET, URL, desktop_url
from requests.cookies import RequestsCookieJar
from vendor.lib import chatgpt_client, oauth_client


class OfflineSession:
    def __init__(self, requests, state, workspace, consent_page=False, expected_workspace="personal-workspace"):
        self.headers = {}
        self.cookies = RequestsCookieJar()
        if workspace is not None:
            self.cookies.set("oai-client-auth-session", json.dumps(workspace if isinstance(workspace, dict) else {"workspace_id": workspace}), domain="auth.openai.com")
        self.requests = requests
        self.state = state
        self.consent_page = consent_page
        self.expected_workspace = expected_workspace

    def request(self, method, url, **kwargs):
        callback = f"http://127.0.0.1:1455/auth/callback?state={self.state}&code=fixture-code"
        consent_url = "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
        if method == "POST" and (self.consent_page == "hydration" or isinstance(self.consent_page, dict)) and url.endswith('/api/accounts/workspace/select'):
            assert kwargs['json'] == {'workspace_id': self.expected_workspace}
            self.requests.append((method, url))
            return types.SimpleNamespace(status_code=302, url=url, headers={'Location':callback}, text='')
        if method != "GET" or url != URL:
            raise AssertionError("Unexpected offline transport request")
        self.requests.append((method, url))
        if isinstance(self.consent_page, dict):
            return types.SimpleNamespace(status_code=200, url=consent_url, headers={'Content-Type':'text/html'}, text='<script>' + json.dumps(self.consent_page) + '</script>')
        if self.consent_page == 'hydration':
            payload = '[{"_1":2},"workspaces",[3],{"_4":5},"id","personal-workspace"]'
            return types.SimpleNamespace(status_code=200, url=consent_url, headers={'Content-Type':'text/html'}, text='<script>window.__reactRouterContext.streamController.enqueue(' + json.dumps(payload) + ');</script>')
        if self.consent_page == 'empty':
            return types.SimpleNamespace(status_code=200, url=consent_url, headers={'Content-Type':'text/html'}, text='<div>fixture-password private-response</div>')
        if self.consent_page:
            return types.SimpleNamespace(status_code=200, url="https://auth.openai.com/sign-in-with-chatgpt/codex/consent", headers={"Content-Type": "text/html"}, text='<script>' + json.dumps({"continue_url": callback}) + '</script>')
        return types.SimpleNamespace(status_code=302, url=url, headers={"Location": callback}, text="")

    def close(self):
        pass


class VendorContractTests(unittest.TestCase):
    def test_managed_import_uses_the_host_for_authorization_without_local_http(self):
        from managed_http import encode
        messages = []
        data = {"mode": "import", "email": EMAIL, "notes": f"{EMAIL}----fixture-password----{SECRET}",
                "proxy": "cpr", "accountId": "", "authorizationUrl": desktop_url()}
        callback = "http://127.0.0.1:1455/auth/callback?state=fixture&code=fixture-code"
        cookie = "oai-client-auth-session=" + encode('{"workspace_id":"fixture-workspace"}') + "; Path=/; Secure"
        reply = json.dumps({"status": 302, "headers": [["Location", encode(callback)], ["Set-Cookie", encode(cookie)]], "body": ""})
        with patch.object(runner, "emit", side_effect=lambda event, **kw: messages.append((event, kw))), \
                patch.object(sys, "stdin", io.StringIO(reply + "\n")), \
                patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")):
            runner.run(data)
        self.assertEqual(messages[-1][0], "complete")
        requests = [item["request"] for event, item in messages if event == "proxy_http"]
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["url"], URL)
        headers = {name.lower(): base64.b64decode(value) for name, value in requests[0]["headers"]}
        self.assertIn(b"oai-did=", headers["cookie"])
        self.assertNotIn("proxy-authorization", headers)

    def test_managed_session_rejects_external_redirects_without_direct_fallback(self):
        from managed_http import HostSession, encode
        events = []
        reply = json.dumps({"status": 302, "headers": [["Location", encode("https://other.example/")]], "body": ""})
        with HostSession(lambda event, **kw: events.append(event)) as session, \
                patch.object(sys, "stdin", io.StringIO(reply + "\n")), \
                patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")):
            self.assertFalse(session.trust_env)
            with self.assertRaisesRegex(ValueError, "authorization"):
                session.get("https://chatgpt.com/")
            self.assertEqual(events, ["proxy_http"])

    def phone_flow(self, *, continuation='callback', mfa=True, state='fixture', workspace=None, workspace_id=''):
        messages, requests, sessions = [], [], []
        data = {'mode': 'import', 'notes': f'{EMAIL}----fixture-password----{SECRET}', 'email': EMAIL, 'proxy': '', 'authorizationUrl': desktop_url(), 'accountId': workspace_id}

        class Session:
            def __init__(self):
                self.cookies = RequestsCookieJar()
                if workspace is not None:
                    self.cookies.set('oai-client-auth-session', json.dumps({'workspace_id': workspace}), domain='auth.openai.com')
                self.headers = {}
                self.authorizations = 0
            def close(self):
                pass
            def request(self, method, url, **kwargs):
                requests.append((method, url, self))
                body, status, location = {}, 200, None
                if method == 'GET' and url == URL:
                    self.authorizations += 1
                    status = 302
                    if self.authorizations == 1:
                        location = 'https://auth.openai.com/log-in'
                    elif continuation == 'callback':
                        location = f'http://127.0.0.1:1455/auth/callback?state={state}&code=fixture-code'
                    elif continuation == 'timeout':
                        raise TimeoutError('private-proxy fixture-password')
                    elif continuation == 'limited':
                        status, body = 429, {'error': {'code': 'rate_limit_exceeded'}}
                    else:
                        location = 'https://auth.openai.com/' + {'login': 'log-in', 'mfa': 'mfa-challenge/fixture-factor'}.get(continuation, 'add-phone')
                elif method == 'POST' and url.endswith('/api/accounts/authorize/continue'):
                    body = {'page': {'type': 'login_password'}, 'continue_url': '/log-in/password'}
                elif method == 'POST' and url.endswith('/api/accounts/password/verify'):
                    body = {'page': {'type': 'mfa_challenge' if mfa else 'add_phone'}, 'continue_url': '/mfa-challenge/fixture-factor' if mfa else '/add-phone'}
                elif method == 'POST' and url.endswith('/api/accounts/mfa/issue_challenge'):
                    pass
                elif method == 'POST' and url.endswith('/api/accounts/mfa/verify'):
                    body = {'page': {'type': 'add_phone'}, 'continue_url': '/add-phone', 'private': 'fixture-password private-body'}
                else:
                    raise AssertionError(f'Unexpected offline request: {method} {url}')
                headers = {'Content-Type': 'application/json'}
                if location:
                    headers['Location'] = location
                return types.SimpleNamespace(status_code=status, url=url, headers=headers, text=json.dumps(body), json=lambda: body)

        def session(**kwargs):
            value = Session()
            sessions.append(value)
            return value

        with patch.object(chatgpt_client, 'create_http_session', side_effect=session), patch.object(oauth_client, 'create_http_session', side_effect=session), patch.object(oauth_client, 'build_sentinel_token', return_value='fixture-sentinel'), patch.object(oauth_client.OAuthClient, '_visit_oauth_page'), patch.object(socket, 'create_connection', side_effect=AssertionError('Network forbidden')), patch.object(runner, 'emit', side_effect=lambda event, **fields: messages.append({'event': event, **fields})):
            runner.run(data)
        self.assertTrue(all(session is sessions[0] for _, _, session in requests))
        self.assertNotIn('fixture-password', json.dumps(messages))
        self.assertNotIn('private-body', json.dumps(messages))
        return messages, [(method, url) for method, url, _ in requests]

    def test_mfa_phone_transition_resumes_original_authorization_in_same_session(self):
        messages, requests = self.phone_flow()
        self.assertEqual(messages[-1]['event'], 'complete')
        self.assertEqual(requests.count(('GET', URL)), 2)
        self.assertEqual(sum(url.endswith('/mfa/verify') for _, url in requests), 1)
        self.assertEqual(sum(url.endswith('/password/verify') for _, url in requests), 1)
        self.assertTrue(any(m.get('entry', {}).get('action') == 'authorization_resume' for m in messages))

    def test_persistent_phone_requirement_is_not_reported_as_mfa_failure(self):
        messages, requests = self.phone_flow(continuation='phone')
        self.assertEqual(messages[-1]['code'], 'human')
        self.assertEqual(messages[-1]['diagnostic']['stage'], 'phone')
        self.assertEqual(messages[-1]['diagnostic']['reason'], 'phone_required')
        self.assertEqual(requests.count(('GET', URL)), 2)

    def test_phone_requirement_without_verified_mfa_does_not_restart_login(self):
        messages, requests = self.phone_flow(mfa=False)
        self.assertEqual(messages[-1]['diagnostic']['reason'], 'phone_required')
        self.assertEqual(messages[-1]['diagnostic']['stage'], 'phone')
        self.assertEqual(requests.count(('GET', URL)), 1)

    def test_session_continuation_never_replays_password_or_mfa(self):
        for continuation in ['login', 'mfa']:
            with self.subTest(continuation=continuation):
                messages, requests = self.phone_flow(continuation=continuation)
                self.assertEqual(messages[-1]['diagnostic']['reason'], 'session_login_required')
                self.assertEqual(sum(url.endswith('/password/verify') for _, url in requests), 1)
                self.assertEqual(sum(url.endswith('/mfa/verify') for _, url in requests), 1)

    def test_session_continuation_still_checks_callback_state(self):
        messages, _ = self.phone_flow(state='wrong')
        self.assertFalse(any(m['event'] == 'complete' for m in messages))

    def test_session_continuation_still_checks_explicit_workspace(self):
        messages, _ = self.phone_flow(workspace='personal-workspace', workspace_id='different-workspace')
        self.assertEqual(messages[-1]['code'], 'workspace')
        self.assertFalse(any(m['event'] == 'complete' for m in messages))

    def test_session_continuation_preserves_transport_and_rate_limit_errors(self):
        for continuation, reason in [('timeout', 'request_timeout'), ('limited', 'rate_limited')]:
            with self.subTest(continuation=continuation):
                messages, requests = self.phone_flow(continuation=continuation)
                self.assertEqual(messages[-1]['diagnostic']['reason'], reason)
                self.assertEqual(requests.count(('GET', URL)), 2)

    def mfa_failure(self, issue_status, verify_status=200):
        messages = []
        data = {'notes': f'{EMAIL}----fixture-password----{SECRET}', 'email': EMAIL, 'proxy': 'http://fixture:pass@127.0.0.1:21001', 'authorizationUrl': URL, 'accountId': 'original-workspace'}
        class Session:
            def __init__(self):
                self.cookies = RequestsCookieJar()
                self.headers = {}
            def close(self):
                pass
            def request(self, method, url, **kwargs):
                if method == 'GET' and url == URL:
                    return types.SimpleNamespace(status_code=302, url=url, headers={'Location':'https://auth.openai.com/mfa-challenge/fixture-factor'}, text='')
                assert method == 'POST'
                assert url in {'https://auth.openai.com/api/accounts/mfa/issue_challenge', 'https://auth.openai.com/api/accounts/mfa/verify'}
                status = issue_status if url.endswith('issue_challenge') else verify_status
                body = {} if status == 200 else {'error': {'code': 'unknown-upstream-code', 'message': 'private-body fixture-password'}}
                return types.SimpleNamespace(status_code=status, url=url, headers={}, text=json.dumps(body), json=lambda:body)
        with patch.object(chatgpt_client, 'create_http_session', side_effect=lambda **kwargs: Session()), patch.object(oauth_client, 'create_http_session', side_effect=lambda **kwargs: Session()), patch.object(oauth_client, 'build_sentinel_token', return_value='fixture-sentinel'), patch.object(oauth_client.OAuthClient, '_resolve_totp_factor', return_value={'id':'fixture-factor', 'factor_type':'totp'}), patch.object(oauth_client.OAuthClient, '_visit_oauth_page'), patch.object(socket, 'create_connection', side_effect=AssertionError('Network forbidden')), patch.object(runner, 'emit', side_effect=lambda event, **fields:messages.append({'event':event, **fields})):
            runner.run(data)
        return messages

    def test_real_mfa_issue_failure_retains_stage_and_status_without_raw_body(self):
        messages = self.mfa_failure(403)
        # 只透传严格枚举形态的上游错误码，正文与消息内容仍不得进入诊断
        self.assertEqual(messages[-1]['diagnostic'], {'stage':'mfa_issue', 'reason':'mfa_issue_failed', 'httpStatus':403, 'upstreamCode':'unknown-upstream-code'})
        self.assertNotIn('fixture-password', json.dumps(messages))
        self.assertNotIn('private-body', json.dumps(messages))

    def test_real_mfa_verify_rate_limit_is_not_wrong_secret(self):
        messages = self.mfa_failure(200, 429)
        self.assertEqual(messages[-1]['code'], 'limited')
        self.assertEqual(messages[-1]['diagnostic'], {'stage':'mfa_verify', 'reason':'rate_limited', 'httpStatus':429})

    def execute(self, url, state="fixture", workspace="original-workspace", importing=False, consent_page=False, proxy="http://fixture:pass@127.0.0.1:21001", workspace_id="", expected_workspace="personal-workspace"):
        self.messages, self.requests = [], []
        data = {"notes": f"{EMAIL}----fixture-password----{SECRET}", "email": EMAIL, "proxy": proxy, "authorizationUrl": url, "accountId": "original-workspace"}
        if importing:
            data.update(mode="import", accountId=workspace_id)

        def session(**kwargs):
            self.assertEqual(kwargs["proxy"] or None, data["proxy"] or None)
            return OfflineSession(self.requests, state, workspace, consent_page, expected_workspace)

        with patch.object(chatgpt_client, "create_http_session", side_effect=session), patch.object(oauth_client, "create_http_session", side_effect=session), patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")), patch.object(runner, "emit", side_effect=lambda event, **fields: self.messages.append({"event": event, **fields})):
            runner.run(data)

    def test_rs_wrapper_through_real_upstream_redirect_and_callback(self):
        self.execute(desktop_url())
        self.assertEqual(self.requests, [("GET", URL)])
        self.assertEqual(self.messages[-1], {"event": "complete", "callbackUrl": "http://127.0.0.1:1455/auth/callback?state=fixture&code=fixture-code"})
        self.assertNotIn("fixture-code", json.dumps(self.messages[:-1]))

    def test_direct_url_still_uses_real_upstream(self):
        self.execute(URL)
        self.assertEqual(self.requests, [("GET", URL)])
        self.assertEqual(self.messages[-1]["event"], "complete")

    def test_direct_account_uses_real_upstream_without_proxy(self):
        self.execute(desktop_url(), proxy="")
        self.assertEqual(self.requests, [("GET", URL)])
        self.assertEqual(self.messages[-1]["event"], "complete")

    def test_direct_sessions_ignore_environment_proxy(self):
        from vendor.lib import http_client
        with patch.dict('os.environ', {'HTTPS_PROXY': 'http://unrelated.invalid:9999', 'ALL_PROXY': 'socks5://unrelated.invalid:9999'}):
            for curl in [None, http_client.CffiSession]:
                with self.subTest(curl=curl), patch.object(http_client, 'CffiSession', curl):
                    session = http_client.create_http_session(proxy=None, impersonate="chrome133a")
                    try:
                        self.assertFalse(session.trust_env)
                        self.assertFalse(any(session.proxies.values()))
                    finally:
                        session.close()

    def test_personal_import_callback_without_workspace_cookie(self):
        self.execute(desktop_url(), workspace=None, importing=True)
        self.assertEqual(self.requests, [("GET", URL)])
        self.assertEqual(self.messages[-1]["event"], "complete")

    def test_personal_import_consent_continues_without_workspace_metadata(self):
        self.execute(desktop_url(), workspace=None, importing=True, consent_page=True)
        self.assertEqual(self.requests, [("GET", URL)])
        self.assertEqual(self.messages[-1]["event"], "complete")

    def test_personal_import_without_workspace_still_rejects_wrong_state(self):
        self.execute(desktop_url(), state="wrong", workspace=None, importing=True)
        self.assertFalse(any(message["event"] == "complete" for message in self.messages))

    def test_personal_import_reads_workspace_from_indexed_hydration(self):
        self.execute(desktop_url(), workspace=None, importing=True, consent_page='hydration')
        self.assertEqual(self.requests[-1], ('POST', 'https://auth.openai.com/api/accounts/workspace/select'))
        self.assertEqual(self.messages[-1]['event'], 'complete')

    def test_import_multiple_workspaces_post_first_candidate_with_real_upstream(self):
        page = {"workspace_id": "a-personal", "workspaces": [{"id": "z-team"}, {"id": "a-personal"}]}
        for cookie in [None, {"workspace_id": "a-personal", **page}]:
            with self.subTest(cookie=cookie):
                self.execute(desktop_url(), workspace=cookie, importing=True, consent_page=page, expected_workspace="z-team")
                self.assertEqual(self.requests, [('GET', URL), ('POST', 'https://auth.openai.com/api/accounts/workspace/select')])
                self.assertEqual(self.messages[-1]['event'], 'complete')

    def test_import_explicit_workspace_posts_requested_candidate_with_real_upstream(self):
        page = {"workspaces": [{"id": "z-team"}, {"id": "a-personal"}]}
        self.execute(desktop_url(), workspace=None, importing=True, consent_page=page, workspace_id="a-personal", expected_workspace="a-personal")
        self.assertEqual(self.requests[-1], ('POST', 'https://auth.openai.com/api/accounts/workspace/select'))
        self.assertEqual(self.messages[-1]['event'], 'complete')

    def test_import_missing_explicit_workspace_does_not_default_to_first(self):
        page = {"workspaces": [{"id": "z-team"}, {"id": "a-personal"}]}
        self.execute(desktop_url(), workspace=None, importing=True, consent_page=page, workspace_id="missing-workspace")
        self.assertEqual(self.requests, [('GET', URL)])
        self.assertFalse(any(message['event'] == 'complete' for message in self.messages))

    def test_import_default_workspace_real_upstream_rejects_wrong_state(self):
        page = {"workspaces": [{"id": "z-team"}, {"id": "a-personal"}]}
        self.execute(desktop_url(), state="wrong", workspace=None, importing=True, consent_page=page, expected_workspace="z-team")
        self.assertFalse(any(message['event'] == 'complete' for message in self.messages))

    def test_unknown_consent_page_reports_page_features_without_raw_body(self):
        self.execute(desktop_url(), workspace=None, importing=True, consent_page='empty')
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.messages[-1]['diagnostic']['reason'], 'callback_missing')
        logs = [m['entry'] for m in self.messages if m['event'] == 'diagnostic']
        self.assertIn({'action':'workspace_candidates', 'stage':'workspace', 'source':'page', 'count':0}, logs)
        self.assertTrue(any(entry.get('pageType') == 'consent' and entry.get('httpStatus') == 200 for entry in logs))
        self.assertNotIn('private-response', json.dumps(self.messages))

    def test_explicit_workspace_is_required_even_when_callback_has_no_cookie(self):
        self.execute(desktop_url(), workspace=None)
        self.assertEqual(self.messages[-1]["code"], "workspace")

    def test_real_upstream_rejects_wrong_callback_state(self):
        self.execute(desktop_url(), state="wrong")
        self.assertFalse(any(message["event"] == "complete" for message in self.messages))
        self.assertEqual(self.messages[-1]["event"], "error")

    def test_real_upstream_cookie_cannot_select_different_workspace(self):
        self.execute(desktop_url(), workspace="other-workspace")
        self.assertEqual(self.messages[-1], {"event": "error", "code": "workspace", "workspaces": [{"id": "other-workspace"}]})
        self.assertFalse(any(message["event"] == "complete" for message in self.messages))


if __name__ == "__main__":
    unittest.main()
