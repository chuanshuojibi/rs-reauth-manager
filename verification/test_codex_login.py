"""Sanitized fixtures for the current Team and Plus/Pro Codex login captures."""
import base64
import hashlib
from io import StringIO
import json
from pathlib import Path
import socket
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "protocol"))
import runner
from test_protocol import EMAIL, SECRET, URL, desktop_url
from urllib.parse import parse_qs, urlsplit
from test_fallback import jwt
import time
from requests.cookies import RequestsCookieJar
from vendor.lib import chatgpt_client, oauth_client


class CodexLoginTests(unittest.TestCase):
    def execute(self, *, plan="team", mode="import", target="", state="fixture",
                mfa_status=200, password_status=200, session_email=EMAIL,
                workspaces=None, landing="/log-in-or-create-account", cookie=True, bounce=False, verify_original=False, token_workspace=None,
                email_status=None, repeat_email=False, email_policy="wait", detect=False, require_original=False,
                sms_status=None, send_status=200, sms_page="/phone-verification", repeat_phone=False,
                send_failures=()):
        calls, messages, sessions = [], [], []
        failures = list(send_failures)
        numbers = [f"+120255501{23+i}" for i in range(len(failures) + 1)]
        choices = workspaces if workspaces is not None else [
            {"id": "team-workspace", "name": "Example Team", "kind": "organization"},
            {"id": "personal-workspace", "name": None, "kind": "personal"},
        ]
        consent = "https://auth.openai.com/sign-in-with-chatgpt/codex/consent"
        testcase = self

        class Session:
            def __init__(self):
                self.cookies, self.headers = RequestsCookieJar(), {}
                self.closed = False
                self.authorizations = 0
                self.callback = f"http://127.0.0.1:1455/auth/callback?code=private-code&state={state}"
                self.code_challenge = None
                sessions.append(self)
                if cookie:
                    self.cookies.set("oai-client-auth-session", json.dumps({"workspace_id": "stale-workspace", "workspaces": [{"id": "stale-workspace"}]}), domain="auth.openai.com")

            def close(self):
                self.closed = True

            def post(self, url, **kwargs):
                return self.request("POST", url, **kwargs)

            def request(self, method, url, **kwargs):
                calls.append((self, method, url, kwargs))
                body, status, headers = {}, 200, {"Content-Type": "application/json"}
                if verify_original and method == 'POST' and url.endswith('/oauth/token'):
                    challenge = base64.urlsafe_b64encode(hashlib.sha256(kwargs['data']['code_verifier'].encode()).digest()).decode().rstrip('=')
                    testcase.assertEqual(challenge, self.code_challenge)
                    testcase.assertEqual(kwargs['data']['code'], 'private-code')
                    payload = {'sub': 'original-subject', 'email': EMAIL, 'exp': int(time.time()) + 3600, 'https://api.openai.com/auth': {'chatgpt_account_id': token_workspace or target, 'chatgpt_user_id': 'original-user', 'chatgpt_plan_type': plan}}
                    token = jwt(payload)
                    body = {'id_token': token, 'access_token': token, 'refresh_token': 'private-fresh-refresh'}
                elif method == "GET" and (url == URL or verify_original and url.startswith('https://auth.openai.com/oauth/authorize?')):
                    self.authorizations += 1
                    if verify_original and self.authorizations == 1:
                        params = parse_qs(urlsplit(url).query)
                        testcase.assertNotEqual(params['state'], ['fixture'])
                        self.code_challenge = params['code_challenge'][0]
                        testcase.assertNotEqual(self.code_challenge, 'a' * 43)
                        if state == 'fixture':
                            self.callback = f"http://127.0.0.1:1455/auth/callback?code=private-code&state={params['state'][0]}"
                    status, headers = (307, {"Location": desktop_url()}) if bounce and self.authorizations == 1 else (302, {"Location": "https://auth.openai.com" + landing})
                elif method == "GET" and url == desktop_url():
                    status, headers = 302, {"Location": URL}
                elif method == "GET" and url.endswith("/api/accounts/email-otp/send") and email_status is not None:
                    status, headers = 302, {"Location": "/email-verification"}
                elif method == "GET" and url.endswith("/email-verification") and email_status is not None:
                    headers = {"Content-Type": "text/html"}
                elif method == "GET" and url.endswith(("/log-in-or-create-account", "/log-in/password", "/email-verification", "/mfa-challenge")):
                    pass
                elif method == "POST" and url.endswith("/authorize/continue"):
                    assert kwargs["json"] == {"username": {"kind": "email", "value": EMAIL}, "screen_hint": "login_or_signup"}
                    assert kwargs["headers"]["openai-sentinel-token"] == "private-authorize_continue"
                    body = {"continue_url": "/email-verification" if plan == "team" else "/log-in/password", "page": {"type": "email_otp_verification" if plan == "team" else "login_password"},
                            "oai-client-auth-session": {"email": session_email, "session_id": "private-session"}}
                elif method == "POST" and url.endswith("/password/verify"):
                    assert kwargs["json"] == {"password": "fixture-password"}
                    assert kwargs["headers"]["openai-sentinel-token"] == "private-password_verify"
                    status = password_status
                    body = {"continue_url": "/mfa-challenge", "page": {"type": "mfa_challenge", "payload": {"factor_id": "private-factor", "factors": [{"id": "private-factor", "factor_type": "totp"}]}},
                            "oai-client-auth-session": {"email": session_email, "mfa_factors": [{"id": "private-factor", "factor_type": "totp"}]}}
                    if status != 200:
                        body = {"error": {"code": "invalid_username_or_password"}}
                elif method == "POST" and url.endswith("/mfa/issue_challenge"):
                    assert kwargs["json"] == {"id": "private-factor", "type": "totp", "force_fresh_challenge": False}
                    body = {"oai-client-auth-session": {"email": session_email, "mfa_factors": [{"id": "private-factor", "factor_type": "totp"}]}}
                elif method == "POST" and url.endswith("/mfa/verify"):
                    assert kwargs["json"] == {"id": "private-factor", "type": "totp", "code": "123456"}
                    assert kwargs["headers"]["openai-sentinel-token"] == "private-verify_mfa"
                    status = mfa_status
                    snapshot = {"email": session_email, "email_verified": True}
                    if plan == "team" or target:
                        snapshot["workspaces"] = choices
                    body = {"continue_url": consent if plan == "team" else self.callback,
                            "page": {"type": "sign_in_with_chatgpt_codex_consent" if plan == "team" else "external_url"},
                            "oai-client-auth-session": snapshot}
                    if status != 200:
                        body = {"error": {"code": "rate_limit_exceeded"}}
                    elif email_status is not None:
                        body["continue_url"] = "/api/accounts/email-otp/send"
                        body["page"] = {"type": "external_url"}
                    elif sms_status is not None:
                        body.update(continue_url="/add-phone", page={"type": "add_phone"})
                elif method == "POST" and url.endswith("/api/accounts/add-phone/send"):
                    testcase.assertFalse(kwargs["allow_redirects"])
                    number = numbers[len(send_failures) - len(failures)]
                    testcase.assertEqual(kwargs["json"], {"phone_number": number, "channel": "sms"})
                    status = send_status
                    body = {"continue_url": sms_page, "page": {"type": "phone_otp_verification"},
                            "oai-client-auth-session": {"email": EMAIL, "phone_number": number}}
                    if failures:
                        status, body = failures.pop(0)
                elif method == "POST" and url.endswith("/api/accounts/phone-otp/validate"):
                    testcase.assertFalse(kwargs["allow_redirects"])
                    testcase.assertEqual(kwargs["json"], {"code": "054321"})
                    status = sms_status
                    body = {"continue_url": "/add-phone" if repeat_phone else self.callback,
                            "page": {"type": "external_url"}, "oai-client-auth-session": {"email": EMAIL}}
                elif method == "POST" and url.endswith("/email-otp/validate") and email_status is not None:
                    testcase.assertEqual(kwargs["json"], {"code": "654321"})
                    testcase.assertTrue(kwargs["headers"]["Referer"].endswith("/email-verification"))
                    status = email_status
                    body = {"continue_url": "/email-verification" if repeat_email else self.callback,
                            "oai-client-auth-session": {"email": session_email, "email_verified": True}}
                elif method == "GET" and url == consent:
                    headers = {"Content-Type": "text/html"}
                    body = {"page": "sign_in_with_chatgpt_codex_consent"}
                elif method == "POST" and url.endswith("/workspace/select"):
                    wanted = target or choices[0]["id"]
                    assert kwargs["json"] == {"workspace_id": wanted}
                    assert wanted != "stale-workspace"
                    body = {"continue_url": self.callback, "page": {"type": "external_url", "payload": {"url": self.callback}},
                            "oai-client-auth-session": {"email": session_email, "workspaces": choices}}
                else:
                    raise AssertionError("Unexpected offline request: " + method + " " + url)
                return types.SimpleNamespace(status_code=status, url=url, headers=headers, text=json.dumps(body), json=lambda: body)

        data = {"emailCodePolicy": email_policy, "mode": mode, "email": EMAIL, "notes": f"{EMAIL}----fixture-password----{SECRET}", "authorizationUrl": desktop_url(), "accountId": target, "proxy": ""}
        data.update(detectWorkspaces=detect, requireOriginalWorkspace=require_original, manualPhone=True)
        commands = '{"code":"654321"}\n'
        if sms_status is not None:
            commands = ''.join(json.dumps({"phone": number}) + '\n' for number in numbers) + '{"code":"054321"}\n'
        if verify_original:
            data["userId"] = "original-user"
        with patch.object(chatgpt_client, "create_http_session", side_effect=lambda **kw: Session()), \
             patch.object(oauth_client, "create_http_session", side_effect=lambda **kw: Session()), \
             patch.object(oauth_client, "build_sentinel_token", side_effect=lambda *a, **kw: "private-" + kw["flow"]), \
             patch.object(runner, "emit", side_effect=lambda event, **kw: messages.append({"event": event, **kw})), \
             patch("sys.stdin", StringIO(commands)), \
             patch("totp.TotpMfaClient.get_mfa_code", return_value="123456"), \
             patch.object(socket, "create_connection", side_effect=AssertionError("Network forbidden")):
            try:
                runner.run(data)
            except ValueError as exc:
                if str(exc) != "fallback_identity":
                    raise
                messages.append({"event": "error", "code": "fallback_identity"})
        self.assertTrue(all(s is sessions[0] for s, _, _, _ in calls))
        self.assertTrue(all(s.closed for s in sessions))
        if email_status is None:
            self.assertFalse(any("passwordless/" in u or "email-otp/" in u for _, _, u, _ in calls))
        self.assertLessEqual(sum(u.endswith("/password/verify") for _, _, u, _ in calls), 1)
        self.assertLessEqual(sum(u.endswith("/mfa/verify") for _, _, u, _ in calls), 1)
        for secret in ["fixture-password", "private-session", "private-factor", "private-verify_mfa", "123456", "654321", "120255501", "054321"]:
            self.assertNotIn(secret, json.dumps(messages))
        return messages, calls

    def test_import_manual_phone_in_original_session(self):
        messages, calls = self.execute(plan="plus", sms_status=200)
        self.assertEqual(messages[-1]["event"], "complete")
        self.assertEqual([m["step"] for m in messages if m["event"] == "step"][-2:], ["import_phone", "import_sms_code"])
        for suffix in ["/add-phone/send", "/phone-otp/validate"]:
            self.assertEqual(sum(url.endswith(suffix) for _, _, url, _ in calls), 1)
        self.assertEqual(sum(url == URL for _, _, url, _ in calls), 1)

    def test_import_failed_send_never_prompts_for_sms(self):
        for status, page, reason in [(429, "/phone-verification", "rate_limited"),
                                     (400, "/phone-verification", "phone_send_failed"),
                                     (200, "https://other.example/phone-verification", "phone_send_failed")]:
            messages, calls = self.execute(plan="plus", sms_status=200, send_status=status, sms_page=page)
            self.assertEqual(messages[-1]["diagnostic"]["reason"], reason)
            self.assertNotIn("import_sms_code", [m.get("step") for m in messages])
            self.assertFalse(any(url.endswith("/phone-otp/validate") for _, _, url, _ in calls))

    def test_import_phone_retry_keeps_login_and_redacts_api_errors(self):
        messages, calls = self.execute(plan="plus", sms_status=200, send_failures=[
            (400, {"error": {"code": "phone_number_invalid", "message": "Invalid number +1 (202) 555-0123",
                             "internal": "private-session"}}),
            (422, {"detail": {"message": "Please use a different phone number."}}),
        ])
        prompts = [m for m in messages if m.get("step") == "import_phone"]
        self.assertEqual(len(prompts), 3)
        self.assertNotIn("smsError", prompts[0])
        self.assertEqual(prompts[1]["diagnostic"], {"stage": "phone_send", "httpStatus": 400, "reason": "phone_number_invalid"})
        self.assertEqual(prompts[2]["diagnostic"]["reason"], "phone_send_failed")
        self.assertNotIn("Please use", json.dumps(messages))
        self.assertEqual(sum(url == URL for _, _, url, _ in calls), 1)
        self.assertEqual(sum(url.endswith("/add-phone/send") for _, _, url, _ in calls), 3)
        self.assertEqual(sum(url.endswith("/phone-otp/validate") for _, _, url, _ in calls), 1)
        self.assertEqual(messages[-1]["event"], "complete")

    def test_expired_or_limited_sms_session_shows_api_error_without_retry(self):
        for status, code in [(400, "invalid_auth_step"), (429, "rate_limit_exceeded"), (403, "forbidden")]:
            messages, calls = self.execute(plan="plus", sms_status=200, send_failures=[
                (status, {"error": {"code": code, "message": "Cannot send now."}}),
            ])
            self.assertEqual(messages[-1]["event"], "error")
            self.assertEqual(messages[-1]["diagnostic"]["reason"], {
                400: "session_expired", 429: "rate_limited", 403: "phone_forbidden"}[status])
            self.assertNotIn("Cannot send now", json.dumps(messages))
            self.assertEqual(sum(url.endswith("/add-phone/send") for _, _, url, _ in calls), 1)

    def test_import_sms_rejection_repeat_and_wrong_state_stop(self):
        for options in [{"sms_status": 400}, {"sms_status": 403}, {"sms_status": 200, "repeat_phone": True},
                        {"sms_status": 200, "state": "wrong"}]:
            messages, calls = self.execute(plan="pro", **options)
            self.assertEqual(messages[-1]["event"], "error")
            self.assertEqual(sum(url.endswith("/add-phone/send") for _, _, url, _ in calls), 1)
            self.assertEqual(sum(url.endswith("/phone-otp/validate") for _, _, url, _ in calls), 1)

    def test_reauth_never_prompts_for_phone(self):
        messages, calls = self.execute(plan="plus", mode="reauth", sms_status=200)
        self.assertFalse(any(m.get("step") in {"import_phone", "import_sms_code"} for m in messages))
        self.assertFalse(any(url.endswith("/add-phone/send") for _, _, url, _ in calls))

    def test_team_email_first_login_uses_password_totp_and_response_workspaces(self):
        messages, calls = self.execute()
        self.assertEqual(messages[-1]["event"], "complete")
        self.assertTrue(any(u.endswith("/workspace/select") for _, _, u, _ in calls))

    def test_team_reauth_selects_original_workspace_instead_of_first(self):
        messages, calls = self.execute(mode="reauth", target="personal-workspace", verify_original=True)
        self.assertEqual(messages[-1]["event"], "original_workspace")
        self.assertEqual([w["id"] for w in messages[-1]["workspaces"]], ["team-workspace", "personal-workspace"])
        selected = [kw["json"] for _, _, u, kw in calls if u.endswith("/workspace/select")]
        self.assertEqual(selected, [{"workspace_id": "personal-workspace"}])

    def test_detect_returns_both_workspaces_without_selecting_or_exchanging(self):
        messages, calls = self.execute(mode="reauth", target="team-workspace", detect=True)
        self.assertEqual(messages[-1], {"event": "workspace_choices", "workspaces": [
            {"id": "team-workspace", "name": "Example Team"}, {"id": "personal-workspace"},
        ]})
        self.assertTrue(any(u.endswith("/mfa/verify") for _, _, u, _ in calls))
        self.assertFalse(any(u.endswith(("/workspace/select", "/oauth/token")) for _, _, u, _ in calls))

    def test_explicit_original_choice_cannot_fall_back_to_personal_free(self):
        messages, calls = self.execute(mode="reauth", target="missing-workspace", verify_original=True, require_original=True)
        self.assertEqual(messages[-1]["code"], "workspace")
        self.assertIn({"id": "personal-workspace"}, messages[-1]["workspaces"])
        self.assertFalse(any(u.endswith(("/workspace/select", "/oauth/token")) for _, _, u, _ in calls))

    def test_missing_original_workspace_keeps_choices_and_stops_without_selection(self):
        messages, calls = self.execute(mode="reauth", target="missing-workspace", workspaces=[
            {"id": "team-workspace", "name": "Example Team", "kind": "organization"},
            {"id": "personal-workspace", "kind": "personal", "plan_type": "plus"},
        ])
        self.assertEqual(messages[-1]["code"], "workspace")
        self.assertEqual(messages[-1]["workspaces"][0], {"id": "team-workspace", "name": "Example Team"})
        self.assertFalse(any(u.endswith("/workspace/select") for _, _, u, _ in calls))

    def test_plus_and_pro_direct_callback_without_workspace_ignores_stale_cookie(self):
        for plan in ["plus", "pro"]:
            with self.subTest(plan=plan):
                messages, calls = self.execute(plan=plan)
                self.assertEqual(messages[-1]["event"], "complete")
                self.assertFalse(any(u.endswith("/workspace/select") for _, _, u, _ in calls))

    def test_password_totp_direct_callback_reauth_does_not_restart_authorization(self):
        for plan in ['plus', 'pro']:
            messages, calls = self.execute(plan=plan, mode='reauth', target='personal-workspace', workspaces=[], verify_original=True)
            self.assertEqual(messages[-1]['event'], 'original_workspace')
            self.assertEqual(messages[-1]['workspaceId'], 'personal-workspace')
            self.assertEqual(sum(urlsplit(url).path == '/oauth/authorize' for _, _, url, _ in calls), 1)
            self.assertEqual(sum(u.endswith('/password/verify') for _, _, u, _ in calls), 1)
            self.assertEqual(sum(u.endswith('/mfa/verify') for _, _, u, _ in calls), 1)
            self.assertEqual(sum(u.endswith('/oauth/token') for _, _, u, _ in calls), 1)
            self.assertNotIn('private-fresh-refresh', json.dumps(messages[:-1]))

    def test_mfa_email_challenge_continues_same_authorization_after_manual_code(self):
        messages, calls = self.execute(plan='plus', mode='reauth', target='personal-workspace', verify_original=True, email_status=200)
        self.assertIn({'event': 'step', 'step': 'reauth_email_code'}, messages)
        self.assertEqual(messages[-1]['event'], 'original_workspace')
        self.assertEqual(messages[-1]['workspaceId'], 'personal-workspace')
        self.assertEqual([(method, urlsplit(url).path) for _, method, url, _ in calls if 'email-otp' in url], [
            ('GET', '/api/accounts/email-otp/send'), ('POST', '/api/accounts/email-otp/validate'),
        ])
        self.assertEqual(sum(urlsplit(url).path == '/oauth/authorize' for _, _, url, _ in calls), 1)

    def test_mfa_email_challenge_stops_if_rejected_repeated_or_state_is_wrong(self):
        for args, expected in [({'email_status': 401}, 'email_code_rejected'),
                               ({'email_status': 429}, 'rate_limited'),
                               ({'email_status': 500}, 'email_verification_failed'),
                               ({'email_status': 200, 'repeat_email': True}, 'email_verification_failed')]:
            with self.subTest(args=args):
                messages, calls = self.execute(mode='reauth', target='personal-workspace', **args)
                self.assertEqual(messages[-1]['diagnostic']['reason'], expected)
                self.assertEqual(sum(url.endswith('/email-otp/validate') for _, _, url, _ in calls), 1)
                self.assertFalse(any(url.endswith('/oauth/token') for _, _, url, _ in calls))
        messages, calls = self.execute(plan='plus', mode='reauth', target='personal-workspace', verify_original=True, email_status=200, state='wrong')
        self.assertEqual(messages[-1]['event'], 'error')
        self.assertFalse(any(url.endswith('/oauth/token') for _, _, url, _ in calls))

    def test_stop_policy_never_waits_submits_code_or_exchanges_tokens(self):
        messages, calls = self.execute(plan='plus', mode='reauth', target='personal-workspace', verify_original=True, email_status=200, email_policy='stop')
        self.assertEqual(messages[-1]['diagnostic']['reason'], 'email_code_stopped')
        self.assertFalse(any(m.get('step') == 'reauth_email_code' for m in messages))
        self.assertFalse(any(u.endswith(('/email-otp/validate', '/oauth/token')) for _, _, u, _ in calls))

    def test_mfa_email_challenge_import_reports_human_step(self):
        messages, calls = self.execute(email_status=200)
        self.assertEqual(messages[-1]['diagnostic']['reason'], 'email_code_required')
        self.assertFalse(any(url.endswith('/email-otp/validate') for _, _, url, _ in calls))

    def test_password_totp_direct_callback_rejects_token_for_other_workspace(self):
        messages, calls = self.execute(plan='plus', mode='reauth', target='personal-workspace', workspaces=[], verify_original=True, token_workspace='other-workspace')
        self.assertEqual(messages[-1], {'event': 'error', 'code': 'fallback_identity'})
        self.assertEqual(sum(u.endswith('/oauth/token') for _, _, u, _ in calls), 1)

    def test_password_totp_direct_callback_reauth_rejects_wrong_state_before_exchange(self):
        messages, calls = self.execute(plan='plus', mode='reauth', target='personal-workspace', workspaces=[], verify_original=True, state='wrong')
        self.assertEqual(messages[-1]['event'], 'error')
        self.assertFalse(any(url.endswith('/oauth/token') for _, _, url, _ in calls))

    def test_personal_reauth_still_requires_original_workspace_proof(self):
        messages, _ = self.execute(plan="plus", mode="reauth", target="personal-workspace", workspaces=[{"id": "personal-workspace"}])
        self.assertEqual(messages[-1]["event"], "complete")
        messages, _ = self.execute(plan="plus", mode="reauth", target="missing-workspace", workspaces=[])
        self.assertFalse(any(m["event"] == "complete" for m in messages))

    def test_both_flows_reject_wrong_state_without_exchanging_tokens(self):
        for plan in ["team", "plus"]:
            messages, calls = self.execute(plan=plan, state="wrong")
            self.assertFalse(any(m["event"] == "complete" for m in messages))
            self.assertFalse(any(u.endswith("/oauth/token") for _, _, u, _ in calls))

    def test_response_identity_mismatch_stops_before_password_and_workspace_selection(self):
        messages, calls = self.execute(session_email="other@example.com")
        self.assertEqual(messages[-1]["code"], "fallback_identity")
        self.assertFalse(any(u.endswith(("/password/verify", "/workspace/select")) for _, _, u, _ in calls))

    def test_password_and_mfa_failures_stop_without_otp_fallback_or_replay(self):
        for args in [{"password_status": 401}, {"password_status": 429}, {"mfa_status": 403}, {"mfa_status": 429}]:
            messages, calls = self.execute(**args)
            self.assertFalse(any(m["event"] == "complete" for m in messages))
            self.assertFalse(any(u.endswith("/workspace/select") for _, _, u, _ in calls))

    def test_initial_email_verification_page_also_selects_password(self):
        messages, calls = self.execute(landing="/email-verification")
        self.assertEqual(messages[-1]["event"], "complete")
        self.assertFalse(any(u.endswith("/authorize/continue") for _, _, u, _ in calls))

    def test_team_desktop_entry_redirect_loop_preserves_original_authorization(self):
        messages, calls = self.execute(bounce=True)
        self.assertEqual(messages[-1]["event"], "complete")
        self.assertEqual(sum(u == URL for _, _, u, _ in calls), 2)
        self.assertEqual(sum(u == desktop_url() for _, _, u, _ in calls), 1)


if __name__ == "__main__":
    unittest.main()
