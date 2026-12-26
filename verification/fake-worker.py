"""Offline protocol fixture. Never makes a network request."""
import json
import base64
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "protocol"))
from runner import authorization

data = json.loads(sys.stdin.readline())
if "host" in data and "timeoutSeconds" in data:
    assert data["host"] == "mail.example"
    if data.get("revoke"):
        assert data["refreshToken"] in {"om_rt_rotated", "om_rt_bad_catalog"}
        print(json.dumps({"ok": True}))
        sys.exit(0)
    if data["timeoutSeconds"] == 7 and data.get("remember"):
        print(json.dumps({"domains": [f"d{i}.example" for i in range(257)],
                          "accessToken": "om_at_fixture", "refreshToken": "om_rt_bad_catalog"}))
        sys.exit(0)
    if data["timeoutSeconds"] == 8:
        print(json.dumps({"mailRefreshInterval": 31}))
        sys.exit(0)
    assert data["timeoutSeconds"] == 6
    if "refreshToken" in data:
        assert data["refreshToken"] == "om_rt_fixture"
        print(json.dumps({"accessToken": "om_at_rotated", "refreshToken": "om_rt_rotated"}))
        sys.exit(0)
    if "mailbox" in data:
        assert data["mailbox"] == "email_platform_source@bb.com"
        assert data["accessToken"] == "om_at_rotated" and data["since"] > 0
        print(json.dumps({"code": "445566", "other": "private"}))
        sys.exit(0)
    if "login" in data:
        assert data["login"] == {"email": "admin@mail.example", "password": " mail password ", "deviceName": "Example", "mfaCode": "123456"}
        print(json.dumps({"domains": ["example.com"], "accessToken": "om_at_fixture", "refreshToken": "om_rt_fixture"}))
    elif "accessToken" in data:
        assert data["accessToken"] == "om_at_fixture"
        print(json.dumps({"domains": ["Example.COM", "example.com"], "other": "private"}))
    else:
        print(json.dumps({"mailRefreshInterval": 30}))
    sys.exit(0)


def managed_roundtrip():
    from managed_http import HostSession
    from runner import emit
    assert data["proxy"] == "cpr"
    with HostSession(emit) as session:
        response = session.post("https://auth.openai.com/fixture", data="demo=1", impersonate="unused")
        assert response.status_code == 200 and response.json() == {"ok": True}
        assert len(response.history) == 1 and response.history[0].status_code == 302


if data["email"].startswith(("managed-", "email_platform", "proxy_exact_binding")):
    managed_roundtrip()
if data.get("mode") == "change_email":
    if data["email"].startswith(("email_platform_source", "email_direct_source")):
        assert data["proxy"] == ("cpr" if data["email"].startswith("email_platform") else "")
        assert data["newEmail"] == data["email"].split("@")[0] + "@bb.com"
    else:
        assert data["proxy"] == ("cpr" if data["email"].startswith("email_platform") else "http://fixture:pass@127.0.0.1:21001")
        assert data["newEmail"].endswith("@example.com")
    assert "fixture-password" in data["notes"]
    for stage in ['web_home', 'web_csrf', 'web_signin', 'password', 'mfa_issue', 'mfa_verify', 'web_callback', 'web_session', 'change_begin']:
        print(json.dumps({'event': 'diagnostic', 'entry': {'action': 'response', 'stage': stage, 'method': 'POST', 'httpStatus': 200, 'elapsedMs': 123, 'responseBytes': 512, 'raw': 'fixture-password GEZDGNBVGY3TQOJQ'}}), flush=True)
    print(json.dumps({"event": "step", "step": "email_code"}), flush=True)
    assert json.loads(sys.stdin.readline())["code"] == "445566"
    if data["email"].startswith("email_lost"):
        print(json.dumps({"event": "error", "code": "email_verify_uncertain", "raw": "fixture-password"}), flush=True)
    elif data["email"].startswith("email_restart"):
        time.sleep(60)
    else:
        print(json.dumps({"event": "email_complete"}), flush=True)
    sys.exit(0)
if data.get("mode") == "logout":
    assert data["proxy"] == ("" if data["email"].startswith("logout_direct") else "cpr")
    assert data["accessToken"] == "old-access"
    assert data["accountId"] == "original-workspace"
    assert "notes" not in data and "authorizationUrl" not in data
    if data["email"].startswith("logout_slow"):
        time.sleep(60)
    if data["email"].startswith("logout_rejected"):
        print(json.dumps({"event": "error", "code": "logout_rejected", "httpStatus": 401, "rawResponse": "old-access fixture-cookie"}), flush=True)
    elif data["email"].startswith("logout_uncertain"):
        print(json.dumps({"event": "error", "code": "logout_uncertain", "httpStatus": 502, "rawResponse": "old-access fixture-cookie"}), flush=True)
    else:
        print(json.dumps({"event": "logout_complete"}), flush=True)
    sys.exit(0)
if data["email"].startswith("manual-import"):
    assert data["proxy"] == "http://fixture:pass@127.0.0.1:21001"
else:
    assert data["proxy"] == ("" if data["email"].startswith(("direct_", "import-direct", "logout_direct")) else "cpr")
assert "----" in data["notes"]
assert data["email"] in data["notes"]
assert data["authorizationUrl"].startswith("https://chatgpt.com/codex/desktop-auth?")
assert authorization(data["authorizationUrl"])[1] == "fixture"
if data.get("mode") == "import":
    if data["email"] == "email_platform_source@bb.com":
        assert data["accountId"] == ""
    assert "changedEmailImport" not in data
print(json.dumps({"event": "step", "step": "login"}), flush=True)
for _ in range(160 if data['email'].startswith('diagnostic_unsafe') else 1):
    print(json.dumps({'event':'diagnostic', 'entry':{'action':'response','stage':'consent','method':'GET','httpStatus':200,'elapsedMs':123,'pageType':'consent','rawResponse':'fixture-password fallback-private-rt','url':'private-host'}}), flush=True)
if data['email'].startswith('sms-import'):
    assert data['mode'] == 'import' and data['manualPhone'] is True
    print(json.dumps({'event': 'step', 'step': 'import_phone'}), flush=True)
    assert json.loads(sys.stdin.readline()) == {'phone': '+12025550123'}
    managed_roundtrip()
    if data['email'].startswith('sms-import-success'):
        for number in ['+12025550145', '+12025550146']:
            print(json.dumps({'event': 'step', 'step': 'import_phone',
                              'diagnostic': {'stage': 'phone_send', 'reason': 'phone_number_invalid', 'httpStatus': 400},
                              'smsError': 'HTTP 400 · phone_number_invalid · Please use another number.'}), flush=True)
            assert json.loads(sys.stdin.readline()) == {'phone': number}
            managed_roundtrip()
    if data['email'].startswith('sms-import-limited'):
        print(json.dumps({'event': 'error', 'code': 'limited',
                          'diagnostic': {'stage': 'phone_send', 'httpStatus': 429, 'reason': 'rate_limited'},
                          'smsError': 'HTTP 429 · rate_limit_exceeded · Too many SMS requests.'}), flush=True)
        sys.exit(0)
    print(json.dumps({'event': 'step', 'step': 'import_sms_code'}), flush=True)
    assert json.loads(sys.stdin.readline()) == {'code': '054321'}
    managed_roundtrip()
if data['email'].startswith('reauth_email'):
    assert data['mode'] == 'reauth'
    print(json.dumps({'event': 'step', 'step': 'reauth_email_code'}), flush=True)
    assert json.loads(sys.stdin.readline()) == {'code': '654321'}
if data.get("detectWorkspaces"):
    print(json.dumps({"event": "workspace_choices", "workspaces": [{"id": "original-workspace", "name": "Current Team"}, {"id": "alternate-workspace", "name": "Other Team"}]}), flush=True)
elif data["email"].startswith("slow"):
    time.sleep(60)
elif data["email"].startswith("failed"):
    print(json.dumps({"event": "error", "code": "password"}), flush=True)
elif data["email"].startswith('diagnostic_'):
    cases = {'diagnostic_phone': {'stage': 'phone', 'reason': 'phone_required', 'httpStatus': 200}, 'diagnostic_session': {'stage': 'login', 'reason': 'session_login_required', 'httpStatus': 200}, 'diagnostic_issue': {'stage': 'mfa_issue', 'reason': 'mfa_issue_failed', 'httpStatus': 403}, 'diagnostic_limit': {'stage': 'mfa_verify', 'reason': 'rate_limited', 'httpStatus': 429}, 'diagnostic_transport': {'stage': 'password', 'reason': 'request_timeout', 'httpStatus': None}, 'diagnostic_unsafe': {'stage': 'private-host', 'reason': 'fixture-password', 'httpStatus': 'fallback-private-rt'}}
    diagnostic = cases[data['email'].split('@')[0]]
    if data['email'].startswith('diagnostic_phone'):
        for action, stage in [('mfa_verified', 'mfa_verify'), ('authorization_resume', 'authorize'), ('phone_required', 'phone')]:
            print(json.dumps({'event': 'diagnostic', 'entry': {'action': action, 'stage': stage, 'raw': 'fixture-password'}}), flush=True)
    print(json.dumps({'event': 'error', 'code': 'protocol', 'diagnostic': diagnostic, 'rawResponse': 'fixture-password fallback-private-rt'}), flush=True)
elif data["email"].startswith("force_") and not data.get("forceWorkspaceId"):
    print(json.dumps({"event": "error", "code": "workspace", "workspaces": [{"id": "alternate-workspace"}, {"id": "second-workspace"}]}), flush=True)
elif data["email"].startswith("free_fallback_no_candidates") and not data.get("forceFree"):
    print(json.dumps({"event": "error", "code": "workspace", "workspaces": []}), flush=True)
elif data["email"].startswith(("fb_", "force_", "free_fallback_no_candidates", "same_")):
    name = data["email"].split('@')[0]
    auth = {"chatgpt_account_id": "personal-workspace", "chatgpt_user_id": data.get("userId"), "chatgpt_plan_type": "free"}
    forced = bool(data.get("forceWorkspaceId"))
    if forced:
        auth["chatgpt_account_id"] = data["forceWorkspaceId"]
        auth["chatgpt_plan_type"] = "plus"
        if name == "force_wrong_user":
            auth["chatgpt_user_id"] = "wrong-user"
        if name == "force_wrong_workspace":
            auth["chatgpt_account_id"] = "unconfirmed-workspace"
    if name.startswith('same_'):
        auth['chatgpt_account_id'] = data['accountId']
        auth['chatgpt_plan_type'] = 'plus'
        if name == 'same_wrong_user':
            auth['chatgpt_user_id'] = 'wrong-user'
        if name == 'same_wrong_workspace':
            auth['chatgpt_account_id'] = 'wrong-workspace'
    if name == "fb_user":
        auth["chatgpt_user_id"] = "wrong-user"
    if name == "fb_workspace":
        auth["chatgpt_account_id"] = "wrong-workspace"
    if name == "fb_plan":
        auth["chatgpt_plan_type"] = "plus"
    claims = {"email": data["email"], "sub": "original-subject", "exp": int(time.time()) + 3600, "https://api.openai.com/auth": auth}
    if name == "fb_email":
        claims["email"] = "wrong@example.com"
    if name == "fb_expired":
        claims["exp"] = 1
    token = "fixture." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=') + ".signature"
    output = {"event": "free_fallback", "workspaceId": "personal-workspace", "originalWorkspaceId": data["accountId"], "originalWorkspaceUnavailable": name != "fb_proof", "tokens": {"access_token": token, "id_token": token, "refresh_token": "fallback-private-rt"}}
    if name.startswith('same_'):
        output.update(event='original_workspace', workspaceId=data['accountId'], workspaces=[{"id": "original-workspace"}, {"id": "alternate-workspace"}])
        if name == 'same_wrong_subject':
            claims['sub'] = 'wrong-subject'
            token = "fixture." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=') + ".signature"
            output['tokens'].update(id_token=token, access_token=token)
    if forced:
        output.update(event="forced_workspace", workspaceId=data["forceWorkspaceId"], administratorConfirmed=True)
        if name == "force_no_confirmation":
            output["administratorConfirmed"] = False
    if data.get("forceFree"):
        output.update(event="forced_free", workspaceId="personal-workspace", administratorConfirmed=True, originalWorkspaceUnavailable=True)
    if name == "fb_rt":
        output["tokens"]["refresh_token"] = ""
    if name == "fb_old_workspace":
        output["originalWorkspaceId"] = "wrong-old-workspace"
    print(json.dumps(output), flush=True)
else:
    print(json.dumps({"event": "complete", "callbackUrl": "http://localhost:1455/auth/callback?state=fixture&code=secret-code"}), flush=True)
