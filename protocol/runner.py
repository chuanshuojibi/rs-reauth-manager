"""Isolated reauth-web login adapter. RS owns credential persistence."""
from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import re
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from diagnostics import describe_failure, sms_send_failure, stage_for_url, transport_reason
from consent import workspace_ids


def emit(event, **fields):
    sys.__stdout__.write(json.dumps({"event": event, **fields}) + "\n")
    sys.__stdout__.flush()


def read_input(emit, step, field, pattern, **feedback):
    emit("step", step=step, **feedback)
    command = json.loads(sys.stdin.readline(1024))
    value = command.get(field, "") if isinstance(command, dict) else ""
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError("credentials")
    return value


def read_code(emit, step):
    return read_input(emit, step, "code", r"[0-9]{6}")


def parse_notes(notes, email):
    if not isinstance(notes, str) or len(notes) > 2000 or any(c in notes for c in "\r\n\0"):
        raise ValueError("credentials")
    parts = notes.strip().split("----")
    if len(parts) != 3 or parts[0].strip().casefold() != email.strip().casefold() or not parts[1]:
        raise ValueError("credentials")
    secret = parts[2].strip().upper().replace(" ", "")
    if not secret or not base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True):
        raise ValueError("credentials")
    return parts[0].strip(), parts[1], secret


def authorization(url):
    def parse(value):
        if not isinstance(value, str) or not value or len(value) > 16384 or any(ord(c) <= 32 or ord(c) == 127 for c in value):
            raise ValueError("authorization")
        parsed = urlsplit(value)
        params = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=64)
        if parsed.fragment or any(len(values) != 1 for values in params.values()):
            raise ValueError("authorization")
        return parsed, params

    try:
        parsed, params = parse(url)
        # RS wraps the upstream authorize URL in the official desktop entry point.
        if parsed.scheme == "https" and parsed.netloc == "chatgpt.com" and parsed.path == "/codex/desktop-auth":
            url = params.get("authorize_url", [""])[0]
            parsed, params = parse(url)
        if parsed.scheme != "https" or parsed.netloc != "auth.openai.com" or parsed.path != "/oauth/authorize":
            raise ValueError("authorization")
        required = ["state", "redirect_uri", "code_challenge", "client_id", "response_type", "code_challenge_method"]
        if any(not params.get(k, [""])[0] for k in required):
            raise ValueError("authorization")
        if params["response_type"] != ["code"] or params["code_challenge_method"] != ["S256"] or not re.fullmatch(r"[A-Za-z0-9_-]{43}", params["code_challenge"][0]):
            raise ValueError("authorization")
        if any(ord(c) <= 32 or ord(c) == 127 for k in required for c in params[k][0]):
            raise ValueError("authorization")
        redirect = urlsplit(params["redirect_uri"][0])
        if redirect.scheme != "http" or redirect.netloc not in {"localhost:1455", "127.0.0.1:1455"} or redirect.path != "/auth/callback" or redirect.query or redirect.fragment:
            raise ValueError("authorization")
        return url, params["state"][0], redirect
    except (ValueError, TypeError):
        raise ValueError("authorization") from None


def error_code(result):
    return describe_failure(result)['code']


def workspace_ids_from_text(text, original):
    return [value for value in workspace_ids(text) if value != original]


def run(data):
    if data.get("mode") == "change_email":
        from change_email import run_change_email
        run_change_email(data, emit)
        return
    if data.get("mode") == "logout":
        from logout import run_logout
        run_logout(data, emit)
        return
    email, password, secret = parse_notes(data["notes"], data["email"])
    authorize_url, state, redirect = authorization(data["authorizationUrl"])
    proxy = data.get("proxy")
    importing = data.get("mode") == "import"
    manual_phone = importing and data.get("manualPhone") is True
    if not isinstance(proxy, str):
        raise ValueError("proxy")
    parsed_proxy = urlsplit(proxy)
    if proxy and proxy != "cpr" and (parsed_proxy.scheme not in {"http", "https", "socks5", "socks5h"} or not parsed_proxy.hostname):
        raise ValueError("proxy")
    from vendor.lib.chatgpt_client import ChatGPTClient
    from vendor.lib.oauth_client import OAuthClient
    from totp import TotpMfaClient
    from login_flow import LoginFlowMixin
    from fallback import WorkspaceUnavailable, personal_candidate, prepare_pkce, recover_free, recover_unbound_free, verify_free_tokens, workspace_choices

    target = str(data.get("accountId") or "")
    forced = data.get("forceWorkspaceId")
    forced_free = data.get("forceFree") is True
    detect_workspaces = data.get("detectWorkspaces") is True
    require_original = data.get("requireOriginalWorkspace") is True
    if forced is not None and (not isinstance(forced, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", forced) or forced == target):
        raise ValueError("workspace")

    class PhoneVerificationRequired(RuntimeError):
        pass

    class WorkspacesDetected(Exception):
        pass

    class BoundOAuthClient(LoginFlowMixin, OAuthClient):
        bound_workspace = False
        selected_workspace = forced or target
        workspace_candidates = []
        observed_workspaces = {}
        unbound_workspace = False
        last_attempt = None
        failed_authorization = None
        mfa_verified = False
        email_code_submitted = False
        phone_required = False
        phone_started = False
        phone_error = None
        sms_error = None
        session_continuation = False

        def trace(self, action, **fields):
            emit('diagnostic', entry={'action': action, **fields})

        def _oauth_complete_totp_mfa_for_continue(self, **kwargs):
            if self.session_continuation or self.mfa_verified:
                self.last_oauth_error = 'session_login_required'
                return ''
            next_url = super()._oauth_complete_totp_mfa_for_continue(**kwargs)
            if next_url and not self.last_oauth_error:
                self.mfa_verified = True
                self.trace('mfa_verified', stage='mfa_verify')
            return next_url

        def _oauth_drive_external_login_for_continue(self, **kwargs):
            if self.session_continuation:
                self.last_oauth_error = 'session_login_required'
                return ''
            return super()._oauth_drive_external_login_for_continue(**kwargs)

        def _oauth_complete_email_otp_for_continue(self, *, continue_url, mail_client, **kwargs):
            if data.get('emailCodePolicy', 'wait') == 'stop':
                self.last_oauth_error = 'email_otp_stopped_by_policy'
                return ''
            if self.email_code_submitted:
                self.last_oauth_error = 'email_otp_verification_failed'
                return ''
            page = urlsplit(continue_url)
            if (not self.mfa_verified or not mail_client or page.scheme != 'https'
                    or page.netloc != 'auth.openai.com' or page.path.rstrip('/') != '/email-verification'):
                self.last_oauth_error = 'email_otp_provider_required'
                return ''
            code = mail_client(emit, 'reauth_email_code')
            self.email_code_submitted = True
            response = self._oauth_request(
                'POST', self.oauth_issuer + '/api/accounts/email-otp/validate',
                json={'code': code}, allow_redirects=False, timeout=30,
                impersonate=self.login_impersonate,
                headers={'Accept': 'application/json', 'Content-Type': 'application/json',
                         'Origin': self.oauth_issuer, 'Referer': continue_url,
                         'User-Agent': self.login_user_agent, 'oai-device-id': self.login_device_id},
            )
            if response.status_code != 200:
                self.last_oauth_error = ('email_otp_rejected_' + str(response.status_code)
                                         if response.status_code in {400, 401, 403, 409, 422}
                                         else 'email_otp_verification_failed')
                return ''
            next_url = self._response_next_url(response, continue_url)
            if not next_url:
                self.last_oauth_error = 'email_otp_verification_failed'
            return next_url

        def _phone_request(self, path, payload):
            return self._oauth_request(
                'POST', self.oauth_issuer + '/api/accounts/' + path,
                json=payload, allow_redirects=False, timeout=30,
                impersonate=self.login_impersonate,
                headers={'Accept': 'application/json', 'Content-Type': 'application/json',
                         'Origin': self.oauth_issuer, 'Referer': self.oauth_issuer + '/',
                         'User-Agent': self.login_user_agent, 'oai-device-id': self.login_device_id},
            )

        def _send_import_sms(self):
            self.phone_error = 'phone_send_failed'
            feedback = {}
            while True:
                phone = read_input(emit, 'import_phone', 'phone', r'\+[1-9][0-9]{7,14}', **feedback)
                response = self._phone_request('add-phone/send', {'phone_number': phone, 'channel': 'sms'})
                try:
                    body = response.json()
                except ValueError:
                    body = None
                status = response.status_code
                if status == 200 and isinstance(body, dict) and not body.get('error'):
                    page = urlsplit(self._response_next_url(response, self.oauth_issuer))
                    if (page.scheme == 'https' and page.netloc == 'auth.openai.com'
                            and page.path.rstrip('/') == '/phone-verification'
                            and self._oauth_page_type(body) == 'phone_otp_verification'):
                        return
                summary, retry = sms_send_failure(status, body, (phone, email, password, secret))
                if not retry or response.headers.get('Retry-After'):
                    self.sms_error = summary
                    if status == 403:
                        self.phone_error = 'phone_forbidden'
                    raise PhoneVerificationRequired(self.phone_error)
                # Another send requires a new command from the user in this same session.
                feedback = {'smsError': summary}
                self.last_oauth_error = ''

        def _oauth_complete_add_phone_for_continue(self, email, device_id, user_agent, impersonate, sms_client, current_url):
            self.trace('phone_required', stage='phone')
            if not manual_phone:
                self.phone_required = True
                raise PhoneVerificationRequired('phone_required')

            # The upstream redirect loop catches exceptions, so keep a safe reason separately.
            self.phone_error = 'phone_challenge_invalid'
            page = urlsplit(current_url)
            if (self.phone_started or not self.mfa_verified or page.scheme != 'https'
                    or page.netloc != 'auth.openai.com' or page.path.rstrip('/') != '/add-phone'):
                raise PhoneVerificationRequired(self.phone_error)
            self.phone_started = True
            self._send_import_sms()
            code = read_code(emit, 'import_sms_code')
            self.phone_error = 'phone_verify_failed'
            response = self._phone_request('phone-otp/validate', {'code': code})
            if response.status_code != 200:
                if response.status_code == 403:
                    self.phone_error = 'phone_forbidden'
                raise PhoneVerificationRequired(self.phone_error)
            body = response.json()
            if not isinstance(body, dict) or body.get('error'):
                raise PhoneVerificationRequired(self.phone_error)
            next_url = self._response_next_url(response, self.oauth_issuer)
            if not next_url or urlsplit(next_url).path.rstrip('/') in {'/phone-verification', '/add-phone'}:
                raise PhoneVerificationRequired(self.phone_error)
            self.phone_error = None
            return next_url

        def _oauth_request(self, method, url, **kwargs):
            self.last_attempt = {'stage': stage_for_url(url), 'httpStatus': None}
            stage = self.last_attempt['stage']
            started = time.monotonic()
            self.trace('request', stage=stage, method=method)
            try:
                response = super()._oauth_request(method, url, **kwargs)
            except Exception as exc:
                self.last_attempt['transport'] = transport_reason(exc)
                self.trace('transport', stage=stage, reason=self.last_attempt['transport'])
                raise
            self.last_attempt['httpStatus'] = getattr(response, 'status_code', None)
            text = str(getattr(response, 'text', '') or '')
            final_url = str(getattr(response, 'url', '') or url)
            page = self._infer_external_page_type(final_url, text)
            content_type = str(getattr(response, 'headers', {}).get('Content-Type', '')).split(';')[0].lower()
            self.trace('response', stage=stage, method=method, httpStatus=self.last_attempt['httpStatus'], elapsedMs=int((time.monotonic() - started) * 1000), pageType=page, contentType=content_type, responseBytes=len(text.encode('utf-8')), redirect=bool(getattr(response, 'headers', {}).get('Location')))
            return response

        def _exchange_code_for_tokens(self, *args, **kwargs):
            self.last_attempt = {'stage': 'token_exchange', 'httpStatus': None}
            try:
                tokens = super()._exchange_code_for_tokens(*args, **kwargs)
            except Exception as exc:
                self.last_attempt['transport'] = transport_reason(exc)
                raise
            if not tokens:
                self.failed_authorization = describe_failure({'error': 'token_exchange_failed'}, attempt=self.last_attempt)
            return tokens

        def _remember_workspace(self, value):
            value = str(value or '').strip()
            if re.fullmatch(r'[A-Za-z0-9_-]{1,128}', value) and value not in self.workspace_candidates and len(self.workspace_candidates) < 30:
                self.workspace_candidates.append(value)
            return value

        def available_workspaces(self, html_text=""):
            excluded = target if importing else None
            choices = workspace_choices(self._decode_oauth_session_cookie(), excluded)
            for item in choices:
                if item["id"] in self.observed_workspaces or len(self.observed_workspaces) < 30:
                    if item.get("name") or item["id"] not in self.observed_workspaces:
                        self.observed_workspaces[item["id"]] = item
            if html_text and not choices:
                for value in workspace_ids(html_text, prefer_list=True):
                    self._remember_workspace(value)
            result = list(self.observed_workspaces.values())
            for value in self.workspace_candidates:
                if value != excluded and value not in self.observed_workspaces and len(result) < 30:
                    result.append({"id": value})
            return result

        def _extract_workspace_id_from_session(self):
            selected = self.selected_workspace
            session = self._decode_oauth_session_cookie() or {}
            workspaces = session.get("workspaces") or []
            ids = []
            if isinstance(workspaces, list):
                for item in workspaces:
                    if isinstance(item, dict) and isinstance(item.get("id"), str) and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', item["id"]) and item["id"] not in ids:
                        ids.append(self._remember_workspace(item["id"]))
            if isinstance(session.get("workspace_id"), str) and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', session["workspace_id"]) and session["workspace_id"] not in ids:
                ids.append(self._remember_workspace(session["workspace_id"]))
            self.trace('workspace_candidates', stage='workspace', source='session', count=len(ids))
            if not selected:
                if importing:
                    if ids:
                        # Keep upstream list order; a current workspace is only a fallback.
                        self.selected_workspace = ids[0]
                        return self.selected_workspace
                    return ""
                if self.unbound_workspace:
                    return ""
                raise ValueError("workspace")
            if selected in ids:
                return selected
            if selected == target and not importing:
                try:
                    personal = personal_candidate(session, target)
                except ValueError:
                    return ""
                raise WorkspaceUnavailable(personal)
            return ""

        def _extract_workspace_id_from_html(self, html_text):
            text = str(html_text)
            ids = workspace_ids(text, prefer_list=importing and not self.selected_workspace)
            self.trace('workspace_candidates', stage='workspace', source='page', count=len(ids))
            for value in ids:
                self._remember_workspace(value)
            if self.selected_workspace and self.selected_workspace in text:
                return self._remember_workspace(self.selected_workspace)
            if importing and not self.selected_workspace:
                if ids:
                    self.selected_workspace = ids[0]
                    return ids[0]
                if not ids:
                    return ""
            if self.unbound_workspace:
                return ""
            raise ValueError("workspace")

        def _select_workspace_for_callback(self, current_url="", html_text="", *args, **kwargs):
            if not importing:
                choices = self.available_workspaces(html_text)
                if detect_workspaces:
                    self.trace('workspace_candidates', stage='workspace', source='session' if self.observed_workspaces else 'page', count=len(choices))
                    raise WorkspacesDetected()
            result = super()._select_workspace_for_callback(current_url, html_text, *args, **kwargs)
            if result and any(result):
                self.bound_workspace = True
            return result

        def workspace_matches(self):
            if importing and not self.selected_workspace:
                self._extract_workspace_id_from_session()
                # Personal accounts can return a valid OAuth callback without workspace metadata
                if not self.selected_workspace:
                    return not self.workspace_candidates
            session = self._decode_oauth_session_cookie() or {}
            workspaces = session.get("workspaces")
            ids = [workspace.get("id") for workspace in workspaces if isinstance(workspace, dict)] if isinstance(workspaces, list) else []
            selected = self.selected_workspace
            return bool(selected) and (self.bound_workspace or session.get("workspace_id") == selected or ids == [selected])

    class ProgressMfa(TotpMfaClient):
        def get_mfa_code(self, *args, **kwargs):
            emit("step", step="mfa")
            return super().get_mfa_code(*args, **kwargs)

    emit("step", step="session")
    from managed_http import prepare_session
    local_proxy = None if proxy == "cpr" else proxy or None
    chat = ChatGPTClient(proxy=local_proxy, verbose=False, impersonate="chrome133a")
    chat.session = prepare_session(chat.session, proxy, emit)
    chat.current_email = email
    oauth = BoundOAuthClient({"oauth_phone_strategy": "sms", "sub2api_oauth_max_hops": 20, "oauth_email_otp_max_attempts": 1, "oauth_email_otp_timeout": 30, "sub2api_oauth_impersonates": "chrome133a", "sub2api_redirect_uri": urlunsplit(redirect)}, proxy=local_proxy, verbose=False)
    oauth.session.close()
    oauth.session = chat.session
    oauth.login_email, oauth.login_password = email, password
    oauth.login_device_id = getattr(chat, "device_id", "")
    oauth.login_user_agent, oauth.login_impersonate = chat.ua, chat.impersonate
    try:
        emit("step", step="login")
        def authorize(url, expected, resume=False):
            def attempt(*, session_only=False):
                try:
                    return oauth.authorize_external_oauth_url(url, chat, expected_state=expected, user_agent=chat.ua, impersonate=chat.impersonate, email=email, password='' if session_only else password, mfa_client=None if session_only else ProgressMfa(secret, max_attempts=1), mail_client=read_code if data.get('mode') == 'reauth' else None, max_hops=20)
                except PhoneVerificationRequired:
                    return {'ok': False, 'error': 'phone_required'}

            oauth.last_attempt = None
            oauth.failed_authorization = None
            oauth.mfa_verified = False
            oauth.phone_required = False
            if resume:
                # Same OAuth flow in the already verified session; never replays credentials
                oauth.session_continuation = True
                try:
                    result = attempt(session_only=True)
                finally:
                    oauth.session_continuation = False
            else:
                result = attempt()
            if not resume and isinstance(result, dict) and result.get('ok') is not True and oauth.phone_required and oauth.mfa_verified:
                # Continue only the same OAuth flow in the verified session
                # A second phone step or login challenge stops without replaying credentials
                oauth.trace('authorization_resume', stage='authorize')
                oauth.phone_required = False
                oauth.last_attempt = None
                oauth.session_continuation = True
                try:
                    result = attempt(session_only=True)
                finally:
                    oauth.session_continuation = False
            oauth.trace('callback_result', stage='callback', found=isinstance(result, dict) and result.get('ok') is True, stateMatched=isinstance(result, dict) and result.get('state') == expected)
            if not isinstance(result, dict) or result.get('ok') is not True:
                if oauth.phone_error:
                    result = {'error': oauth.phone_error}
                elif oauth.phone_required:
                    result = {'error': 'phone_required'}
                oauth.failed_authorization = describe_failure(result, attempt=oauth.last_attempt)
                if oauth.sms_error:
                    oauth.failed_authorization['smsError'] = oauth.sms_error
            return result

        def fallback(personal):
            if require_original:
                raise ValueError("workspace")
            if not data.get("userId"):
                raise ValueError("fallback_identity")
            oauth.bound_workspace = False
            tokens = recover_free(oauth, chat, authorize_url, data, personal, authorize)
            emit("free_fallback", workspaceId=personal, originalWorkspaceId=target, originalWorkspaceUnavailable=True, tokens=tokens, workspaces=oauth.available_workspaces())

        try:
            if detect_workspaces:
                try:
                    result = authorize(authorize_url, state)
                except WorkspacesDetected:
                    pass
                else:
                    if not isinstance(result, dict) or result.get("ok") is not True:
                        emit('error', **oauth.failed_authorization)
                        return
                    if result.get("state") != state or not result.get("code"):
                        raise ValueError("state")
                emit("workspace_choices", workspaces=oauth.available_workspaces())
                return
            if forced_free:
                tokens, workspace = recover_unbound_free(oauth, chat, authorize_url, data, authorize)
                emit("forced_free", workspaceId=workspace, originalWorkspaceId=target, administratorConfirmed=True, tokens=tokens, workspaces=oauth.available_workspaces())
                return
            if forced:
                tokens = recover_free(oauth, chat, authorize_url, data, forced, authorize, force=True)
                emit("forced_workspace", workspaceId=forced, originalWorkspaceId=target, administratorConfirmed=True, tokens=tokens, workspaces=oauth.available_workspaces())
                return
            login_url, login_state, verifier = authorize_url, state, None
            user = data.get("userId")
            if not importing and target and isinstance(user, str) and user.strip():
                login_url, login_state, verifier = prepare_pkce(oauth, authorize_url)
            try:
                result = authorize(login_url, login_state)
            except WorkspaceUnavailable as unavailable:
                if importing:
                    raise ValueError("workspace") from None
                fallback(unavailable.personal_id)
                return
            if not isinstance(result, dict) or not result.get("ok"):
                emit('error', **oauth.failed_authorization)
                return
            if result.get("state") != login_state or not isinstance(result.get("code"), str) or not result["code"]:
                raise ValueError("state")
            if not importing and not forced:
                snapshot = oauth._decode_oauth_session_cookie()
                snapshot = snapshot if isinstance(snapshot, dict) else {}
                rows = snapshot.get("workspaces") if isinstance(snapshot.get("workspaces"), list) else []
                row_ids = [w.get("id") for w in rows if isinstance(w, dict)]
                oauth.trace('workspace_check', stage='workspace', count=len(row_ids), bound=oauth.bound_workspace, hasSession=bool(snapshot), targetListed=target in row_ids, defaultMatches=snapshot.get("workspace_id") == target, hasDefault=bool(snapshot.get("workspace_id")))
            if not oauth.workspace_matches() and not importing and not forced:
                session = oauth._decode_oauth_session_cookie() or {}
                listed = [w.get("id") for w in session.get("workspaces", []) if isinstance(w, dict)] if isinstance(session.get("workspaces"), list) else []
                if target in listed:
                    # Upstream issued a code for its default workspace; ask it again with the original one selected
                    oauth.trace('workspace_reselect', stage='workspace', listed=len(listed))
                    oauth.bound_workspace = False
                    retry = authorize(login_url, login_state, resume=True)
                    if isinstance(retry, dict) and retry.get("ok") is True and retry.get("state") == login_state and isinstance(retry.get("code"), str) and retry["code"]:
                        result = retry
                    else:
                        emit('error', **(oauth.failed_authorization or describe_failure(retry, attempt=oauth.last_attempt)), workspaces=oauth.available_workspaces())
                        return
            if not oauth.workspace_matches():
                if importing:
                    raise ValueError("workspace")
                session = oauth._decode_oauth_session_cookie() or {}
                if verifier is None or session.get("workspaces") or session.get("workspace_id") or oauth.workspace_candidates:
                    fallback(personal_candidate(session, target))
                    return
            if verifier is not None:
                oauth.trace('original_verify', stage='identity')
                tokens = oauth._exchange_code_for_tokens(result["code"], verifier, chat.ua, chat.impersonate)
                tokens = verify_free_tokens(tokens, email, user, target, force=True)
                emit("original_workspace", workspaceId=target, originalWorkspaceId=target, tokens=tokens, workspaces=oauth.available_workspaces())
                return
            callback = urlunsplit((redirect.scheme, redirect.netloc, redirect.path, urlencode({"state": state, "code": result["code"]}), ""))
            choices = [] if importing else oauth.available_workspaces()
            emit("complete", callbackUrl=callback, **({"workspaces": choices} if len(choices) > 1 else {}))
        except ValueError as exc:
            if oauth.failed_authorization is not None:
                emit('error', **oauth.failed_authorization)
                return
            if str(exc) != "workspace":
                raise
            emit("error", code="workspace", workspaces=oauth.available_workspaces())
        except Exception as exc:
            emit('error', **describe_failure(attempt=oauth.last_attempt, exception=exc))
    finally:
        chat.session.close()


def main():
    logging.disable(logging.CRITICAL)
    parent = os.getppid()
    def watchdog():
        deadline = time.monotonic() + 900
        while time.monotonic() < deadline and os.getppid() == parent:
            time.sleep(1)
        os._exit(0)
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        raw = sys.stdin.readline(65537)
        if len(raw) > 65536:
            raise ValueError("credentials")
        data = json.loads(raw)
        # Vendored diagnostics must never share the structured protocol pipe.
        with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            run(data)
    except ValueError as exc:
        code = str(exc)
        if code in {'credentials', 'authorization', 'workspace', 'proxy'}:
            emit('error', code=code)
        else:
            emit('error', **describe_failure({'error': code}))
    except Exception:
        emit("error", code="protocol")


if __name__ == "__main__":
    main()
