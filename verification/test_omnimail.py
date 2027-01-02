"""Check the actual OmniMail HTTPS adapter without external traffic."""
import json
import socket
import ssl
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "protocol"))
import omnimail


class OmniMailTests(unittest.TestCase):
    def setUp(self):
        self.params = {"host": "mail.example", "timeoutSeconds": 5}
        self.token = "om_at_fixture"

    def request(self, data, status=200, auth=False, content_type="application/json"):
        params = dict(self.params)
        if auth:
            params["accessToken"] = self.token
        with patch.object(omnimail, "PublicHTTPS") as ctor:
            conn = ctor.return_value
            response = conn.getresponse.return_value.__enter__.return_value
            response.status = status
            response.headers.get_content_type.return_value = content_type
            response.read.return_value = json.dumps(data).encode()
            result = omnimail.run(params)
            headers = {"Accept": "application/json"}
            if auth:
                headers["Authorization"] = "Bearer " + self.token
            conn.request.assert_called_once_with("GET", "/api/domains" if auth else "/api/config", headers=headers)
            conn.close.assert_called_once()
            if status != 200:
                response.read.assert_not_called()
            self.assertNotIn(self.token, str(result))
            return result

    def test_config_and_domains_only_send_typed_fields_for_rust_validation(self):
        self.assertEqual(self.request({"mailRefreshInterval": 0, "other": self.token}), {"mailRefreshInterval": 0})
        rows = [{"name": "Mail.Example", "isActive": True, "private": self.token},
                {"name": "off.example", "isActive": False}]
        self.assertEqual(self.request({"domains": rows}, auth=True), {"domains": ["Mail.Example"]})
        self.assertEqual(self.request({"domains": []}, auth=True), {"domains": []})

    def test_rejects_malformed_large_or_redirected_replies(self):
        for status in (302, 401, 403, 429, 503):
            self.assertEqual(self.request(self.token, status, True), {"error": "http", "status": status})
        for body in ({}, {"mailRefreshInterval": True}, {"mailRefreshInterval": -1}):
            self.assertEqual(self.request(body), {"error": "format"})
        self.assertEqual(self.request({}, content_type="text/html"), {"error": "format"})
        self.assertEqual(self.request({"domains": [{"name": "a@b.com", "isActive": True}]}, auth=True), {"error": "format"})
        self.assertEqual(self.request("x" * omnimail.MAX_BYTES), {"error": "limit"})

    def test_password_exchange_uses_only_same_host_and_revokes(self):
        login = {"email": "admin@mail.example", "password": " example ", "deviceName": "Example"}
        issued = {"accessToken": self.token, "refreshToken": "om_rt_fixture", "tokenType": "Bearer"}
        for domain_status, revoked, expected in [
                (200, True, {"domains": ["example.com"]}),
                (403, True, {"error": "http", "status": 403}),
                (200, False, {"error": "session"})]:
            connections = [MagicMock() for _ in range(3)]
            rows = {"domains": [{"name": "example.com", "isActive": True}]}
            for conn, data, status in zip(connections, [issued, rows, {"ok": revoked}], [201, domain_status, 200]):
                response = conn.getresponse.return_value.__enter__.return_value
                response.status = status
                response.headers.get_content_type.return_value = "application/json"
                response.read.return_value = json.dumps(data).encode()
            with patch.object(omnimail, "PublicHTTPS", side_effect=connections) as ctor:
                self.assertEqual(omnimail.run(self.params | {"login": login}), expected)
                self.assertEqual([c.args[0] for c in ctor.call_args_list], ["mail.example"] * 3)
            headers = {"Accept": "application/json", "Content-Type": "application/json"}
            connections[0].request.assert_called_once_with("POST", "/api/auth/token", body=json.dumps(login).encode(), headers=headers)
            connections[1].request.assert_called_once_with("GET", "/api/domains", headers={"Accept": "application/json", "Authorization": "Bearer " + self.token})
            connections[2].request.assert_called_once_with("POST", "/api/auth/token/revoke", body=json.dumps({"refreshToken": "om_rt_fixture"}).encode(), headers=headers)

    def test_login_rejection_does_not_retry_or_return_secrets(self):
        login = {"email": "admin@mail.example", "password": "example", "deviceName": "Example", "mfaCode": "123456"}
        with patch.object(omnimail, "PublicHTTPS") as ctor:
            response = ctor.return_value.getresponse.return_value.__enter__.return_value
            response.status = 401
            self.assertEqual(omnimail.run(self.params | {"login": login}), {"error": "login"})
            ctor.assert_called_once()
            response.read.assert_not_called()

    def test_bad_host_and_token_never_connect(self):
        with patch.object(omnimail, "PublicHTTPS") as ctor:
            for invalid in ({"host": "localhost"}, {"host": "127.0.0.1"}, {"host": "user@mail.example"},
                            {"accessToken": "om_rt_fixture"}, {"accessToken": "om_at_fixture\r\n"}):
                self.assertEqual(omnimail.run(self.params | invalid), {"error": "invalid"})
            ctor.assert_not_called()

    def test_resolver_blocks_private_and_reserved_addresses(self):
        for address in ("127.0.0.1", "10.0.1.2", "169.254.169.254", "100.64.0.1", "224.0.0.1",
                        "192.0.0.1", "::1", "fd00::2", "fe80::3", "::ffff:127.0.0.1", "2002:7f00:1::"):
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            with patch.object(socket, "getaddrinfo", return_value=[(family, 0, 0, "", (address, 443))]):
                with self.assertRaises(PermissionError):
                    omnimail.public_address("mail.example")

    def test_tls_keeps_hostname_and_connects_only_to_checked_ip(self):
        context = MagicMock(spec=ssl.SSLContext)
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        conn = omnimail.PublicHTTPS("mail.example", timeout=5, context=context)
        with patch.object(socket, "getaddrinfo", return_value=[(socket.AF_INET, 0, 0, "", ("1.1.1.1", 443))]), \
                patch.object(socket, "create_connection") as connect:
            conn.connect()
            connect.assert_called_once_with(("1.1.1.1", 443), 5)
            context.wrap_socket.assert_called_once_with(connect.return_value.__enter__.return_value, server_hostname="mail.example")

    def test_mailbox_matches_only_recent_target_and_unique_code(self):
        params = self.params | {"accessToken": self.token, "mailbox": "a+tag@example.com", "since": 1000000}
        row = {"id": "msg_1", "mailboxAddress": params["mailbox"], "date": 1001000,
               "senderAddress": "noreply@tm.openai.com", "subject": "Your verification code", "preview": "012345"}
        with patch.object(omnimail.time, "time", return_value=1002), patch.object(omnimail, "request") as get:
            for change in [{"mailboxAddress": "a@example.com"}, {"date": 999000},
                           {"senderAddress": "name@fakeopenai.com"}, {"preview": "123456 654321"}]:
                get.return_value = {"messages": [row | change]}
                self.assertEqual(omnimail.run(params), {"code": ""})
            get.return_value = {"messages": [row]}
            self.assertEqual(omnimail.run(params), {"code": "012345"})
            get.assert_called_with(params, "/api/messages?folder=inbox&mailbox=a%2Btag%40example.com&limit=30", token=self.token)
            get.side_effect = [{"messages": [row | {"preview": ""}]},
                               {"message": {"mailboxAddress": params["mailbox"], "text": "code 112233"}}]
            self.assertEqual(omnimail.run(params), {"code": "112233"})

    def test_retained_session_and_rotation(self):
        issued = {"accessToken": self.token, "refreshToken": "om_rt_fixture"}
        with patch.object(omnimail, "request") as send:
            send.side_effect = [issued, {"domains": []}, issued, {"ok": True}]
            result = omnimail.run(self.params | {"remember": True, "login": {"email": "a@example.com"}})
            self.assertEqual(result, {"domains": []} | issued)
            params = self.params | {"refreshToken": issued["refreshToken"]}
            self.assertEqual(omnimail.run(params), issued)
            self.assertEqual(omnimail.run(params | {"revoke": True}), {"ok": True})
            self.assertEqual([c.args[1] for c in send.call_args_list],
                             ["/api/auth/token", "/api/domains", "/api/auth/token/refresh", "/api/auth/token/revoke"])

    def test_icloud_cookie_web_summary_and_hide_my_email_sender(self):
        params = self.params | {"accessToken": self.token, "mailbox": "alias.test@icloud.com", "since": 1000000}
        account = {"id": "ic_1", "status": "active", "hasCookies": True, "hasAppPassword": False, "icloudEmail": "owner@icloud.com"}
        msg = {
            "id": "t_1",
            "from": "ChatGPT",
            "to": "",
            "subject": "你的临时 ChatGPT 登录代码",
            "preview": "输入此临时验证码以继续： 930815 如果你无意登录 ChatGPT，请重置密码。",
            "date": "1970-01-01T00:16:41.000Z",
        }
        with patch.object(omnimail.time, "time", return_value=1002), patch.object(omnimail, "request") as get:
            get.side_effect = [
                {"accounts": [account]},
                {"aliases": [{"email": "alias.test@icloud.com"}]},
                {"messages": [msg], "method": "web"},
            ]
            self.assertEqual(omnimail.run(params), {"code": "930815"})
            self.assertEqual(
                get.call_args_list[2].args[1],
                "/api/icloud/inbox?accountId=ic_1&limit=20&days=1",
            )
            # Conflicting codes across recent Web summaries must return empty.
            get.side_effect = [
                {"accounts": [account]},
                {"aliases": [{"email": "alias.test@icloud.com"}]},
                {"messages": [msg, msg | {"id": "t_2", "preview": "输入此临时验证码以继续： 112233"}], "method": "web"},
            ]
            self.assertEqual(omnimail.run(params), {"code": ""})

        # Hide My Email rewritten sender on IMAP + Chinese subject.
        self.assertTrue(
            omnimail.is_openai_verification(
                "ChatGPT <noreply_at_tm_openai_com_abc123@icloud.com>",
                "你的临时 ChatGPT 登录代码 930815",
            )
        )
        self.assertFalse(
            omnimail.is_openai_verification("ChatGPT", "你的临时 ChatGPT 登录代码 930815")
        )
        # Dual-configured account falls back from IMAP 400 to Web summary.
        dual = account | {"hasAppPassword": True}
        with patch.object(omnimail.time, "time", return_value=1002), patch.object(omnimail, "request") as get:
            get.side_effect = [
                {"accounts": [dual]},
                {"aliases": [{"email": "alias.test@icloud.com"}]},
                omnimail.RequestError("http", status=400),
                {"messages": [msg], "method": "web"},
            ]
            self.assertEqual(omnimail.run(params), {"code": "930815"})

    def test_icloud_create_alias_prefers_imap_and_accepts_201(self):
        params = self.params | {"accessToken": self.token, "createIcloudAlias": True, "label": "old@icloud.com\n"}
        web_only = {"id": "ic_web", "status": "active", "hasCookies": True, "hasAppPassword": False}
        imap_too = {"id": "ic_both", "status": "active", "hasCookies": True, "hasAppPassword": True}
        with patch.object(omnimail, "PublicHTTPS") as ctor:
            r1 = MagicMock()
            r1.status = 200
            r1.headers.get_content_type.return_value = "application/json"
            r1.read.return_value = json.dumps({"accounts": [web_only, imap_too]}).encode()
            r2 = MagicMock()
            r2.status = 201
            r2.headers.get_content_type.return_value = "application/json"
            r2.read.return_value = json.dumps({"alias": {"email": "Moss-Grove.8x@icloud.com"}}).encode()
            c1, c2 = MagicMock(), MagicMock()
            c1.getresponse.return_value.__enter__.return_value = r1
            c2.getresponse.return_value.__enter__.return_value = r2
            ctor.side_effect = [c1, c2]
            self.assertEqual(omnimail.run(params), {"email": "moss-grove.8x@icloud.com"})
            c2.request.assert_called_once_with(
                "POST",
                "/api/icloud/aliases",
                body=json.dumps({"accountId": "ic_both", "label": "old@icloud.com"}).encode(),
                headers={"Accept": "application/json", "Authorization": "Bearer " + self.token, "Content-Type": "application/json"},
            )
        # No Cookie-enabled active account yields icloud_missing.
        with patch.object(omnimail, "request", return_value={"accounts": [{"id": "ic_imap", "status": "active", "hasCookies": False, "hasAppPassword": True}]}):
            self.assertEqual(omnimail.run(params), {"error": "icloud_missing"})
