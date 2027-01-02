"""OmniMail HTTPS adapter for domain checks and scoped email change verification."""
import http.client
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from email.utils import parseaddr
from urllib.parse import urlencode

MAX_BYTES = 256 * 1024
ICLOUD_DOMAINS = {"icloud.com", "me.com", "mac.com"}


def is_icloud_email(address):
    _, _, domain = str(address).lower().partition("@")
    return domain in ICLOUD_DOMAINS


def base_email(address):
    local, sep, domain = str(address).lower().strip().partition("@")
    if not sep:
        return local
    return local.split("+", 1)[0] + "@" + domain


def extract_email(raw):
    _, addr = parseaddr(str(raw or ""))
    addr = addr.strip().lower()
    return addr if "@" in addr else ""


def parse_iso_seconds(value):
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def is_openai_sender(raw_from, *, allow_display=False):
    sender = extract_email(raw_from)
    if re.fullmatch(r"[^@\s]+@(?:[a-z0-9-]+\.)*openai\.com", sender):
        return True
    # Apple Hide My Email rewrites sender addresses to `<local>_at_..._openai_com_<hash>@icloud.com`.
    if is_icloud_email(sender) and re.search(r"_at_(?:[a-z0-9-]+_)*openai_com_", sender):
        return True
    if allow_display and not sender:
        display = str(raw_from or "").strip().lower()
        return display in ("chatgpt", "openai") or "openai.com" in display
    return False


def is_openai_verification(sender_raw, text, *, allow_display=False):
    return (
        is_openai_sender(sender_raw, allow_display=allow_display)
        and bool(re.search(r"\b(?:code|verify|verification)\b|验证码|驗證碼|登录代码|登入代碼", text, re.I))
    )


def find_codes(text):
    return set(re.findall(r"(?<!\d)[0-9]{6}(?!\d)", str(text or "")))


def valid_name(value):
    return (isinstance(value, str) and 1 < len(value) <= 253 and "." in value
            and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]*", value.rsplit(".", 1)[1])
            and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                    for label in value.split(".")))


def public_address(host):
    for family, _, _, _, address in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(address[0])
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            continue
        if family == socket.AF_INET6:
            if (ip not in ipaddress.ip_network("2000::/3") or ip.sixtofour or ip.teredo
                    or ip in ipaddress.ip_network("2001::/23")):
                continue
        elif family != socket.AF_INET or ip in ipaddress.ip_network("192.0.0.0/24"):
            continue
        return str(ip)
    raise PermissionError()


class PublicHTTPS(http.client.HTTPSConnection):
    def connect(self):
        # Connect only to the screened numeric address. Verify TLS against the original name.
        with socket.create_connection((public_address(self.host), 443), self.timeout) as raw:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


def catalog_fields(data, authenticated):
    """Reduce the private pipe to typed fields. Rust owns catalog policy."""
    if not isinstance(data, dict):
        raise ValueError()
    if not authenticated:
        interval = data.get("mailRefreshInterval")
        if type(interval) is not int or not 0 <= interval <= 2**32 - 1:
            raise ValueError()
        return {"mailRefreshInterval": interval}
    rows = data.get("domains")
    if not isinstance(rows, list):
        raise ValueError()
    domains = []
    for row in rows:
        if not isinstance(row, dict) or not valid_name(row.get("name")) or type(row.get("isActive")) is not bool:
            raise ValueError()
        if row["isActive"]:
            domains.append(row["name"])
    return {"domains": domains}


class RequestError(Exception):
    def __init__(self, kind, **details):
        self.result = {"error": kind, **details}


def request(params, path, *, token=None, payload=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    conn = PublicHTTPS(params["host"], timeout=params["timeoutSeconds"], context=ssl.create_default_context())
    try:
        if payload is None:
            conn.request("GET", path, headers=headers)
        else:
            headers["Content-Type"] = "application/json"
            conn.request("POST", path, body=json.dumps(payload).encode(), headers=headers)
        with conn.getresponse() as response:
            if response.status != 200 and not (
                path in ("/api/auth/token", "/api/icloud/aliases") and response.status == 201
            ):
                if path == "/api/auth/token" and response.status in (400, 401, 403, 422):
                    raise RequestError("login")
                raise RequestError("http", status=response.status)
            if response.headers.get_content_type() != "application/json":
                raise ValueError()
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise RequestError("limit")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError()
            return data
    finally:
        conn.close()


def password_domains(params):
    login = params["login"]
    issued = request(params, "/api/auth/token", payload=login)
    access = issued.get("accessToken")
    refresh = issued.get("refreshToken")
    valid_access = isinstance(access, str) and re.fullmatch(r"om_at_[A-Za-z0-9_-]{1,1024}", access)
    valid_refresh = isinstance(refresh, str) and re.fullmatch(r"om_rt_[A-Za-z0-9_-]{1,1024}", refresh)
    retained = False
    try:
        if not valid_access or issued.get("tokenType", "Bearer") != "Bearer":
            raise RequestError("format")
        result = catalog_fields(request(params, "/api/domains", token=access), True)
        if params.get("remember") and "domains" in result:
            if not valid_refresh:
                raise RequestError("format")
            result.update(accessToken=access, refreshToken=refresh)
            retained = True
        return result
    finally:
        if not retained:
            try:
                if valid_refresh:
                    result = request(params, "/api/auth/token/revoke", payload={"refreshToken": refresh})
                elif valid_access:
                    result = request(params, "/api/logout", token=access, payload={})
                else:
                    raise RequestError("session")
                if result.get("ok") is not True:
                    raise RequestError("session")
            except (RequestError, OSError, http.client.HTTPException, ValueError, RecursionError):
                raise RequestError("session") from None

def icloud_code_from_folder(params, token, account_id, address, since, folder, *, use_web=False):
    if use_web:
        query_params = {"accountId": account_id, "limit": 20, "days": 1}
    else:
        query_params = {"accountId": account_id, "alias": address, "limit": 20, "days": 1}
        if folder == "junk":
            query_params["folder"] = "junk"
    data = request(params, "/api/icloud/inbox?" + urlencode(query_params), token=token)
    rows = data.get("messages")
    if not isinstance(rows, list):
        return ""
    is_web = use_web or data.get("method") == "web"
    uid_validity = data.get("uidValidity") if folder == "junk" else None
    now_sec = int(time.time()) + 30
    web_codes = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        to_raw = str(row.get("to") or "").lower()
        msg_sec = parse_iso_seconds(row.get("date"))
        if msg_sec is None or not since <= msg_sec <= now_sec:
            continue
        if not is_web and address not in to_raw:
            continue
        text = str(row.get("subject", "")) + " " + str(row.get("preview", ""))
        if not is_openai_verification(row.get("from"), text, allow_display=is_web):
            continue
        codes = find_codes(text)
        uid = str(row.get("id", ""))
        if not is_web and not codes and re.fullmatch(r"[1-9][0-9]{0,9}", uid):
            detail_params = {"accountId": account_id}
            if folder == "junk":
                if type(uid_validity) is not int or uid_validity < 1:
                    continue
                detail_params["folder"] = "junk"
                detail_params["uidValidity"] = uid_validity
            detail = request(params, f"/api/icloud/inbox/{uid}?" + urlencode(detail_params), token=token).get("message")
            if isinstance(detail, dict) and address in str(detail.get("to") or "").lower():
                codes.update(find_codes(detail.get("body") or detail.get("text") or ""))
        if is_web:
            web_codes.update(codes)
        elif len(codes) == 1:
            return codes.pop()
    if is_web and len(web_codes) == 1:
        return web_codes.pop()
    return ""


def icloud_code(params, token):
    address = params["mailbox"].lower().strip()
    target_base = base_email(address)
    since = max(params["since"] // 1000, int(time.time()) - 600)
    accounts_resp = request(params, "/api/icloud/accounts", token=token)
    raw_accounts = accounts_resp.get("accounts")
    if not isinstance(raw_accounts, list):
        raise ValueError()
    eligible = [
        a for a in raw_accounts
        if isinstance(a, dict)
        and (a.get("hasAppPassword") is True or a.get("hasCookies") is True)
        and a.get("status") == "active"
        and isinstance(a.get("id"), str)
        and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", a["id"])
    ]
    if not eligible:
        raise RequestError("icloud_missing")
    # Prefer accounts with IMAP app password over Cookie-only Web digest.
    eligible.sort(key=lambda a: 0 if a.get("hasAppPassword") is True else 1)
    matched = [
        a for a in eligible
        if base_email(a.get("icloudEmail", "")) == target_base
        or base_email(a.get("realEmail", "")) == target_base
    ]
    if not matched:
        for account in eligible:
            if account.get("hasCookies") is not True:
                continue
            try:
                aliases_resp = request(
                    params,
                    "/api/icloud/aliases?" + urlencode({"accountId": account["id"]}),
                    token=token,
                )
            except (RequestError, OSError, http.client.HTTPException, ValueError, RecursionError):
                continue
            aliases = aliases_resp.get("aliases")
            if isinstance(aliases, list) and any(
                isinstance(item, dict) and str(item.get("email") or "").strip().lower() == address
                for item in aliases
            ):
                matched.append(account)
                break
    if not matched and len(eligible) == 1:
        matched = [eligible[0]]
    for account in matched:
        account_id = account["id"]
        if account.get("hasAppPassword") is True:
            for folder in ("inbox", "junk"):
                try:
                    code = icloud_code_from_folder(params, token, account_id, address, since, folder)
                except RequestError as err:
                    status = err.result.get("status")
                    if folder == "junk" and status in (400, 404, 409):
                        continue
                    if account.get("hasCookies") is True and status in (400, 502):
                        break
                    raise
                if code:
                    return {"code": code}
        if account.get("hasCookies") is True:
            try:
                code = icloud_code_from_folder(params, token, account_id, address, since, "inbox", use_web=True)
            except RequestError as err:
                if err.result.get("status") in (400, 404):
                    continue
                raise
            if code:
                return {"code": code}
    return {"code": ""}


def icloud_create_alias(params, token):
    raw_label = str(params.get("label") or "")
    label = "".join(ch for ch in raw_label if ord(ch) >= 32 and ord(ch) != 127).strip()[:80]
    accounts_resp = request(params, "/api/icloud/accounts", token=token)
    raw_accounts = accounts_resp.get("accounts")
    if not isinstance(raw_accounts, list):
        raise ValueError()
    eligible = [
        a for a in raw_accounts
        if isinstance(a, dict)
        and a.get("hasCookies") is True
        and a.get("status") == "active"
        and isinstance(a.get("id"), str)
        and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", a["id"])
    ]
    if not eligible:
        raise RequestError("icloud_missing")
    # Prefer accounts with IMAP app password for reliable OTP lookup afterwards.
    eligible.sort(key=lambda a: 0 if a.get("hasAppPassword") is True else 1)
    payload = {"accountId": eligible[0]["id"]}
    if label:
        payload["label"] = label
    created = request(params, "/api/icloud/aliases", token=token, payload=payload)
    alias = created.get("alias")
    email = alias.get("email") if isinstance(alias, dict) else None
    if not isinstance(email, str):
        raise ValueError()
    email = email.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s]{1,64}@icloud\.com", email):
        raise ValueError()
    return {"email": email}


def inbox_code(params, token):
    address = params["mailbox"].lower()
    if is_icloud_email(address):
        return icloud_code(params, token)
    since = max(params["since"] // 1000, int(time.time()) - 600)
    query = urlencode({"folder": "inbox", "mailbox": address, "limit": 30})
    rows = request(params, "/api/messages?" + query, token=token)["messages"]
    if not isinstance(rows, list):
        raise ValueError()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("senderAddress"), str):
            continue
        if (str(row.get("mailboxAddress")).lower() != address
                or type(row.get("date")) is not int
                or not since <= row["date"] // 1000 <= int(time.time()) + 30):
            continue
        text = str(row.get("subject", "")) + " " + str(row.get("preview", ""))
        if not is_openai_verification(row["senderAddress"].lower(), text):
            continue
        codes = find_codes(text)
        if not codes and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", str(row.get("id", ""))):
            detail = request(params, "/api/messages/" + str(row["id"]), token=token)["message"]
            if str(detail.get("mailboxAddress")).lower() != address:
                raise ValueError()
            codes.update(find_codes(detail.get("text", "")))
        return {"code": codes.pop() if len(codes) == 1 else ""}
    return {"code": ""}



def check(params):
    if not valid_name(params["host"]):
        return {"error": "invalid"}
    if "refreshToken" in params:
        refresh = params["refreshToken"]
        if not re.fullmatch(r"om_rt_[A-Za-z0-9_-]{1,1024}", refresh):
            return {"error": "invalid"}
        action = "revoke" if params.get("revoke") else "refresh"
        result = request(params, "/api/auth/token/" + action, payload={"refreshToken": refresh})
        if action == "revoke":
            return {"ok": result.get("ok") is True}
        return {"accessToken": result["accessToken"], "refreshToken": result["refreshToken"]}
    if "login" in params:
        if "accessToken" in params:
            return {"error": "invalid"}
        return password_domains(params)
    if "accessToken" in params:
        token = params["accessToken"]
        if not isinstance(token, str) or not re.fullmatch(r"om_at_[A-Za-z0-9_-]{1,1024}", token):
            return {"error": "invalid"}
        if params.get("createIcloudAlias") is True:
            return icloud_create_alias(params, token)
        if "mailbox" in params:
            return inbox_code(params, token)
        return catalog_fields(request(params, "/api/domains", token=token), True)
    return catalog_fields(request(params, "/api/config"), False)


def run(params):
    try:
        return check(params)
    except RequestError as error:
        return error.result
    except PermissionError:
        return {"error": "address"}
    except ssl.SSLError:
        return {"error": "tls"}
    except TimeoutError:
        return {"error": "timeout"}
    except (OSError, http.client.HTTPException):
        return {"error": "network"}
    except (KeyError, TypeError, ValueError, RecursionError):
        return {"error": "format"}


if __name__ == "__main__":
    print(json.dumps(run(json.load(sys.stdin))))
