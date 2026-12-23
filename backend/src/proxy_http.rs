//! 将协议子进程的单次 HTTPS 请求交给 CPR 指定代理，凭据和响应只在本次调用内使用

use base64::{Engine, engine::general_purpose::STANDARD};
use gateway_plugin_sdk::{
    ErrorCode,
    call::host::{HttpRequest, ProxyHttpRequest},
    client::HostClient,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn decode(value: Value) -> Option<(HttpRequest, Vec<u8>)> {
    let request: Request = serde_json::from_value(value).ok()?;
    let url = url::Url::parse(&request.url).ok()?;
    if !matches!(request.method.as_str(), "GET" | "POST")
        || url.scheme() != "https"
        || !matches!(
            url.host_str(),
            Some("auth.openai.com" | "chatgpt.com" | "sentinel.openai.com")
        )
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let mut headers = vec![];
    for (name, encoded) in request.headers {
        let name = name.to_ascii_lowercase();
        // 代理认证、目标 Host 和消息边界由宿主生成
        if matches!(
            name.as_str(),
            "host"
                | "connection"
                | "content-length"
                | "transfer-encoding"
                | "proxy-authorization"
                | "proxy-connection"
                | "upgrade"
                | "te"
                | "trailer"
        ) {
            continue;
        }
        headers.push((name, STANDARD.decode(encoded).ok()?));
    }
    Some((
        HttpRequest {
            method: request.method,
            url: url.into(),
            headers,
        },
        STANDARD.decode(request.body).ok()?,
    ))
}

pub async fn exchange(
    host: &HostClient,
    id: &str,
    revision: u64,
    value: Value,
) -> Result<Vec<u8>, &'static str> {
    let (request, body) = decode(value).ok_or("managed_proxy_failed")?;
    // 宿主每次按 ID 解析最新配置，发送前核对登录开始时的版本
    if !crate::importing::proxy_current(host, id, revision).await {
        return Err("proxy_changed");
    }
    let response = host
        .proxy_http(
            ProxyHttpRequest {
                proxy_id: id.to_owned(),
                request,
            },
            body,
        )
        .await
        .map_err(|err| match err.code {
            ErrorCode::Timeout => "proxy_timeout",
            ErrorCode::Upstream => "proxy_upstream",
            ErrorCode::Rejected | ErrorCode::InvalidInput | ErrorCode::PermissionDenied => {
                "proxy_rejected"
            }
            _ => "proxy_http_failed",
        })?;
    let body = response
        .body
        .collect(8 * 1024 * 1024)
        .await
        .map_err(|_| "proxy_body_failed")?;
    let headers: Vec<_> = response
        .headers
        .into_iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("proxy-authenticate"))
        .map(|(name, bytes)| (name, STANDARD.encode(bytes)))
        .collect();
    let mut bytes = serde_json::to_vec(&json!({
        "status": response.status, "headers": headers, "body": STANDARD.encode(body),
    }))
    .map_err(|_| "managed_proxy_failed")?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_login_destinations_and_origin_headers_are_forwarded() {
        let mut value = json!({"url":"https://auth.openai.com/test", "method":"POST",
            "headers":[["Proxy-Authorization","ZHVtbXk="],["Host","YQ=="],["Cookie","YT1i"]],"body":"AAE="});
        let (request, body) = decode(value.clone()).unwrap();
        assert_eq!(body, [0, 1]);
        assert_eq!(
            request.headers,
            vec![("cookie".to_owned(), b"a=b".to_vec())]
        );
        for url in [
            "http://auth.openai.com/",
            "https://auth.openai.com.example/",
            "https://localhost/",
            "https://user@chatgpt.com/",
            "https://chatgpt.com:123/",
        ] {
            value["url"] = json!(url);
            assert!(decode(value.clone()).is_none());
        }
    }
}
