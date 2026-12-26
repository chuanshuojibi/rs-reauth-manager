//! 将协议诊断白名单投影为可公开的中文错误，不透传上游正文
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub at: u64,
    pub message: String,
}

pub fn lifecycle(message: &str) -> LogEntry {
    LogEntry {
        at: crate::host::now(),
        message: message.into(),
    }
}

pub fn trace(entry: &Value) -> Option<LogEntry> {
    let action = match entry["action"].as_str()? {
        "request" => "发起请求",
        "response" => "收到响应",
        "transport" => "传输失败",
        "workspace_candidates" => "提取工作区候选",
        "workspace_check" => "核对工作区绑定",
        "workspace_reselect" => "原工作区未绑定，同会话重选",
        "callback_result" => "提取并校验授权回调",
        "mfa_verified" => "2FA 验证已通过",
        "phone_required" => "上游要求添加手机号或手机验证",
        "authorization_resume" => "复用已验证会话继续原授权（仅一次）",
        "original_verify" => "使用本次授权回调换取令牌，核对原用户与原工作区",
        _ => return None,
    };
    let stage = message(
        &serde_json::json!({"diagnostic":{"stage":entry["stage"]}}),
        "登录协议",
    );
    let mut parts = vec![format!(
        "{} · {action}",
        stage.split('：').next().unwrap_or("登录协议")
    )];
    if let Some(method @ ("GET" | "POST")) = entry["method"].as_str() {
        parts.push(method.into());
    }
    for (key, label, limit) in [
        ("httpStatus", "HTTP", 599),
        ("elapsedMs", "耗时 ms", 600000),
        ("responseBytes", "响应字节", 16000000),
        ("count", "候选数", 10000),
    ] {
        if let Some(value) = entry[key].as_u64().filter(|v| *v <= limit) {
            parts.push(format!("{label} {value}"));
        }
    }
    for (key, label) in [
        ("found", "找到"),
        ("redirect", "重定向"),
        ("callbackFound", "回调"),
        ("continueFound", "继续地址"),
        ("stateMatched", "state 匹配"),
        ("bound", "已调用工作区选择"),
        ("hasSession", "会话含数据"),
        ("targetListed", "原工作区在会话列表"),
        ("defaultMatches", "默认工作区即原工作区"),
        ("hasDefault", "会话含默认工作区"),
    ] {
        if let Some(value) = entry[key].as_bool() {
            parts.push(format!("{label} {}", if value { "是" } else { "否" }));
        }
    }
    if let Some(
        page @ ("log-in" | "mfa-challenge" | "workspace" | "organization" | "consent" | "http-page"
        | "email-verification" | "add-phone" | "choose-an-account" | "edge-challenge"),
    ) = entry["pageType"].as_str()
    {
        parts.push(format!("页面 {page}"));
    }
    if let Some(kind @ ("text/html" | "application/json" | "text/plain")) =
        entry["contentType"].as_str()
    {
        parts.push(format!("类型 {kind}"));
    }
    if let Some(source @ ("session" | "page")) = entry["source"].as_str() {
        parts.push(format!("来源 {source}"));
    }
    if let Some(
        reason @ ("request_timeout" | "dns_failed" | "tls_failed" | "connection_failed"
        | "transport_failed"),
    ) = entry["reason"].as_str()
    {
        parts.push(reason.into());
    }
    Some(lifecycle(&parts.join(" · ")))
}

pub fn message(output: &Value, fallback: &str) -> String {
    let Some(diagnostic) = output.get("diagnostic").filter(|d| d.is_object()) else {
        return fallback.into();
    };
    let stage = match diagnostic["stage"].as_str().unwrap_or_default() {
        "authorize" => "获取授权页面",
        "login" => "提交登录身份",
        "password" => "密码验证",
        "mfa_factor" => "识别 2FA 验证器",
        "mfa_issue" => "创建 2FA 验证挑战",
        "mfa_verify" => "提交 2FA 动态码",
        "email_send" => "发送邮箱验证码",
        "email_verify" => "邮箱验证码验证",
        "managed_proxy" => "CPR 代理",
        "phone" => "手机验证",
        "phone_send" => "发送短信验证码",
        "phone_verify" => "提交短信验证码",
        "workspace" => "选择工作区",
        "organization" => "选择组织",
        "consent" => "授权确认",
        "callback" => "校验授权回调",
        "token_exchange" => "交换授权令牌",
        "identity" => "校验授权身份",
        "logout" => "退出所有登录",
        "web_home" => "建立 ChatGPT 网页会话",
        "web_csrf" => "获取网页 CSRF",
        "web_signin" => "创建网页登录授权",
        "web_session" => "读取并核对网页登录身份",
        "web_callback" => "完成网页登录回调",
        "sentinel" => "获取 Sentinel 校验",
        "change_begin" => "发送新邮箱换绑验证码",
        "change_verify" => "提交新邮箱换绑确认",
        _ => "登录协议",
    };
    let reason = match diagnostic["reason"].as_str().unwrap_or_default() {
        "account_deactivated" => "上游报告账号已停用",
        "account_deleted" => "上游报告账号已删除",
        "account_banned" => "上游报告账号已封禁",
        "password_rejected" => "上游拒绝邮箱或密码",
        "mfa_secret_missing" => "未提供 2FA 密钥",
        "mfa_factor_missing" => "未找到可用的 TOTP 验证器，不能据此判断密钥错误",
        "mfa_provider_invalid" => "2FA 动态码生成器不可用",
        "mfa_code_unavailable" => "未能取得有效的六位 2FA 动态码",
        "mfa_issue_failed" => "上游未成功创建 2FA 验证挑战，并非已确认验证码错误",
        "mfa_code_rejected" => "上游拒绝 2FA 动态码，可能已失效、被使用或与验证器不匹配",
        "mfa_verification_failed" => "2FA 验证流程未完成，未取得明确的验证码拒绝原因",
        "primary_factor_required" => "上游要求先完成密码或邮箱验证，不能只使用 2FA",
        "email_code_stopped" => "上游要求邮箱验证码，已按配置停止当前任务",
        "email_code_required" => "上游要求邮箱验证码，当前任务不支持人工补码续跑",
        "email_code_rejected" => "上游拒绝邮箱验证码",
        "email_verification_failed" => "邮箱验证流程未完成",
        "managed_proxy_failed" => "代理配置已变化或请求失败，未改用直连，请核对代理和任务结果",
        "proxy_timeout" => "代理请求等待响应超时，未改用直连，请核对代理与任务结果",
        "proxy_changed" => "代理配置已变化，请求未发送，请核对绑定代理后重试",
        "proxy_interrupted" => "代理转发被中断，无法确认请求是否已发送，请核对任务结果",
        "proxy_upstream" => "通过代理连接上游失败，未改用直连，请检查代理状态",
        "proxy_rejected" => "宿主拒绝代理转发请求，请检查代理状态与权限",
        "proxy_http_failed" => "宿主代理转发失败，未改用直连，请核对代理状态",
        "proxy_body_failed" => "读取代理响应体失败，无法确认上游结果",
        "phone_required" => "上游要求添加手机号或手机验证，当前任务不支持短信验证，未取得授权回调",
        "phone_challenge_invalid" => "手机验证页面异常或重复出现，已停止导入",
        "phone_send_failed" => "未能确认短信已发送，请核对手机号和区号，未自动重发",
        "phone_verify_failed" => "手机验证未完成，请核对验证码是否正确或已过期",
        "phone_forbidden" => "上游拒绝了手机验证请求，可能需要在官方登录页面完成安全验证",
        "phone_number_invalid" => "手机号格式无效",
        "phone_number_in_use" => "手机号已被使用",
        "phone_max_usage_exceeded" => "手机号绑定次数已达上限",
        "phone_recently_used" => "手机号近期已被使用",
        "phone_carrier_unknown" => "无法识别手机号运营商",
        "phone_voip_disallowed" => "上游不接受网络电话号码",
        "phone_landline_disallowed" => "上游不接受固定电话号码",
        "phone_unsupported" => "上游不支持该号码",
        "phone_suspended" => "手机号已被暂停使用",
        "phone_account_conflict" => "手机号与账号存在冲突",
        "phone_method_unavailable" => "当前无法使用手机验证",
        "phone_fraud_guard" => "上游安全策略拒绝了短信请求",
        "phone_geo_blocked" => "当前地区不支持短信验证",
        "phone_attempts_exhausted" => "手机验证次数已达上限",
        "phone_code_invalid" => "上游明确拒绝了短信验证码",
        "phone_code_expired" => "短信验证码已过期",
        "session_expired" => "验证会话已过期或状态无效",
        "session_login_required" => {
            "继续授权时上游再次要求登录或 2FA，已停止，不重复提交密码或动态码"
        }
        "profile_required" => "上游要求补充账号资料",
        "security_challenge" => "上游要求浏览器安全验证，需要人工完成",
        "rate_limited" => "上游限制登录频率，不自动重试",
        "request_timeout" => "请求超时，保留原代理，不自动重试",
        "dns_failed" => "域名或代理地址解析失败",
        "tls_failed" => "TLS 连接或证书校验失败",
        "connection_failed" => "连接中断或代理连接失败",
        "transport_failed" => "请求传输异常，未保存原始异常内容",
        "upstream_unavailable" => "上游服务暂不可用",
        "http_rejected" => "上游拒绝请求，未取得可公开的具体原因",
        "account_selection_failed" => "上游账号选择未完成",
        "callback_missing" => "未取得有效授权回调",
        "callback_hops_exhausted" => "授权跳转达到上限，未取得回调",
        "login_continue_failed" => "上游登录步骤未返回可继续的授权地址",
        "token_exchange_failed" => "授权码换取令牌未成功，未写回",
        "state_mismatch" => "授权回调 state 校验未通过，未写回",
        "workspace_unmatched" => "无法匹配原账号工作区，已停止写回",
        "identity_unconfirmed" => "新授权的用户或预期工作区校验未通过，未写回",
        _ => "未取得可公开的具体错误，未保存上游原始响应",
    };
    let mut message = format!("{stage}：{reason}");
    if let Some(status) = diagnostic["httpStatus"]
        .as_u64()
        .filter(|v| (100..=599).contains(v))
    {
        message.push_str(&format!("（最后响应 HTTP {status}）"));
    }
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn account_and_phone_errors_never_echo_untrusted_text() {
        for (reason, expected) in [
            ("account_deactivated", "已停用"),
            ("account_banned", "已封禁"),
            ("account_deleted", "已删除"),
            ("phone_number_invalid", "手机号格式无效"),
            ("phone_code_expired", "短信验证码已过期"),
            ("session_expired", "会话已过期"),
        ] {
            let output = json!({"smsError":"private", "diagnostic":{
                "reason":reason,"httpStatus":403,"message":"private"
            }});
            let rendered = message(&output, "fallback");
            assert!(rendered.contains(expected) && rendered.contains("HTTP 403"));
            assert!(!rendered.contains("private"));
        }
    }

    #[test]
    fn renders_only_known_diagnostic_fields() {
        let rendered = message(
            &json!({"diagnostic":{"stage":"mfa_issue","reason":"mfa_issue_failed","httpStatus":403,"raw":"private-body"}}),
            "fallback",
        );
        assert!(rendered.contains("创建 2FA 验证挑战"));
        assert!(rendered.contains("HTTP 403"));
        assert!(!rendered.contains("private-body"));
        assert_eq!(message(&json!({}), "legacy"), "legacy");
    }

    #[test]
    fn untrusted_details_cannot_reach_job_history() {
        let rendered = message(
            &json!({"diagnostic":{"stage":"private-url","reason":"private-secret","httpStatus":"private-header"}}),
            "fallback",
        );
        assert!(!rendered.contains("private-"));
        assert!(!rendered.contains("HTTP"));
        assert!(
            !message(&json!({"diagnostic":{"httpStatus":999999}}), "fallback").contains("HTTP")
        );
    }

    #[test]
    fn detailed_logs_project_only_public_features() {
        let entry = trace(&json!({"action":"response","stage":"consent","method":"POST","httpStatus":200,"elapsedMs":123,"pageType":"consent","contentType":"text/html","redirect":false,"responseBytes":420,"raw":"private-secret","url":"private-callback","cookie":"private-cookie"})).unwrap();
        assert!(entry.message.contains("授权确认"));
        assert!(entry.message.contains("HTTP 200"));
        assert!(entry.message.contains("耗时 ms 123"));
        assert!(!entry.message.contains("private-"));
        let entry = trace(&json!({"action":"response","stage":"private-secret","method":"private-secret","httpStatus":90000,"pageType":"private-secret","contentType":"private-secret","count":-1})).unwrap();
        assert!(!entry.message.contains("private-"));
        assert!(!entry.message.contains("90000"));
        assert!(trace(&json!({"action":"private-secret"})).is_none());
    }
}
