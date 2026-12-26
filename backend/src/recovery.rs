//! 校验同一用户的工作区恢复凭据，停用调度后以精确版本写回原账号
use crate::{
    detail,
    host::{admin, fault, now},
    require_idle, settings,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::host::{AuthCredential, AuthSaveRequest, AuthSaveResult},
    client::{HostClient, SessionError},
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use sha2::{Digest, Sha256};

const AUTH: &str = "https://api.openai.com/auth";
const IDENTITY_ERROR: &str = "本次授权的令牌或工作区信息校验失败，未更改账号或提交凭据";

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, PluginFault> {
    value[key]
        .as_str()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 32768
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        })
        .ok_or_else(|| fault(IDENTITY_ERROR))
}

fn token_claims(token: &str) -> Result<Value, PluginFault> {
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(fault(IDENTITY_ERROR));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| fault(IDENTITY_ERROR))?;
    serde_json::from_slice(&bytes).map_err(|_| fault(IDENTITY_ERROR))
}

fn claims(token: &str) -> Result<Value, PluginFault> {
    let claims = token_claims(token)?;
    // 私有 TLS 交换结果的字段投影，不宣称为 JWT 签名校验
    let expires = claims["exp"]
        .as_u64()
        .filter(|exp| *exp > now() / 1000 + 30 && *exp < 253402300799)
        .ok_or_else(|| fault(IDENTITY_ERROR))?;
    if !claims.is_object() || expires.checked_mul(1000).is_none() {
        return Err(fault(IDENTITY_ERROR));
    }
    Ok(claims)
}

fn validate(output: &Value, original: &Value) -> Result<(Value, Value), PluginFault> {
    let workspace = text(output, "workspaceId")?;
    let user = text(original, "userId")?;
    let email = text(original, "email")?;
    let forced = output["event"] == "forced_workspace" && output["administratorConfirmed"] == true;
    let forced_free = output["event"] == "forced_free" && output["administratorConfirmed"] == true;
    let original_workspace = output["event"] == "original_workspace";
    if (!original_workspace
        && !forced
        && !forced_free
        && (output["event"] != "free_fallback" || output["originalWorkspaceUnavailable"] != true))
        || output["originalWorkspaceId"] != original["accountId"]
        || (original_workspace != (workspace == text(original, "accountId")?))
    {
        return Err(fault(IDENTITY_ERROR));
    }
    text(&output["tokens"], "refresh_token")?;
    let identity = claims(text(&output["tokens"], "id_token")?)?;
    let access = claims(text(&output["tokens"], "access_token")?)?;
    text(&identity, "sub")?;
    let token_email = identity["email"]
        .as_str()
        .or_else(|| identity["https://api.openai.com/profile"]["email"].as_str())
        .ok_or_else(|| fault(IDENTITY_ERROR))?;
    if !token_email.eq_ignore_ascii_case(email) {
        return Err(fault(IDENTITY_ERROR));
    }
    for token in [&identity, &access] {
        let auth = &token[AUTH];
        if auth["chatgpt_account_id"] != workspace
            || auth["chatgpt_user_id"]
                .as_str()
                .or_else(|| auth["user_id"].as_str())
                != Some(user)
            || !auth["chatgpt_plan_type"].as_str().is_some_and(|p| {
                !p.trim().is_empty()
                    && (forced || original_workspace || p.eq_ignore_ascii_case("free"))
            })
        {
            return Err(fault(IDENTITY_ERROR));
        }
    }
    if identity["sub"] != access["sub"]
        || identity[AUTH]["chatgpt_plan_type"] != access[AUTH]["chatgpt_plan_type"]
    {
        return Err(fault(IDENTITY_ERROR));
    }
    Ok((identity, access))
}

async fn auth_call<T: DeserializeOwned>(
    host: &HostClient,
    method: &str,
    data: &impl Serialize,
    message: &str,
) -> Result<T, PluginFault> {
    let payload = serde_json::to_vec(data).map_err(|_| fault(message))?;
    let reply = host
        .call(method, json!({}), payload)
        .await
        .map_err(|_| fault(message))?;
    serde_json::from_slice(&reply.payload).map_err(|_| fault(message))
}

pub enum WriteError {
    Review(PluginFault),
    RevisionAdvanced { from: u64, to: u64 },
}

impl From<PluginFault> for WriteError {
    fn from(error: PluginFault) -> Self {
        Self::Review(error)
    }
}

// 仅在写入前识别版本前进，配置变化、版本回退、写入或读回错误都要人工核对
pub fn unchanged(a: &Value, snapshot: &Value, expected: &Value) -> Result<(), WriteError> {
    require_idle(a)?;
    if settings(a) != *expected {
        return Err(fault("登录期间账号配置发生变化，已停止写回，请核对账号").into());
    }
    match (
        snapshot["credentialRevision"].as_u64(),
        a["_credentialRevision"].as_u64(),
    ) {
        (Some(from), Some(to)) if from == to => Ok(()),
        (Some(from), Some(to)) if from < to => Err(WriteError::RevisionAdvanced { from, to }),
        _ => Err(fault("凭据版本无效或已回退，已停止写回，请核对账号").into()),
    }
}

fn save_error(error: SessionError) -> &'static str {
    match error {
        SessionError::Remote(error) => match error.code {
            ErrorCode::Conflict if error.message == "数据已更新，请刷新后再操作" => {
                "凭据版本已变化（conflict）"
            }
            ErrorCode::Conflict => "宿主报告账号状态或身份冲突（conflict）",
            ErrorCode::InvalidInput => "宿主拒绝保存参数（invalid_input）",
            ErrorCode::PermissionDenied => "宿主拒绝保存权限（permission_denied）",
            ErrorCode::Rejected => "宿主拒绝保存请求（rejected）",
            ErrorCode::Unsupported => "宿主不支持保存接口（unsupported）",
            ErrorCode::Upstream => "宿主报告上游操作失败（upstream）",
            ErrorCode::Fault if error.message == "存储服务暂不可用" => {
                "宿主报告存储暂不可用（fault）"
            }
            ErrorCode::Fault => "宿主保存出错（fault）",
            ErrorCode::Timeout => "宿主保存超时（timeout）",
            ErrorCode::Cancelled => "宿主取消保存调用（cancelled）",
            ErrorCode::Uncertain => "宿主报告保存结果不确定（uncertain）",
            ErrorCode::Capacity => "宿主报告容量限制（capacity）",
        },
        SessionError::Timeout => "等待宿主保存回执超时",
        SessionError::Cancelled => "保存调用被取消",
        _ => "保存回执传输异常",
    }
}

// 仅保留在当前 Worker 内存中，不进入队列、日志或协议进程
pub struct RefreshGuard {
    digest: [u8; 32],
    next_refresh: Option<i64>,
}

fn fingerprint(credential: &mut AuthCredential) -> Option<RefreshGuard> {
    // 宿主延期会推进版本并修改下次刷新时间，其余字段（包括过期时间）必须完全一致
    let next_refresh = credential.facts.next_refresh_at_ms.take();
    let mut hash = Sha256::new();
    let result = serde_json::to_writer(&mut hash, &credential.facts);
    credential.facts.next_refresh_at_ms = next_refresh;
    result.ok()?;
    Some(RefreshGuard {
        digest: hash.finalize().into(),
        next_refresh,
    })
}

async fn read_credential(host: &HostClient, id: &str) -> Result<AuthCredential, PluginFault> {
    auth_call(
        host,
        "host.auth.get",
        &json!({"account_id": id}),
        "原账号凭据读取失败，未提交工作区授权",
    )
    .await
}

pub async fn refresh_guard(host: &HostClient, id: &str, a: &Value) -> Option<RefreshGuard> {
    let mut credential = read_credential(host, id).await.ok()?;
    if credential.account_id != id
        || credential.provider_id != "openai"
        || Some(credential.credential_revision) != a["_credentialRevision"].as_u64()
    {
        return None;
    }
    fingerprint(&mut credential)
}

pub async fn commit(
    host: &HostClient,
    id: &str,
    snapshot: &mut Value,
    output: &Value,
    guard: Option<&RefreshGuard>,
) -> Result<(Option<&'static str>, Value), WriteError> {
    let (identity, access) = validate(output, &snapshot["settings"])?;
    let current = detail(host, id).await?;
    let same_workspace = output["event"] == "original_workspace";
    let credential = match unchanged(&current, snapshot, &snapshot["settings"]) {
        Ok(()) => read_credential(host, id).await?,
        Err(conflict @ WriteError::RevisionAdvanced { to, .. })
            if same_workspace
                && current["status"] == "error"
                && current["_credentialState"] == "ready"
                && let Some(previous) = guard =>
        {
            let mut latest = read_credential(host, id).await?;
            if latest.credential_revision != to
                || latest.account_id != id
                || latest.provider_id != "openai"
                || !latest
                    .facts
                    .next_refresh_at_ms
                    .is_some_and(|next| Some(next) > previous.next_refresh)
                || fingerprint(&mut latest).is_none_or(|new| new.digest != previous.digest)
            {
                return Err(conflict);
            }
            // 只更新本次写回的比较基准。后续检查与宿主 CAS 仍要求精确版本
            snapshot["credentialRevision"] = json!(to);
            latest
        }
        Err(error) => return Err(error),
    };
    let original = &snapshot["settings"];
    let mut facts = credential.facts;
    // CPR 3.66 的 OAuth 凭据使用 v2，沿用宿主原格式及注册信息，不转换版本
    if !matches!(
        facts.material.get("schema_version").and_then(Value::as_u64),
        Some(1 | 2)
    ) {
        return Err(
            fault("宿主凭据格式版本缺失或不受支持，请核对 CPR 和插件版本，未提交凭据").into(),
        );
    }
    if facts
        .material
        .get("installation_id")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(fault("原账号凭据缺少安装标识，未提交凭据").into());
    }
    let principal_subject = facts
        .material
        .get("principal")
        .and_then(|p| p["oauth_subject"].as_str());
    let previous_identity = if same_workspace && principal_subject.is_none() {
        facts
            .material
            .get("id_token")
            .and_then(Value::as_str)
            .filter(|token| token.len() <= 32768)
            .and_then(|token| token_claims(token).ok())
    } else {
        None
    };
    let original_subject = principal_subject.or_else(|| {
        previous_identity
            .as_ref()
            .and_then(|claims| text(claims, "sub").ok())
    });
    if same_workspace && original_subject.is_none_or(str::is_empty) {
        return Err(fault("无法从原账号凭据确认 OAuth 主体，未提交凭据").into());
    }
    if credential.account_id != id
        || credential.provider_id != "openai"
        || facts.authentication_kind != "oauth"
        || facts.name != original["name"]
        || facts.email.as_deref() != original["email"].as_str()
        || facts.upstream_user_id.as_deref() != original["userId"].as_str()
        || facts.upstream_account_id.as_deref() != original["accountId"].as_str()
        || facts.plan_type.as_deref() != original["planType"].as_str()
    {
        return Err(fault("宿主凭据与原账号信息不一致，未提交凭据").into());
    }
    if original_subject.is_some_and(|sub| identity["sub"] != sub) {
        return Err(fault("本次授权的 OAuth 主体与原账号不一致，未提交凭据").into());
    }
    if Some(credential.credential_revision) != snapshot["credentialRevision"].as_u64() {
        // get_runtime 与 get 之间也可能发生刷新，再次读取配置，不能仅凭单次不一致重试
        unchanged(&detail(host, id).await?, snapshot, original)?;
        return Err(fault("宿主返回的凭据版本不一致，未提交凭据").into());
    }
    let update_principal = !same_workspace || principal_subject.is_none();
    for key in ["access_token", "refresh_token", "id_token"] {
        facts
            .material
            .insert(key.into(), output["tokens"][key].clone());
    }
    if update_principal {
        facts.material.insert(
            "principal".into(),
            json!({"oauth_subject":identity["sub"],"poid":null}),
        );
    }
    facts.upstream_account_id = output["workspaceId"].as_str().map(str::to_owned);
    let plan = text(&identity[AUTH], "chatgpt_plan_type")?.to_ascii_lowercase();
    facts.plan_type = Some(plan.clone());
    facts.has_refresh_token = true;
    facts.access_token_expires_at_ms = access["exp"].as_i64().and_then(|exp| exp.checked_mul(1000));
    facts.next_refresh_at_ms = None;
    // 读取凭据后再次校验，先停止调度再变更工作区身份
    unchanged(&detail(host, id).await?, snapshot, original)?;
    if !same_workspace && original["enabled"] != false {
        admin(
            host,
            "POST",
            "/api/admin/accounts/batch-update",
            Some(json!({"accountIds":[id],"enabled":false})),
        )
        .await
        .map_err(|_| fault("停止调度结果待核对，尚未提交工作区授权，请检查原账号"))?;
    }
    let mut expected = original.clone();
    if !same_workspace {
        expected["enabled"] = json!(false);
    }
    let before = detail(host, id)
        .await
        .map_err(|_| fault("提交前读取账号状态失败，尚未提交工作区授权，请核对账号"))?;
    unchanged(&before, snapshot, &expected)?;
    if facts.name.trim().is_empty() {
        // CPR 的 host.auth.save 要求名称非空且最多 200 字节
        facts.name = facts
            .email
            .as_deref()
            .filter(|email| email.len() <= 200)
            .unwrap_or("OpenAI OAuth")
            .to_owned();
        expected["name"] = json!(&facts.name);
    }
    let revision_before = credential.credential_revision;
    let payload = serde_json::to_vec(&AuthSaveRequest::Replace {
        account_id: id.into(),
        credential_revision: revision_before,
        facts,
    })
    .map_err(|_| fault("工作区授权保存请求编码失败，尚未提交"))?;
    let receipt = match host.call("host.auth.save", json!({}), payload).await {
        Ok(reply) => serde_json::from_slice::<AuthSaveResult>(&reply.payload)
            .map_err(|_| "宿主保存回执格式不符"),
        Err(error) => Err(save_error(error)),
    };
    let (ack_revision, receipt_error) = match receipt {
        Ok(receipt) if receipt.account_id != id => {
            return Err(fault("宿主保存回执中的账号 ID 不一致，请人工核对，不会自动重试").into());
        }
        Ok(receipt) if receipt.credential_revision > revision_before => {
            (Some(receipt.credential_revision), None)
        }
        Ok(_) => (None, Some("宿主保存回执未返回新凭据版本")),
        Err(error) => (None, Some(error)),
    };
    let review = |message: &str| match receipt_error {
        Some(reason) => fault(&format!("{reason}，{message}，请人工核对，不会自动重试")),
        None => fault(&format!(
            "工作区授权已提交，{message}，请人工核对，不会自动重试"
        )),
    };
    // 只读核对也覆盖宿主已提交事务但未返回有效回执的情况
    let after = detail(host, id).await.map_err(|_| review("读回账号失败"))?;
    let revision_after = after["_credentialRevision"]
        .as_u64()
        .ok_or_else(|| review("读回的凭据版本无效"))?;
    if revision_after == revision_before && ack_revision.is_none() {
        return Err(review("读回时凭据版本未变化").into());
    }
    expected["accountId"] = output["workspaceId"].clone();
    expected["planType"] = json!(plan);
    if settings(&after) != expected
        || revision_after <= revision_before
        || ack_revision.is_some_and(|revision| revision != revision_after)
    {
        return Err(review("读回的账号配置或凭据版本不一致").into());
    }
    // 额度、限流和停用影响调度状态，授权写回以独立的凭据状态及读回为准
    let ready = after["_credentialState"]
        .as_str()
        .map_or(after["status"] == "normal", |state| state == "ready");
    if !ready || after["hasRefreshToken"] != true {
        return Err(review("宿主的凭据状态或刷新令牌标记未就绪").into());
    }
    let saved: AuthCredential = auth_call(
        host,
        "host.auth.get",
        &json!({"account_id":id}),
        "凭据读回失败",
    )
    .await
    .map_err(|_| review("凭据读回失败"))?;
    if saved.account_id != id
        || saved.provider_id != "openai"
        || saved.credential_revision != revision_after
        || saved.facts.plan_type.as_deref() != Some(plan.as_str())
        || saved.facts.upstream_account_id.as_deref() != output["workspaceId"].as_str()
        || saved.facts.upstream_user_id.as_deref() != original["userId"].as_str()
        || saved.facts.email.as_deref() != original["email"].as_str()
        || !saved.facts.has_refresh_token
        || ["access_token", "refresh_token", "id_token"]
            .iter()
            .any(|k| saved.facts.material.get(*k) != output["tokens"].get(*k))
    {
        return Err(review("读回的凭据或身份不一致").into());
    }
    Ok((receipt_error, after))
}
