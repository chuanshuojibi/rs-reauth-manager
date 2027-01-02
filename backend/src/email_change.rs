//! 独立邮箱换绑会话、手动验证码与新登录资料私有保存
use crate::{
    Manager,
    host::{self, fault, now},
    worker::Worker,
};
use gateway_plugin_sdk::{
    PluginFault,
    call::host::{StateGetResult, StatePutResult},
    client::HostClient,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Begin {
    request_id: String,
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    totp_secret: String,
    new_email: String,
    proxy_url: String,
    #[serde(default)]
    outbound_proxy_id: String,
    source_account: Option<SourceAccount>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceAccount {
    id: String,
    endpoint: String,
}

async fn source_route(
    host: &HostClient,
    id: &str,
    email: &str,
) -> Result<(crate::proxies::Route, Value, Value), PluginFault> {
    let mut account = crate::account_detail(host, id).await?;
    if !account["email"]
        .as_str()
        .is_some_and(|current| current.eq_ignore_ascii_case(email))
    {
        return Err(fault("原账号邮箱已变化，请刷新账号列表"));
    }
    account["_proxyBinding"] = crate::proxies::binding(host, &account).await?;
    let route = crate::proxies::account_route(&account)?;
    let snapshot = json!({
        "endpoint": crate::proxies::endpoint(&account)?.unwrap_or_default(),
        "binding": account["_proxyBinding"],
    });
    Ok((route, snapshot, account))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_account_id: Option<String>,
    email: String,
    new_email: String,
    status: String,
    step: String,
    message: String,
    created_at: u64,
    credentials: Option<String>,
    #[serde(default)]
    logs: Vec<crate::diagnostics::LogEntry>,
}
pub struct Pending {
    pub worker: Worker,
    credentials: String,
    proxy_snapshot: Value,
    manual_import: Option<ManualImport>,
}
struct ManualImport {
    password: String,
    totp_secret: String,
    outbound_proxy_id: String,
    login_proxy_url: String,
}
pub enum AutoImport {
    Linked(String),
    Manual {
        change_id: String,
        email: String,
        password: String,
        totp_secret: String,
        outbound_proxy_id: String,
        login_proxy_url: String,
        group_ids: Vec<String>,
    },
}
impl AutoImport {
    pub fn change_id(&self) -> &str {
        match self {
            Self::Linked(id) | Self::Manual { change_id: id, .. } => id,
        }
    }
}
#[derive(Default, Serialize, Deserialize)]
struct History {
    records: Vec<Record>,
}
fn decode_history(value: Value) -> Result<Vec<Record>, PluginFault> {
    // 兼容旧模拟环境中可能保存的数组，所有新写入均遵守宿主对象 schema
    if value.is_array() {
        serde_json::from_value(value).map_err(|_| fault("换绑记录格式无效"))
    } else {
        serde_json::from_value::<History>(value)
            .map(|history| history.records)
            .map_err(|_| fault("换绑记录格式无效"))
    }
}
async fn load(host: &HostClient) -> Result<(Vec<Record>, Option<u64>), PluginFault> {
    let reply = host
        .call(
            "host.state.get",
            json!({"namespace":"reauth-manager","key":"email-changes"}),
            vec![],
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    let data: StateGetResult =
        serde_json::from_value(reply.result).map_err(|_| fault("换绑记录读取失败"))?;
    match data.record {
        Some(record) => Ok((decode_history(record.value)?, Some(record.version))),
        None => Ok((vec![], None)),
    }
}
async fn save(
    host: &HostClient,
    records: &[Record],
    version: Option<u64>,
) -> Result<(), PluginFault> {
    let mut records = records.to_vec();
    let mut size = serde_json::to_vec(&json!({"records": records})).map_or(usize::MAX, |b| b.len());
    if size > 240 * 1024 {
        for record in &mut records {
            while size > 239 * 1024 && !record.logs.is_empty() {
                let removed = record.logs.remove(0);
                size = size.saturating_sub(serde_json::to_vec(&removed).map_or(0, |b| b.len()) + 1);
            }
        }
    }
    let value = json!({"records": records});
    if serde_json::to_vec(&value).map_or(usize::MAX, |b| b.len()) > 240 * 1024 {
        return Err(fault("换绑记录容量已满，请先复制并清理旧记录"));
    }
    let reply = host.call("host.state.put", json!({"namespace":"reauth-manager","key":"email-changes","value":value,"expected_version":version}), vec![]).await.map_err(|e| e.into_plugin_fault())?;
    let _: StatePutResult =
        serde_json::from_value(reply.result).map_err(|_| fault("换绑资料保存失败"))?;
    Ok(())
}
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    email_suffix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omni_mail_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    omni_mail_timeout_seconds: Option<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    auto_import_after_change: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_submit_code: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    default_import_group_ids: Vec<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SettingsPatch {
    email_suffix: String,
    #[serde(default)]
    omni_mail_host: Option<String>,
    #[serde(default)]
    omni_mail_timeout_seconds: Option<u8>,
    #[serde(default)]
    auto_import_after_change: Option<bool>,
    #[serde(default)]
    target_mode: Option<String>,
    #[serde(default)]
    auto_submit_code: Option<bool>,
    #[serde(default)]
    default_import_group_ids: Option<Vec<String>>,
}
fn normalize_group_ids(ids: Vec<String>) -> Result<Vec<String>, PluginFault> {
    if ids.len() > 100
        || ids
            .iter()
            .any(|s| s.trim().is_empty() || s.len() > 128 || s.chars().any(char::is_control))
    {
        return Err(fault("默认导入分组参数无效"));
    }
    let mut out: Vec<String> = ids.into_iter().map(|s| s.trim().to_owned()).collect();
    out.sort();
    out.dedup();
    Ok(out)
}
fn normalize_target_mode(value: &str) -> Result<Option<String>, PluginFault> {
    match value.trim() {
        "" | "suffix" => Ok(None),
        "icloud" => Ok(Some("icloud".into())),
        _ => Err(fault("换绑目标模式无效")),
    }
}
pub(crate) fn normalize_suffix(value: &str) -> Result<String, PluginFault> {
    let suffix = value
        .trim()
        .strip_prefix('@')
        .unwrap_or(value.trim())
        .to_ascii_lowercase();
    if suffix.is_empty() {
        return Ok(suffix);
    }
    if suffix.len() > 253
        || !suffix.contains('.')
        || suffix.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(fault(
            "邮箱后缀无效，请填写域名，例如 bb.com，不含邮箱用户名或网址",
        ));
    }
    Ok(suffix)
}
async fn load_settings(host: &HostClient) -> Result<(Settings, Option<u64>), PluginFault> {
    let reply = host
        .call(
            "host.state.get",
            json!({"namespace":"reauth-manager","key":"email-settings"}),
            vec![],
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    let data: StateGetResult =
        serde_json::from_value(reply.result).map_err(|_| fault("邮箱后缀设置读取失败"))?;
    match data.record {
        Some(record) => Ok((
            serde_json::from_value(record.value).map_err(|_| fault("邮箱后缀设置格式无效"))?,
            Some(record.version),
        )),
        None => Ok((Settings::default(), None)),
    }
}
pub async fn settings(host: &HostClient, payload: Option<&[u8]>) -> Result<Value, PluginFault> {
    let (saved, version) = load_settings(host).await?;
    let Some(payload) = payload else {
        return Ok(json!(saved));
    };
    let patch: SettingsPatch =
        serde_json::from_slice(payload).map_err(|_| fault("邮箱后缀设置格式无效"))?;
    let request = Settings {
        email_suffix: normalize_suffix(&patch.email_suffix)?,
        omni_mail_timeout_seconds: patch
            .omni_mail_timeout_seconds
            .or(saved.omni_mail_timeout_seconds),
        omni_mail_host: match patch.omni_mail_host {
            None => saved.omni_mail_host,
            Some(host) if host.trim().is_empty() => None,
            Some(host) => Some(crate::omnimail::normalize_host(&host)?),
        },
        auto_import_after_change: patch
            .auto_import_after_change
            .unwrap_or(saved.auto_import_after_change),
        target_mode: match patch.target_mode {
            None => saved.target_mode,
            Some(mode) => normalize_target_mode(&mode)?,
        },
        // 默认自动提交，仅在显式关闭（false）时写入字段以兼容旧设置对象
        auto_submit_code: match patch.auto_submit_code {
            None => saved.auto_submit_code,
            Some(false) => Some(false),
            Some(true) => None,
        },
        default_import_group_ids: match patch.default_import_group_ids {
            None => saved.default_import_group_ids,
            Some(ids) => normalize_group_ids(ids)?,
        },
    };
    if let Some(seconds) = request.omni_mail_timeout_seconds {
        crate::omnimail::validate_timeout(seconds)?;
    }
    let reply = host.call("host.state.put", json!({"namespace":"reauth-manager","key":"email-settings","value":request,"expected_version":version}), vec![]).await.map_err(|e| e.into_plugin_fault())?;
    let _: StatePutResult =
        serde_json::from_value(reply.result).map_err(|_| fault("邮箱后缀设置保存失败"))?;
    Ok(json!(request))
}
pub(crate) async fn sync_omnimail_host(
    host: &HostClient,
    site: &str,
    timeout_seconds: u8,
) -> Result<(), PluginFault> {
    let (mut saved, version) = load_settings(host).await?;
    let normalized = crate::omnimail::normalize_host(site)?;
    crate::omnimail::validate_timeout(timeout_seconds)?;
    if saved.omni_mail_host.as_deref() == Some(normalized.as_str())
        && saved.omni_mail_timeout_seconds == Some(timeout_seconds)
    {
        return Ok(());
    }
    saved.omni_mail_host = Some(normalized);
    saved.omni_mail_timeout_seconds = Some(timeout_seconds);
    let reply = host.call("host.state.put", json!({"namespace":"reauth-manager","key":"email-settings","value":saved,"expected_version":version}), vec![]).await.map_err(|e| e.into_plugin_fault())?;
    let _: StatePutResult =
        serde_json::from_value(reply.result).map_err(|_| fault("OmniMail 站点同步保存失败"))?;
    Ok(())
}
pub(crate) async fn append_log(
    host: &HostClient,
    request_id: &str,
    message: &str,
) -> Result<(), PluginFault> {
    let (mut records, version) = load(host).await?;
    let Some(record) = records.iter_mut().find(|r| r.request_id == request_id) else {
        return Ok(());
    };
    record.logs.push(crate::diagnostics::lifecycle(message));
    while record.logs.len() > 100 {
        record.logs.remove(0);
    }
    save(host, &records, version).await
}
fn active(record: &Record) -> bool {
    matches!(record.status.as_str(), "running" | "verifying")
}
pub async fn recover(host: &HostClient) -> Result<(), PluginFault> {
    let (mut records, version) = load(host).await?;
    let mut changed = false;
    for record in records.iter_mut().filter(|r| active(r)) {
        record.status = if record.credentials.is_some() {
            "review"
        } else {
            "interrupted"
        }
        .into();
        record.message = "插件已重启，会话已结束，请先核对新旧邮箱，不会自动重试".into();
        record
            .logs
            .push(crate::diagnostics::lifecycle(&record.message));
        while record.logs.len() > 100 {
            record.logs.remove(0);
        }
        changed = true;
    }
    if changed {
        save(host, &records, version).await?;
    }
    Ok(())
}
pub async fn list(host: &HostClient) -> Result<Value, PluginFault> {
    let (records, _) = load(host).await?;
    Ok(
        json!({"records": records.iter().rev().map(|r| json!({"requestId":r.request_id,"sourceAccountId":r.source_account_id,"email":r.email,"newEmail":r.new_email,"status":r.status,"step":r.step,"message":r.message,"createdAt":r.created_at,"hasCredentials":r.credentials.is_some(),"logs":r.logs})).collect::<Vec<_>>()}),
    )
}
pub(crate) async fn import_source(
    host: &HostClient,
    change_id: &str,
) -> Result<(String, String, String, Option<String>), PluginFault> {
    let record = load(host)
        .await?
        .0
        .into_iter()
        .find(|r| r.request_id == change_id && r.status == "success")
        .ok_or_else(|| fault("仅支持已确认成功的换绑记录"))?;
    let id = record
        .source_account_id
        .ok_or_else(|| fault("换绑记录没有关联原账号"))?;
    Ok((id, record.email, record.new_email, record.credentials))
}

fn valid_email(value: &str) -> bool {
    value.len() <= 254
        && value.split('@').count() == 2
        && value.split('@').all(|p| !p.is_empty())
        && !value.contains("----")
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}
async fn verify_target(host: &HostClient, email: &str, new_email: &str) -> Result<(), PluginFault> {
    let settings = load_settings(host).await?.0;
    if settings.target_mode.as_deref() == Some("icloud") {
        if !is_icloud_email(new_email) {
            return Err(fault(
                "当前一键换绑模式为 iCloud 随机隐藏邮箱，新邮箱必须为 @icloud.com 地址",
            ));
        }
        if email.eq_ignore_ascii_case(new_email) {
            return Err(fault("新邮箱不能与原邮箱相同"));
        }
        return Ok(());
    }
    let suffix = normalize_suffix(&settings.email_suffix)?;
    if suffix.is_empty() {
        return Err(fault("请先在一键换绑配置中保存邮箱后缀"));
    }
    let (local, _) = email.split_once('@').ok_or_else(|| fault("原邮箱无效"))?;
    if new_email != format!("{local}@{suffix}") {
        return Err(fault("新邮箱与一键换绑配置不一致，请核对后缀并重新发起"));
    }
    Ok(())
}

pub async fn begin(
    manager: &mut Manager,
    host: &HostClient,
    payload: &[u8],
) -> Result<Value, PluginFault> {
    let mut request: Begin =
        serde_json::from_slice(payload).map_err(|_| fault("换绑参数格式无效"))?;
    request.email = request.email.trim().into();
    request.new_email = request.new_email.trim().into();
    if uuid::Uuid::parse_str(&request.request_id).is_err()
        || !valid_email(&request.email)
        || !valid_email(&request.new_email)
        || request.email.eq_ignore_ascii_case(&request.new_email)
    {
        return Err(fault("请检查新旧邮箱，新旧邮箱不能相同"));
    }
    if !request.proxy_url.is_empty() {
        let p = url::Url::parse(&request.proxy_url).map_err(|_| fault("代理地址无效"))?;
        if !["http", "https", "socks5", "socks5h"].contains(&p.scheme())
            || p.host_str().is_none()
            || p.query().is_some()
            || p.fragment().is_some()
            || p.path() != "/" && !p.path().is_empty()
            || request
                .proxy_url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(fault("请填写完整 HTTP、HTTPS 或 SOCKS5 代理地址"));
        }
    }
    let (queue, _) = host::load(host).await?;
    if !queue.enabled {
        return Err(fault("插件已关闭"));
    }
    let (mut records, version) = load(host).await?;
    if records.iter().any(|r| r.request_id == request.request_id) {
        return list(host).await;
    }
    if manager.email_change.is_some()
        || manager.worker.is_some()
        || queue.jobs.iter().any(|j| j.active())
    {
        return Err(fault("请等待当前任务结束后换绑"));
    }
    if records.len() >= 100 {
        return Err(fault("最多保存 100 条换绑记录，请先复制并清理旧记录"));
    }
    if records.iter().any(|r| {
        ["success", "review"].contains(&r.status.as_str())
            && (r.email.eq_ignore_ascii_case(&request.email)
                || r.new_email.eq_ignore_ascii_case(&request.new_email))
    }) {
        return Err(fault("该邮箱已有成功或待核对记录，请先检查历史记录"));
    }
    let (proxy, proxy_snapshot) = if let Some(source) = &request.source_account {
        if source.id.is_empty()
            || source.id.len() > 256
            || source.id.chars().any(char::is_control)
            || !request.proxy_url.is_empty()
            || !request.outbound_proxy_id.is_empty()
        {
            return Err(fault("从账号列表换绑只能沿用原账号出站设置"));
        }
        verify_target(host, &request.email, &request.new_email).await?;
        let (route, snapshot, account) = source_route(host, &source.id, &request.email).await?;
        if snapshot["endpoint"] != source.endpoint {
            return Err(fault("原账号代理已变化，请刷新账号列表后重试"));
        }
        let (password, secret) = crate::login_from_notes(&account)?;
        request.password = password.into();
        request.totp_secret = secret.into();
        (route, snapshot)
    } else if request.outbound_proxy_id.is_empty() {
        (
            crate::proxies::Route::Local(request.proxy_url.clone()),
            Value::Null,
        )
    } else {
        crate::importing::resolve_login_proxy(host, &request.outbound_proxy_id, &request.proxy_url)
            .await?
    };
    request.totp_secret = request.totp_secret.trim().to_uppercase().replace(' ', "");
    if request.password.is_empty()
        || request.password.contains("----")
        || request.password.chars().any(char::is_control)
        || request.totp_secret.is_empty()
        || !request
            .totp_secret
            .bytes()
            .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c) || c == b'=')
    {
        return Err(fault(if request.source_account.is_some() {
            "请检查原账号备注中的密码和 Base32 2FA 密钥"
        } else {
            "请检查密码和 Base32 2FA 密钥"
        }));
    }
    let credentials = format!(
        "{}----{}----{}",
        request.new_email, request.password, request.totp_secret
    );
    if credentials.len() > 2000 {
        return Err(fault("登录资料过长"));
    }
    manager.runtime.prepare().await?;
    let is_manual = request.source_account.is_none();
    records.push(Record {
        source_account_id: request.source_account.map(|source| source.id),
        request_id: request.request_id.clone(),
        email: request.email.clone(),
        new_email: request.new_email.clone(),
        status: "running".into(),
        step: "login".into(),
        message: "正在登录，换绑确认成功后保存新登录资料".into(),
        created_at: now(),
        credentials: None,
        logs: vec![crate::diagnostics::lifecycle(
            "已核对换绑资料及代理，创建密码与 2FA 登录会话",
        )],
    });
    save(host, &records, version).await?;
    let manual_import = if is_manual {
        Some(ManualImport {
            password: request.password.clone(),
            totp_secret: request.totp_secret.clone(),
            outbound_proxy_id: request.outbound_proxy_id.clone(),
            login_proxy_url: request.proxy_url.clone(),
        })
    } else {
        None
    };
    let worker = manager.runtime.start(json!({"mode":"change_email","email":request.email,"notes":format!("{}----{}----{}",request.email,request.password,request.totp_secret),"newEmail":request.new_email}), proxy, String::new(), Value::Null, request.request_id).await;
    match worker {
        Ok(worker) => {
            manager.email_change = Some(Pending {
                worker,
                credentials,
                proxy_snapshot,
                manual_import,
            })
        }
        Err(error) => {
            let (mut records, version) = load(host).await?;
            if let Some(record) = records.last_mut() {
                record.status = "failed".into();
                record.message = "协议会话启动失败，尚未换绑".into();
                record
                    .logs
                    .push(crate::diagnostics::lifecycle(&record.message));
            }
            save(host, &records, version).await?;
            return Err(error);
        }
    }
    list(host).await
}
pub async fn tick(
    manager: &mut Manager,
    host: &HostClient,
    advance: bool,
) -> Result<Option<AutoImport>, PluginFault> {
    let Some(pending) = manager.email_change.as_mut() else {
        return Ok(None);
    };
    let (mut records, version) = load(host).await?;
    let record = records
        .iter_mut()
        .find(|r| r.request_id == pending.worker.request_id)
        .ok_or_else(|| fault("换绑记录不存在"))?;
    if advance && active(record) {
        pending.worker.forward_requests(host, 900_000).await?;
    }
    let (step, result, closed, logs) = {
        let mut data = pending
            .worker
            .output
            .lock()
            .map_err(|_| fault("换绑状态读取失败"))?;
        (
            data.step.clone(),
            data.result.clone(),
            data.closed,
            std::mem::take(&mut data.logs),
        )
    };
    let had_logs = !logs.is_empty();
    record.logs.extend(logs);
    while record.logs.len() > 100 {
        record.logs.remove(0);
    }
    let old = (
        record.status.clone(),
        record.step.clone(),
        record.message.clone(),
    );
    if !step.is_empty() {
        record.step = step;
    }
    let ended = if let Some(result) = result {
        if result["event"] == "email_complete" {
            record.status = "success".into();
            record.credentials = Some(pending.credentials.clone());
            record.message = "邮箱换绑成功，新邮箱、原密码与原 2FA 密钥已保存".into();
        } else {
            let code = result["code"].as_str().unwrap_or_default();
            record.status = if record.credentials.is_some() {
                "review"
            } else {
                "failed"
            }
            .into();
            record.message = match code {
                "email_begin_rejected" => "发送换绑验证码被拒绝，请检查新邮箱及账号换绑资格",
                "email_verify_rejected" => "上游未确认换绑成功，请核对验证码及新旧邮箱状态",
                "email_verify_uncertain" => "确认请求结果不确定，请检查新旧邮箱，不会自动重试",
                "email_login_mfa_rejected" => {
                    "2FA 验证流程未完成，已停止换绑，未自动回退到邮箱验证码登录"
                }
                "email_login_human" => {
                    "密码验证后上游仍要求额外邮箱验证，已停止换绑，未自动回退到邮箱验证码登录"
                }
                "email_login_password_rejected" => {
                    "上游未通过密码验证，已停止换绑，未自动回退到邮箱验证码登录"
                }
                _ => "登录或发送验证码失败，可能需要额外验证，请核对账号和代理",
            }
            .into();
            if result.get("diagnostic").is_some() {
                record.message = crate::diagnostics::message(&result, &record.message);
            }
            if let Some(status) = result["httpStatus"]
                .as_u64()
                .filter(|s| (100..=599).contains(s))
            {
                record.message.push_str(&format!("（HTTP {status}）"));
            }
        }
        true
    } else if now().saturating_sub(pending.worker.started) > 900_000 || closed {
        record.status = if record.credentials.is_some() {
            "review"
        } else {
            "interrupted"
        }
        .into();
        record.message = "会话已结束或超过 15 分钟，请先核对邮箱，不会自动重试".into();
        true
    } else {
        record.message = match record.step.as_str() {
            "email_code" => "换绑验证码已发送，请输入新邮箱收到的验证码",
            "email_verify" => "正在提交换绑确认，请等待结果",
            "email_begin" => "正在发送新邮箱换绑验证码",
            _ => "正在通过密码和 2FA 登录",
        }
        .into();
        false
    };
    if ended {
        record
            .logs
            .push(crate::diagnostics::lifecycle(&record.message));
    }
    while record.logs.len() > 100 {
        record.logs.remove(0);
    }
    let mut auto_import_id = if ended && record.status == "success" {
        Some((
            record.request_id.clone(),
            record.email.clone(),
            record.new_email.clone(),
            record.source_account_id.is_some(),
        ))
    } else {
        None
    };
    if ended
        || had_logs
        || old
            != (
                record.status.clone(),
                record.step.clone(),
                record.message.clone(),
            )
    {
        save(host, &records, version).await?;
    }
    let manual_ctx = if ended {
        manager.email_change.take().and_then(|p| p.manual_import)
    } else {
        None
    };
    if let Some((change_id, old_email, new_email, has_source)) = auto_import_id.take() {
        let saved_settings = load_settings(host).await?.0;
        if !saved_settings.auto_import_after_change {
            return Ok(None);
        }
        if has_source {
            return Ok(Some(AutoImport::Linked(change_id)));
        }
        // 原邮箱在 CPR 中已登录则更新原账号，未登录则按默认分组新导入
        let matched = match crate::rows(host).await {
            Ok(data) => data["accounts"].as_array().map(|items| {
                items
                    .iter()
                    .filter(|a| {
                        a["email"]
                            .as_str()
                            .is_some_and(|e| e.eq_ignore_ascii_case(&old_email))
                    })
                    .filter_map(|a| {
                        Some((
                            a["id"].as_str()?.to_owned(),
                            a["notesValid"].as_bool().unwrap_or(false),
                        ))
                    })
                    .collect::<Vec<_>>()
            }),
            Err(_) => None,
        };
        match matched.as_deref() {
            Some([(id, true)]) => {
                let (mut records, version) = load(host).await?;
                if let Some(rec) = records.iter_mut().find(|r| r.request_id == change_id) {
                    rec.source_account_id = Some(id.clone());
                    rec.logs.push(crate::diagnostics::lifecycle(
                        "原邮箱已在 CPR 登录，准备自动更新并同步原账号配置",
                    ));
                    save(host, &records, version).await?;
                    return Ok(Some(AutoImport::Linked(change_id)));
                }
            }
            Some([(_, false)]) => {
                let _ = append_log(
                    host,
                    &change_id,
                    "换绑成功：匹配到 CPR 原账号，但其备注格式无效，无法自动同步登录，请补全备注或手动导入新资料",
                )
                .await;
            }
            Some(hits) if hits.len() > 1 => {
                let _ = append_log(
                    host,
                    &change_id,
                    "换绑成功：CPR 中存在多个同邮箱账号，为避免误覆盖未自动登录，请手动确认导入",
                )
                .await;
            }
            Some([]) => {
                if let Some(ctx) = manual_ctx {
                    return Ok(Some(AutoImport::Manual {
                        change_id,
                        email: new_email,
                        password: ctx.password,
                        totp_secret: ctx.totp_secret,
                        outbound_proxy_id: ctx.outbound_proxy_id,
                        login_proxy_url: ctx.login_proxy_url,
                        group_ids: saved_settings.default_import_group_ids,
                    }));
                }
                let _ = append_log(
                    host,
                    &change_id,
                    "换绑成功，原邮箱未在 CPR 登录，但会话上下文已释放，请到「账号导入」使用已保存的新资料导入",
                )
                .await;
            }
            _ => {
                let _ = append_log(
                    host,
                    &change_id,
                    "换绑成功，读取 CPR 账号列表失败，未自动登录，请手动确认导入",
                )
                .await;
            }
        }
    }
    Ok(None)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Action {
    request_id: String,
    #[serde(default)]
    code: String,
}
pub(crate) fn is_icloud_email(address: &str) -> bool {
    address
        .rsplit_once('@')
        .is_some_and(|(_, domain)| {
            matches!(
                domain.trim().to_ascii_lowercase().as_str(),
                "icloud.com" | "me.com" | "mac.com"
            )
        })
}
pub(crate) async fn mail_settings_info(
    host: &HostClient,
) -> Result<(Option<String>, String, u8), PluginFault> {
    let (settings, _) = load_settings(host).await?;
    Ok((
        settings.omni_mail_host,
        settings.email_suffix,
        settings.omni_mail_timeout_seconds.unwrap_or(5),
    ))
}
pub async fn mail_target(
    manager: &Manager,
    host: &HostClient,
    id: &str,
    site: &str,
) -> Result<(String, u64, u8), PluginFault> {
    if !manager
        .email_change
        .as_ref()
        .is_some_and(|p| p.worker.request_id == id)
        || !host::load(host).await?.0.enabled
    {
        return Err(fault("没有进行中的换绑会话"));
    }
    let (settings, _) = load_settings(host).await?;
    let (records, _) = load(host).await?;
    let record = records
        .iter()
        .find(|r| r.request_id == id && r.status == "running" && r.step == "email_code")
        .ok_or_else(|| fault("当前换绑会话无需验证码"))?;
    let domain_ok = is_icloud_email(&record.new_email)
        || record
            .new_email
            .rsplit_once('@')
            .is_some_and(|(_, d)| d.eq_ignore_ascii_case(&settings.email_suffix));
    if settings.omni_mail_host.as_deref() != Some(site) || !domain_ok {
        return Err(fault("OmniMail 授权站点或收件域名与换绑配置不符"));
    }
    Ok((
        record.new_email.clone(),
        record.created_at,
        settings.omni_mail_timeout_seconds.unwrap_or(5),
    ))
}

pub async fn action(
    manager: &mut Manager,
    host: &HostClient,
    path: &str,
    payload: &[u8],
) -> Result<Value, PluginFault> {
    let request: Action = serde_json::from_slice(payload).map_err(|_| fault("换绑操作参数无效"))?;
    let (mut records, version) = load(host).await?;
    let index = records
        .iter()
        .position(|r| r.request_id == request.request_id)
        .ok_or_else(|| fault("换绑记录不存在"))?;
    if path == "api/email-reveal" {
        return Ok(
            json!({"credentials":records[index].credentials.as_ref().ok_or_else(|| fault("尚无已保存的资料"))?}),
        );
    }
    if path == "api/email-delete" {
        if active(&records[index]) {
            return Err(fault("请先取消换绑会话"));
        }
        records.remove(index);
        save(host, &records, version).await?;
        return list(host).await;
    }
    let pending = manager
        .email_change
        .as_mut()
        .filter(|p| p.worker.request_id == request.request_id)
        .ok_or_else(|| fault("换绑会话已结束"))?;
    if path == "api/email-cancel" {
        records[index].status = if records[index].credentials.is_some() {
            "review"
        } else {
            "cancelled"
        }
        .into();
        records[index].message = "会话已取消，已发送的请求无法撤回，请核对邮箱状态".into();
        let entry = crate::diagnostics::lifecycle(&records[index].message);
        records[index].logs.push(entry);
        save(host, &records, version).await?;
        manager.email_change.take();
        return list(host).await;
    }
    if !host::load(host).await?.0.enabled {
        return Err(fault("插件已关闭"));
    }
    if let Some(id) = &records[index].source_account_id {
        verify_target(host, &records[index].email, &records[index].new_email).await?;
        let (_, current, _) = source_route(host, id, &records[index].email).await?;
        if current != pending.proxy_snapshot {
            return Err(fault("原账号代理已变化，请取消会话后重新发起"));
        }
    } else if !pending.proxy_snapshot.is_null() {
        let proxies = crate::importing::options(host).await?;
        if !proxies["proxies"].as_array().is_some_and(|items| {
            items.iter().any(|p| {
                p["id"] == pending.proxy_snapshot["id"]
                    && p["enabled"] == true
                    && p["endpoint"] == pending.proxy_snapshot["endpoint"]
                    && p["revision"] == pending.proxy_snapshot["revision"]
            })
        }) {
            return Err(fault("所选平台代理已禁用或发生变化，请取消会话后重新选择"));
        }
    }
    let step = pending
        .worker
        .output
        .lock()
        .map_err(|_| fault("换绑状态读取失败"))?
        .step
        .clone();
    if step != "email_code"
        || records[index].step == "code_submitted"
        || records[index].status == "verifying"
    {
        return Err(fault("当前未等待验证码或验证码已经提交"));
    }
    if request.code.len() != 6 || !request.code.bytes().all(|c| c.is_ascii_digit()) {
        return Err(fault("请输入六位邮箱验证码"));
    }
    // 先保存待核对资料，再发送不可撤销的确认，重启或响应丢失时仍可取回
    if step == "email_code" {
        records[index].credentials = Some(pending.credentials.clone());
        records[index].status = "verifying".into();
    }
    records[index].step = "code_submitted".into();
    records[index].logs.push(crate::diagnostics::lifecycle(
        "已保存待核对的新登录资料，即将提交新邮箱换绑确认",
    ));
    save(host, &records, version).await?;
    let bytes =
        serde_json::to_vec(&json!({"code":request.code})).map_err(|_| fault("验证码编码失败"))?;
    // 发送前清除旧等待阶段，避免覆盖子进程随后发出的新验证码提示
    pending
        .worker
        .output
        .lock()
        .map_err(|_| fault("换绑状态读取失败"))?
        .step = "running".into();
    let stdin = pending
        .worker
        .input
        .as_mut()
        .ok_or_else(|| fault("换绑会话不可用"))?;
    stdin
        .write_all(&bytes)
        .await
        .map_err(|_| fault("验证码提交结果不确定，请核对邮箱"))?;
    stdin
        .write_all(b"\n")
        .await
        .map_err(|_| fault("验证码提交结果不确定，请核对邮箱"))?;
    list(host).await
}
pub async fn cancel(manager: &mut Manager, host: &HostClient) -> Result<(), PluginFault> {
    if let Some(pending) = manager.email_change.as_ref() {
        let payload = serde_json::to_vec(&json!({"requestId":pending.worker.request_id}))
            .map_err(|_| fault("取消参数无效"))?;
        action(manager, host, "api/email-cancel", &payload).await?;
    }
    Ok(())
}
