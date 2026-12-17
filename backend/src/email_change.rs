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
    password: String,
    totp_secret: String,
    new_email: String,
    proxy_url: String,
    #[serde(default)]
    outbound_proxy_id: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    request_id: String,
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
}
fn normalize_suffix(value: &str) -> Result<String, PluginFault> {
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
    let mut request: Settings =
        serde_json::from_slice(payload).map_err(|_| fault("邮箱后缀设置格式无效"))?;
    request.email_suffix = normalize_suffix(&request.email_suffix)?;
    let reply = host.call("host.state.put", json!({"namespace":"reauth-manager","key":"email-settings","value":request,"expected_version":version}), vec![]).await.map_err(|e| e.into_plugin_fault())?;
    let _: StatePutResult =
        serde_json::from_value(reply.result).map_err(|_| fault("邮箱后缀设置保存失败"))?;
    Ok(json!(request))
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
        json!({"records": records.iter().rev().map(|r| json!({"requestId":r.request_id,"email":r.email,"newEmail":r.new_email,"status":r.status,"step":r.step,"message":r.message,"createdAt":r.created_at,"hasCredentials":r.credentials.is_some(),"logs":r.logs})).collect::<Vec<_>>()}),
    )
}
fn valid_email(value: &str) -> bool {
    value.len() <= 254
        && value.split('@').count() == 2
        && value.split('@').all(|p| !p.is_empty())
        && !value.contains("----")
        && !value.chars().any(|c| c.is_whitespace() || c.is_control())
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
    request.totp_secret = request.totp_secret.trim().to_uppercase().replace(' ', "");
    if uuid::Uuid::parse_str(&request.request_id).is_err()
        || !valid_email(&request.email)
        || !valid_email(&request.new_email)
        || request.email.eq_ignore_ascii_case(&request.new_email)
        || request.password.is_empty()
        || request.password.contains("----")
        || request.password.chars().any(char::is_control)
        || request.totp_secret.is_empty()
        || !request
            .totp_secret
            .bytes()
            .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c) || c == b'=')
    {
        return Err(fault(
            "请检查新旧邮箱、密码和 Base32 2FA 密钥，新旧邮箱不能相同",
        ));
    }
    let credentials = format!(
        "{}----{}----{}",
        request.new_email, request.password, request.totp_secret
    );
    if credentials.len() > 2000 {
        return Err(fault("登录资料过长"));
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
    manager.runtime.prepare().await?;
    let (proxy, proxy_snapshot) = if request.outbound_proxy_id.is_empty() {
        (
            crate::proxies::Route::Local(request.proxy_url.clone()),
            Value::Null,
        )
    } else {
        crate::importing::resolve_login_proxy(host, &request.outbound_proxy_id, &request.proxy_url)
            .await?
    };
    records.push(Record {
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
    let worker = manager.runtime.start(json!({"mode":"change_email","email":request.email,"notes":format!("{}----{}----{}",request.email,request.password,request.totp_secret),"newEmail":request.new_email}), proxy, String::new(), Value::Null, request.request_id).await;
    match worker {
        Ok(worker) => {
            manager.email_change = Some(Pending {
                worker,
                credentials,
                proxy_snapshot,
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
) -> Result<(), PluginFault> {
    let Some(pending) = manager.email_change.as_mut() else {
        return Ok(());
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
    if ended {
        manager.email_change.take();
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Action {
    request_id: String,
    #[serde(default)]
    code: String,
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
    if !pending.proxy_snapshot.is_null() {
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
