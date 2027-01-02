//! 管理接口、授权队列与宿主生命周期的组合

mod automation;
mod degrade_cycle;
mod diagnostics;
mod email_change;
mod host;
mod importing;
mod log_archive;
mod logout;
mod metrics;
mod omnimail;
mod proxies;
mod proxy_http;
mod recovery;
mod scheduling;
mod worker;

use gateway_plugin_sdk::{
    Manifest, PluginFault,
    call::management::*,
    client::{
        Empty, HostClient, PluginBuilder, PluginSession, SessionConfig, SessionError, TypedCall,
        TypedReply, methods,
    },
};
use host::{admin, fault, now, query};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;

const JOB_TIMEOUT_MS: u64 = 420000;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Job {
    request_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    change_request_id: Option<String>,
    account_id: String,
    status: String,
    step: String,
    message: String,
    started_at: Option<u64>,
    finished_at: Option<u64>,
    #[serde(default)]
    workspace_choices: Vec<WorkspaceChoice>,
    #[serde(default)]
    force_workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    selection_original_workspace_id: Option<String>,
    #[serde(default)]
    free_fallback: bool,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    automatic: bool,
    #[serde(default)]
    logs: Vec<diagnostics::LogEntry>,
    #[serde(default)]
    label: String,
}
#[derive(Clone, Serialize, Deserialize)]
struct WorkspaceChoice {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}
impl Job {
    fn queued(request_id: String, account_id: String, automatic: bool) -> Self {
        Self {
            request_id,
            change_request_id: None,
            account_id,
            status: "queued".into(),
            step: "queued".into(),
            message: String::new(),
            started_at: None,
            finished_at: None,
            workspace_choices: vec![],
            force_workspace_id: None,
            selection_original_workspace_id: None,
            free_fallback: false,
            kind: "reauth".into(),
            automatic,
            logs: vec![diagnostics::lifecycle("任务已排队")],
            label: String::new(),
        }
    }
    fn active(&self) -> bool {
        matches!(self.status.as_str(), "queued" | "running")
    }
    fn trim_logs(&mut self) {
        let mut bytes: usize = self.logs.iter().map(|entry| entry.message.len()).sum();
        while self.logs.len() > 100 || bytes > 12288 {
            bytes -= self.logs.remove(0).message.len();
        }
    }
    fn log(&mut self, message: &str) {
        self.logs.push(diagnostics::lifecycle(message));
        self.trim_logs();
    }
    fn finish(&mut self, status: &str, message: &str) {
        self.status = status.into();
        self.message = message.into();
        self.step = status.into();
        self.finished_at = Some(now());
        self.log(message);
    }
}
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EmailCodePolicy {
    #[default]
    Wait,
    Stop,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Queue {
    jobs: Vec<Job>,
    #[serde(default = "default_enabled")]
    enabled: bool,
    #[serde(default)]
    automation: automation::Automation,
    #[serde(default, rename = "emailCodePolicy")]
    email_code_policy: EmailCodePolicy,
    #[serde(flatten)]
    scheduling: scheduling::Policy,
    #[serde(default)]
    last_scan_at: u64,
    #[serde(default)]
    auto_attempts: std::collections::BTreeMap<String, automation::Attempt>,
}
fn trim_log_history(queue: &mut Queue) {
    // 宿主单条私有状态上限为 256 KiB，按完整状态大小清理较早日志
    for job in &mut queue.jobs {
        job.trim_logs();
    }
    let mut size = serde_json::to_vec(queue).map_or(usize::MAX, |bytes| bytes.len());
    for job in &mut queue.jobs {
        if size <= 256 * 1024 {
            break;
        }
        let bytes = serde_json::to_vec(&job.logs).map_or(2, |bytes| bytes.len());
        job.logs.clear();
        size = size.saturating_sub(bytes.saturating_sub(2));
    }
    // 大量工作区候选等元数据也计入额度，保留所有活动任务及自动重试阻止记录
    while size > 256 * 1024 {
        let Some(position) = queue.jobs.iter().position(|job| !job.active()) else {
            break;
        };
        queue.jobs.remove(position);
        size = serde_json::to_vec(queue).map_or(usize::MAX, |bytes| bytes.len());
    }
}
fn trim_jobs(queue: &mut Queue) {
    let mut completed = queue.jobs.iter().filter(|j| !j.active()).count();
    queue.jobs.retain(|j| {
        if !j.active() && completed > 100 {
            completed -= 1;
            false
        } else {
            true
        }
    });
}
fn default_enabled() -> bool {
    true
}
impl Default for Queue {
    fn default() -> Self {
        Self {
            jobs: vec![],
            enabled: true,
            automation: automation::Automation::default(),
            email_code_policy: EmailCodePolicy::default(),
            scheduling: scheduling::Policy::default(),
            last_scan_at: 0,
            auto_attempts: Default::default(),
        }
    }
}
struct Manager {
    runtime: worker::Runtime,
    worker: Option<worker::Worker>,
    recovered: bool,
    imports: std::collections::BTreeMap<String, importing::Import>,
    email_change: Option<email_change::Pending>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Submit {
    account_ids: Vec<String>,
    request_id: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LogoutSubmit {
    account_ids: Vec<String>,
    request_id: String,
    confirmation: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Cancel {
    request_id: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReauthEmailCode {
    request_id: String,
    code: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ImportPhone {
    request_id: String,
    action: PhoneAction,
    value: String,
    #[serde(default)]
    attempt: u32,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum PhoneAction {
    Send,
    Verify,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    enabled: bool,
    automation: Option<automation::Automation>,
    email_code_policy: Option<EmailCodePolicy>,
    enable_after_reauth: Option<bool>,
    enable_after_logout_reauth: Option<bool>,
    enable_after_review_reauth: Option<bool>,
    enable_after_free_fallback: Option<bool>,
    enable_after_workspace_change: Option<bool>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ForceSubmit {
    source_request_id: String,
    workspace_id: String,
    request_id: String,
    confirmation: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FreeFallbackSubmit {
    source_request_id: String,
    request_id: String,
    confirmation: String,
}

fn workspace_choices(output: &Value) -> Vec<WorkspaceChoice> {
    let Some(items) = output["workspaces"].as_array() else {
        return vec![];
    };
    if items.len() > 30 {
        return vec![];
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut choices = vec![];
    for item in items {
        let Some(id) = item["id"].as_str() else {
            return vec![];
        };
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            || !seen.insert(id)
        {
            return vec![];
        }
        let name = item["name"]
            .as_str()
            .map(|n| n.trim().chars().take(80).collect::<String>())
            .filter(|n| !n.is_empty());
        choices.push(WorkspaceChoice {
            id: id.into(),
            name,
        });
    }
    choices
}

fn registration() -> ManagementRegistration {
    ManagementRegistration {
        routes: [
            ("GET", "api/ops-summary"),
            ("GET", "api/ops-focus"),
            ("POST", "api/ops-focus"),
            ("GET", "api/accounts"),
            ("GET", "api/jobs"),
            ("GET", "api/options"),
            ("POST", "api/import"),
            ("POST", "api/import-batch"),
            ("POST", "api/import-phone"),
            ("GET", "api/email-changes"),
            ("GET", "api/email-settings"),
            ("POST", "api/email-settings"),
            ("POST", "api/omnimail-check"),
            ("POST", "api/omnimail-session"),
            ("POST", "api/email-begin"),
            ("POST", "api/email-code"),
            ("POST", "api/email-cancel"),
            ("POST", "api/email-reveal"),
            ("POST", "api/email-delete"),
            ("POST", "api/config"),
            ("POST", "api/submit"),
            ("POST", "api/reauth-email-code"),
            ("POST", "api/logout"),
            ("POST", "api/cancel"),
            ("POST", "api/tick"),
            ("POST", "api/runtime-check"),
            ("POST", "api/workspace-detect"),
            ("POST", "api/force-submit"),
            ("POST", "api/free-fallback"),
            ("GET", "api/degrade-cycles"),
            ("POST", "api/degrade-config"),
            ("POST", "api/degrade-event"),
            ("POST", "api/degrade-action"),
            ("POST", "api/degrade-import"),
            ("GET", "api/logs"),
            ("POST", "api/log-detail"),
            ("POST", "api/logs-clear"),
        ]
        .into_iter()
        .map(|(m, p)| ManagementRoute {
            method: m.into(),
            path: p.into(),
            request_content_types: if m == "GET" {
                vec![]
            } else {
                vec!["application/json".into()]
            },
            response_content_types: vec!["application/json".into()],
        })
        .collect(),
        resources: ["web/index.html", "web/app.js", "web/app.css"]
            .into_iter()
            .map(|p| ManagementResource {
                path: p.into(),
                public: false,
            })
            .collect(),
        pages: vec![ManagementPage {
            id: "reauth-manager".into(),
            title: "账号重新授权".into(),
            description: Some("重新授权、参数配置与账号导入".into()),
            entry: "web/index.html".into(),
            icon: None,
        }],
        callbacks: vec![],
    }
}
fn eligible(a: &Value) -> bool {
    a["provider"] == "openai" && a["authenticationKind"] == "oauth"
}
fn login_from_notes(a: &Value) -> Result<(&str, &str), PluginFault> {
    let invalid = || fault("请检查原账号备注，格式应为 原邮箱----密码----2FA 密钥");
    let notes = a["notes"].as_str().ok_or_else(invalid)?;
    let mut parts = notes.trim().split("----");
    let email = parts.next().ok_or_else(invalid)?.trim();
    let password = parts.next().ok_or_else(invalid)?;
    let secret = parts.next().ok_or_else(invalid)?.trim();
    if parts.next().is_some()
        || !a["email"]
            .as_str()
            .is_some_and(|s| email.eq_ignore_ascii_case(s))
        || password.is_empty()
        || secret.is_empty()
        || notes.contains(['\r', '\n', '\0'])
    {
        return Err(invalid());
    }
    Ok((password, secret))
}
fn notes_valid(a: &Value) -> bool {
    login_from_notes(a).is_ok()
}
fn settings(a: &Value) -> Value {
    // Snapshot configuration only. CPR's quota.windows contains live observations.
    json!({
        "id":a["id"], "email":a["email"], "name":a["name"], "enabled":a["enabled"],
        "notes":a["notes"], "groups":a["groups"], "proxy":a["outboundProxyEndpoint"],
        "proxyBinding":a["_proxyBinding"], "weight":a["weight"],
        "concurrencyLimit":a["concurrencyLimit"], "modelAccess":a["modelAccess"],
        "quotaLimits":a["quotaLimits"], "quotaSettings":a["quotaSettings"],
        "autoUseQuotaCredits":a["autoUseQuotaCredits"], "scheduleDuty":a["scheduleDuty"],
        "platformIcon":a["platformIcon"], "accountId":a["accountId"],
        "userId":a["userId"], "planType":a["planType"]
    })
}
fn require_idle(a: &Value) -> Result<(), PluginFault> {
    match a["capacity"]["usedSlots"].as_u64() {
        Some(0) => Ok(()),
        Some(used) => Err(fault(&format!(
            "账号当前有 {used} 个在途请求，已停止操作，请空闲后重试"
        ))),
        None => Err(fault(
            "无法读取账号实时并发状态，已停止操作，请检查宿主运行状态后重试",
        )),
    }
}
async fn account_detail(host: &HostClient, id: &str) -> Result<Value, PluginFault> {
    let data = admin(
        host,
        "GET",
        &query("/api/admin/accounts/detail", &[("accountId", id)]),
        None,
    )
    .await?;
    let a = data["account"].clone();
    if a["id"] != id || !eligible(&a) {
        return Err(fault("该账号不是适用的 OpenAI OAuth 账号"));
    }
    Ok(a)
}
async fn detail(host: &HostClient, id: &str) -> Result<Value, PluginFault> {
    let mut a = account_detail(host, id).await?;
    let reply = host
        .call(
            "host.auth.get_runtime",
            json!({}),
            serde_json::to_vec(&json!({"account_id":id})).map_err(|_| fault("账号参数无效"))?,
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    let runtime: Value =
        serde_json::from_slice(&reply.payload).map_err(|_| fault("账号凭据版本读取失败"))?;
    if runtime["account_id"] != id
        || runtime["provider_id"] != "openai"
        || !runtime["credential_revision"].is_u64()
    {
        return Err(fault("账号凭据版本匹配失败"));
    }
    a["_credentialRevision"] = runtime["credential_revision"].clone();
    a["_credentialState"] = runtime["credential_state"].clone();
    a["_accessTokenExpiresAtMs"] = runtime["access_token_expires_at_ms"].clone();
    a["_proxyBinding"] = proxies::binding(host, &a).await?;
    Ok(a)
}
async fn load_quota_subscriptions(
    host: &HostClient,
) -> std::collections::BTreeMap<String, Value> {
    let mut map = std::collections::BTreeMap::new();
    let mut offset: usize = 0;
    let mut snapshot_at: Option<i64> = None;
    for _ in 0..50u8 {
        let path = match snapshot_at {
            Some(at) => format!(
                "/api/admin/plugins/personal.quota-manager/management/api/ops/accounts?offset={offset}&at={at}"
            ),
            None => format!(
                "/api/admin/plugins/personal.quota-manager/management/api/ops/accounts?offset={offset}"
            ),
        };
        let Ok(data) = admin(host, "GET", &path, None).await else {
            break;
        };
        if snapshot_at.is_none() {
            snapshot_at = data["at"].as_i64();
        }
        let Some(items) = data["items"].as_array() else {
            break;
        };
        if items.is_empty() {
            break;
        }
        for item in items {
            let Some(id) = item["id"].as_str().filter(|s| !s.is_empty()) else {
                continue;
            };
            let sub = &item["subscription"];
            let expires_at = sub["expiresAt"]
                .as_i64()
                .or_else(|| item["expires"].as_i64());
            let grace_ends_at = sub["graceEndsAt"].as_i64();
            let is_delinquent = sub["isDelinquent"].as_bool();
            let will_renew = sub["willRenew"].as_bool();
            let observed_at = sub["observedAt"].as_i64();
            if expires_at.is_none()
                && grace_ends_at.is_none()
                && is_delinquent.is_none()
                && observed_at.is_none()
            {
                continue;
            }
            let mut info = serde_json::Map::new();
            if let Some(v) = expires_at {
                info.insert("expiresAt".into(), json!(v));
            }
            if let Some(v) = grace_ends_at {
                info.insert("graceEndsAt".into(), json!(v));
            }
            if let Some(v) = is_delinquent {
                info.insert("isDelinquent".into(), json!(v));
            }
            if let Some(v) = will_renew {
                info.insert("willRenew".into(), json!(v));
            }
            if let Some(v) = observed_at {
                info.insert("observedAt".into(), json!(v));
            }
            map.insert(id.to_owned(), Value::Object(info));
        }
        offset = offset.saturating_add(items.len());
        if data["total"]
            .as_u64()
            .is_some_and(|total| offset as u64 >= total)
        {
            break;
        }
    }
    map
}
async fn rows_with_subscriptions(host: &HostClient) -> Result<Value, PluginFault> {
    let mut data = rows(host).await?;
    let subs = load_quota_subscriptions(host).await;
    if !subs.is_empty()
        && let Some(accounts) = data["accounts"].as_array_mut()
    {
        for account in accounts {
            if let Some(id) = account["id"].as_str()
                && let Some(sub) = subs.get(id)
            {
                account["subscription"] = sub.clone();
            }
        }
    }
    Ok(data)
}
async fn rows(host: &HostClient) -> Result<Value, PluginFault> {
    let mut rows = vec![];
    for page in 1..=100u16 {
        let data = admin(
            host,
            "GET",
            &format!("/api/admin/accounts?provider=openai&page={page}&pageSize=100"),
            None,
        )
        .await?;
        let items = data["items"]
            .as_array()
            .ok_or_else(|| fault("账号列表格式无效"))?;
        for a in items.iter().filter(|a| eligible(a)) {
            let groups = a["groups"]
                .as_array()
                .ok_or_else(|| fault("账号分组格式无效"))?
                .iter()
                .map(
                    |group| match (group["id"].as_str(), group["name"].as_str()) {
                        (Some(id), Some(name)) => Ok(json!({"id":id,"name":name})),
                        _ => Err(fault("账号分组格式无效")),
                    },
                )
                .collect::<Result<Vec<_>, _>>()?;
            rows.push(json!({"id":a["id"],"name":a["name"],"email":a["email"],"enabled":a["enabled"],"planType":a["planType"],"status":a["status"],"accessTokenExpiresAt":a["accessTokenExpiresAt"],"addedAt":a["addedAt"],"updatedAt":a["updatedAt"],"proxy":a["outboundProxyEndpoint"],"notesValid":notes_valid(a),"groups":groups,"workspaceId":a["accountId"]}));
        }
        if items.len() < 100 {
            return Ok(json!({"accounts":rows}));
        }
    }
    Err(fault("账号超过本次读取上限"))
}
fn protocol_error(code: &str) -> &'static str {
    match code {
        "account" => "上游报告账号状态异常",
        "phone" => "手机验证未完成",
        "credentials" => "备注格式、邮箱或 2FA 密钥无效",
        "password" => "邮箱或密码错误，请检查原账号备注",
        "mfa" => "2FA 流程未完成，协议未提供具体原因，不能仅凭此提示判断密钥错误",
        "human" => "上游要求人工验证，请手动完成授权",
        "workspace" => "无法匹配原账号工作区，已停止写回",
        "fallback_identity" => "无法确认同一用户的 Free 工作区，已停止写回",
        "authorization" => "RS 授权链接格式无效，尚未发起账号登录",
        "state" => "OAuth state 校验失败，已停止写回",
        "proxy" => "原账号代理连接失败",
        "limited" => "上游登录限流，请稍后手动重试",
        _ => "协议登录未完成，协议未提供具体失败阶段，未自动重试",
    }
}
impl Manager {
    // 发码错误仅附加到管理页面响应，不写入持久化队列或日志
    fn attach_sms_feedback(&self, jobs: &mut Value) -> Result<(), PluginFault> {
        let jobs = jobs
            .as_array_mut()
            .ok_or_else(|| fault("任务列表格式无效"))?;
        for job in jobs.iter_mut().filter(|job| job["kind"] == "import") {
            if job["status"] == "running"
                && let Some(current) = self
                    .worker
                    .as_ref()
                    .filter(|w| job["requestId"] == w.request_id)
            {
                let output = current
                    .output
                    .lock()
                    .map_err(|_| fault("协议进度读取失败"))?;
                if matches!(
                    output.step.as_str(),
                    "import_phone"
                        | "import_sms_sending"
                        | "import_sms_code"
                        | "import_sms_verifying"
                ) {
                    job["step"] = json!(output.step);
                    if let Some(error) = &output.sms_error {
                        job["smsError"] = json!(error);
                        job["phoneAttempt"] = json!(output.phone_attempt);
                    }
                }
            }
        }
        Ok(())
    }

    fn login_worker(
        &mut self,
        queue: &Queue,
        request_id: &str,
        kind: &str,
    ) -> Result<&mut worker::Worker, PluginFault> {
        if !queue.enabled
            || !queue.jobs.iter().any(|job| {
                job.request_id == request_id && job.kind == kind && job.status == "running"
            })
        {
            return Err(fault("授权会话已结束"));
        }
        self.worker
            .as_mut()
            .filter(|worker| {
                worker.request_id == request_id
                    && now().saturating_sub(worker.started) <= JOB_TIMEOUT_MS
            })
            .ok_or_else(|| fault("授权会话已结束"))
    }

    async fn recover(&mut self, host: &HostClient) -> Result<(), PluginFault> {
        if self.recovered {
            return Ok(());
        }
        email_change::recover(host).await?;
        let (mut queue, version) = host::load(host).await?;
        let mut changed = queue.migrate_logout_holds();
        let mut interrupted = Vec::new();
        for job in &mut queue.jobs {
            if job.active() {
                job.finish("interrupted", "插件进程已重启，请先检查原账号后手动重试");
                if !matches!(job.kind.as_str(), "import" | "workspace") {
                    queue
                        .auto_attempts
                        .insert(job.account_id.clone(), automation::Attempt::BLOCK);
                }
                interrupted.push(job.clone());
                changed = true;
            }
        }
        if changed {
            host::save(host, &queue, version).await?;
            log_archive::record_many(host, &interrupted).await;
        }
        self.recovered = true;
        Ok(())
    }
    async fn maybe_auto_import(
        &mut self,
        host: &HostClient,
        auto_import: Option<email_change::AutoImport>,
    ) -> Result<bool, PluginFault> {
        let Some(auto_import) = auto_import else {
            return Ok(false);
        };
        let change_id = auto_import.change_id().to_owned();
        let (queue, version) = host::load(host).await?;
        if !queue.enabled {
            let _ = email_change::append_log(
                host,
                &change_id,
                "换绑成功，但插件已关闭，未自动登录",
            )
            .await;
            return Ok(false);
        }
        let (payload, ok_note) = match auto_import {
            email_change::AutoImport::Linked(id) => (
                serde_json::to_vec(&json!({
                    "requestId": uuid::Uuid::new_v4().to_string(),
                    "changeRequestId": id,
                }))
                .map_err(|_| fault("自动登录请求编码失败"))?,
                "已自动发起新邮箱登录并同步原账号配置".to_owned(),
            ),
            email_change::AutoImport::Manual {
                email,
                password,
                totp_secret,
                outbound_proxy_id,
                login_proxy_url,
                group_ids,
                ..
            } => {
                const DEFAULT_MODELS: &[&str] = &[
                    "gpt-6.2-sol",
                    "gpt-6.1-sol",
                    "gpt-5.6-sol",
                    "gpt-6.3-astra",
                    "gpt-6.2-astra",
                    "gpt-6-astra",
                    "gpt-5.6-terra",
                    "gpt-6.1-terra",
                    "gpt-6-sol",
                    "codex-auto-review",
                ];
                let count = group_ids.len();
                let body = json!({
                    "requestId": uuid::Uuid::new_v4().to_string(),
                    "email": email,
                    "password": password,
                    "totpSecret": totp_secret,
                    "name": email,
                    "workspaceId": "",
                    "transport": "prefer_websocket",
                    "outboundProxyId": outbound_proxy_id,
                    "loginProxyUrl": login_proxy_url,
                    "saveLoginNotes": true,
                    "settings": {
                        "notes": "",
                        "enabled": true,
                        "concurrencyLimit": null,
                        "weight": 5,
                        "modelAccess": { "mode": "allowlist", "models": DEFAULT_MODELS },
                        "groupIds": group_ids,
                    }
                });
                (
                    serde_json::to_vec(&body).map_err(|_| fault("自动导入请求编码失败"))?,
                    format!("原邮箱未在 CPR 登录，已自动新导入账号（分组 {count} 个）"),
                )
            }
        };
        let note = if self.worker.is_some() || queue.jobs.iter().any(Job::active) {
            "换绑成功，当前有其他任务执行中，请完成后手动导入或点击「确认导入并同步配置」".to_owned()
        } else {
            match importing::submit(self, host, &payload, queue, version).await {
                Ok(_) => ok_note,
                Err(e) => format!("换绑成功，但自动登录未启动：{}，请手动导入", e.message),
            }
        };
        let _ = email_change::append_log(host, &change_id, &note).await;
        Ok(true)
    }
    async fn tick(&mut self, host: &HostClient) -> Result<(), PluginFault> {
        self.recover(host).await?;
        let auto_import_id = email_change::tick(self, host, true).await?;
        if self.email_change.is_some() {
            return Ok(());
        }
        if self.maybe_auto_import(host, auto_import_id).await? {
            return Ok(());
        }
        let (mut queue, mut version) = host::load(host).await?;
        self.imports
            .retain(|id, _| queue.jobs.iter().any(|j| j.request_id == *id && j.active()));
        if !queue.enabled {
            return Ok(());
        }
        if self.worker.is_none() {
            let _ = degrade_cycle::tick(host, &queue).await;
            let refreshed = host::load(host).await?;
            queue = refreshed.0;
            version = refreshed.1;
        }
        if self.worker.is_none()
            && let Ok(true) = automation::scan(host, &mut queue).await
        {
            host::save(host, &queue, version).await?;
            let loaded = host::load(host).await?;
            return self.start_queued(host, loaded.0, loaded.1).await;
        }
        if let Some(current) = self.worker.as_mut()
            && queue
                .jobs
                .iter()
                .any(|job| job.request_id == current.request_id && job.status == "running")
        {
            current.forward_requests(host, JOB_TIMEOUT_MS).await?;
        }
        if let Some(mut current) = self.worker.take() {
            let (output, logs) = {
                let mut data = current
                    .output
                    .lock()
                    .map_err(|_| fault("协议结果读取失败"))?;
                (data.result.take(), std::mem::take(&mut data.logs))
            };
            let position = queue
                .jobs
                .iter()
                .position(|j| j.request_id == current.request_id);
            let Some(position) = position else {
                return Err(fault("任务状态发生冲突，已停止协议进程"));
            };
            let scheduling = queue.scheduling_decision(
                &queue.jobs[position],
                &current.snapshot,
                output.as_ref().and_then(|result| result["event"].as_str()),
            );
            let job = &mut queue.jobs[position];
            job.logs.extend(logs);
            job.trim_logs();
            let transient = output.as_ref().is_some_and(automation::transient);
            if let Some(output) = output {
                job.log("协议进程已返回结果，开始核对账号与宿主操作");
                if job.kind == "logout" {
                    logout::finish(host, job, &current, &output).await;
                } else if job.kind == "import" {
                    importing::finish(host, job, &current, &output).await;
                } else if job.kind == "workspace" && output["event"] != "error" {
                    if output["event"] == "workspace_choices" {
                        job.workspace_choices = workspace_choices(&output);
                    }
                    if job.workspace_choices.is_empty() {
                        job.finish("failed", "上游会话未提供可选工作区");
                    } else {
                        job.finish("success", "已检测工作区，请在操作栏选择");
                        job.step = "workspace_detected".into();
                    }
                } else if output["event"] == "complete" {
                    if job.force_workspace_id.is_some()
                        || job.selection_original_workspace_id.is_some()
                    {
                        job.finish("review", "指定工作区授权返回类型不匹配，未写回");
                        queue
                            .auto_attempts
                            .insert(job.account_id.clone(), automation::Attempt::BLOCK);
                        host::save(host, &queue, version).await?;
                        return Ok(());
                    }
                    job.workspace_choices = workspace_choices(&output);
                    job.step = "saving".into();
                    let result=async {
                        let latest=detail(host,&job.account_id).await?;
                        recovery::unchanged(&latest, &current.snapshot, &current.snapshot["settings"])?;
                        let callback=output["callbackUrl"].as_str().ok_or_else(||fault("协议回调格式无效"))?;
                        let done=admin(host,"POST","/api/admin/accounts/oauth/complete",Some(json!({"provider":"openai","flowId":current.flow,"callbackUrl":callback}))).await?;
                        if done["accountId"]!=job.account_id{return Err(fault("RS 写回账号与原账号不一致，请人工核对").into())}
                        let after=detail(host,&job.account_id).await?;
                        if settings(&after)!=current.snapshot["settings"]{return Err(fault("授权已提交，但账号配置校验不一致，请人工核对").into())}
                        if after["status"]=="error"||!after["hasRefreshToken"].as_bool().unwrap_or(false){return Err(fault("授权已提交，但账号状态尚未恢复，请人工核对").into())}
                        Ok::<_,recovery::WriteError>(after)
                    }.await;
                    match result {
                        Ok(verified) => {
                            scheduling::finish(
                                host,
                                job,
                                &verified,
                                scheduling,
                                "新授权已写回原账号，配置校验通过",
                            )
                            .await
                        }
                        Err(error) => automation::write_error(job, error, true),
                    }
                } else if output["event"] == "free_fallback"
                    || output["event"] == "forced_workspace"
                    || output["event"] == "forced_free"
                    || output["event"] == "original_workspace"
                {
                    job.workspace_choices = workspace_choices(&output);
                    job.step = "saving".into();
                    let forced = output["event"] == "forced_workspace";
                    let forced_free = output["event"] == "forced_free";
                    let original_workspace = output["event"] == "original_workspace";
                    if (forced
                        && (job.force_workspace_id.as_deref() != output["workspaceId"].as_str()
                            || job.force_workspace_id.is_none()))
                        || (!forced && job.force_workspace_id.is_some())
                        || job
                            .selection_original_workspace_id
                            .as_ref()
                            .is_some_and(|id| {
                                job.force_workspace_id.is_none()
                                    && (!original_workspace || output["workspaceId"] != id.as_str())
                            })
                        || (forced_free && !job.free_fallback)
                    {
                        job.finish("review", "工作区与管理员确认不一致，未写回");
                        queue
                            .auto_attempts
                            .insert(job.account_id.clone(), automation::Attempt::BLOCK);
                        host::save(host, &queue, version).await?;
                        return Ok(());
                    }
                    let initial_revision = current.snapshot["credentialRevision"].clone();
                    let result = recovery::commit(
                        host,
                        &job.account_id,
                        &mut current.snapshot,
                        &output,
                        current.refresh_guard.as_ref(),
                    )
                    .await;
                    let checked_revision = &current.snapshot["credentialRevision"];
                    if *checked_revision != initial_revision {
                        job.log(&format!("宿主刷新延期，凭据内容未变，写回校验版本从 {initial_revision} 更新为 {checked_revision}"));
                    }
                    match result {
                        Ok((receipt_error, verified)) => {
                            if let Some(reason) = receipt_error {
                                job.log(&format!("{reason}，已读回核实本次授权凭据"));
                            }
                            let message = if original_workspace {
                                "已核对令牌中的原用户和工作区，新授权已写回原账号"
                            } else if forced {
                                "管理员已确认，其他工作区授权已写回原账号"
                            } else if forced_free {
                                "管理员已确认，已退回同一用户的 Free"
                            } else {
                                "原工作区已失效，已切回 Free"
                            };
                            scheduling::finish(host, job, &verified, scheduling, message).await;
                            if !original_workspace && !forced && job.status == "success" {
                                job.step = "free".into();
                            }
                        }
                        Err(error) => automation::write_error(job, error, original_workspace),
                    }
                } else {
                    job.finish(
                        "failed",
                        &diagnostics::message(
                            &output,
                            protocol_error(output["code"].as_str().unwrap_or_default()),
                        ),
                    );
                    job.workspace_choices = workspace_choices(&output);
                    if output["code"] == "workspace"
                        && job.kind != "workspace"
                        && job.force_workspace_id.is_none()
                        && job.selection_original_workspace_id.is_none()
                    {
                        job.step = "workspace".into();
                    }
                }
            } else if now().saturating_sub(current.started) > JOB_TIMEOUT_MS {
                if job.kind == "logout" {
                    job.finish(
                        "review",
                        "退出请求超时，结果未确认；请核对账号，不会自动重试或重登",
                    );
                } else {
                    job.finish("failed", "协议登录超时，未自动重试");
                }
            } else if current
                .child
                .try_wait()
                .map_err(|_| fault("协议进程状态不可用"))?
                .is_some()
            {
                // 子进程退出后，读取协程仍可能在处理最后一行
                if now().saturating_sub(current.started) > 5000 {
                    if job.kind == "logout" {
                        job.finish(
                            "review",
                            "退出进程已结束，结果未确认；请核对账号，不会自动重试或重登",
                        );
                    } else {
                        job.finish("failed", "协议进程已退出，未取得有效回调");
                    }
                } else {
                    self.worker = Some(current);
                }
            } else {
                job.step = current
                    .output
                    .lock()
                    .map_err(|_| fault("协议进度读取失败"))?
                    .step
                    .clone();
                self.worker = Some(current);
            }
            automation::record_failure(&mut queue, position, transient);
            let finished = &queue.jobs[position];
            let finished_clone = finished.clone();
            if finished.kind == "logout" && finished.step == "logged_out" {
                queue
                    .auto_attempts
                    .insert(finished.account_id.clone(), automation::Attempt::LOGGED_OUT);
            } else if finished.kind != "import" && finished.status == "review" {
                queue
                    .auto_attempts
                    .insert(finished.account_id.clone(), automation::Attempt::BLOCK);
            }
            if matches!(finished.kind.as_str(), "" | "reauth") && finished.status == "success" {
                queue.auto_attempts.insert(
                    finished.account_id.clone(),
                    automation::Attempt::Stamp(now()),
                );
            }
            if finished.kind == "import" {
                let (mut latest, revision) = host::load(host).await?;
                if let Some(job) = latest
                    .jobs
                    .iter_mut()
                    .find(|j| j.request_id == queue.jobs[position].request_id)
                {
                    *job = queue.jobs[position].clone();
                }
                host::save(host, &latest, revision).await?;
            } else {
                host::save(host, &queue, version).await?;
            }
            if !finished_clone.active() {
                let _ = log_archive::record(host, &finished_clone).await;
            }
            let _ = degrade_cycle::on_job_finished(host, &finished_clone).await;
            if self.worker.is_none() {
                let loaded = host::load(host).await?;
                return self.start_queued(host, loaded.0, loaded.1).await;
            }
            return Ok(());
        }
        self.start_queued(host, queue, version).await
    }
    async fn start_queued(
        &mut self,
        host: &HostClient,
        mut queue: Queue,
        version: Option<u64>,
    ) -> Result<(), PluginFault> {
        if let Some(position) = queue.jobs.iter().position(|j| j.status == "queued") {
            let job = &mut queue.jobs[position];
            job.status = "running".into();
            job.step = "preparing".into();
            job.started_at = Some(now());
            job.log(if job.kind == "import" {
                "开始核对导入资料、分组、代理及账号重复状态"
            } else {
                "开始核对账号、代理、凭据版本及空闲状态"
            });
            if job.kind == "logout" {
                queue
                    .auto_attempts
                    .insert(job.account_id.clone(), automation::Attempt::BLOCK);
            }
            let request_id = queue.jobs[position].request_id.clone();
            // 凭据发送前先持久化意图，中断任务不自动恢复
            host::save(host, &queue, version).await?;
            let result=async {
                self.runtime.prepare().await?;
                let job=&queue.jobs[position];
                if job.kind == "import" {
                    let request = self.imports.remove(&job.request_id).ok_or_else(|| fault("批量导入资料已失效，请重新提交"))?;
                    return importing::start(&mut self.runtime, host, request, job.request_id.clone()).await;
                }
                if job.kind == "logout" { return logout::start(&mut self.runtime, host, job).await }
                let a=detail(host,&job.account_id).await?;
                require_idle(&a)?;
                if !notes_valid(&a){return Err(fault("备注须为与原账号邮箱一致的 邮箱----密码----2FA"))}
                if job.selection_original_workspace_id.as_ref().is_some_and(|id| a["accountId"] != id.as_str())
                    || job.force_workspace_id.as_ref().is_some_and(|id| a["accountId"] == id.as_str())
                {
                    return Err(fault("原账号工作区已变化，请重新选择"));
                }
                if (job.selection_original_workspace_id.is_some() || job.force_workspace_id.is_some())
                    && a["userId"].as_str().is_none_or(str::is_empty)
                {
                    return Err(fault("原账号用户身份不完整，无法验证所选工作区"));
                }
                if job.automatic
                    && !degrade_cycle::is_degrade_job(job)
                    && (!queue.automation.enabled || !queue.automation.matches(&a))
                {
                    return Err(fault("账号已不符合自动授权条件，已跳过"));
                }
                if job.automatic
                    && !degrade_cycle::is_degrade_job(job)
                    && queue.auto_attempts.get(&job.account_id).is_some_and(automation::Attempt::revision_retry)
                    && a["status"] != "error"
                {
                    return Err(fault("账号已不再异常，跳过凭据版本冲突重试"));
                }
                let proxy=proxies::account_route(&a)?;
                let guard = if job.automatic
                    && !degrade_cycle::is_degrade_job(job)
                    && job.kind == "reauth"
                    && a["status"] == "error"
                    && a["_credentialState"] == "ready"
                    && a["userId"].as_str().is_some_and(|s| !s.is_empty())
                {
                    recovery::refresh_guard(host, &job.account_id, &a).await
                } else { None };
                let start=admin(host,"POST","/api/admin/accounts/oauth/start",Some(json!({"provider":"openai","name":a["name"],"accountId":a["id"]}))).await?;
                let flow=start["flowId"].as_str().ok_or_else(||fault("RS 授权流程无效"))?.to_owned();
                let input=json!({"mode":"reauth","emailCodePolicy":queue.email_code_policy,"notes":a["notes"],"email":a["email"],"authorizationUrl":start["authorizationUrl"],"accountId":a["accountId"],"userId":a["userId"],"forceWorkspaceId":job.force_workspace_id,"forceFree":job.free_fallback,"detectWorkspaces":job.kind == "workspace","requireOriginalWorkspace":job.selection_original_workspace_id.is_some() && job.force_workspace_id.is_none()});
                let mut worker = self.runtime.start(input,proxy,flow,json!({"settings":settings(&a),"credentialRevision":a["_credentialRevision"],"scheduling":queue.scheduling}),job.request_id.clone()).await?;
                worker.refresh_guard = guard;
                Ok(worker)
            }.await;
            match result {
                Ok(worker) => self.worker = Some(worker),
                Err(error) => {
                    let (mut latest, version) = host::load(host).await?;
                    let mut finished = None;
                    if let Some(job) = latest.jobs.iter_mut().find(|j| j.request_id == request_id) {
                        let status = if job.kind == "logout" {
                            "review"
                        } else {
                            "failed"
                        };
                        job.finish(status, &error.message);
                        finished = Some(job.clone());
                    }
                    host::save(host, &latest, version).await?;
                    if let Some(job) = finished.as_ref() {
                        let _ = log_archive::record(host, job).await;
                        let _ = degrade_cycle::on_job_finished(host, job).await;
                    }
                    let loaded = host::load(host).await?;
                    return Box::pin(self.start_queued(host, loaded.0, loaded.1)).await;
                }
            }
        }
        Ok(())
    }
}
async fn handle(
    manager: &mut Manager,
    call: TypedCall<ManagementRequest>,
) -> Result<Value, PluginFault> {
    if call.request.method == "GET"
        && call.request.path == "api/ops-summary"
        && call.payload.is_empty()
    {
        let offset = call
            .request
            .query
            .trim_start_matches('?')
            .strip_prefix("offset=")
            .unwrap_or("0")
            .parse::<usize>()
            .map_err(|_| fault("分页参数无效"))?;
        return degrade_cycle::ops_summary(&call.host, offset).await;
    }
    if call.request.path == "api/ops-focus" {
        let entry = host::state_get(&call.host, "reauth-manager", "ops-focus").await?;
        if call.request.method == "GET" {
            return Ok(entry
                .map(|e| e.0)
                .filter(|e| e["expires"].as_u64().unwrap_or_default() > now())
                .unwrap_or(json!({})));
        }
        let v: Value = serde_json::from_slice(&call.payload).map_err(|_| fault("目标账号无效"))?;
        let id = v["id"]
            .as_str()
            .filter(|x| !x.is_empty() && x.len() <= 128)
            .ok_or_else(|| fault("目标账号无效"))?;
        host::state_put(
            &call.host,
            "reauth-manager",
            "ops-focus",
            json!({"id":id,"expires":now()+120000}),
            entry.map(|e| e.1),
        )
        .await?;
        return Ok(json!({"ok":true}));
    }
    manager.recover(&call.host).await?;
    if !call.request.query.is_empty()
        || call.payload.len()
            > if ["api/import", "api/import-batch", "api/config"]
                .contains(&call.request.path.as_str())
            {
                131072
            } else {
                16384
            }
    {
        return Err(fault("插件请求参数无效"));
    }
    if call.request.method == "GET" {
        if !call.payload.is_empty() {
            return Err(fault("查询不能包含正文"));
        }
        return match call.request.path.as_str() {
            "api/accounts" => rows_with_subscriptions(&call.host).await,
            "api/options" => importing::options(&call.host).await,
            "api/email-changes" => email_change::list(&call.host).await,
            "api/email-settings" => email_change::settings(&call.host, None).await,
            "api/degrade-cycles" => degrade_cycle::list_response(&call.host).await,
            "api/logs" => {
                let queue = host::load(&call.host).await?.0;
                log_archive::list_response(&call.host, &queue).await
            }
            "api/jobs" => {
                let queue = host::load(&call.host).await?.0;
                let blocked: Vec<_> = queue
                    .auto_attempts
                    .iter()
                    .filter(|(_, attempt)| attempt.blocked(&queue.automation))
                    .map(|(id, _)| id)
                    .collect();
                let mut response = queue.config_response();
                response["jobs"] = json!(queue.jobs);
                response["blockedAccountIds"] = json!(blocked);
                manager.attach_sms_feedback(&mut response["jobs"])?;
                Ok(response)
            }
            _ => Err(fault("路由不存在")),
        };
    }
    if call.request.method != "POST" {
        return Err(fault("请求方法不支持"));
    }
    if call.request.path == "api/email-begin" {
        return email_change::begin(manager, &call.host, &call.payload).await;
    }
    if call.request.path == "api/email-settings" {
        return email_change::settings(&call.host, Some(&call.payload)).await;
    }
    if call.request.path == "api/degrade-config" {
        return degrade_cycle::update_config(&call.host, &call.payload).await;
    }
    if call.request.path == "api/degrade-event" {
        return degrade_cycle::handle_event(&call.host, &call.payload).await;
    }
    if call.request.path == "api/degrade-action" {
        return degrade_cycle::handle_action(&call.host, &call.payload).await;
    }
    if call.request.path == "api/degrade-import" {
        return degrade_cycle::handle_import(&call.host, &call.payload).await;
    }
    if call.request.path == "api/log-detail" {
        let queue = host::load(&call.host).await?.0;
        return log_archive::detail_response(&call.host, &queue, &call.payload).await;
    }
    if call.request.path == "api/logs-clear" {
        return log_archive::clear_response(&call.host, &call.payload).await;
    }
    if [
        "api/email-code",
        "api/email-cancel",
        "api/email-reveal",
        "api/email-delete",
    ]
    .contains(&call.request.path.as_str())
    {
        let auto_import_id = email_change::tick(manager, &call.host, false).await?;
        let response =
            email_change::action(manager, &call.host, &call.request.path, &call.payload).await;
        let _ = manager.maybe_auto_import(&call.host, auto_import_id).await;
        return response;
    }
    if manager.email_change.is_some()
        && [
            "api/import",
            "api/import-batch",
            "api/submit",
            "api/logout",
            "api/force-submit",
            "api/free-fallback",
        ]
        .contains(&call.request.path.as_str())
    {
        return Err(fault("邮箱换绑会话正在进行，请先完成或取消换绑"));
    }
    if call.request.path == "api/runtime-check" {
        if call.payload != b"{}" {
            return Err(fault("请求格式无效"));
        }
        manager.runtime.prepare().await?;
        return Ok(json!({"ready":true}));
    }
    if call.request.path == "api/tick" {
        if call.payload != b"{}" {
            return Err(fault("请求格式无效"));
        }
        manager.tick(&call.host).await?;
        return Ok(json!({"ok":true}));
    }
    if call.request.path == "api/config" {
        let request: Config =
            serde_json::from_slice(&call.payload).map_err(|_| fault("插件开关参数无效"))?;
        let (mut queue, version) = host::load(&call.host).await?;
        queue.scheduling.update(&request);
        let mut cancelled = Vec::new();
        if let Some(config) = request.automation {
            config.validate()?;
            queue.automation = config;
            queue.last_scan_at = 0;
            for job in &mut queue.jobs {
                if job.automatic && !degrade_cycle::is_degrade_job(job) && job.status == "queued" {
                    job.finish("cancelled", "自动授权配置已更新，排队任务已取消");
                    cancelled.push(job.clone());
                }
            }
        }
        if let Some(policy) = request.email_code_policy {
            queue.email_code_policy = policy;
        }

        queue.enabled = request.enabled;
        if !queue.enabled {
            email_change::cancel(manager, &call.host).await?;
            for job in &mut queue.jobs {
                if job.active() {
                    job.finish("cancelled", "插件已关闭，已停止队列");
                    cancelled.push(job.clone());
                }
            }
        }
        host::save(&call.host, &queue, version).await?;
        log_archive::record_many(&call.host, &cancelled).await;
        if !queue.enabled {
            manager.worker.take();
            manager.imports.clear();
        }
        return Ok(queue.config_response());
    }
    let (mut queue, version) = host::load(&call.host).await?;
    match call.request.path.as_str() {
        "api/reauth-email-code" => {
            let request: ReauthEmailCode =
                serde_json::from_slice(&call.payload).map_err(|_| fault("验证码请求格式无效"))?;
            manager
                .login_worker(&queue, &request.request_id, "reauth")?
                .submit_login_input(worker::LoginInput::EmailCode(request.code))
                .await?;
            return Ok(json!({"ok":true}));
        }
        "api/import-phone" => {
            let request: ImportPhone =
                serde_json::from_slice(&call.payload).map_err(|_| fault("手机验证请求格式无效"))?;
            let input = match request.action {
                PhoneAction::Send => worker::LoginInput::Phone(request.value, request.attempt),
                PhoneAction::Verify => worker::LoginInput::SmsCode(request.value),
            };
            manager
                .login_worker(&queue, &request.request_id, "import")?
                .submit_login_input(input)
                .await?;
            return Ok(json!({"ok":true}));
        }
        "api/import" => {
            return importing::submit(manager, &call.host, &call.payload, queue, version).await;
        }
        "api/import-batch" => {
            return importing::submit_batch(manager, &call.host, &call.payload, queue, version)
                .await;
        }
        "api/submit" | "api/logout" | "api/workspace-detect" => {
            let logging_out = call.request.path == "api/logout";
            let kind = match call.request.path.as_str() {
                "api/logout" => "logout",
                "api/workspace-detect" => "workspace",
                _ => "reauth",
            };
            let request: Submit = if logging_out {
                let request: LogoutSubmit =
                    serde_json::from_slice(&call.payload).map_err(|_| fault("退出请求格式无效"))?;
                if request.confirmation != "logout_all_and_disable" {
                    return Err(fault("请明确确认退出所有登录并停止调度"));
                }
                Submit {
                    account_ids: request.account_ids,
                    request_id: request.request_id,
                }
            } else {
                serde_json::from_slice(&call.payload).map_err(|_| fault("提交格式无效"))?
            };
            if uuid::Uuid::parse_str(&request.request_id).is_err()
                || request.account_ids.is_empty()
                || request.account_ids.len() > 100
                || (kind == "workspace" && request.account_ids.len() != 1)
                || request
                    .account_ids
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != request.account_ids.len()
                || request.account_ids.iter().any(|id| {
                    id.is_empty()
                        || id.len() > 128
                        || !id
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                })
            {
                return Err(fault("账号或请求标识无效"));
            }
            if !queue.enabled {
                return Err(fault("插件已关闭，请先打开插件开关"));
            }
            let prefix = format!("{}:", request.request_id);
            if queue
                .jobs
                .iter()
                .any(|job| job.request_id.starts_with(&prefix))
            {
                let existing: Vec<_> = queue
                    .jobs
                    .iter()
                    .filter(|j| j.request_id.starts_with(&prefix))
                    .collect();
                if existing.len() != request.account_ids.len()
                    || existing.iter().any(|j| {
                        j.kind != kind && !(kind == "reauth" && j.kind.is_empty())
                            || !request.account_ids.contains(&j.account_id)
                    })
                {
                    return Err(fault("任务标识已被其他操作使用"));
                }
                return Ok(json!({"jobs":queue.jobs}));
            }
            if request
                .account_ids
                .iter()
                .any(|id| queue.jobs.iter().any(|j| j.account_id == *id && j.active()))
            {
                return Err(fault("选择的账号已有进行中的任务"));
            }
            let active = queue.jobs.iter().filter(|j| j.active()).count();
            if active + request.account_ids.len() > 100 {
                return Err(fault("队列最多保留 100 个待处理账号"));
            }
            trim_jobs(&mut queue);
            for id in request.account_ids {
                let mut job = Job::queued(format!("{}:{id}", request.request_id), id, false);
                job.kind = kind.into();
                queue.jobs.push(job);
            }
        }
        "api/force-submit" => {
            if !queue.enabled {
                return Err(fault("插件已关闭，请先打开插件开关"));
            }
            let request: ForceSubmit =
                serde_json::from_slice(&call.payload).map_err(|_| fault("工作区选择参数无效"))?;
            let original_workspace = request.confirmation == "reauth_original_workspace";
            if (!original_workspace && request.confirmation != "replace_workspace_and_disable")
                || uuid::Uuid::parse_str(&request.request_id).is_err()
            {
                return Err(fault("请确认所选工作区及其调度设置"));
            }
            let source = queue
                .jobs
                .iter()
                .find(|j| j.request_id == request.source_request_id)
                .cloned()
                .ok_or_else(|| fault("工作区来源任务已失效，请重新检测"))?;
            let key = format!("{}:{}", request.request_id, source.account_id);
            if let Some(job) = queue.jobs.iter().find(|j| j.request_id == key) {
                let selection_matches = if original_workspace {
                    job.force_workspace_id.is_none()
                        && job.selection_original_workspace_id.as_deref()
                            == Some(request.workspace_id.as_str())
                } else {
                    job.force_workspace_id.as_deref() == Some(request.workspace_id.as_str())
                };
                if !selection_matches {
                    return Err(fault("任务标识已被其他操作使用"));
                }
                return Ok(json!({"jobs":queue.jobs}));
            }
            if source.active()
                || !matches!(source.kind.as_str(), "" | "reauth" | "workspace")
                || !source
                    .workspace_choices
                    .iter()
                    .any(|w| w.id == request.workspace_id)
                || queue
                    .jobs
                    .iter()
                    .rev()
                    .find(|j| j.account_id == source.account_id)
                    .is_none_or(|j| j.request_id != source.request_id)
                || queue.jobs.iter().filter(|j| j.active()).count() >= 100
            {
                return Err(fault("工作区选择或原任务已变化，请重新检测"));
            }
            let account = detail(&call.host, &source.account_id).await?;
            require_idle(&account)?;
            let current_workspace_id = account["accountId"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| fault("原账号缺少工作区 ID，无法验证所选工作区"))?;
            if original_workspace != (current_workspace_id == request.workspace_id)
                || account["userId"].as_str().is_none_or(str::is_empty)
            {
                return Err(fault("原账号工作区已变化或用户身份不完整，请重新检测"));
            }
            trim_jobs(&mut queue);
            let mut job = Job::queued(key, source.account_id, false);
            job.selection_original_workspace_id = Some(current_workspace_id.into());
            if original_workspace {
                job.message = "已选择重新授权原工作区".into();
            } else {
                job.force_workspace_id = Some(request.workspace_id);
                job.message = "管理员已确认替换工作区，写回前将停止调度".into();
            }
            queue.jobs.push(job);
        }
        "api/free-fallback" => {
            if !queue.enabled {
                return Err(fault("插件已关闭，请先打开插件开关"));
            }
            let request: FreeFallbackSubmit =
                serde_json::from_slice(&call.payload).map_err(|_| fault("退回 Free 参数无效"))?;
            if request.confirmation != "fallback_free_and_disable"
                || uuid::Uuid::parse_str(&request.request_id).is_err()
            {
                return Err(fault("必须由管理员确认退回 Free 并停止调度"));
            }
            let source = queue
                .jobs
                .iter()
                .find(|j| j.request_id == request.source_request_id)
                .cloned()
                .ok_or_else(|| fault("原失败任务已失效，请重新检测"))?;
            let key = format!("{}:{}", request.request_id, source.account_id);
            if queue.jobs.iter().any(|j| j.request_id == key) {
                return Ok(json!({"jobs":queue.jobs}));
            }
            if source.status != "failed"
                || source.step != "workspace"
                || !source.workspace_choices.is_empty()
                || queue
                    .jobs
                    .iter()
                    .rev()
                    .find(|j| j.account_id == source.account_id)
                    .is_none_or(|j| j.request_id != source.request_id)
                || queue.jobs.iter().filter(|j| j.active()).count() >= 100
            {
                return Err(fault("只能对没有候选工作区的最新失败任务执行退回 Free"));
            }
            let account = detail(&call.host, &source.account_id).await?;
            require_idle(&account)?;
            if account["userId"].as_str().is_none_or(str::is_empty) {
                return Err(fault("原账号身份不完整，不能退回 Free"));
            }
            queue.jobs.push(Job {
                request_id: key,
                change_request_id: None,
                account_id: source.account_id,
                status: "queued".into(),
                step: "queued".into(),
                message: "管理员已确认退回同一用户 Free，写回前将停止调度".into(),
                started_at: None,
                finished_at: None,
                workspace_choices: vec![],
                force_workspace_id: None,
                selection_original_workspace_id: None,
                free_fallback: true,
                kind: "reauth".into(),
                automatic: false,
                logs: vec![diagnostics::lifecycle("任务已排队")],
                label: String::new(),
            });
        }
        "api/cancel" => {
            let request: Cancel =
                serde_json::from_slice(&call.payload).map_err(|_| fault("取消参数无效"))?;
            if request.request_id.is_none() {
                email_change::cancel(manager, &call.host).await?;
            }
            let mut cancelled = Vec::new();
            for job in &mut queue.jobs {
                if job.active()
                    && request
                        .request_id
                        .as_ref()
                        .is_none_or(|id| id == &job.request_id)
                {
                    job.finish("cancelled", "已取消，不会重新提交授权回调");
                    cancelled.push(job.clone());
                    manager.imports.remove(&job.request_id);
                    if manager
                        .worker
                        .as_ref()
                        .is_some_and(|w| w.request_id == job.request_id)
                    {
                        manager.worker.take();
                    }
                }
            }
            host::save(&call.host, &queue, version).await?;
            log_archive::record_many(&call.host, &cancelled).await;
            return Ok(json!({"jobs":queue.jobs}));
        }
        _ => return Err(fault("路由不存在")),
    }
    host::save(&call.host, &queue, version).await?;
    Ok(json!({"jobs":queue.jobs}))
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = PluginSession::accept(
        tokio::io::stdin(),
        tokio::io::stdout(),
        SessionConfig::default(),
    )
    .await?;
    let manifest = Manifest::from_author_slice(include_bytes!("../../plugin.json"))?;
    if session.handshake().plugin_id != manifest.plugin_id()?
        || session.handshake().contributes != manifest.contributes
    {
        return Err(SessionError::Handshake.into());
    }
    let manager = Arc::new(Mutex::new(Manager {
        runtime: worker::Runtime::new(),
        worker: None,
        recovered: false,
        imports: Default::default(),
        email_change: None,
    }));
    let background = Arc::clone(&manager);
    let shutdown = Arc::clone(&manager);
    let plugin = PluginBuilder::from_json(include_bytes!("../../plugin.json"))?
        .management(registration(), move |call| {
            let manager = Arc::clone(&manager);
            async move {
                let result = if matches!(
                    call.request.path.as_str(),
                    "api/omnimail-check" | "api/omnimail-session"
                ) {
                    omnimail::check(manager, call).await
                } else {
                    handle(&mut *manager.lock().await, call).await
                };
                let (status, value) = match result {
                    Ok(value) => (200, value),
                    Err(error) => (400, json!({"error":{"message":error.message}})),
                };
                Ok(TypedReply::new(ManagementResponse {
                    status,
                    content_type: "application/json".into(),
                    headers: vec![],
                })
                .with_payload(serde_json::to_vec(&value).map_err(|_| fault("响应编码失败"))?))
            }
        })?
        .on(methods::RECONCILE, move |call| {
            let manager = Arc::clone(&background);
            async move {
                if let Ok(mut manager) = manager.try_lock() {
                    manager.tick(&call.host).await?;
                }
                Ok(TypedReply::new(Empty {}))
            }
        })?
        .build()?;
    let result = session.run(plugin).await;
    // SDK 生命周期线程可能仍持有处理器，退出前显式回收子进程和运行目录
    let mut manager = shutdown.lock().await;
    if let Some(mut worker) = manager.worker.take() {
        let _ = worker.child.kill().await;
    }
    if let Some(mut pending) = manager.email_change.take() {
        let _ = pending.worker.child.kill().await;
    }
    let cleanup = manager.runtime.cleanup();
    result?;
    cleanup.map_err(|error| std::io::Error::other(error.message))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpr_account_config_is_distinct_from_live_quota() {
        let source = json!({
            "quotaSettings":{"weekly":90}, "autoUseQuotaCredits":false,
            "quota":{"windows":[{"groupDeniedUntil":null}]}
        });
        let mut observed = source.clone();
        observed["quota"]["windows"][0]["groupDeniedUntil"] = json!("2026-12-25T10:00:00Z");
        assert_eq!(settings(&source), settings(&observed));
        for (field, value) in [
            ("quotaSettings", json!({"weekly":80})),
            ("autoUseQuotaCredits", json!(true)),
            ("platformIcon", json!("example")),
            ("scheduleDuty", json!({})),
        ] {
            let mut changed = source.clone();
            changed[field] = value;
            assert_ne!(settings(&source), settings(&changed), "{field}");
        }
    }

    #[test]
    fn idle_check_distinguishes_active_requests_from_unknown_capacity() {
        assert!(require_idle(&json!({"capacity":{"usedSlots":0}})).is_ok());
        for used in [1, 20, u64::MAX] {
            let error = require_idle(&json!({"capacity":{"usedSlots":used}})).unwrap_err();
            assert!(error.message.contains(&format!("{used} 个在途请求")));
            assert!(!error.message.contains("无法读取"));
        }
        for account in [
            json!({}),
            json!({"capacity":null}),
            json!({"capacity":{}}),
            json!({"capacity":{"usedSlots":null}}),
            json!({"capacity":{"usedSlots":"0"}}),
            json!({"capacity":{"usedSlots":-1}}),
            json!({"capacity":{"usedSlots":false}}),
        ] {
            let error = require_idle(&account).unwrap_err();
            assert!(error.message.contains("无法读取账号实时并发状态"));
        }
    }

    #[test]
    fn detailed_history_stays_within_management_response_budget() {
        let mut queue = Queue::default();
        for i in 0..200 {
            let mut job = Job::queued(format!("request-{i}"), format!("account-{i}"), false);
            for _ in 0..160 {
                job.log(&"阶段响应特征".repeat(10));
            }
            assert!(job.logs.len() <= 100);
            job.finish("failed", "保留最新结果");
            assert_eq!(job.logs.last().unwrap().message, "保留最新结果");
            queue.jobs.push(job);
        }
        trim_log_history(&mut queue);
        assert!(serde_json::to_vec(&queue).unwrap().len() <= 256 * 1024);
        assert!(!queue.jobs.last().unwrap().logs.is_empty());
        assert!(queue.jobs.first().unwrap().logs.is_empty());
        assert!(
            serde_json::to_vec(&json!({"jobs":queue.jobs}))
                .unwrap()
                .len()
                < 512 * 1024
        );
    }

    #[test]
    fn legacy_queue_remains_enabled_and_saved_switch_is_preserved() {
        let legacy: Queue = serde_json::from_value(json!({"jobs":[]})).unwrap();
        assert!(legacy.enabled);
        assert!(!legacy.scheduling.enable_after_reauth);
        let disabled: Queue = serde_json::from_value(json!({"jobs":[],"enabled":false})).unwrap();
        assert!(!disabled.enabled);
        assert!(
            !serde_json::from_value::<Queue>(serde_json::to_value(disabled).unwrap())
                .unwrap()
                .enabled
        );
    }

    #[test]
    fn all_oauth_plans_are_eligible_but_other_credentials_are_not() {
        for plan in [
            json!("free"),
            json!(" Free "),
            json!("plus"),
            json!("pro"),
            json!("team"),
            json!("business"),
            Value::Null,
        ] {
            assert!(eligible(
                &json!({"provider":"openai","authenticationKind":"oauth","planType":plan})
            ));
        }
        assert!(!eligible(
            &json!({"provider":"openai","authenticationKind":"api_key","planType":"free"})
        ));
        assert!(!eligible(
            &json!({"provider":"other","authenticationKind":"oauth","planType":"free"})
        ));
    }
}
