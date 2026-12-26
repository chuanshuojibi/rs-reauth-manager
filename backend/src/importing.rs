//! 通过 CPR 原生 OAuth 导入账号，登录秘密仅保留在私有进程内存
mod changed_email;

use crate::{
    Job, Manager, Queue,
    host::{admin, fault, now, query},
    proxies::Route,
    worker::{Runtime, Worker},
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

async fn catalog(host: &HostClient, path: &str) -> Result<Vec<Value>, PluginFault> {
    let mut result = vec![];
    for page in 1..=100 {
        let data = admin(
            host,
            "GET",
            &format!("{path}?page={page}&pageSize=200"),
            None,
        )
        .await?;
        let items = data["items"]
            .as_array()
            .ok_or_else(|| fault("选项列表格式无效"))?;
        result.extend(items.iter().cloned());
        let total = data["page"]["totalPages"]
            .as_u64()
            .ok_or_else(|| fault("选项分页格式无效"))?;
        if total > 100 || data["page"]["page"] != page {
            return Err(fault("选项分页超出范围"));
        }
        if page >= total {
            return Ok(result);
        }
    }
    Err(fault("选项列表超过上限"))
}
pub(crate) async fn proxy_current(host: &HostClient, id: &str, revision: u64) -> bool {
    catalog(host, "/api/admin/proxies")
        .await
        .is_ok_and(|items| {
            items
                .iter()
                .any(|p| p["id"] == id && p["enabled"] == true && p["revision"] == revision)
        })
}

pub async fn options(host: &HostClient) -> Result<Value, PluginFault> {
    let groups = catalog(host, "/api/admin/account-groups/options")
        .await?
        .iter()
        .map(|g| json!({"id":g["id"],"name":g["name"]}))
        .collect::<Vec<_>>();
    let proxies = catalog(host, "/api/admin/proxies").await?.iter().map(|p| json!({"id":p["id"],"name":p["name"],"endpoint":p["endpoint"],"enabled":p["enabled"],"hasAuthentication":p["hasAuthentication"],"accountCount":p["accountCount"],"revision":p["revision"]})).collect::<Vec<_>>();
    Ok(json!({"groups":groups,"proxies":proxies}))
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ModelAccess {
    mode: String,
    models: Vec<String>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Settings {
    notes: String,
    enabled: bool,
    concurrency_limit: Option<u64>,
    weight: u64,
    model_access: ModelAccess,
    group_ids: Vec<String>,
}
impl Settings {
    fn validate(&self, inherited: bool) -> Result<(), PluginFault> {
        let m = &self.model_access;
        if self.notes.chars().count() > 500
            || self
                .notes
                .chars()
                .any(|c| c.is_control() && !['\r', '\n', '\t'].contains(&c))
            || !(1..=100).contains(&self.weight)
            || self
                .concurrency_limit
                .is_some_and(|v| v == 0 || v > u32::MAX as u64)
            || self.group_ids.len() > 100
            || self.group_ids.iter().any(|s| s.is_empty() || s.len() > 128)
            || !match m.mode.as_str() {
                "allowlist" => !m.models.is_empty(),
                "denylist" => inherited && !m.models.is_empty(),
                "all" => inherited && m.models.is_empty(),
                _ => false,
            }
            || m.models.len() > 256
            || m.models.iter().any(|s| {
                s.is_empty()
                    || s.trim() != s
                    || s.len() > 256
                    || s.starts_with("__")
                    || s.contains('*')
                    || s.chars().any(char::is_control)
            })
        {
            return Err(fault(
                "导入设置无效：请检查备注、权重、并发、分组及模型权限",
            ));
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Import {
    request_id: String,
    email: String,
    password: String,
    totp_secret: String,
    name: String,
    workspace_id: String,
    transport: String,
    outbound_proxy_id: String,
    login_proxy_url: String,
    save_login_notes: bool,
    settings: Settings,
    #[serde(skip)]
    source: Value,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum Submission {
    Regular(Import),
    Changed(changed_email::Request),
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
fn validate(request: &mut Import) -> Result<String, PluginFault> {
    request.email = request.email.trim().to_owned();
    request.totp_secret = request.totp_secret.trim().to_uppercase().replace(' ', "");
    if uuid::Uuid::parse_str(&request.request_id).is_err()
        || !request.email.contains('@')
        || request.email.len() > 254
        || request.name.trim().is_empty()
        || request.name.len() > 256
        || request.name.chars().any(char::is_control)
        || request.password.is_empty()
        || request.totp_secret.is_empty()
        || !request
            .totp_secret
            .bytes()
            .all(|c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c) || c == b'=')
        || [&request.email, &request.password, &request.totp_secret]
            .iter()
            .any(|s| s.contains("----") || s.chars().any(char::is_control))
        || (!request.workspace_id.is_empty() && !valid_id(&request.workspace_id))
        || !["http", "prefer_websocket"].contains(&request.transport.as_str())
    {
        return Err(fault(
            "账号导入参数无效，请检查邮箱、密码、Base32 2FA 密钥和传输方式",
        ));
    }
    let notes = format!(
        "{}----{}----{}",
        request.email, request.password, request.totp_secret
    );
    if notes.len() > 2000 {
        return Err(fault("登录资料过长"));
    }
    if request.save_login_notes {
        request.settings.notes = notes.clone()
    }
    request.settings.validate(!request.source.is_null())?;
    request.settings.model_access.models.sort();
    request.settings.model_access.models.dedup();
    request.settings.group_ids.sort();
    request.settings.group_ids.dedup();
    Ok(notes)
}
async fn resolve_proxy(host: &HostClient, request: &Import) -> Result<(Route, Value), PluginFault> {
    resolve_login_proxy(host, &request.outbound_proxy_id, &request.login_proxy_url).await
}
pub(crate) async fn resolve_login_proxy(
    host: &HostClient,
    proxy_id: &str,
    login_url: &str,
) -> Result<(Route, Value), PluginFault> {
    if proxy_id.is_empty() {
        if !login_url.is_empty() {
            return Err(fault("直连模式不能指定登录代理"));
        }
        return Ok((Route::Local(String::new()), Value::Null));
    }
    let proxies = catalog(host, "/api/admin/proxies").await?;
    let p = proxies
        .iter()
        .find(|p| p["id"] == proxy_id && p["enabled"] == true)
        .ok_or_else(|| fault("所选代理不存在或已禁用"))?;
    let endpoint = p["endpoint"]
        .as_str()
        .ok_or_else(|| fault("代理地址无效"))?;
    let require_auth = p["hasAuthentication"]
        .as_bool()
        .ok_or_else(|| fault("无法确认所选代理认证状态"))?;
    let route = if login_url.is_empty() {
        Route::managed(p)?
    } else {
        crate::proxies::validate_url(login_url, endpoint, require_auth)?;
        Route::Local(login_url.to_owned())
    };
    Ok((
        route,
        json!({"id":p["id"],"revision":p["revision"],"endpoint":p["endpoint"]}),
    ))
}
async fn check_request(
    host: &HostClient,
    request: &Import,
    previous_account_id: Option<&str>,
) -> Result<(Route, Value), PluginFault> {
    let accounts = crate::rows(host).await?;
    if let Some(id) = previous_account_id
        && accounts["accounts"].as_array().into_iter().flatten().any(|a| a["id"] == id)
    {
        return Err(fault("上次导入创建的账号仍存在，请先在 CPR 中核对该账号"));
    }
    if accounts["accounts"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|a| {
            a["email"]
                .as_str()
                .is_some_and(|v| v.eq_ignore_ascii_case(&request.email))
        })
    {
        return Err(fault(
            "该邮箱已有 OAuth 账号，请使用重新授权，避免覆盖现有账号",
        ));
    }
    let available = options(host).await?;
    if request.settings.group_ids.iter().any(|id| {
        !available["groups"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|g| g["id"] == *id)
    }) {
        return Err(fault("导入分组已不存在，请刷新选项"));
    }
    resolve_proxy(host, request).await
}

async fn launch(
    runtime: &mut Runtime,
    host: &HostClient,
    mut request: Import,
    id: String,
    proxy: (Route, Value),
) -> Result<Worker, PluginFault> {
    let notes = validate(&mut request)?;
    let (proxy, proxy_snapshot) = proxy;
    let start = admin(host, "POST", "/api/admin/accounts/oauth/start", Some(json!({"provider":"openai","name":request.name,"outboundProxyId":request.outbound_proxy_id}))).await?;
    let flow = start["flowId"]
        .as_str()
        .ok_or_else(|| fault("CPR 授权流程无效"))?
        .to_owned();
    let input = json!({"mode":"import","manualPhone":true,"notes":notes,"email":request.email,"authorizationUrl":start["authorizationUrl"],"accountId":request.workspace_id});
    let snapshot = json!({"source":request.source,"email":request.email,"settings":request.settings,"transport":request.transport,"proxy":proxy_snapshot});
    runtime.start(input, proxy, flow, snapshot, id).await
}

pub async fn start(
    runtime: &mut Runtime,
    host: &HostClient,
    mut request: Import,
    id: String,
) -> Result<Worker, PluginFault> {
    validate(&mut request)?;
    let proxy = check_request(host, &request, None).await?;
    runtime.prepare().await?;
    launch(runtime, host, request, id, proxy).await
}

pub async fn submit(
    manager: &mut Manager,
    host: &HostClient,
    payload: &[u8],
    mut queue: Queue,
    version: Option<u64>,
) -> Result<Value, PluginFault> {
    if !queue.enabled {
        return Err(fault("插件已关闭，请先打开插件开关"));
    }
    let submission = serde_json::from_slice(payload).map_err(|_| fault("导入请求格式无效"))?;
    let mut previous_account_id = None;
    let (mut request, change_request_id) = match submission {
        Submission::Regular(request) => (request, None),
        Submission::Changed(input) => {
            let change_id = input.change_request_id.clone();
            let previous = queue.jobs.iter().rposition(|job| {
                job.change_request_id.as_ref() == Some(&change_id)
            });
            if let Some(repair_id) = input.repair_job_id.as_ref() {
                if manager.worker.is_some() || queue.jobs.iter().any(Job::active) {
                    return Err(fault("请等待当前授权队列结束后补写备注"));
                }
                let job = previous
                    .map(|i| &mut queue.jobs[i])
                    .filter(|job| job.request_id == *repair_id)
                    .ok_or_else(|| fault("待核对任务已变化，请刷新后核对"))?;
                if job.status != "success" {
                    changed_email::repair_notes(host, job, &change_id).await?;
                    job.finish("success", "已核对原记录的新邮箱和登录备注，请检查分组、权重、并发、图标和调度开关");
                    crate::host::save(host, &queue, version).await?;
                }
                return Ok(json!({"jobs":queue.jobs}));
            }
            if let Some(i) = previous {
                let job = &queue.jobs[i];
                if !matches!(
                    job.status.as_str(),
                    "failed" | "cancelled" | "review" | "interrupted"
                ) {
                    return Ok(json!({"jobs":queue.jobs}));
                }
                if !job.account_id.is_empty() {
                    previous_account_id = Some(job.account_id.clone());
                }
            }
            let request = changed_email::prepare(host, input).await?;
            if previous_account_id.as_deref() == request.source["id"].as_str() {
                previous_account_id = None;
            }
            (request, Some(change_id))
        }
    };
    validate(&mut request)?;
    let id = format!("{}:import", request.request_id);
    if queue.jobs.iter().any(|j| j.request_id == id) {
        return Ok(json!({"jobs":queue.jobs}));
    }
    if manager.worker.is_some() || queue.jobs.iter().any(Job::active) {
        return Err(fault("请等待当前授权队列结束后导入账号"));
    }
    let proxy = check_request(host, &request, previous_account_id.as_deref()).await?;
    manager.runtime.prepare().await?;
    let mut job = Job::queued(id.clone(), String::new(), false);
    job.kind = "import".into();
    job.change_request_id = change_request_id;
    job.label = request.email.clone();
    job.status = "running".into();
    job.step = "preparing".into();
    job.started_at = Some(now());
    job.log("导入参数、分组与代理已核对，创建 CPR 原生授权流程");
    queue.jobs.push(job);
    crate::trim_jobs(&mut queue);
    crate::host::save(host, &queue, version).await?;
    let result = launch(&mut manager.runtime, host, request, id.clone(), proxy).await;
    if let Ok(worker) = result {
        manager.worker = Some(worker)
    } else {
        let error = result.err().ok_or_else(|| fault("导入初始化失败"))?;
        let (mut latest, revision) = crate::host::load(host).await?;
        if let Some(job) = latest.jobs.iter_mut().find(|j| j.request_id == id) {
            job.finish("failed", &error.message)
        }
        crate::host::save(host, &latest, revision).await?;
    }
    Ok(json!({"jobs":crate::host::load(host).await?.0.jobs}))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Batch {
    request_id: String,
    accounts: Vec<Import>,
}

pub async fn submit_batch(
    manager: &mut Manager,
    host: &HostClient,
    payload: &[u8],
    mut queue: Queue,
    version: Option<u64>,
) -> Result<Value, PluginFault> {
    if !queue.enabled {
        return Err(fault("插件已关闭，请先打开插件开关"));
    }
    let mut batch: Batch =
        serde_json::from_slice(payload).map_err(|_| fault("批量导入格式无效"))?;
    if uuid::Uuid::parse_str(&batch.request_id).is_err()
        || batch.accounts.is_empty()
        || batch.accounts.len() > 100
    {
        return Err(fault("每批需包含 1–100 个账号及有效任务标识"));
    }
    let mut emails = std::collections::BTreeSet::new();
    for (index, request) in batch.accounts.iter_mut().enumerate() {
        validate(request).map_err(|_| {
            fault(&format!(
                "第 {} 行导入资料或设置无效，请核对后整批提交",
                index + 1
            ))
        })?;
        if !emails.insert(request.email.to_lowercase()) {
            return Err(fault(&format!(
                "第 {} 行邮箱重复，尚未提交任何账号",
                index + 1
            )));
        }
    }
    let prefix = format!("{}:import:", batch.request_id);
    let existing: Vec<_> = queue
        .jobs
        .iter()
        .filter(|j| j.request_id.starts_with(&prefix))
        .collect();
    if !existing.is_empty() {
        if existing.len() != batch.accounts.len()
            || existing
                .iter()
                .zip(&batch.accounts)
                .any(|(j, r)| j.kind != "import" || j.label != r.email)
        {
            return Err(fault("任务标识已被其他批次使用"));
        }
        return Ok(json!({"jobs":queue.jobs}));
    }
    if manager.worker.is_some() || queue.jobs.iter().any(Job::active) {
        return Err(fault("请等待当前授权队列结束后导入账号"));
    }
    let accounts = crate::rows(host).await?;
    for (index, request) in batch.accounts.iter().enumerate() {
        if accounts["accounts"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|a| {
                a["email"]
                    .as_str()
                    .is_some_and(|v| v.eq_ignore_ascii_case(&request.email))
            })
        {
            return Err(fault(&format!(
                "第 {} 行邮箱已有 OAuth 账号，请使用重新授权，尚未提交任何账号",
                index + 1
            )));
        }
    }
    for (index, request) in batch.accounts.iter().enumerate() {
        let mut job = Job::queued(format!("{prefix}{index}"), String::new(), false);
        job.kind = "import".into();
        job.label = request.email.clone();
        queue.jobs.push(job);
    }
    crate::trim_jobs(&mut queue);
    // 仅持久化任务元数据，取消或进程重启后丢弃排队登录资料
    crate::host::save(host, &queue, version).await?;
    for (index, request) in batch.accounts.into_iter().enumerate() {
        manager.imports.insert(format!("{prefix}{index}"), request);
    }
    Ok(json!({"jobs":queue.jobs}))
}
pub async fn finish(host: &HostClient, job: &mut Job, current: &Worker, output: &Value) {
    if output["event"] != "complete" {
        if output["code"] == "workspace" {
            let message = if current.snapshot["source"].is_null() {
                "工作区选择或授权校验失败，请核对后指定工作区 ID 重新导入"
            } else {
                "新邮箱的工作区选择或授权校验失败，请核对新账号的工作区访问权限后重试导入"
            };
            job.finish("failed", message);
            job.step = "workspace".into();
            job.workspace_choices = crate::workspace_choices(output);
            return;
        }
        job.finish(
            "failed",
            &crate::diagnostics::message(
                output,
                crate::protocol_error(output["code"].as_str().unwrap_or_default()),
            ),
        );
        return;
    }
    job.log("收到授权回调，准备交由 CPR 交换令牌并导入账号");
    let mut stage = "核对登录代理与原账号配置";
    let mut creation_attempted = false;
    let result = async {
        let selected = &current.snapshot["proxy"];
        if !selected.is_null() {
            let proxies = catalog(host, "/api/admin/proxies").await?;
            if !proxies.iter().any(|p| p["id"] == selected["id"] && p["revision"] == selected["revision"] && p["enabled"] == true && p["endpoint"] == selected["endpoint"]) { return Err(fault("登录期间代理配置发生变化，已停止导入")) }
        }
        // CPR may update the source row. Keep its settings and defer login notes
        // until the returned OAuth identity has been verified.
        let mut settings = current.snapshot["settings"].clone(); settings["enabled"] = json!(false);
        let source = &current.snapshot["source"];
        changed_email::recheck(host, &current.snapshot).await?;
        let mut initial = settings.clone();
        if !source.is_null() {
            initial["notes"] = Value::Null;
            initial["name"] = source["name"].clone();
            initial["platformIcon"] = source["platformIcon"].clone();
        }
        stage = "CPR 交换令牌并导入账号";
        job.log(stage);
        creation_attempted = true;
        let done = admin(host, "POST", "/api/admin/accounts/oauth/complete", Some(json!({"provider":"openai","flowId":current.flow,"callbackUrl":output["callbackUrl"],"settings":initial}))).await?;
        let id = done["accountId"].as_str().filter(|id| valid_id(id)).ok_or_else(|| fault("导入结果未知，请在 CPR 中核对账号，勿重复提交"))?;
        job.account_id = id.into();
        stage = "核对新邮箱、OAuth 凭据和停用状态";
        job.log(stage);
        let detail = admin(host, "GET", &query("/api/admin/accounts/detail", &[("accountId",id)]), None).await?;
        let a = &detail["account"];
        let expected_email = current.snapshot["email"].as_str().unwrap_or_default();
        if !a["email"].as_str().is_some_and(|v| v.eq_ignore_ascii_case(expected_email)) || a["provider"] != "openai" || a["authenticationKind"] != "oauth" || a["enabled"] != false || a["hasRefreshToken"] != true {
            return Err(fault("账号已创建，但身份或停用状态核对失败，请在 CPR 中核对"))
        }
        // 后续修改前持久化已创建的账号 ID
        stage = "保存 CPR 账号记录 ID";
        let (mut queue, version) = crate::host::load(host).await?;
        if let Some(stored) = queue.jobs.iter_mut().find(|j| j.request_id == job.request_id) { stored.account_id = id.into() }
        crate::host::save(host, &queue, version).await?;
        if a["id"] != id { return Err(fault("导入账号 ID 不匹配")) }
        stage = "核对 CPR 返回的账号身份";
        changed_email::verify_identity(source, a)?;
        if !source.is_null() {
            if source["id"] == id {
                job.log("CPR 已在原记录更新邮箱和授权，继续同步配置");
            }
            stage = "同步账号配额设置";
            job.log(stage);
            changed_email::apply_quota(host, source, a).await?;
            settings["name"] = source["name"].clone();
            settings["platformIcon"] = source["platformIcon"].clone();
        }
        let mut update = settings.clone();
        update["accountId"] = json!(id); update["connection"] = json!({"transport":current.snapshot["transport"]});
        stage = "同步账号配置";
        job.log(stage);
        admin(host, "POST", "/api/admin/accounts/update", Some(update.clone())).await?;
        stage = "核对账号配置";
        verify(host, id, &settings, &current.snapshot).await?;
        if current.snapshot["settings"]["enabled"] == true {
            stage = "启用并核对账号调度状态";
            job.log(stage);
            update["enabled"] = json!(true);
            admin(host, "POST", "/api/admin/accounts/update", Some(update)).await?;
            settings["enabled"] = json!(true);
            verify(host, id, &settings, &current.snapshot).await?;
        }
        Ok::<(), PluginFault>(())
    }.await;
    match result {
        Ok(()) if current.snapshot["source"]["id"] == job.account_id =>
            job.finish("success", "CPR 已更新原账号的邮箱和授权，登录备注与配置核对通过"),
        Ok(()) => job.finish("success", "账号已导入 CPR，参数校验通过"),
        Err(error) => {
            let http = error.http_status.map(|status| format!("（HTTP {status}）")).unwrap_or_default();
            if creation_attempted || current.snapshot["source"].is_null() {
                job.finish("review", &format!("{stage}失败{http}，导入结果需要核对，请检查 CPR 中的新邮箱账号及参数"));
            } else {
                job.finish("failed", &format!("{stage}失败{http}，尚未创建账号，可核对后重试"));
            }
        }
    }
}
async fn verify(
    host: &HostClient,
    id: &str,
    settings: &Value,
    snapshot: &Value,
) -> Result<(), PluginFault> {
    let data = admin(
        host,
        "GET",
        &query("/api/admin/accounts/detail", &[("accountId", id)]),
        None,
    )
    .await?;
    let a = &data["account"];
    let group_ids: std::collections::BTreeSet<_> = a["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|g| g["id"].as_str())
        .collect();
    let expected: std::collections::BTreeSet<_> = settings["groupIds"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let source = &snapshot["source"];
    changed_email::verify_identity(source, a)?;
    if !source.is_null() {
        // A reused row now has the new email and notes, so only an independent
        // source can still be compared with its pre-import snapshot.
        if source["id"] != id {
            changed_email::recheck(host, snapshot).await?;
        }
        if ["quotaSettings", "autoUseQuotaCredits", "name", "platformIcon"].iter().any(|field| source[*field] != a[*field])
            || !crate::eligible(a) || a["hasRefreshToken"] != true
            || !a["email"].as_str().zip(snapshot["email"].as_str()).is_some_and(|(actual, expected)| actual.eq_ignore_ascii_case(expected))
        {
            return Err(fault("换绑导入配置核对失败"));
        }
    }
    if a["id"] != id
        || a["enabled"] != settings["enabled"]
        || a["notes"].as_str().unwrap_or_default() != settings["notes"].as_str().unwrap_or_default()
        || a["weight"] != settings["weight"]
        || a["concurrencyLimit"] != settings["concurrencyLimit"]
        || a["modelAccess"] != settings["modelAccess"]
        || group_ids != expected
        || data["credentialConfiguration"]["transport"] != snapshot["transport"]
    {
        return Err(fault("导入参数核对失败"));
    }
    if snapshot["proxy"].is_null() {
        if !a["outboundProxyEndpoint"].is_null() {
            return Err(fault("导入直连配置核对失败"));
        }
    } else {
        let binding = crate::proxies::binding(host, a).await?;
        if binding["id"] != snapshot["proxy"]["id"] {
            return Err(fault("导入代理绑定核对失败"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_settings_follow_official_ranges() {
        let mut s = Settings {
            notes: String::new(),
            enabled: false,
            concurrency_limit: None,
            weight: 100,
            model_access: ModelAccess {
                mode: "allowlist".into(),
                models: vec!["gpt-6.2-sol".into()],
            },
            group_ids: vec![],
        };
        assert!(s.validate(false).is_ok());
        s.weight = 101;
        assert!(s.validate(false).is_err());
        s.weight = 1;
        s.concurrency_limit = Some(0);
        assert!(s.validate(false).is_err());
        s.concurrency_limit = Some(u32::MAX.into());
        assert!(s.validate(false).is_ok());
        s.model_access.mode = "denylist".into();
        assert!(s.validate(true).is_ok());
        assert!(s.validate(false).is_err());
        s.model_access.mode = "all".into();
        assert!(s.validate(false).is_err());
        assert!(s.validate(true).is_err());
        s.model_access.models.clear();
        assert!(s.validate(true).is_ok());
        s.model_access.mode = "allowlist".into();
        s.model_access.models.clear();
        assert!(s.validate(false).is_err());
        s.model_access.models.push("gpt-5".into());
        assert!(s.validate(false).is_ok());
        s.model_access.models.push("gpt-*".into());
        assert!(s.validate(false).is_err());
    }
}
