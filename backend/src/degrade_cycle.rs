//! 降智闭环联动状态机：退登冷却（默认 50 小时）→ 自动重登（保持停用）→ 复检（正常启用归位 / 降智再入冷却）
//! 使用独立命名空间 `degrade-state` 分片持久化，避免挤压 `reauth-manager/queue` 的 256 KiB 配额。

use crate::{
    Job, Queue, detail,
    host::{admin, fault, now, state_get, state_put},
    require_idle, rows,
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const STATE_NS: &str = "degrade-state";
const KEY_CONFIG: &str = "degrade-config";
const KEY_INDEX: &str = "degrade-index";
const KEY_ACCOUNT_PREFIX: &str = "degrade-account/";
const MAX_TIMELINE_ENTRIES: usize = 80;
const MAX_ACCOUNTS: usize = 1900;
const DEFAULT_COOLDOWN_HOURS: u64 = 50;
const DEFAULT_RECHECK_INTERVAL_MS: u64 = 60_000;
const DEFAULT_RECHECK_TIMEOUT_MS: u64 = 30 * 60_000;

fn account_key(account_id: &str) -> String {
    format!("{KEY_ACCOUNT_PREFIX}{account_id}")
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CycleState {
    Normal,
    LoggingOut,
    Cooling,
    Reauthing,
    Rechecking,
    Review,
    Cancelled,
}

impl Default for CycleState {
    fn default() -> Self {
        Self::Normal
    }
}

impl CycleState {
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::LoggingOut | Self::Cooling | Self::Reauthing | Self::Rechecking
        )
    }

    pub fn blocks_auto_reauth(&self) -> bool {
        matches!(
            self,
            Self::LoggingOut | Self::Cooling | Self::Reauthing | Self::Rechecking | Self::Review
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct DegradeConfig {
    pub enabled: bool,
    pub cooldown_hours: u64,
    /// 方案 A（推荐）：cpr-jzjc 移入的降智目标分组 ID，作为松耦合信号槽。
    pub degraded_group_id: String,
    /// 复检恢复正常后移回的分组 ID（留空则不调整分组）。
    pub normal_group_id: String,
    /// 跨插件调用 cpr-jzjc 管理路由的前缀（若宿主允许）。
    pub jzjc_plugin_id: String,
    /// 单轮复检失败/inconclusive 最大重试次数。
    pub max_recheck_retries: u8,
    /// 连续降智多少轮后转为人工核对（0 表示不限制，持续循环）。
    pub max_rounds: u32,
}

impl Default for DegradeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cooldown_hours: DEFAULT_COOLDOWN_HOURS,
            degraded_group_id: String::new(),
            normal_group_id: String::new(),
            jzjc_plugin_id: "personal.modeltrace-health".into(),
            max_recheck_retries: 1,
            max_rounds: 0,
        }
    }
}

impl DegradeConfig {
    pub fn validate(&self) -> Result<(), PluginFault> {
        if !(1..=168).contains(&self.cooldown_hours) {
            return Err(fault("冷却时间须为 1–168 小时"));
        }
        if self.max_recheck_retries > 5 {
            return Err(fault("复检重试次数须为 0–5 次"));
        }
        if self.max_rounds > 100 {
            return Err(fault("最大循环轮数须为 0–100（0 表示不限制）"));
        }
        if !self.degraded_group_id.is_empty() && !valid_id(&self.degraded_group_id) {
            return Err(fault("降智分组 ID 格式无效"));
        }
        if !self.normal_group_id.is_empty() && !valid_id(&self.normal_group_id) {
            return Err(fault("正常分组 ID 格式无效"));
        }
        if !self.degraded_group_id.is_empty()
            && !self.normal_group_id.is_empty()
            && self.degraded_group_id == self.normal_group_id
        {
            return Err(fault("降智分组与正常分组不能相同"));
        }
        if self.jzjc_plugin_id.is_empty()
            || self.jzjc_plugin_id.len() > 128
            || self
                .jzjc_plugin_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(fault("cpr-jzjc 插件 ID 格式无效"));
        }
        Ok(())
    }

    pub fn cooldown_ms(&self) -> u64 {
        self.cooldown_hours.saturating_mul(3_600_000)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DegradeIndex {
    pub account_ids: Vec<String>,
    pub last_group_scan_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEvent {
    pub at: u64,
    pub round: u32,
    pub event: String,
    pub state: CycleState,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AccountCycle {
    pub account_id: String,
    pub state: CycleState,
    pub cycle_id: String,
    pub round: u32,
    pub total_degraded: u32,
    pub total_recovered: u32,
    pub degraded_at: Option<u64>,
    pub logged_out_at: Option<u64>,
    pub cooldown_until: Option<u64>,
    pub reauth_request_id: Option<String>,
    pub logout_request_id: Option<String>,
    pub source_cpr_job_id: Option<String>,
    pub recheck_request_id: Option<String>,
    pub recheck_job_id: Option<String>,
    pub recheck_started_at: Option<u64>,
    pub last_recheck_poll_at: Option<u64>,
    pub recheck_retries: u8,
    pub last_verdict: Option<String>,
    pub last_error: Option<String>,
    pub updated_at: u64,
    pub seen_source_job_ids: Vec<String>,
    /// 账号当前是否已被分组扫描观察到位于降智分组（信号已消费，避免恢复后仍在组内被反复触发）。
    #[serde(default)]
    pub group_signal_active: bool,
    pub timeline: Vec<TimelineEvent>,
}

impl Default for AccountCycle {
    fn default() -> Self {
        Self {
            account_id: String::new(),
            state: CycleState::Normal,
            cycle_id: String::new(),
            round: 0,
            total_degraded: 0,
            total_recovered: 0,
            degraded_at: None,
            logged_out_at: None,
            cooldown_until: None,
            reauth_request_id: None,
            logout_request_id: None,
            source_cpr_job_id: None,
            recheck_request_id: None,
            recheck_job_id: None,
            recheck_started_at: None,
            last_recheck_poll_at: None,
            recheck_retries: 0,
            last_verdict: None,
            last_error: None,
            updated_at: 0,
            seen_source_job_ids: vec![],
            group_signal_active: false,
            timeline: vec![],
        }
    }
}

impl AccountCycle {
    fn new(account_id: String) -> Self {
        Self {
            account_id,
            updated_at: now(),
            ..Self::default()
        }
    }

    pub fn push_event(&mut self, event: &str, message: impl Into<String>) {
        let message = message.into();
        let at = now();
        self.updated_at = at;
        self.timeline.push(TimelineEvent {
            at,
            round: self.round,
            event: event.into(),
            state: self.state.clone(),
            message,
        });
        // 长期记忆裁剪保护：始终保留首条历史摘要事件与最近 N 条记录
        if self.timeline.len() > MAX_TIMELINE_ENTRIES {
            let remove_count = self.timeline.len() - MAX_TIMELINE_ENTRIES;
            let start = if self.timeline.len() > 2 { 1 } else { 0 };
            let end = (start + remove_count).min(self.timeline.len().saturating_sub(1));
            if end > start {
                self.timeline.drain(start..end);
            }
        }
    }

    fn remember_source_job(&mut self, job_id: &str) -> bool {
        if self.seen_source_job_ids.iter().any(|id| id == job_id) {
            return false;
        }
        self.seen_source_job_ids.push(job_id.to_owned());
        if self.seen_source_job_ids.len() > 64 {
            let drain = self.seen_source_job_ids.len() - 64;
            self.seen_source_job_ids.drain(0..drain);
        }
        true
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DegradeEventRequest {
    pub account_id: String,
    pub source_job_id: String,
    #[serde(default)]
    pub detected_at: Option<u64>,
    pub request_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DegradeActionRequest {
    pub account_id: String,
    pub action: DegradeManualAction,
    pub request_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradeManualAction {
    TriggerNow,
    RetryLogout,
    Cancel,
    ForceEnable,
}

pub async fn load_config(host: &HostClient) -> Result<(DegradeConfig, Option<u64>), PluginFault> {
    match state_get(host, STATE_NS, KEY_CONFIG).await? {
        Some((value, version)) => {
            let cfg: DegradeConfig =
                serde_json::from_value(value).map_err(|_| fault("降智闭环配置格式无效"))?;
            cfg.validate()?;
            Ok((cfg, Some(version)))
        }
        None => Ok((DegradeConfig::default(), None)),
    }
}

pub async fn save_config(
    host: &HostClient,
    cfg: &DegradeConfig,
    version: Option<u64>,
) -> Result<(), PluginFault> {
    cfg.validate()?;
    state_put(
        host,
        STATE_NS,
        KEY_CONFIG,
        serde_json::to_value(cfg).map_err(|_| fault("配置编码失败"))?,
        version,
    )
    .await
}

async fn load_index(host: &HostClient) -> Result<(DegradeIndex, Option<u64>), PluginFault> {
    match state_get(host, STATE_NS, KEY_INDEX).await? {
        Some((value, version)) => {
            let index: DegradeIndex =
                serde_json::from_value(value).map_err(|_| fault("降智闭环索引格式无效"))?;
            Ok((index, Some(version)))
        }
        None => Ok((DegradeIndex::default(), None)),
    }
}

async fn save_index(
    host: &HostClient,
    index: &DegradeIndex,
    version: Option<u64>,
) -> Result<(), PluginFault> {
    state_put(
        host,
        STATE_NS,
        KEY_INDEX,
        serde_json::to_value(index).map_err(|_| fault("索引编码失败"))?,
        version,
    )
    .await
}

pub async fn load_account(
    host: &HostClient,
    account_id: &str,
) -> Result<(Option<AccountCycle>, Option<u64>), PluginFault> {
    if !valid_id(account_id) {
        return Err(fault("账号 ID 格式无效"));
    }
    match state_get(host, STATE_NS, &account_key(account_id)).await? {
        Some((value, version)) => {
            let cycle: AccountCycle =
                serde_json::from_value(value).map_err(|_| fault("账号降智闭环记录格式无效"))?;
            Ok((Some(cycle), Some(version)))
        }
        None => Ok((None, None)),
    }
}

async fn save_account(
    host: &HostClient,
    cycle: &AccountCycle,
    version: Option<u64>,
) -> Result<(), PluginFault> {
    let encoded = serde_json::to_value(cycle).map_err(|_| fault("闭环记录编码失败"))?;
    let mut index_pair = load_index(host).await?;
    if !index_pair
        .0
        .account_ids
        .iter()
        .any(|id| id == &cycle.account_id)
    {
        if index_pair.0.account_ids.len() >= MAX_ACCOUNTS {
            return Err(fault("降智闭环追踪账号数已达上限"));
        }
        index_pair.0.account_ids.push(cycle.account_id.clone());
        save_index(host, &index_pair.0, index_pair.1).await?;
    }
    state_put(
        host,
        STATE_NS,
        &account_key(&cycle.account_id),
        encoded,
        version,
    )
    .await
}

pub async fn blocked_account_ids(host: &HostClient) -> BTreeSet<String> {
    let Ok((index, _)) = load_index(host).await else {
        return BTreeSet::new();
    };
    let mut blocked = BTreeSet::new();
    for id in index.account_ids {
        if let Ok((Some(cycle), _)) = load_account(host, &id).await
            && cycle.state.blocks_auto_reauth()
        {
            blocked.insert(id);
        }
    }
    blocked
}

pub fn is_degrade_reauth_job(job: &Job) -> bool {
    job.request_id.starts_with("degrade-reauth-")
}

pub fn is_degrade_logout_job(job: &Job) -> bool {
    job.request_id.starts_with("degrade-logout-")
}

pub async fn list_response(host: &HostClient) -> Result<Value, PluginFault> {
    let (config, _) = load_config(host).await?;
    let (index, _) = load_index(host).await?;
    let mut cycles = Vec::new();
    for id in &index.account_ids {
        if let Ok((Some(cycle), _)) = load_account(host, id).await {
            cycles.push(cycle);
        }
    }
    cycles.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    Ok(json!({
        "config": config,
        "cycles": cycles,
        "now": now(),
    }))
}

pub async fn update_config(host: &HostClient, payload: &[u8]) -> Result<Value, PluginFault> {
    let cfg: DegradeConfig =
        serde_json::from_slice(payload).map_err(|_| fault("降智闭环配置请求格式无效"))?;
    cfg.validate()?;
    let (_, version) = load_config(host).await?;
    save_config(host, &cfg, version).await?;
    Ok(json!({ "config": cfg }))
}

pub async fn handle_event(host: &HostClient, payload: &[u8]) -> Result<Value, PluginFault> {
    let req: DegradeEventRequest =
        serde_json::from_slice(payload).map_err(|_| fault("降智事件格式无效"))?;
    if !valid_id(&req.account_id)
        || req.source_job_id.is_empty()
        || req.source_job_id.len() > 160
        || uuid::Uuid::parse_str(&req.request_id).is_err()
    {
        return Err(fault("降智事件参数无效"));
    }
    let (cfg, _) = load_config(host).await?;
    if !cfg.enabled {
        return Ok(json!({ "accepted": false, "reason": "degrade_cycle_disabled" }));
    }
    let (existing, version) = load_account(host, &req.account_id).await?;
    let mut cycle = existing.unwrap_or_else(|| AccountCycle::new(req.account_id.clone()));
    if !cycle.remember_source_job(&req.source_job_id) {
        return Ok(json!({ "accepted": true, "deduplicated": true, "cycle": cycle }));
    }
    if cycle.state.is_active() {
        cycle.push_event(
            "event_ignored_active",
            format!(
                "收到重复降智事件 {}，当前状态 {:?} 忽略",
                req.source_job_id, cycle.state
            ),
        );
        save_account(host, &cycle, version).await?;
        return Ok(json!({ "accepted": true, "deduplicated": true, "cycle": cycle }));
    }
    let time = req.detected_at.unwrap_or_else(now);
    start_logout_round(
        host,
        &cfg,
        &mut cycle,
        version,
        Some(req.source_job_id),
        time,
    )
    .await?;
    Ok(json!({ "accepted": true, "cycle": cycle }))
}

async fn start_logout_round(
    host: &HostClient,
    cfg: &DegradeConfig,
    cycle: &mut AccountCycle,
    version: Option<u64>,
    source_job_id: Option<String>,
    detected_at: u64,
) -> Result<(), PluginFault> {
    cycle.round = cycle.round.saturating_add(1);
    cycle.total_degraded = cycle.total_degraded.saturating_add(1);
    if cfg.max_rounds > 0 && cycle.round > cfg.max_rounds {
        cycle.state = CycleState::Review;
        cycle.last_error = Some(format!("已达到最大循环轮数 {}，转人工核对", cfg.max_rounds));
        cycle.push_event(
            "max_rounds_reached",
            cycle.last_error.clone().unwrap_or_default(),
        );
        save_account(host, cycle, version).await?;
        return Ok(());
    }
    cycle.cycle_id = uuid::Uuid::new_v4().to_string();
    cycle.state = CycleState::LoggingOut;
    cycle.degraded_at = Some(detected_at);
    cycle.logged_out_at = None;
    cycle.cooldown_until = None;
    cycle.reauth_request_id = None;
    cycle.recheck_request_id = None;
    cycle.recheck_job_id = None;
    cycle.recheck_started_at = None;
    cycle.recheck_retries = 0;
    cycle.source_cpr_job_id = source_job_id;
    cycle.last_error = None;
    let logout_req = format!("degrade-logout-{}:{}", cycle.cycle_id, cycle.account_id);
    cycle.logout_request_id = Some(logout_req.clone());
    cycle.push_event(
        "degraded_detected",
        format!(
            "第 {} 轮确认降智，已入队停用并执行 upstream logout_all",
            cycle.round
        ),
    );
    save_account(host, cycle, version).await?;
    enqueue_job(host, &logout_req, &cycle.account_id, "logout").await
}

async fn enqueue_job(
    host: &HostClient,
    request_id: &str,
    account_id: &str,
    kind: &str,
) -> Result<(), PluginFault> {
    let (mut queue, version) = crate::host::load(host).await?;
    if queue.jobs.iter().any(|j| j.request_id == request_id) {
        return Ok(());
    }
    if queue
        .jobs
        .iter()
        .any(|j| j.account_id == account_id && j.active())
    {
        return Err(fault("账号当前已有进行中的队列任务，稍后重试"));
    }
    let mut job = Job::queued(request_id.into(), account_id.into(), true);
    job.kind = kind.into();
    queue.jobs.push(job);
    crate::trim_jobs(&mut queue);
    crate::host::save(host, &queue, version).await
}

/// 当队列中的闭环退登或闭环重登任务结束时由 `Manager::tick()` 回调。
pub async fn on_job_finished(host: &HostClient, job: &Job) -> Result<(), PluginFault> {
    if !is_degrade_logout_job(job) && !is_degrade_reauth_job(job) {
        return Ok(());
    }
    let (cfg, _) = load_config(host).await?;
    let (Some(mut cycle), version) = load_account(host, &job.account_id).await? else {
        return Ok(());
    };
    let time = now();
    if is_degrade_logout_job(job) && cycle.logout_request_id.as_deref() == Some(&job.request_id) {
        if job.status == "success" && job.step == "logged_out" {
            cycle.state = CycleState::Cooling;
            cycle.logged_out_at = Some(time);
            cycle.cooldown_until = Some(time.saturating_add(cfg.cooldown_ms()));
            cycle.last_error = None;
            cycle.push_event(
                "logged_out_cooling",
                format!(
                    "已退出全部登录并保留账号 notes，进入 {} 小时冷却",
                    cfg.cooldown_hours
                ),
            );
        } else if job.message.contains("HTTP 401") || job.message.contains("HTTP 403") {
            // 旧令牌已失效即已达释放登录态目的，直接进入冷却避免死循环
            cycle.state = CycleState::Cooling;
            cycle.logged_out_at = Some(time);
            cycle.cooldown_until = Some(time.saturating_add(cfg.cooldown_ms()));
            cycle.last_error = Some(job.message.clone());
            cycle.push_event(
                "logout_already_invalid_cooling",
                format!(
                    "旧授权已被上游拒绝（{}），直接进入 {} 小时冷却",
                    job.message, cfg.cooldown_hours
                ),
            );
        } else {
            cycle.state = CycleState::Review;
            cycle.last_error = Some(job.message.clone());
            cycle.push_event("logout_failed", format!("退登未确认：{}", job.message));
        }
        save_account(host, &cycle, version).await?;
        return Ok(());
    }

    if is_degrade_reauth_job(job) && cycle.reauth_request_id.as_deref() == Some(&job.request_id) {
        if job.status == "success" {
            cycle.state = CycleState::Rechecking;
            cycle.recheck_started_at = Some(time);
            cycle.last_recheck_poll_at = Some(0);
            cycle.recheck_request_id = Some(uuid::Uuid::new_v4().to_string());
            cycle.recheck_job_id = None;
            cycle.last_error = None;
            cycle.push_event(
                "reauth_succeeded",
                "重新授权写回成功（保持停用），准备触发复检",
            );
            save_account(host, &cycle, version).await?;
            let _ = trigger_recheck(host, &cfg, &mut cycle).await;
        } else {
            cycle.state = CycleState::Review;
            cycle.last_error = Some(job.message.clone());
            cycle.push_event(
                "reauth_failed",
                format!("重登失败，转人工核对：{}", job.message),
            );
            save_account(host, &cycle, version).await?;
        }
    }
    Ok(())
}

pub async fn handle_action(host: &HostClient, payload: &[u8]) -> Result<Value, PluginFault> {
    let req: DegradeActionRequest =
        serde_json::from_slice(payload).map_err(|_| fault("手动操作参数无效"))?;
    if !valid_id(&req.account_id) || uuid::Uuid::parse_str(&req.request_id).is_err() {
        return Err(fault("账号或请求标识无效"));
    }
    let (cfg, _) = load_config(host).await?;
    let (Some(mut cycle), version) = load_account(host, &req.account_id).await? else {
        return Err(fault("未找到该账号的降智闭环记录"));
    };
    let time = now();
    match req.action {
        DegradeManualAction::TriggerNow => {
            if !matches!(cycle.state, CycleState::Cooling | CycleState::Review) {
                return Err(fault("仅冷却中或待核对状态的账号支持立即重登复检"));
            }
            let account = detail(host, &cycle.account_id).await?;
            require_idle(&account)?;
            let reauth_req = format!("degrade-reauth-{}:{}", req.request_id, cycle.account_id);
            cycle.state = CycleState::Reauthing;
            cycle.reauth_request_id = Some(reauth_req.clone());
            cycle.cooldown_until = Some(time);
            cycle.last_error = None;
            cycle.push_event(
                "manual_trigger_now",
                "管理员手动跳过剩余冷却，立即入队重登复检",
            );
            save_account(host, &cycle, version).await?;
            enqueue_job(host, &reauth_req, &cycle.account_id, "reauth").await?;
        }
        DegradeManualAction::RetryLogout => {
            if !matches!(
                cycle.state,
                CycleState::Review | CycleState::Cooling | CycleState::Cancelled
            ) {
                return Err(fault("当前状态不支持重新退登"));
            }
            let logout_req = format!("degrade-logout-{}:{}", req.request_id, cycle.account_id);
            cycle.state = CycleState::LoggingOut;
            cycle.logout_request_id = Some(logout_req.clone());
            cycle.last_error = None;
            cycle.push_event("manual_retry_logout", "管理员手动重试退出全部登录");
            save_account(host, &cycle, version).await?;
            enqueue_job(host, &logout_req, &cycle.account_id, "logout").await?;
        }
        DegradeManualAction::Cancel => {
            cycle.state = CycleState::Cancelled;
            cycle.cooldown_until = None;
            cycle.last_error = None;
            cycle.push_event("manual_cancel", "管理员手动取消冷却闭环，释放锁定");
            save_account(host, &cycle, version).await?;
        }
        DegradeManualAction::ForceEnable => {
            let mut body = json!({ "accountIds": [&cycle.account_id], "enabled": true });
            if !cfg.normal_group_id.is_empty() {
                body["groupIds"] = json!([cfg.normal_group_id]);
            }
            admin(host, "POST", "/api/admin/accounts/batch-update", Some(body)).await?;
            cycle.state = CycleState::Normal;
            cycle.cooldown_until = None;
            cycle.last_verdict = Some("manual_override".into());
            cycle.last_error = None;
            cycle.push_event("manual_force_enable", "管理员强制启用账号并归位正常状态");
            save_account(host, &cycle, version).await?;
        }
    }
    Ok(json!({ "cycle": cycle }))
}

/// 由 `Manager::tick()` 周期性调用：推进分组扫描、冷却到期触发与复检轮询。
pub async fn tick(host: &HostClient, queue: &Queue) -> Result<(), PluginFault> {
    if !queue.enabled {
        return Ok(());
    }
    let (cfg, _) = load_config(host).await?;
    if !cfg.enabled {
        return Ok(());
    }
    let time = now();
    // 方案 A：扫描降智信号分组，松耦合发现新降智账号
    if !cfg.degraded_group_id.is_empty() {
        let (mut index, index_ver) = load_index(host).await?;
        if time.saturating_sub(index.last_group_scan_at) >= 60_000 {
            index.last_group_scan_at = time;
            let _ = save_index(host, &index, index_ver).await;
            if let Ok(data) = rows(host).await
                && let Some(accounts) = data["accounts"].as_array()
            {
                // 只在「新进入降智分组」的跳变时触发：恢复/取消后仍留在组内的账号
                // 信号已消费（group_signal_active），不会被每轮扫描反复退登；
                // 离开分组后清除标记，再次被移入时重新触发。
                let mut in_group: BTreeSet<String> = BTreeSet::new();
                for a in accounts {
                    let Some(id) = a["id"].as_str() else { continue };
                    let in_degraded_group = a["groups"]
                        .as_array()
                        .is_some_and(|gs| gs.iter().any(|g| g["id"] == cfg.degraded_group_id));
                    if !in_degraded_group {
                        continue;
                    }
                    in_group.insert(id.to_owned());
                    let (existing, ver) = load_account(host, id).await?;
                    if existing.as_ref().is_some_and(|c| c.group_signal_active) {
                        continue;
                    }
                    let mut cycle = existing.unwrap_or_else(|| AccountCycle::new(id.to_owned()));
                    cycle.group_signal_active = true;
                    if cycle.state.blocks_auto_reauth() {
                        let _ = save_account(host, &cycle, ver).await;
                        continue;
                    }
                    let _ = start_logout_round(
                        host,
                        &cfg,
                        &mut cycle,
                        ver,
                        Some(format!("group-signal:{time}")),
                        time,
                    )
                    .await;
                }
                let (tracked, _) = load_index(host).await?;
                for id in tracked.account_ids {
                    if in_group.contains(&id) {
                        continue;
                    }
                    if let Ok((Some(mut cycle), ver)) = load_account(host, &id).await
                        && cycle.group_signal_active
                    {
                        cycle.group_signal_active = false;
                        let _ = save_account(host, &cycle, ver).await;
                    }
                }
            }
        }
    }

    let (index, _) = load_index(host).await?;
    for id in index.account_ids {
        let (Some(mut cycle), version) = load_account(host, &id).await? else {
            continue;
        };
        match cycle.state {
            // 入队失败（账号已有进行中任务）或回调丢失时自愈：任务已结束则重放回调，
            // 任务不存在则重新入队，避免永久卡在 logging_out / reauthing。
            CycleState::LoggingOut | CycleState::Reauthing => {
                let (request_id, kind) = if cycle.state == CycleState::LoggingOut {
                    (cycle.logout_request_id.clone(), "logout")
                } else {
                    (cycle.reauth_request_id.clone(), "reauth")
                };
                let Some(request_id) = request_id else {
                    continue;
                };
                match queue.jobs.iter().find(|j| j.request_id == request_id) {
                    Some(job) if !job.active() => {
                        let finished = job.clone();
                        let _ = on_job_finished(host, &finished).await;
                    }
                    Some(_) => {}
                    None => {
                        let _ = enqueue_job(host, &request_id, &cycle.account_id, kind).await;
                    }
                }
            }
            CycleState::Cooling => {
                let due = cycle.cooldown_until.is_some_and(|until| time >= until);
                if !due {
                    continue;
                }
                // 尊重人工覆盖：若管理员已手动启用账号，结束本轮闭环
                if let Ok(account) = detail(host, &id).await
                    && account["enabled"] == true
                {
                    cycle.state = CycleState::Normal;
                    cycle.cooldown_until = None;
                    cycle.push_event(
                        "manual_override_detected",
                        "检测到账号已被手动启用，终止冷却闭环",
                    );
                    let _ = save_account(host, &cycle, version).await;
                    continue;
                }
                let reauth_req = format!(
                    "degrade-reauth-{}:{}",
                    uuid::Uuid::new_v4(),
                    cycle.account_id
                );
                cycle.state = CycleState::Reauthing;
                cycle.reauth_request_id = Some(reauth_req.clone());
                cycle.last_error = None;
                cycle.push_event(
                    "cooldown_finished",
                    "冷却到期，入队自动重登（完成后保持停用等待复检）",
                );
                save_account(host, &cycle, version).await?;
                let _ = enqueue_job(host, &reauth_req, &cycle.account_id, "reauth").await;
            }
            CycleState::Rechecking => {
                // 超时判断须覆盖「复检任务始终提交不出去」的情况，否则无限重试。
                if time.saturating_sub(cycle.recheck_started_at.unwrap_or(time))
                    > DEFAULT_RECHECK_TIMEOUT_MS
                {
                    cycle.state = CycleState::Review;
                    cycle.last_error = Some("等待 cpr-jzjc 复检结果超时".into());
                    cycle.push_event("recheck_timeout", "复检超时，保持停用并转人工核对");
                    let _ = save_account(host, &cycle, version).await;
                    continue;
                }
                if cycle.recheck_job_id.is_none() {
                    if time.saturating_sub(cycle.last_recheck_poll_at.unwrap_or(0))
                        >= DEFAULT_RECHECK_INTERVAL_MS
                    {
                        cycle.last_recheck_poll_at = Some(time);
                        let _ = trigger_recheck(host, &cfg, &mut cycle).await;
                        let _ = save_account(host, &cycle, version).await;
                    }
                    continue;
                }
                if time.saturating_sub(cycle.last_recheck_poll_at.unwrap_or(0))
                    < DEFAULT_RECHECK_INTERVAL_MS
                {
                    continue;
                }
                cycle.last_recheck_poll_at = Some(time);
                poll_recheck(host, &cfg, &mut cycle, version).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

async fn trigger_recheck(
    host: &HostClient,
    cfg: &DegradeConfig,
    cycle: &mut AccountCycle,
) -> Result<(), PluginFault> {
    let req_id = cycle
        .recheck_request_id
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let path = format!(
        "/api/admin/plugins/{}/management/api/submit",
        cfg.jzjc_plugin_id
    );
    let body = json!({
        "accountIds": [&cycle.account_id],
        "requestId": req_id,
        // 闭环重登后账号保持停用，复检须允许检测停用账号（jzjc 侧 opt-in 字段）。
        "allowDisabled": true,
    });
    match admin(host, "POST", &path, Some(body)).await {
        Ok(data) => {
            if let Some(id) = data["submitted"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
            {
                cycle.recheck_job_id = Some(id.to_owned());
                cycle.last_error = None;
                cycle.push_event(
                    "recheck_submitted",
                    format!("已触发 cpr-jzjc 复检任务 {id}"),
                );
            }
            Ok(())
        }
        Err(err) => {
            cycle.last_error = Some(err.message.clone());
            cycle.push_event(
                "recheck_submit_deferred",
                format!("触发复检暂未成功，稍后重试：{}", err.message),
            );
            Ok(())
        }
    }
}

async fn poll_recheck(
    host: &HostClient,
    cfg: &DegradeConfig,
    cycle: &mut AccountCycle,
    version: Option<u64>,
) -> Result<(), PluginFault> {
    let Some(job_id) = cycle.recheck_job_id.clone() else {
        return Ok(());
    };
    let path = format!(
        "/api/admin/plugins/{}/management/api/jobs",
        cfg.jzjc_plugin_id
    );
    let Ok(data) = admin(host, "GET", &path, None).await else {
        save_account(host, cycle, version).await?;
        return Ok(());
    };
    let Some(job) = data["jobs"]
        .as_array()
        .and_then(|jobs| jobs.iter().find(|j| j["id"] == job_id))
    else {
        save_account(host, cycle, version).await?;
        return Ok(());
    };
    let status = job["status"].as_str().unwrap_or_default();
    if matches!(status, "queued" | "running") {
        save_account(host, cycle, version).await?;
        return Ok(());
    }
    let verdict = job["verdict"].as_str().unwrap_or("unknown");
    cycle.last_verdict = Some(verdict.to_owned());
    match verdict {
        "no_match" => {
            let mut body = json!({ "accountIds": [&cycle.account_id], "enabled": true });
            if !cfg.normal_group_id.is_empty() {
                body["groupIds"] = json!([cfg.normal_group_id]);
            }
            admin(host, "POST", "/api/admin/accounts/batch-update", Some(body)).await?;
            cycle.state = CycleState::Normal;
            cycle.total_recovered = cycle.total_recovered.saturating_add(1);
            cycle.cooldown_until = None;
            cycle.last_error = None;
            cycle.push_event("recovered", "复检未降智（no_match），已重新启用并归位");
            save_account(host, cycle, version).await?;
        }
        "degraded" => {
            cycle.push_event("still_degraded", "复检仍降智，进入下一轮退登冷却");
            start_logout_round(host, cfg, cycle, version, Some(job_id), now()).await?;
        }
        _ => {
            if cycle.recheck_retries < cfg.max_recheck_retries {
                cycle.recheck_retries = cycle.recheck_retries.saturating_add(1);
                cycle.recheck_job_id = None;
                cycle.recheck_request_id = Some(uuid::Uuid::new_v4().to_string());
                cycle.recheck_started_at = Some(now());
                cycle.push_event(
                    "recheck_retry",
                    format!(
                        "复检结论 {}，执行第 {} 次重试",
                        verdict, cycle.recheck_retries
                    ),
                );
            } else {
                cycle.state = CycleState::Review;
                cycle.last_error = Some(format!("复检未得出明确结论（{status} / {verdict}）"));
                cycle.push_event("recheck_review", "复检异常或证据不足，保持停用转人工核对");
            }
            save_account(host, cycle, version).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_opt_in_with_50h_cooldown() {
        let cfg = DegradeConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.cooldown_hours, 50);
        assert_eq!(cfg.cooldown_ms(), 50 * 3_600_000);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn cooldown_range_and_group_conflict_are_rejected() {
        for hours in [0, 169] {
            let cfg = DegradeConfig {
                cooldown_hours: hours,
                ..DegradeConfig::default()
            };
            assert!(cfg.validate().is_err(), "{hours}");
        }
        let cfg = DegradeConfig {
            degraded_group_id: "g1".into(),
            normal_group_id: "g1".into(),
            ..DegradeConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn source_job_dedup_and_timeline_trim_keep_first_event() {
        let mut cycle = AccountCycle::new("acct-1".into());
        assert!(cycle.remember_source_job("job-1"));
        assert!(!cycle.remember_source_job("job-1"));
        cycle.push_event("first", "首条历史摘要");
        for i in 0..200 {
            cycle.push_event("tick", format!("event {i}"));
        }
        assert_eq!(cycle.timeline.len(), MAX_TIMELINE_ENTRIES);
        assert_eq!(cycle.timeline[0].event, "first");
        assert_eq!(cycle.timeline.last().unwrap().message, "event 199");
    }
}
