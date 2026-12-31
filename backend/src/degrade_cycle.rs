//! 降智闭环联动状态机：退登冷却（默认 50 小时）→ 自动重登（保持停用）→ 复检（正常启用归位 / 降智再入冷却）
//! 使用独立命名空间 `degrade-state` 分片持久化，避免挤压 `reauth-manager/queue` 的 256 KiB 配额

use crate::{
    Job, Queue, detail,
    host::{account_groups, admin, fault, now, state_get, state_put},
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CycleState {
    #[default]
    Normal,
    LoggingOut,
    Cooling,
    Reauthing,
    Rechecking,
    Review,
    Cancelled,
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
    /// 方案 A（推荐）：cpr-jzjc 移入的降智目标分组 ID，作为松耦合信号槽
    pub degraded_group_id: String,
    /// 复检恢复正常后移回的分组 ID（留空则不调整分组）
    pub normal_group_id: String,
    /// 跨插件调用 cpr-jzjc 管理路由的前缀（若宿主允许）
    pub jzjc_plugin_id: String,
    /// 单轮复检失败/inconclusive 最大重试次数
    pub max_recheck_retries: u8,
    /// 连续降智多少轮后转为人工核对（0 表示不限制，持续循环）
    pub max_rounds: u32,
    /// 复检期间是否临时启用账号（默认关闭，使用 cpr-jzjc 的 allowDisabled 复检）
    #[serde(default)]
    pub recheck_enable_temporarily: bool,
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
            recheck_enable_temporarily: false,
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
    /// 账号当前是否已被分组扫描观察到位于降智分组（信号已消费，避免恢复后仍在组内被反复触发）
    #[serde(default)]
    pub group_signal_active: bool,
    /// 手动取消/强制启用时抑制的来源 job，存量扫描不会把同一 job 反复拉回；
    /// 出现新的降智 job 时不受影响
    #[serde(default)]
    pub suppressed_source_job_id: Option<String>,
    /// 本轮复检是否由闭环临时启用了账号（复检仍降智/异常/超时时需自动停用回原状）
    #[serde(default)]
    pub recheck_temp_enabled: bool,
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
            suppressed_source_job_id: None,
            recheck_temp_enabled: false,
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
    Remove,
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

pub fn is_degrade_job(job: &Job) -> bool {
    is_degrade_reauth_job(job) || is_degrade_logout_job(job)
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
    cycles.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
    // 分组列表供前端下拉选择；拉取失败不阻断闭环状态展示
    let groups = account_groups(host).await.unwrap_or_default();
    Ok(json!({
        "config": config,
        "cycles": cycles,
        "groups": groups,
        "now": now(),
    }))
}

fn resolve_group(groups: &[Value], value: &str) -> Result<String, PluginFault> {
    if value.is_empty() || groups.iter().any(|g| g["id"].as_str() == Some(value)) {
        return Ok(value.to_owned());
    }
    let mut matches = groups.iter().filter(|g| g["name"].as_str() == Some(value));
    match (matches.next(), matches.next()) {
        (Some(g), None) => Ok(g["id"].as_str().unwrap_or(value).to_owned()),
        (Some(_), Some(_)) => Err(fault("存在同名分组，请在下拉列表中选择")),
        _ => Ok(value.to_owned()),
    }
}

pub async fn update_config(host: &HostClient, payload: &[u8]) -> Result<Value, PluginFault> {
    let mut cfg: DegradeConfig =
        serde_json::from_slice(payload).map_err(|_| fault("降智闭环配置请求格式无效"))?;
    // 容错：分组字段若填的是分组名而非 ID，唯一匹配时解析成 ID
    if (!cfg.degraded_group_id.is_empty() || !cfg.normal_group_id.is_empty())
        && let Ok(groups) = account_groups(host).await
    {
        cfg.degraded_group_id = resolve_group(&groups, &cfg.degraded_group_id)?;
        cfg.normal_group_id = resolve_group(&groups, &cfg.normal_group_id)?;
    }
    cfg.validate()?;
    let (_, version) = load_config(host).await?;
    save_config(host, &cfg, version).await?;
    // 保存/开启闭环时立即扫描存量已降智账号纳入（失败不阻断保存，tick 会重试）
    let imported = if cfg.enabled {
        import_existing_degraded(host, &cfg).await.unwrap_or(0)
    } else {
        0
    };
    Ok(json!({ "config": cfg, "imported": imported }))
}

/// 从 cpr-jzjc 任务列表挑出每个账号最新一条已完成判定，返回仍为降智的候选
/// 最新判定已恢复（no_match 等）的账号不在候选内，避免老 job 误触发
fn latest_degraded_candidates(jobs: &[Value]) -> Vec<(String, String, u64)> {
    let mut latest: std::collections::BTreeMap<String, (u64, String, String)> =
        std::collections::BTreeMap::new();
    for job in jobs {
        if job["status"].as_str() != Some("completed") {
            continue;
        }
        let (Some(account_id), Some(job_id)) = (job["accountId"].as_str(), job["id"].as_str())
        else {
            continue;
        };
        let at = job["finishedAt"]
            .as_u64()
            .unwrap_or_else(|| job["createdAt"].as_u64().unwrap_or(0));
        let entry =
            latest
                .entry(account_id.to_owned())
                .or_insert((0, String::new(), String::new()));
        if at >= entry.0 {
            *entry = (
                at,
                job_id.to_owned(),
                job["verdict"].as_str().unwrap_or_default().to_owned(),
            );
        }
    }
    latest
        .into_iter()
        .filter(|(_, (_, _, verdict))| verdict == "degraded")
        .map(|(account_id, (at, job_id, _))| (account_id, job_id, at))
        .collect()
}

fn should_import_existing(
    cycle: Option<&AccountCycle>,
    job_id: &str,
    enabled: bool,
    in_degraded_group: bool,
) -> bool {
    // 已启用且不在降智分组：视为已恢复/人工处理，不误纳入
    if enabled && !in_degraded_group {
        return false;
    }
    match cycle {
        None => true,
        Some(c) => {
            !c.state.blocks_auto_reauth()
                && !c.seen_source_job_ids.iter().any(|id| id == job_id)
                && c.suppressed_source_job_id.as_deref() != Some(job_id)
        }
    }
}

/// 存量纳入：轮询 cpr-jzjc jobs，把闭环开启前就已确认降智、已被停用或
/// 移入降智分组的账号纳入退登冷却。自动 tick 与手动按钮共用
pub async fn import_existing_degraded(
    host: &HostClient,
    cfg: &DegradeConfig,
) -> Result<usize, PluginFault> {
    let path = format!(
        "/api/admin/plugins/{}/management/api/jobs",
        cfg.jzjc_plugin_id
    );
    let data = admin(host, "GET", &path, None).await?;
    let Some(jobs) = data["jobs"].as_array() else {
        return Ok(0);
    };
    let candidates = latest_degraded_candidates(jobs);
    if candidates.is_empty() {
        return Ok(0);
    }
    let accounts = rows(host).await?;
    let mut imported = 0;
    for (account_id, job_id, detected_at) in candidates {
        if !valid_id(&account_id) {
            continue;
        }
        let account = accounts["accounts"]
            .as_array()
            .and_then(|list| list.iter().find(|a| a["id"].as_str() == Some(&account_id)));
        let Some(account) = account else { continue };
        let enabled = account["enabled"] == true;
        let in_degraded_group = !cfg.degraded_group_id.is_empty()
            && account["groups"].as_array().is_some_and(|gs| {
                gs.iter()
                    .any(|g| g["id"].as_str() == Some(&cfg.degraded_group_id))
            });
        let (existing, ver) = load_account(host, &account_id).await?;
        if !should_import_existing(existing.as_ref(), &job_id, enabled, in_degraded_group) {
            continue;
        }
        let mut cycle = existing.unwrap_or_else(|| AccountCycle::new(account_id.clone()));
        cycle.push_event(
            "existing_degraded_imported",
            "存量导入：cpr-jzjc 最新判定仍为降智且账号已停用/在降智分组，纳入退登冷却闭环",
        );
        if start_logout_round(host, cfg, &mut cycle, ver, Some(job_id), detected_at)
            .await
            .is_ok()
        {
            imported += 1;
        }
    }
    Ok(imported)
}

pub async fn handle_import(host: &HostClient, payload: &[u8]) -> Result<Value, PluginFault> {
    if !payload.is_empty() {
        let _: Value = serde_json::from_slice(payload).map_err(|_| fault("导入请求格式无效"))?;
    }
    let (cfg, _) = load_config(host).await?;
    if !cfg.enabled {
        return Err(fault("请先开启降智闭环再导入已降智账号"));
    }
    let imported = import_existing_degraded(host, &cfg).await?;
    Ok(json!({ "imported": imported }))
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
    if let Some(job_id) = &source_job_id {
        cycle.remember_source_job(job_id);
    }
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
    enqueue_job(host, &logout_req, &cycle.account_id, "logout", true).await
}

async fn enqueue_job(
    host: &HostClient,
    request_id: &str,
    account_id: &str,
    kind: &str,
    automatic: bool,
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
    let mut job = Job::queued(request_id.into(), account_id.into(), automatic);
    job.kind = kind.into();
    queue.jobs.push(job);
    crate::trim_jobs(&mut queue);
    crate::host::save(host, &queue, version).await
}

/// 当队列中的闭环退登或闭环重登任务结束时由 `Manager::tick()` 回调
pub async fn on_job_finished(host: &HostClient, job: &Job) -> Result<(), PluginFault> {
    if job.active() || (!is_degrade_logout_job(job) && !is_degrade_reauth_job(job)) {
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
            let detail = if job.message.is_empty() {
                "任务未返回具体原因"
            } else {
                &job.message
            };
            cycle.state = CycleState::Review;
            cycle.last_error = Some(detail.to_owned());
            cycle.push_event("logout_failed", format!("退登未确认：{detail}"));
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
                if cfg.recheck_enable_temporarily {
                    "重新授权写回成功，准备临时启用并触发复检"
                } else {
                    "重新授权写回成功（保持停用），准备触发复检"
                },
            );
            save_account(host, &cycle, version).await?;
            let _ = trigger_recheck(host, &cfg, &mut cycle).await;
            if let Ok((Some(_), next_ver)) = load_account(host, &cycle.account_id).await {
                let _ = save_account(host, &cycle, next_ver).await;
            }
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
            enqueue_job(host, &reauth_req, &cycle.account_id, "reauth", false).await?;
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
            enqueue_job(host, &logout_req, &cycle.account_id, "logout", false).await?;
        }
        DegradeManualAction::Cancel => {
            cycle.suppressed_source_job_id = cycle.source_cpr_job_id.clone();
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
            cycle.suppressed_source_job_id = cycle.source_cpr_job_id.clone();
            cycle.recheck_temp_enabled = false;
            cycle.state = CycleState::Normal;
            cycle.cooldown_until = None;
            cycle.last_verdict = Some("manual_override".into());
            cycle.last_error = None;
            cycle.push_event("manual_force_enable", "管理员强制启用账号并归位正常状态");
            save_account(host, &cycle, version).await?;
        }
        DegradeManualAction::Remove => {
            if cycle.state.is_active() {
                return Err(fault("进行中的闭环记录请先取消冷却后再移除"));
            }
            let (mut index, index_ver) = load_index(host).await?;
            index.account_ids.retain(|id| id != &cycle.account_id);
            save_index(host, &index, index_ver).await?;
            cycle.state = CycleState::Cancelled;
            cycle.push_event("manual_remove", "管理员已从闭环列表移除该记录");
            return Ok(json!({ "removed": cycle.account_id }));
        }
    }
    Ok(json!({ "cycle": cycle }))
}

/// 由 `Manager::tick()` 周期性调用：推进分组扫描、冷却到期触发与复检轮询
pub async fn tick(host: &HostClient, queue: &Queue) -> Result<(), PluginFault> {
    if !queue.enabled {
        return Ok(());
    }
    let (cfg, _) = load_config(host).await?;
    if !cfg.enabled {
        return Ok(());
    }
    let time = now();
    // 每分钟一轮发现扫描：方案 A 分组信号 + 存量已降智账号导入
    let mut minute_scan = false;
    {
        let (mut index, index_ver) = load_index(host).await?;
        if time.saturating_sub(index.last_group_scan_at) >= 60_000 {
            minute_scan = true;
            index.last_group_scan_at = time;
            let _ = save_index(host, &index, index_ver).await;
            let _ = import_existing_degraded(host, &cfg).await;
            if !cfg.degraded_group_id.is_empty()
                && let Ok(data) = rows(host).await
                && let Some(accounts) = data["accounts"].as_array()
            {
                // 只在「新进入降智分组」的跳变时触发：恢复/取消后仍留在组内的账号
                // 信号已消费（group_signal_active），不会被每轮扫描反复退登；
                // 离开分组后清除标记，再次被移入时重新触发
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
            // 任务不存在则重新入队，避免永久卡在 logging_out / reauthing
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
                        let _ = enqueue_job(host, &request_id, &cycle.account_id, kind, true).await;
                    }
                }
            }
            CycleState::Cooling => {
                let due = cycle.cooldown_until.is_some_and(|until| time >= until);
                if !due && !minute_scan {
                    continue;
                }
                // 尊重人工覆盖：若管理员已手动启用账号，结束本轮闭环
                // 冷却未到期时也每分钟检查一次，避免账号已被手动启用
                // 却还挂着「冷却中」直到到期才发现；不自动再停用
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
                if !due {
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
                let _ = enqueue_job(host, &reauth_req, &cycle.account_id, "reauth", true).await;
            }
            CycleState::Rechecking => {
                // 超时判断须覆盖「复检任务始终提交不出去」的情况，否则无限重试
                if time.saturating_sub(cycle.recheck_started_at.unwrap_or(time))
                    > DEFAULT_RECHECK_TIMEOUT_MS
                {
                    restore_disabled_if_temp(host, &mut cycle).await;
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

async fn restore_disabled_if_temp(host: &HostClient, cycle: &mut AccountCycle) {
    if !cycle.recheck_temp_enabled {
        return;
    }
    let body = json!({ "accountIds": [&cycle.account_id], "enabled": false });
    if admin(host, "POST", "/api/admin/accounts/batch-update", Some(body))
        .await
        .is_ok()
    {
        cycle.recheck_temp_enabled = false;
        cycle.push_event("recheck_temp_disabled", "复检未恢复，已自动停用回原状态");
    }
}

fn is_disabled_recheck_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    text.contains("未启用")
        || text.contains("已停用")
        || lower.contains("account_disabled")
        || lower.contains("no_available_provider")
        || lower.contains("schedule_blocked")
}

async fn trigger_recheck(
    host: &HostClient,
    cfg: &DegradeConfig,
    cycle: &mut AccountCycle,
) -> Result<(), PluginFault> {
    if cfg.recheck_enable_temporarily && !cycle.recheck_temp_enabled {
        let enable_body = json!({ "accountIds": [&cycle.account_id], "enabled": true });
        match admin(host, "POST", "/api/admin/accounts/batch-update", Some(enable_body)).await {
            Ok(_) => {
                cycle.recheck_temp_enabled = true;
                cycle.push_event("recheck_temp_enabled", "已临时启用账号以便执行降智复检");
            }
            Err(err) => {
                cycle.last_error = Some(format!("复检前临时启用账号失败：{}", err.message));
                cycle.push_event(
                    "recheck_temp_enable_failed",
                    cycle.last_error.clone().unwrap_or_default(),
                );
                return Ok(());
            }
        }
    }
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
        // 闭环重登后账号默认保持停用，复检须允许检测停用账号（jzjc 侧 opt-in 字段）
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
                let dispatch_path = format!(
                    "/api/admin/plugins/{}/management/api/dispatch",
                    cfg.jzjc_plugin_id
                );
                let _ = admin(host, "POST", &dispatch_path, Some(json!({}))).await;
            }
            Ok(())
        }
        Err(err) => {
            let msg = if !cfg.recheck_enable_temporarily && is_disabled_recheck_error(&err.message) {
                format!(
                    "复检提交被拒绝（{}），可在闭环参数开启「复检时临时启用账号」后重试",
                    err.message
                )
            } else {
                err.message.clone()
            };
            cycle.last_error = Some(msg.clone());
            cycle.push_event("recheck_submit_deferred", format!("触发复检暂未成功，稍后重试：{msg}"));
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
    let job_error = job["error"]
        .as_str()
        .or_else(|| job["message"].as_str())
        .or_else(|| job["failure"]["code"].as_str())
        .unwrap_or_default();
    cycle.last_verdict = Some(verdict.to_owned());
    match verdict {
        "no_match" => {
            let mut body = json!({ "accountIds": [&cycle.account_id], "enabled": true });
            if !cfg.normal_group_id.is_empty() {
                body["groupIds"] = json!([cfg.normal_group_id]);
            }
            admin(host, "POST", "/api/admin/accounts/batch-update", Some(body)).await?;
            cycle.suppressed_source_job_id = cycle.source_cpr_job_id.clone();
            cycle.recheck_temp_enabled = false;
            cycle.state = CycleState::Normal;
            cycle.total_recovered = cycle.total_recovered.saturating_add(1);
            cycle.cooldown_until = None;
            cycle.last_error = None;
            cycle.push_event("recovered", "复检未降智（no_match），已重新启用并归位");
            save_account(host, cycle, version).await?;
        }
        "degraded" => {
            restore_disabled_if_temp(host, cycle).await;
            cycle.push_event("still_degraded", "复检仍降智，进入下一轮退登冷却");
            start_logout_round(host, cfg, cycle, version, Some(job_id), now()).await?;
        }
        _ => {
            if !cfg.recheck_enable_temporarily && is_disabled_recheck_error(job_error) {
                cycle.state = CycleState::Review;
                cycle.last_error = Some(format!(
                    "复检因账号停用被跳过（{job_error}），可在闭环参数开启「复检时临时启用账号」后重试"
                ));
                cycle.push_event("recheck_disabled_blocked", cycle.last_error.clone().unwrap_or_default());
                save_account(host, cycle, version).await?;
                return Ok(());
            }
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
                restore_disabled_if_temp(host, cycle).await;
                cycle.state = CycleState::Review;
                cycle.last_error = Some(if job_error.is_empty() {
                    format!("复检未得出明确结论（{status} / {verdict}）")
                } else {
                    format!("复检未得出明确结论（{status} / {verdict}：{job_error}）")
                });
                cycle.push_event("recheck_review", "复检异常或证据不足，保持停用转人工核对");
            }
            save_account(host, cycle, version).await?;
        }
    }
    Ok(())
}

/// 运维视图只返回任务进度，不读取工作区选项、日志或授权材料
pub async fn ops_summary(host: &HostClient, offset: usize) -> Result<Value, PluginFault> {
    let (index, _) = load_index(host).await?;
    let (queue, _) = crate::host::load(host).await?;
    let mut ids: BTreeSet<_> = index.account_ids.iter().collect();
    ids.extend(queue.jobs.iter().map(|j| &j.account_id));
    let total = ids.len();
    let mut items = Vec::new();
    for id in ids.into_iter().skip(offset).take(100) {
        let latest = queue
            .jobs
            .iter()
            .filter(|j| j.account_id == *id && j.kind == "reauth")
            .max_by_key(|j| (j.active(), j.finished_at.or(j.started_at)));
        let mut row = json!({"id":id,"status":latest.map(|j|&j.status),"at":latest.and_then(|j|j.finished_at.or(j.started_at)),
            "busy":queue.jobs.iter().any(|j|j.account_id==*id && j.active())});
        if index.account_ids.contains(id)
            && let (Some(c), _) = load_account(host, id).await?
        {
            row["cycle"] = json!(c.state);
            row["until"] = json!(c.cooldown_until);
            if c.state.is_active() {
                row["busy"] = json!(true);
            }
        }
        items.push(row);
    }
    Ok(
        json!({"version":1,"at":now(),"metrics":(offset==0).then(crate::metrics::sample),"total":total,"items":items}),
    )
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
    #[test]
    fn group_name_resolves_to_id() {
        let groups = vec![
            json!({"id": "g-low", "name": "lowiq"}),
            json!({"id": "g-plus", "name": "plus"}),
            json!({"id": "g-dup", "name": "plus"}),
        ];
        assert_eq!(resolve_group(&groups, "").unwrap(), "");
        assert_eq!(resolve_group(&groups, "g-low").unwrap(), "g-low");
        assert_eq!(resolve_group(&groups, "lowiq").unwrap(), "g-low");
        assert_eq!(resolve_group(&groups, "unknown").unwrap(), "unknown");
        assert!(resolve_group(&groups, "plus").is_err());
    }
    #[test]
    fn existing_degraded_import_decisions() {
        let jobs = vec![
            json!({"id":"j1","accountId":"a1","status":"completed","verdict":"degraded","finishedAt":100}),
            json!({"id":"j2","accountId":"a2","status":"completed","verdict":"degraded","finishedAt":100}),
            json!({"id":"j3","accountId":"a2","status":"completed","verdict":"no_match","finishedAt":200}),
            json!({"id":"j4","accountId":"a3","status":"running","verdict":"degraded","finishedAt":300}),
        ];
        let candidates = latest_degraded_candidates(&jobs);
        // a1 存量降智纳入；a2 最新已恢复不纳入；a3 未完成不纳入
        assert_eq!(candidates, vec![("a1".to_string(), "j1".to_string(), 100)]);

        // 无记录 + 已停用 -> 纳入；已启用且不在降智分组 -> 不纳入
        assert!(should_import_existing(None, "j1", false, false));
        assert!(!should_import_existing(None, "j1", true, false));
        assert!(should_import_existing(None, "j1", true, true));

        // 同一 sourceJobId 已处理 -> 不重复纳入
        let mut cycle = AccountCycle::new("a1".into());
        cycle.remember_source_job("j1");
        assert!(!should_import_existing(Some(&cycle), "j1", false, false));

        // 取消后抑制同一 job，存量扫描不反复拉回；新 job 不受影响
        cycle.state = CycleState::Cancelled;
        cycle.suppressed_source_job_id = Some("j1".into());
        cycle.seen_source_job_ids.clear();
        assert!(!should_import_existing(Some(&cycle), "j1", false, false));
        assert!(should_import_existing(Some(&cycle), "j9", false, false));

        // 闭环活跃态不重复纳入
        cycle.state = CycleState::Cooling;
        assert!(!should_import_existing(Some(&cycle), "j9", false, false));
    }

    #[test]
    fn degrade_job_predicates_match_both_logout_and_reauth() {
        let mut reauth = Job::queued("degrade-reauth-1:acct-1".into(), "acct-1".into(), true);
        reauth.kind = "reauth".into();
        let mut logout = Job::queued("degrade-logout-1:acct-1".into(), "acct-1".into(), true);
        logout.kind = "logout".into();
        let auto = Job::queued("auto-1:acct-1".into(), "acct-1".into(), true);
        assert!(is_degrade_reauth_job(&reauth));
        assert!(!is_degrade_logout_job(&reauth));
        assert!(is_degrade_job(&reauth));
        assert!(is_degrade_logout_job(&logout));
        assert!(!is_degrade_reauth_job(&logout));
        assert!(is_degrade_job(&logout));
        assert!(!is_degrade_job(&auto));
    }

    #[test]
    fn disabled_recheck_error_classifier_matches_expected_reasons() {
        assert!(is_disabled_recheck_error("账户未启用或不支持检测：a"));
        assert!(is_disabled_recheck_error("账户不存在、已停用或提供方已变化"));
        assert!(is_disabled_recheck_error("no_available_provider"));
        assert!(is_disabled_recheck_error("schedule_blocked"));
        assert!(!is_disabled_recheck_error("request_timeout"));
    }
}
