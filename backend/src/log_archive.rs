//! 持久全局任务日志归档：使用 `degrade-state` 命名空间的固定滚动槽位保存已结束任务摘要与脱敏详细日志，
//! 避免 `reauth-manager/queue` 受 256 KiB 上限裁剪导致离开队列后日志丢失。

use crate::{
    Job, Queue,
    degrade_cycle::STATE_NS,
    diagnostics,
    host::{fault, now, state_get, state_put},
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const KEY_INDEX: &str = "job-logs-index";
const SLOT_PREFIX: &str = "job-logs-slot/";
const MAX_SLOTS: usize = 160;
const MAX_LOGS_PER_JOB: usize = 100;
const MAX_LOG_BYTES_PER_JOB: usize = 12 * 1024;

fn slot_key(slot: usize) -> String {
    format!("{SLOT_PREFIX}{slot}")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntry {
    pub request_id: String,
    pub account_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub automatic: bool,
    pub status: String,
    pub step: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub started_at: Option<u64>,
    #[serde(default)]
    pub finished_at: Option<u64>,
    #[serde(default)]
    pub log_count: usize,
    #[serde(default)]
    pub degrade: bool,
    pub slot: usize,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ArchiveIndex {
    next_slot: usize,
    entries: Vec<ArchiveEntry>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveSlot {
    request_id: String,
    logs: Vec<diagnostics::LogEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DetailRequest {
    request_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClearRequest {
    confirmation: String,
}

async fn load_index(host: &HostClient) -> Result<(ArchiveIndex, Option<u64>), PluginFault> {
    match state_get(host, STATE_NS, KEY_INDEX).await? {
        Some((value, version)) => {
            let index: ArchiveIndex =
                serde_json::from_value(value).map_err(|_| fault("日志索引格式无效"))?;
            Ok((index, Some(version)))
        }
        None => Ok((ArchiveIndex::default(), None)),
    }
}

async fn load_slot(host: &HostClient, slot: usize) -> Result<(Option<ArchiveSlot>, Option<u64>), PluginFault> {
    match state_get(host, STATE_NS, &slot_key(slot)).await? {
        Some((value, version)) => {
            let record: ArchiveSlot =
                serde_json::from_value(value).map_err(|_| fault("日志详情格式无效"))?;
            Ok((Some(record), Some(version)))
        }
        None => Ok((None, None)),
    }
}

fn trim_logs(logs: &[diagnostics::LogEntry]) -> Vec<diagnostics::LogEntry> {
    let mut kept: Vec<diagnostics::LogEntry> = logs
        .iter()
        .rev()
        .take(MAX_LOGS_PER_JOB)
        .cloned()
        .collect();
    kept.reverse();
    let mut bytes: usize = kept.iter().map(|entry| entry.message.len()).sum();
    while bytes > MAX_LOG_BYTES_PER_JOB && kept.len() > 1 {
        bytes = bytes.saturating_sub(kept.remove(0).message.len());
    }
    kept
}

fn is_degrade_request(request_id: &str) -> bool {
    request_id.starts_with("degrade-reauth-") || request_id.starts_with("degrade-logout-")
}

/// 归档一条已结束（或被取消/中断）的任务日志；失败不影响主队列流程
pub async fn record(host: &HostClient, job: &Job) -> Result<(), PluginFault> {
    if job.active() || job.request_id.is_empty() || job.request_id.len() > 256 {
        return Ok(());
    }
    let logs = trim_logs(&job.logs);
    let (mut index, index_ver) = load_index(host).await?;
    let slot = if let Some(pos) = index
        .entries
        .iter()
        .position(|e| e.request_id == job.request_id)
    {
        let existing_slot = index.entries[pos].slot;
        index.entries.remove(pos);
        existing_slot
    } else {
        let s = index.next_slot % MAX_SLOTS;
        index.next_slot = (s + 1) % MAX_SLOTS;
        index.entries.retain(|e| e.slot != s);
        s
    };

    let (_, slot_ver) = load_slot(host, slot).await.unwrap_or((None, None));
    let slot_value = serde_json::to_value(ArchiveSlot {
        request_id: job.request_id.clone(),
        logs: logs.clone(),
    })
    .map_err(|_| fault("日志编码失败"))?;
    state_put(host, STATE_NS, &slot_key(slot), slot_value, slot_ver).await?;

    let entry = ArchiveEntry {
        request_id: job.request_id.clone(),
        account_id: job.account_id.clone(),
        label: job.label.clone(),
        kind: job.kind.clone(),
        automatic: job.automatic,
        status: job.status.clone(),
        step: job.step.clone(),
        message: job.message.clone(),
        started_at: job.started_at,
        finished_at: job.finished_at,
        log_count: logs.len(),
        degrade: is_degrade_request(&job.request_id),
        slot,
        updated_at: now(),
    };
    index.entries.push(entry);
    if index.entries.len() > MAX_SLOTS {
        let overflow = index.entries.len() - MAX_SLOTS;
        index.entries.drain(0..overflow);
    }
    let encoded_index = serde_json::to_value(&index).map_err(|_| fault("日志索引编码失败"))?;
    state_put(host, STATE_NS, KEY_INDEX, encoded_index, index_ver).await
}

pub async fn record_many(host: &HostClient, jobs: &[Job]) {
    for job in jobs {
        if !job.active() {
            let _ = record(host, job).await;
        }
    }
}

fn summary_from_job(job: &Job, source: &str) -> Value {
    json!({
        "requestId": job.request_id,
        "accountId": job.account_id,
        "label": job.label,
        "kind": if job.kind.is_empty() { "reauth" } else { &job.kind },
        "automatic": job.automatic,
        "degrade": is_degrade_request(&job.request_id),
        "status": job.status,
        "step": job.step,
        "message": job.message,
        "startedAt": job.started_at,
        "finishedAt": job.finished_at,
        "logCount": job.logs.len(),
        "source": source,
    })
}

fn summary_from_archive(entry: &ArchiveEntry) -> Value {
    json!({
        "requestId": entry.request_id,
        "accountId": entry.account_id,
        "label": entry.label,
        "kind": if entry.kind.is_empty() { "reauth" } else { &entry.kind },
        "automatic": entry.automatic,
        "degrade": entry.degrade,
        "status": entry.status,
        "step": entry.step,
        "message": entry.message,
        "startedAt": entry.started_at,
        "finishedAt": entry.finished_at,
        "logCount": entry.log_count,
        "source": "archive",
    })
}

fn sort_key(value: &Value) -> (bool, u64) {
    let active = matches!(value["status"].as_str(), Some("queued" | "running"));
    let at = value["finishedAt"]
        .as_u64()
        .or_else(|| value["startedAt"].as_u64())
        .unwrap_or(0);
    (active, at)
}

/// 合并当前队列任务与持久归档摘要，按进行中优先 + 时间倒序返回
pub async fn list_response(host: &HostClient, queue: &Queue) -> Result<Value, PluginFault> {
    let (index, _) = load_index(host).await.unwrap_or_default();
    let mut merged: BTreeMap<String, Value> = BTreeMap::new();
    for entry in &index.entries {
        merged.insert(entry.request_id.clone(), summary_from_archive(entry));
    }
    for job in &queue.jobs {
        let existing_count = merged
            .get(&job.request_id)
            .and_then(|v| v["logCount"].as_u64())
            .unwrap_or(0) as usize;
        if job.active() || job.logs.len() >= existing_count || !merged.contains_key(&job.request_id)
        {
            merged.insert(job.request_id.clone(), summary_from_job(job, "queue"));
        }
    }
    let mut entries: Vec<Value> = merged.into_values().collect();
    entries.sort_by_key(|v| std::cmp::Reverse(sort_key(v)));
    Ok(json!({
        "entries": entries,
        "maxArchived": MAX_SLOTS,
        "now": now(),
    }))
}

pub async fn detail_response(
    host: &HostClient,
    queue: &Queue,
    payload: &[u8],
) -> Result<Value, PluginFault> {
    let req: DetailRequest = serde_json::from_slice(payload).map_err(|_| fault("日志请求参数无效"))?;
    if req.request_id.is_empty() || req.request_id.len() > 256 {
        return Err(fault("任务标识无效"));
    }
    let live = queue.jobs.iter().find(|j| j.request_id == req.request_id);
    if let Some(job) = live
        && (job.active() || !job.logs.is_empty())
    {
        return Ok(json!({
            "entry": summary_from_job(job, "queue"),
            "logs": job.logs,
        }));
    }
    let (index, _) = load_index(host).await.unwrap_or_default();
    if let Some(entry) = index
        .entries
        .iter()
        .find(|e| e.request_id == req.request_id)
    {
        let logs = load_slot(host, entry.slot)
            .await
            .ok()
            .and_then(|(s, _)| s)
            .filter(|s| s.request_id == entry.request_id)
            .map(|s| s.logs)
            .unwrap_or_default();
        return Ok(json!({
            "entry": summary_from_archive(entry),
            "logs": logs,
        }));
    }
    if let Some(job) = live {
        return Ok(json!({
            "entry": summary_from_job(job, "queue"),
            "logs": job.logs,
        }));
    }
    Err(fault("未找到该任务的日志记录"))
}

pub async fn clear_response(host: &HostClient, payload: &[u8]) -> Result<Value, PluginFault> {
    let req: ClearRequest =
        serde_json::from_slice(payload).map_err(|_| fault("清理请求参数无效"))?;
    if req.confirmation != "clear_logs" {
        return Err(fault("请确认清理历史归档日志"));
    }
    let (mut index, ver) = load_index(host).await?;
    let cleared = index.entries.len();
    index.entries.clear();
    let encoded = serde_json::to_value(&index).map_err(|_| fault("日志索引编码失败"))?;
    state_put(host, STATE_NS, KEY_INDEX, encoded, ver).await?;
    Ok(json!({ "cleared": cleared }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trim_logs_caps_count_and_bytes_keeping_latest() {
        let logs: Vec<_> = (0..150)
            .map(|i| diagnostics::lifecycle(&format!("event-{i}")))
            .collect();
        let trimmed = trim_logs(&logs);
        assert_eq!(trimmed.len(), MAX_LOGS_PER_JOB);
        assert_eq!(trimmed[0].message, "event-50");
        assert_eq!(trimmed.last().unwrap().message, "event-149");

        let huge: Vec<_> = (0..40)
            .map(|i| diagnostics::lifecycle(&format!("{i}:{}", "x".repeat(600))))
            .collect();
        let trimmed_huge = trim_logs(&huge);
        let bytes: usize = trimmed_huge.iter().map(|e| e.message.len()).sum();
        assert!(bytes <= MAX_LOG_BYTES_PER_JOB);
        assert_eq!(
            trimmed_huge.last().unwrap().message,
            huge.last().unwrap().message
        );
    }

    #[test]
    fn degrade_request_detection_matches_prefix() {
        assert!(is_degrade_request("degrade-reauth-123:acct_1"));
        assert!(is_degrade_request("degrade-logout-123:acct_1"));
        assert!(!is_degrade_request("auto-123:acct_1"));
    }
}
