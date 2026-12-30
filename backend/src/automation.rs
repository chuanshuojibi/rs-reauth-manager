//! 持久化自动授权筛选、扫描与冷却，不重放不确定写回
use crate::{
    Job, Queue,
    host::{fault, now},
    rows,
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const BLOCKED: u64 = 9_007_199_254_740_991;
// 沿用旧版时间戳格式，单独记录已确认退出，历史任务被裁剪后仍阻止后台重登
const LOGGED_OUT: u64 = BLOCKED - 1;

// 旧版本的时间戳和人工核对标记保持原格式，旧网络重试记录默认未使用版本冲突重试
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Attempt {
    Stamp(u64),
    Retry {
        at: u64,
        failures: u8,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        revision_retry: bool,
    },
}
impl Attempt {
    pub const BLOCK: Self = Self::Stamp(BLOCKED);
    pub const LOGGED_OUT: Self = Self::Stamp(LOGGED_OUT);

    pub fn logged_out(&self) -> bool {
        matches!(self, Self::Stamp(LOGGED_OUT))
    }

    pub fn legacy_block(&self) -> bool {
        matches!(self, Self::Stamp(BLOCKED))
    }

    fn failures(&self) -> u8 {
        match self {
            Self::Retry { failures, .. } => *failures,
            Self::Stamp(_) => 0,
        }
    }

    pub fn revision_retry(&self) -> bool {
        matches!(
            self,
            Self::Retry {
                revision_retry: true,
                ..
            }
        )
    }

    pub fn blocked(&self, config: &Automation) -> bool {
        self.logged_out() || self.legacy_block() || self.failures() > config.retry_count
    }

    fn ready(&self, time: u64, config: &Automation) -> bool {
        if self.blocked(config) {
            return false;
        }
        let at = match self {
            Self::Stamp(at) | Self::Retry { at, .. } => *at,
        };
        time.saturating_sub(at) >= config.cooldown_minutes * 60_000
    }
}

pub fn transient(output: &Value) -> bool {
    let diagnostic = &output["diagnostic"];
    output["event"] == "error"
        && output["code"] == "proxy"
        && diagnostic["httpStatus"].is_null()
        && matches!(
            diagnostic["stage"].as_str(),
            Some("authorize" | "web_home" | "web_csrf" | "web_signin")
        )
        && matches!(
            diagnostic["reason"].as_str(),
            Some("dns_failed" | "connection_failed" | "request_timeout")
        )
}

pub fn write_error(job: &mut Job, error: crate::recovery::WriteError, original_workspace: bool) {
    use crate::recovery::WriteError;
    match error {
        WriteError::Review(error) => job.finish("review", &error.message),
        WriteError::RevisionAdvanced { from, to } => {
            let reason = format!("凭据版本从 {from} 变为 {to}，未提交新凭据");
            if job.automatic && !crate::degrade_cycle::is_degrade_job(job) && original_workspace {
                job.finish("failed", &reason);
                job.step = "revision_conflict".into();
            } else {
                job.finish("review", &format!("{reason}，请核对后手动授权"));
            }
        }
    }
}

pub fn record_failure(queue: &mut Queue, position: usize, transient: bool) {
    let job = &mut queue.jobs[position];
    if !job.automatic || crate::degrade_cycle::is_degrade_job(job) || job.status != "failed" {
        return;
    }
    let previous = queue.auto_attempts.get(&job.account_id);
    let revision_retry = previous.is_some_and(Attempt::revision_retry);
    let failures = previous.map_or(0, Attempt::failures);
    let attempt = if job.step == "revision_conflict" {
        if revision_retry || previous.is_some_and(|a| a.blocked(&queue.automation)) {
            job.finish(
                "review",
                &format!("{}，已停止重试，请核对后手动授权", job.message),
            );
            Attempt::BLOCK
        } else {
            job.message
                .push_str("，冷却后仍异常且匹配规则时重新登录一次");
            job.log("本次授权结果已丢弃，冷却后重新检查账号，不复用回调或令牌");
            Attempt::Retry {
                at: now(),
                failures,
                revision_retry: true,
            }
        }
    } else if transient {
        let failures = failures.saturating_add(1);
        let limit = queue.automation.retry_count;
        if failures <= limit {
            job.log(&format!(
                "网络故障，冷却后若仍匹配，将在扫描时进行第 {failures}/{limit} 次重试"
            ));
        } else {
            job.log("未开启重试或次数已用完，请核对后手动授权");
        }
        Attempt::Retry {
            at: now(),
            failures,
            revision_retry,
        }
    } else {
        job.log("已停止该账号的自动重试，请核对后手动授权");
        Attempt::BLOCK
    };
    queue.auto_attempts.insert(job.account_id.clone(), attempt);
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Automation {
    pub enabled: bool,
    pub interval_minutes: u64,
    pub cooldown_minutes: u64,
    #[serde(default)]
    pub retry_count: u8,
    pub all_groups: bool,
    pub group_ids: Vec<String>,
    pub include_ungrouped: bool,
    pub statuses: Vec<String>,
    pub all_plans: bool,
    pub plans: Vec<String>,
    pub enabled_only: bool,
}
impl Default for Automation {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_minutes: 15,
            cooldown_minutes: 1440,
            retry_count: 0,
            all_groups: true,
            group_ids: vec![],
            include_ungrouped: true,
            statuses: vec!["error".into()],
            all_plans: true,
            plans: vec![],
            enabled_only: true,
        }
    }
}
impl Automation {
    pub fn validate(&self) -> Result<(), PluginFault> {
        if !(1..=1440).contains(&self.interval_minutes)
            || !(1..=10080).contains(&self.cooldown_minutes)
            || self.retry_count > 3
            || self.group_ids.len() > 100
            || self.plans.len() > 100
            || self.statuses.is_empty()
            || self.statuses.len() > 10
            || self.statuses.iter().any(|s| {
                ![
                    "normal",
                    "error",
                    "quota_paused",
                    "quota_exhausted",
                    "rate_limited",
                ]
                .contains(&s.as_str())
            })
            || self
                .group_ids
                .iter()
                .chain(self.plans.iter())
                .any(|v| v.is_empty() || v.len() > 128 || v.chars().any(char::is_control))
            || (!self.all_groups && self.group_ids.is_empty() && !self.include_ungrouped)
            || (!self.all_plans && self.plans.is_empty())
        {
            return Err(fault(
                "自动授权参数无效，请检查分组、状态、订阅、扫描间隔、冷却时间和重试次数",
            ));
        }
        Ok(())
    }
    pub fn matches(&self, a: &Value) -> bool {
        let Some(groups) = a["groups"].as_array() else {
            return false;
        };
        let plan = a["planType"]
            .as_str()
            .unwrap_or("unknown")
            .trim()
            .to_lowercase();
        (!self.enabled_only || a["enabled"] == true)
            && self.statuses.iter().any(|s| a["status"] == *s)
            && (self.all_plans || self.plans.contains(&plan))
            && (self.all_groups
                || groups.is_empty() && self.include_ungrouped
                || groups
                    .iter()
                    .any(|g| self.group_ids.iter().any(|id| g["id"] == *id)))
    }
}
pub async fn scan(host: &HostClient, queue: &mut Queue) -> Result<bool, PluginFault> {
    let time = now();
    if !queue.enabled
        || !queue.automation.enabled
        || time.saturating_sub(queue.last_scan_at) < queue.automation.interval_minutes * 60000
    {
        return Ok(false);
    }
    let data = rows(host).await?;
    queue.last_scan_at = time;
    // 保留不确定结果的阻止标记，直到手动授权成功
    let all = data["accounts"]
        .as_array()
        .ok_or_else(|| fault("账号列表格式无效"))?;
    queue.auto_attempts.retain(|id, attempt| {
        all.iter().any(|a| a["id"] == *id)
            && (matches!(attempt, Attempt::Retry { .. }) || !attempt.ready(time, &queue.automation))
    });
    let degrade_blocked = crate::degrade_cycle::blocked_account_ids(host).await;
    let mut slots = 100usize.saturating_sub(queue.jobs.iter().filter(|j| j.active()).count());
    for a in all {
        let Some(id) = a["id"].as_str() else { continue };
        if slots == 0 {
            break;
        }
        let previous = queue.auto_attempts.get(id);
        // 宿主自行恢复后结束本轮重试，释放记录，即便规则包含正常账号，本轮也不登录
        if a["status"] == "normal"
            && previous.is_some_and(|attempt| attempt.revision_retry() && attempt.ready(time, &queue.automation))
            && !queue.jobs.iter().any(|job| job.account_id == id && job.active())
        {
            queue.auto_attempts.remove(id);
            continue;
        }
        if degrade_blocked.contains(id)
            || !queue.automation.matches(a)
            || a["notesValid"] != true
            || (previous.is_some_and(Attempt::revision_retry) && a["status"] != "error")
            || (previous.is_none() && queue.auto_attempts.len() >= 1000)
            || previous.is_some_and(|attempt| !attempt.ready(time, &queue.automation))
            || queue.jobs.iter().any(|j| j.account_id == id && j.active())
            || queue
                .jobs
                .iter()
                .rev()
                .find(|j| j.account_id == id)
                .is_some_and(|j| ["review", "interrupted"].contains(&j.status.as_str()))
        {
            continue;
        }
        queue.jobs.push(Job::queued(
            format!("auto-{}:{id}", uuid::Uuid::new_v4()),
            id.into(),
            true,
        ));
        // 排队和启动前检查也受冷却限制，只有真正发生的网络故障才消耗重试次数
        let attempt = match previous {
            Some(Attempt::Retry {
                failures,
                revision_retry,
                ..
            }) => Attempt::Retry {
                at: time,
                failures: *failures,
                revision_retry: *revision_retry,
            },
            _ => Attempt::Stamp(time),
        };
        queue.auto_attempts.insert(id.into(), attempt);
        slots -= 1;
    }
    crate::trim_jobs(queue);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn retry_budget_and_cooldown_survive_restart() {
        let mut queue = Queue::default();
        queue.automation.cooldown_minutes = 1;
        queue.automation.retry_count = 1;
        let mut job = Job::queued("auto".into(), "fixture".into(), true);
        job.finish("failed", "network");
        queue.jobs.push(job);
        record_failure(&mut queue, 0, true);
        let mut queue: Queue =
            serde_json::from_value(serde_json::to_value(queue).unwrap()).unwrap();
        let first = &queue.auto_attempts["fixture"];
        let Attempt::Retry { at, .. } = first else {
            panic!()
        };
        assert!(!first.ready(at + 59_999, &queue.automation));
        assert!(first.ready(at + 60_000, &queue.automation));
        assert!(!first.ready(u64::MAX, &Automation::default()));
        record_failure(&mut queue, 0, true);
        assert!(!queue.auto_attempts["fixture"].ready(u64::MAX, &queue.automation));
        assert!(!Attempt::BLOCK.ready(u64::MAX, &queue.automation));
    }

    #[test]
    fn version_and_network_retries_do_not_reset_each_other() {
        use crate::recovery::WriteError;
        let mut queue = Queue::default();
        queue.automation.retry_count = 2;
        let old: Attempt = serde_json::from_value(json!({"at": 10, "failures": 1})).unwrap();
        assert!(!old.revision_retry());
        queue.auto_attempts.insert("fixture".into(), old);
        queue.jobs.push(Job::queued("auto".into(), "fixture".into(), true));
        let conflict = || WriteError::RevisionAdvanced { from: 2, to: 3 };
        write_error(&mut queue.jobs[0], conflict(), true);
        record_failure(&mut queue, 0, false);
        assert_eq!(queue.auto_attempts["fixture"].failures(), 1);
        queue.jobs[0].finish("failed", "network");
        record_failure(&mut queue, 0, true);
        assert_eq!(queue.auto_attempts["fixture"].failures(), 2);
        assert!(queue.auto_attempts["fixture"].revision_retry());
        write_error(&mut queue.jobs[0], conflict(), true);
        record_failure(&mut queue, 0, false);
        assert_eq!(queue.jobs[0].status, "review");
        assert!(queue.auto_attempts["fixture"].blocked(&queue.automation));
    }

    #[test]
    fn retry_only_before_authentication() {
        let mut output = json!({"event":"error", "code":"proxy", "diagnostic":{
            "stage":"authorize", "reason":"connection_failed", "httpStatus":null
        }});
        assert!(transient(&output));
        output["diagnostic"]["httpStatus"] = json!(429);
        assert!(!transient(&output));
        output["diagnostic"]["httpStatus"] = Value::Null;
        for stage in ["password", "mfa_verify", "token_exchange", "unknown"] {
            output["diagnostic"]["stage"] = json!(stage);
            assert!(!transient(&output));
        }
    }

    #[test]
    fn selection_intersects_dimensions_and_unions_groups() {
        let mut c = Automation {
            all_groups: false,
            group_ids: vec!["g2".into()],
            include_ungrouped: false,
            all_plans: false,
            plans: vec!["free".into()],
            ..Automation::default()
        };
        let mut a = json!({"enabled":true,"status":"error","planType":" Free ","groups":[{"id":"g1"},{"id":"g2"}]});
        assert!(c.matches(&a));
        a["status"] = json!("normal");
        assert!(!c.matches(&a));
        a["status"] = json!("error");
        a["groups"] = json!([]);
        assert!(!c.matches(&a));
        c.include_ungrouped = true;
        assert!(c.matches(&a));
        a["enabled"] = json!(false);
        assert!(!c.matches(&a));
        c.enabled_only = false;
        assert!(c.matches(&a));
        a["planType"] = json!("plus");
        assert!(!c.matches(&a));
    }
    #[test]
    fn empty_explicit_selections_and_invalid_intervals_are_rejected() {
        let mut c = Automation::default();
        assert!(c.validate().is_ok());
        c.all_plans = false;
        assert!(c.validate().is_err());
        c.plans.push("free".into());
        assert!(c.validate().is_ok());
        c.interval_minutes = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn degrade_cycle_jobs_bypass_normal_automation_failure_tracking() {
        let mut queue = Queue::default();
        queue.automation.retry_count = 1;
        let mut job = Job::queued("degrade-reauth-req:acct-1".into(), "acct-1".into(), true);
        job.kind = "reauth".into();
        job.finish("failed", "transient failure");
        queue.jobs.push(job);
        record_failure(&mut queue, 0, true);
        assert!(queue.auto_attempts.is_empty());

        let mut conflict = Job::queued("degrade-reauth-req2:acct-1".into(), "acct-1".into(), true);
        conflict.kind = "reauth".into();
        conflict.status = "running".into();
        write_error(
            &mut conflict,
            crate::recovery::WriteError::RevisionAdvanced { from: 1, to: 2 },
            true,
        );
        assert_eq!(conflict.status, "review");
        assert_ne!(conflict.step, "revision_conflict");
    }
}
