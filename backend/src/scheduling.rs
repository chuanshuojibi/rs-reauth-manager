//! 按重新授权结果与历史停用原因选择调度设置，启用前后核对宿主状态

use crate::{
    Config, Job, Queue, admin, automation::Attempt, detail, fault, now, require_idle, settings,
};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Policy {
    pub(super) enable_after_reauth: bool,
    enable_after_logout_reauth: bool,
    enable_after_review_reauth: bool,
    enable_after_free_fallback: bool,
    enable_after_workspace_change: bool,
}

impl Policy {
    pub(super) fn update(&mut self, request: &Config) {
        if let Some(value) = request.enable_after_reauth {
            self.enable_after_reauth = value;
        }
        if let Some(value) = request.enable_after_logout_reauth {
            self.enable_after_logout_reauth = value;
        }
        if let Some(value) = request.enable_after_review_reauth {
            self.enable_after_review_reauth = value;
        }
        if let Some(value) = request.enable_after_free_fallback {
            self.enable_after_free_fallback = value;
        }
        if let Some(value) = request.enable_after_workspace_change {
            self.enable_after_workspace_change = value;
        }
    }
}

pub(super) enum Decision {
    Preserve(&'static str),
    Enable { previous_revision: Option<u64> },
}

impl Queue {
    pub(super) fn config_response(&self) -> Value {
        let mut response = json!(self.scheduling);
        response["enabled"] = json!(self.enabled);
        response["automation"] = json!(self.automation);
        response["emailCodePolicy"] = json!(self.email_code_policy);
        response
    }

    // v0.14.35 的退出和待核对共用阻止标记，仅在保留的历史能确认退出时迁移
    pub(super) fn migrate_logout_holds(&mut self) -> bool {
        let mut changed = false;
        for (id, attempt) in &mut self.auto_attempts {
            if !attempt.legacy_block() {
                continue;
            }
            let last = self.jobs.iter().rev().find(|job| {
                job.account_id == *id
                    && !matches!(job.kind.as_str(), "import" | "workspace")
                    && (job.kind == "logout"
                        || matches!(job.status.as_str(), "success" | "review" | "interrupted"))
            });
            if last.is_some_and(|job| {
                job.kind == "logout" && job.status == "success" && job.step == "logged_out"
            }) {
                *attempt = Attempt::LOGGED_OUT;
                changed = true;
            }
        }
        changed
    }

    pub(super) fn scheduling_decision(
        &self,
        job: &Job,
        snapshot: &Value,
        event: Option<&str>,
    ) -> Decision {
        if job.status != "running"
            || !matches!(job.kind.as_str(), "" | "reauth")
            || crate::degrade_cycle::is_degrade_reauth_job(job)
        {
            return Decision::Preserve("");
        }
        let start: Policy =
            serde_json::from_value(snapshot["scheduling"].clone()).unwrap_or_default();
        let end = self.scheduling;
        let prior = self.auto_attempts.get(&job.account_id);
        // 更换工作区时先停用，核验后只按本次实际写回的工作区类型决定是否恢复
        let (enabled, reason) = match event {
            Some("forced_workspace") if job.force_workspace_id.is_some() => (
                start.enable_after_workspace_change && end.enable_after_workspace_change,
                "，已停止调度",
            ),
            Some("free_fallback" | "forced_free") => (
                start.enable_after_free_fallback && end.enable_after_free_fallback,
                "，已停止调度",
            ),
            Some("complete" | "original_workspace")
                if !job.free_fallback && job.force_workspace_id.is_none() =>
            {
                if prior.is_some_and(Attempt::logged_out) {
                    (
                        start.enable_after_logout_reauth && end.enable_after_logout_reauth,
                        "，此前已退出登录，原停用状态保留，请核对后手动启用",
                    )
                } else if prior.is_some_and(|attempt| attempt.blocked(&self.automation)) {
                    (
                        start.enable_after_review_reauth && end.enable_after_review_reauth,
                        "，此前需人工核对，原停用状态保留，请核对后手动启用",
                    )
                } else {
                    (
                        start.enable_after_reauth && end.enable_after_reauth,
                        "，保留停用状态",
                    )
                }
            }
            _ => return Decision::Preserve(""),
        };
        if enabled {
            Decision::Enable {
                previous_revision: snapshot["credentialRevision"].as_u64(),
            }
        } else {
            Decision::Preserve(reason)
        }
    }
}

pub(super) async fn finish(
    host: &HostClient,
    job: &mut Job,
    verified: &Value,
    scheduling: Decision,
    message: &str,
) {
    if verified["enabled"] != false {
        job.finish("success", message);
        return;
    }
    let previous_revision = match scheduling {
        Decision::Preserve(reason) => {
            job.finish("success", &format!("{message}{reason}"));
            return;
        }
        Decision::Enable { previous_revision } => previous_revision,
    };
    let result = async {
        let id = &job.account_id;
        let revision = verified["_credentialRevision"]
            .as_u64()
            .filter(|revision| previous_revision.is_some_and(|previous| *revision > previous))
            .ok_or_else(|| fault("未确认新凭据版本，未启用调度"))?;
        let mut expected = settings(verified);
        let before = detail(host, id)
            .await
            .map_err(|_| fault("启用前无法读取账号，未启用调度"))?;
        if settings(&before) != expected
            || before["_credentialRevision"] != revision
            || before["_credentialState"] != "ready"
            || before["hasRefreshToken"] != true
            || before["_accessTokenExpiresAtMs"]
                .as_u64()
                .is_none_or(|expires| expires <= now())
            || before["status"] == "error"
        {
            return Err(fault("账号配置或凭据状态未通过启用校验，未启用调度"));
        }
        require_idle(&before)?;
        // 只切换调度开关，不调用恢复接口或清除宿主的限额及冷却状态
        admin(
            host,
            "POST",
            "/api/admin/accounts/batch-update",
            Some(json!({"accountIds":[id],"enabled":true})),
        )
        .await
        .map_err(|_| fault("启用调度请求未确认"))?;
        expected["enabled"] = json!(true);
        let after = detail(host, id)
            .await
            .map_err(|_| fault("启用后无法读回账号"))?;
        if settings(&after) != expected
            || after["_credentialRevision"] != revision
            || after["_credentialState"] != "ready"
            || after["hasRefreshToken"] != true
            || after["status"] == "error"
        {
            return Err(fault("启用后的账号配置或凭据状态未确认"));
        }
        Ok::<(), PluginFault>(())
    }
    .await;
    match result {
        Ok(()) => job.finish("success", &format!("{message}，已启用调度")),
        Err(error) => job.finish(
            "review",
            &format!("{message}，{}，请人工核对账号，不会自动重试", error.message),
        ),
    }
}
