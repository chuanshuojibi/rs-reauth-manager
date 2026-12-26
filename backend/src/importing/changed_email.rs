//! 换绑成功后手动导入新账号，原账号登录资料与配置快照分开处理
use super::{Import, Job, Settings, admin, fault, query};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    request_id: String,
    pub(super) change_request_id: String,
    pub(super) repair_job_id: Option<String>,
}

fn replace_address(text: &str, old: &str, new: &str) -> String {
    let part = |c: char| c.is_ascii_alphanumeric() || ".@_+-".contains(c);
    let lower = text.to_ascii_lowercase();
    let mut output = String::new();
    let mut pos = 0;
    for (start, _) in lower.match_indices(&old.to_ascii_lowercase()) {
        let end = start + old.len();
        if text[..start].chars().next_back().is_some_and(part)
            || text[end..].chars().next().is_some_and(part)
        {
            continue;
        }
        output.push_str(&text[pos..start]);
        output.push_str(new);
        pos = end;
    }
    output.push_str(&text[pos..]);
    output
}

fn account_settings(a: &Value) -> Result<Value, PluginFault> {
    let invalid = || fault("账号调度或分组配置不完整");
    let mut group_ids = a["groups"]
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|g| g["id"].as_str().ok_or_else(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    group_ids.sort_unstable();
    Ok(
        json!({"notes":"", "enabled":a["enabled"], "concurrencyLimit":a["concurrencyLimit"],
        "weight":a["weight"], "modelAccess":a["modelAccess"], "groupIds":group_ids}),
    )
}

async fn configuration(
    host: &HostClient,
    id: &str,
    old: &str,
    new: &str,
) -> Result<(Value, String, String), PluginFault> {
    let data = admin(
        host,
        "GET",
        &query("/api/admin/accounts/detail", &[("accountId", id)]),
        None,
    )
    .await?;
    let a = &data["account"];
    let invalid = || fault("原账号身份或配置不完整，无法沿用配置");
    if a["id"] != id
        || !crate::eligible(a)
        || !a["email"]
            .as_str()
            .is_some_and(|s| s.eq_ignore_ascii_case(old))
        || !a["quotaSettings"].is_object()
        || !a["autoUseQuotaCredits"].is_boolean()
        || a.get("concurrencyLimit").is_none()
        || a.get("notes").is_none()
    {
        return Err(invalid());
    }
    let proxy = crate::proxies::binding(host, a).await?;
    let name = a["name"]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(old);
    let (password, secret) = crate::login_from_notes(a)?;
    let snapshot = json!({
        "id":id, "email":old, "userId":a["userId"], "accountId":a["accountId"],
        "name":replace_address(name, old, new), "platformIcon":a["platformIcon"],
        "transport":data["credentialConfiguration"]["transport"],
        "proxy":proxy, "endpoint":a["outboundProxyEndpoint"],
        "quotaSettings":a["quotaSettings"], "autoUseQuotaCredits":a["autoUseQuotaCredits"],
        "settings":account_settings(a)?
    });
    Ok((snapshot, password.into(), secret.into()))
}

pub(super) async fn prepare(host: &HostClient, input: Request) -> Result<Import, PluginFault> {
    let (id, old, new, _) =
        crate::email_change::import_source(host, &input.change_request_id).await?;
    let (source, password, totp_secret) = configuration(host, &id, &old, &new).await?;
    let invalid = || fault("原账号配置不支持导入");
    let settings: Settings =
        serde_json::from_value(source["settings"].clone()).map_err(|_| invalid())?;
    Ok(Import {
        request_id: input.request_id,
        email: new,
        password,
        totp_secret,
        name: source["name"].as_str().ok_or_else(invalid)?.into(),
        workspace_id: String::new(),
        transport: source["transport"].as_str().ok_or_else(invalid)?.into(),
        outbound_proxy_id: source["proxy"]["id"].as_str().unwrap_or_default().into(),
        login_proxy_url: String::new(),
        save_login_notes: true,
        settings,
        source,
    })
}

pub(super) async fn recheck(host: &HostClient, snapshot: &Value) -> Result<(), PluginFault> {
    let source = &snapshot["source"];
    if source.is_null() {
        return Ok(());
    }
    let (current, _, _) = configuration(
        host,
        source["id"].as_str().unwrap_or_default(),
        source["email"].as_str().unwrap_or_default(),
        snapshot["email"].as_str().unwrap_or_default(),
    )
    .await?;
    if current != *source {
        return Err(fault("原账号配置已变化，已停止导入"));
    }
    Ok(())
}

pub(super) fn verify_identity(source: &Value, a: &Value) -> Result<(), PluginFault> {
    // CPR updates the existing row when the provider, user and workspace match.
    if a["id"] == source["id"]
        && ["userId", "accountId"].iter().any(|key| {
            source[*key].as_str().is_some_and(|s| !s.is_empty()) && a[*key] != source[*key]
        })
    {
        return Err(fault("CPR 原记录的上游身份发生变化，请核对账号"));
    }
    Ok(())
}

// Earlier versions could clear notes before noticing that CPR reused the source row.
// Only repair that specific row on explicit confirmation, using its current settings.
pub(super) async fn repair_notes(
    host: &HostClient,
    job: &Job,
    change_id: &str,
) -> Result<(), PluginFault> {
    let (id, old, new, credentials) = crate::email_change::import_source(host, change_id).await?;
    if job.kind != "import"
        || job.status != "review"
        || job.account_id != id
        || !job.label.eq_ignore_ascii_case(&new)
    {
        return Err(fault("待核对任务与换绑记录不匹配，请刷新后核对"));
    }
    let notes = credentials.ok_or_else(|| fault("换绑记录缺少已保存的登录资料"))?;
    let a = crate::account_detail(host, &id).await?;
    let matches = |row: &Value| {
        row["email"]
            .as_str()
            .is_some_and(|v| v.eq_ignore_ascii_case(&new))
            && row["hasRefreshToken"] == true
    };
    if !matches(&a) {
        return Err(fault("CPR 账号邮箱或授权与换绑结果不符，已停止补写备注"));
    }
    let saved = json!({"email":new, "notes":notes});
    let (password, secret) = crate::login_from_notes(&saved)?;
    let old_notes = format!("{old}----{password}----{secret}");
    if a["notes"] == notes {
        return Ok(());
    }
    if a.get("notes").is_none()
        || (!a["notes"].is_null() && a["notes"] != "" && a["notes"] != old_notes)
    {
        return Err(fault("当前备注已有其他内容，请先在 CPR 中核对，已停止补写"));
    }
    if a.get("concurrencyLimit").is_none()
        || !a["enabled"].is_boolean()
        || a.get("platformIcon").is_none()
        || !a["modelAccess"].is_object()
    {
        return Err(fault("当前调度配置不完整，已停止补写"));
    }
    let mut update = account_settings(&a)?;
    update["accountId"] = json!(id);
    update["platformIcon"] = a["platformIcon"].clone();
    update["notes"] = json!(notes);
    admin(host, "POST", "/api/admin/accounts/update", Some(update)).await?;
    let after = crate::account_detail(host, &id).await?;
    if !matches(&after)
        || after["notes"] != notes
        || account_settings(&after)? != account_settings(&a)?
        || after["platformIcon"] != a["platformIcon"]
    {
        return Err(fault("登录备注或账号配置回读不一致，请在 CPR 中核对"));
    }
    Ok(())
}

pub(super) async fn apply_quota(
    host: &HostClient,
    source: &Value,
    a: &Value,
) -> Result<(), PluginFault> {
    let mut update = json!({"accountIds":[a["id"]]});
    let mut changed = false;
    for field in ["quotaSettings", "autoUseQuotaCredits"] {
        if source[field] != a[field] {
            update[field] = source[field].clone();
            changed = true;
        }
    }
    if changed {
        admin(
            host,
            "POST",
            "/api/admin/accounts/batch-update",
            Some(update),
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_replacement_is_literal_and_bounded() {
        assert_eq!(
            replace_address(
                "团队 A+B@old.test，a+b@old.test / xa+b@old.test / a+b@old.test.org",
                "a+b@old.test",
                "a+b@new.test"
            ),
            "团队 a+b@new.test，a+b@new.test / xa+b@old.test / a+b@old.test.org"
        );
    }
    #[test]
    fn new_record_can_have_a_different_workspace_and_user() {
        let source = json!({"id":"old","accountId":"w","userId":"u"});
        let a = json!({"id":"new","accountId":"new-workspace","userId":"new-user"});
        assert!(verify_identity(&source, &a).is_ok());
        assert!(verify_identity(&source, &source).is_ok());
        for key in ["accountId", "userId"] {
            let mut changed = source.clone();
            changed[key] = json!("other");
            assert!(verify_identity(&source, &changed).is_err());
        }
    }
}
