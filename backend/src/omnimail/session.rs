//! 将刷新令牌密文与本机密钥分开保存，访问令牌仅在进程内使用
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305 as Cipher, XNonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use gateway_plugin_sdk::{
    call::host::{StateGetResult, StatePutResult},
    client::HostClient,
};
use std::io::Write;

fn key_error() -> PluginFault {
    fault("OmniMail 本机密钥不可用，请检查插件目录权限或解除授权后重新登录")
}

pub(super) fn prepare_key() -> Result<(), PluginFault> {
    cipher(true).map(|_| ())
}

fn cipher(create: bool) -> Result<Cipher, PluginFault> {
    let exe = std::env::current_exe().map_err(|_| key_error())?;
    let root = exe
        .parent()
        .and_then(|p| p.parent())
        .ok_or_else(key_error)?;
    let path = root.join(".omnimail.key");
    if create && !path.exists() {
        let mut file = tempfile::NamedTempFile::new_in(root).map_err(|_| key_error())?;
        file.write_all(&Cipher::generate_key(&mut OsRng))
            .map_err(|_| key_error())?;
        file.as_file().sync_all().map_err(|_| key_error())?;
        file.persist_noclobber(&path).map_err(|_| key_error())?;
    }
    let meta = path.symlink_metadata().map_err(|_| key_error())?;
    if !meta.is_file() || meta.len() != 32 {
        return Err(key_error());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(key_error());
        }
    }
    Cipher::new_from_slice(&std::fs::read(path).map_err(|_| key_error())?).map_err(|_| key_error())
}

#[derive(Default, Serialize, Deserialize)]
pub(super) struct Session {
    #[serde(default)]
    pub site: String,
    #[serde(default)]
    sealed: String,
    #[serde(skip)]
    version: Option<u64>,
}

struct Access {
    site: String,
    token: String,
    version: u64,
}
static ACCESS: Mutex<Option<Access>> = Mutex::const_new(None);

pub(super) async fn load(host: &HostClient) -> Result<Session, PluginFault> {
    let reply = host
        .call(
            "host.state.get",
            json!({"namespace":"reauth-manager","key":"omnimail-session"}),
            vec![],
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    let bad = || fault("读取 OmniMail 授权失败");
    let data: StateGetResult = serde_json::from_value(reply.result).map_err(|_| bad())?;
    let Some(record) = data.record else {
        return Ok(Session::default());
    };
    let mut session: Session = serde_json::from_value(record.value).map_err(|_| bad())?;
    session.version = Some(record.version);
    Ok(session)
}

fn token<'a>(result: &'a Value, key: &str, prefix: &str) -> Result<&'a str, PluginFault> {
    result[key]
        .as_str()
        .filter(|t| {
            t.starts_with(prefix)
                && (7..=1030).contains(&t.len())
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
        .ok_or_else(|| fault("OmniMail 令牌无效，请重新登录"))
}

impl Session {
    fn refresh(&self) -> Result<String, PluginFault> {
        let bytes = STANDARD.decode(&self.sealed).map_err(|_| key_error())?;
        let (nonce, msg) = bytes.split_at_checked(24).ok_or_else(key_error)?;
        let data = cipher(false)?
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg,
                    aad: self.site.as_bytes(),
                },
            )
            .map_err(|_| key_error())?;
        String::from_utf8(data).map_err(|_| key_error())
    }

    async fn write(&mut self, host: &HostClient) -> Result<u64, PluginFault> {
        let reply = host.call("host.state.put", json!({"namespace":"reauth-manager","key":"omnimail-session","value":self,"expected_version":self.version}),vec![]).await.map_err(|e| e.into_plugin_fault())?;
        let data: StatePutResult = serde_json::from_value(reply.result)
            .map_err(|_| fault("OmniMail 授权保存失败，请重新登录"))?;
        self.version = Some(data.version);
        Ok(data.version)
    }

    pub async fn save(
        &mut self,
        host: &HostClient,
        site: &str,
        result: &Value,
    ) -> Result<(), PluginFault> {
        let access = token(result, "accessToken", "om_at_")?;
        let refresh = token(result, "refreshToken", "om_rt_")?;
        let nonce = Cipher::generate_nonce(&mut OsRng);
        let encrypted = cipher(false)?
            .encrypt(
                &nonce,
                Payload {
                    msg: refresh.as_bytes(),
                    aad: site.as_bytes(),
                },
            )
            .map_err(|_| key_error())?;
        self.site = site.to_owned();
        self.sealed = STANDARD.encode([nonce.as_slice(), &encrypted].concat());
        let version = self.write(host).await?;
        *ACCESS.lock().await = Some(Access {
            site: site.into(),
            token: access.into(),
            version,
        });
        Ok(())
    }

    async fn forget(
        &mut self,
        manager: &Arc<Mutex<Manager>>,
        host: &HostClient,
    ) -> Result<Value, PluginFault> {
        let revoked = if let Ok(refresh) = self.refresh() {
            run(
                manager,
                json!({"host":self.site,"timeoutSeconds":5,"refreshToken":refresh,"revoke":true}),
            )
            .await
            .is_ok_and(|r| r["ok"] == true)
        } else {
            false
        };
        self.site.clear();
        self.sealed.clear();
        self.write(host).await?;
        *ACCESS.lock().await = None;
        Ok(json!({"revoked":revoked}))
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum Operation {
    Status,
    Forget,
    Code {
        #[serde(rename = "requestId")]
        request_id: String,
        #[serde(default)]
        kind: Option<String>,
    },
    CreateIcloudAlias {
        #[serde(default)]
        label: Option<String>,
    },
}

async fn reauth_mail_target(
    host: &HostClient,
    request_id: &str,
    site: &str,
) -> Result<(String, u64, u8), PluginFault> {
    let queue = crate::host::load(host).await?.0;
    if !queue.enabled {
        return Err(fault("插件已关闭"));
    }
    let job = queue
        .jobs
        .iter()
        .find(|j| {
            j.request_id == request_id && j.status == "running" && j.step == "reauth_email_code"
        })
        .ok_or_else(|| fault("当前重新授权任务无需邮箱验证码"))?;
    let (configured_site, suffix, timeout) = crate::email_change::mail_settings_info(host).await?;
    let detail = crate::account_detail(host, &job.account_id).await?;
    let email = detail["email"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| fault("未读取到原账号邮箱"))?
        .to_owned();
    let domain_ok = crate::email_change::is_icloud_email(&email)
        || email
            .rsplit_once('@')
            .is_some_and(|(_, d)| d.eq_ignore_ascii_case(&suffix));
    if configured_site.as_deref() != Some(site) || !domain_ok {
        return Err(fault("OmniMail 授权站点或收件域名与该账号邮箱不符"));
    }
    Ok((email, job.started_at.unwrap_or_else(crate::host::now), timeout))
}

async fn resolve_target(
    manager: &Arc<Mutex<Manager>>,
    host: &HostClient,
    request_id: &str,
    kind: Option<&str>,
    site: &str,
) -> Result<(String, u64, u8), PluginFault> {
    if kind == Some("reauth") {
        reauth_mail_target(host, request_id, site).await
    } else {
        crate::email_change::mail_target(&*manager.lock().await, host, request_id, site).await
    }
}

pub(super) async fn handle(
    manager: &Arc<Mutex<Manager>>,
    call: TypedCall<ManagementRequest>,
) -> Result<Value, PluginFault> {
    let op: Operation =
        serde_json::from_slice(&call.payload).map_err(|_| fault("OmniMail 操作无效"))?;
    let host = &call.host;
    let mut session = load(host).await?;
    let site = session.site.clone();
    let (request_id, kind, alias_label) = match op {
        Operation::Status => return Ok(json!({"site":session.site})),
        Operation::Forget => return session.forget(manager, host).await,
        Operation::Code { request_id, kind } => (Some(request_id), kind, None),
        Operation::CreateIcloudAlias { label } => (None, None, Some(label.unwrap_or_default())),
    };
    if site.is_empty() {
        return Err(fault("请先在参数配置中登录 OmniMail 并保存授权"));
    }
    let (address, since, seconds) = if let Some(ref request_id) = request_id {
        let (addr, ts, sec) =
            resolve_target(manager, host, request_id, kind.as_deref(), &site).await?;
        (Some(addr), Some(ts), sec)
    } else {
        let (configured_site, _, sec) = crate::email_change::mail_settings_info(host).await?;
        if configured_site.as_deref() != Some(&site) {
            return Err(fault("OmniMail 授权站点与已保存站点不符，请先同步站点"));
        }
        (None, None, sec.max(10))
    };
    let mut cached = ACCESS
        .lock()
        .await
        .as_ref()
        .filter(|a| a.site == site && Some(a.version) == session.version)
        .map(|a| a.token.clone());
    let mut refreshed = false;
    loop {
        if cached.is_none() {
            if refreshed {
                return Err(fault("OmniMail 授权失效，请重新登录"));
            }
            let reply = run(
                manager,
                json!({"host":site,"timeoutSeconds":seconds,"refreshToken":session.refresh()?}),
            )
            .await?;
            session.save(host, &site, &reply).await?;
            cached = Some(token(&reply, "accessToken", "om_at_")?.into());
            refreshed = true;
        }
        let payload = if let Some(ref raw_label) = alias_label {
            let label: String = raw_label
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
                .trim()
                .chars()
                .take(80)
                .collect();
            json!({"host":site,"timeoutSeconds":seconds,"accessToken":cached,"createIcloudAlias":true,"label":label})
        } else {
            json!({"host":site,"timeoutSeconds":seconds,"accessToken":cached,"mailbox":address,"since":since})
        };
        let reply = run(manager, payload).await?;
        if reply["status"] == 401 {
            *ACCESS.lock().await = None;
            cached = None;
            continue;
        }
        if alias_label.is_some() {
            let email = reply["email"]
                .as_str()
                .map(str::trim)
                .filter(|e| {
                    e.len() <= 254
                        && crate::email_change::is_icloud_email(e)
                        && e.ends_with("@icloud.com")
                })
                .ok_or_else(|| fault("OmniMail 返回的隐藏邮箱地址无效"))?;
            return Ok(json!({"email":email}));
        }
        let code = reply["code"]
            .as_str()
            .filter(|c| c.is_empty() || (c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit())))
            .ok_or_else(|| fault("OmniMail 验证码响应无效"))?;
        if let Some(ref request_id) = request_id {
            resolve_target(manager, host, request_id, kind.as_deref(), &site).await?;
        }
        return Ok(json!({"code":code}));
    }
}
