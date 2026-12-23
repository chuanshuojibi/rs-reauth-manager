//! 私有协议运行包与有界子进程管道

use crate::{host::fault, proxies::Route};
use gateway_plugin_sdk::{PluginFault, client::HostClient};
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, Command},
};

#[derive(Default)]
pub struct Output {
    proxy_request: Option<Value>,
    pub phone_attempt: u32,
    pub sms_error: Option<String>,
    pub step: String,
    pub result: Option<Value>,
    pub logs: Vec<crate::diagnostics::LogEntry>,
    pub closed: bool,
}
pub struct Worker {
    managed: Option<(String, u64)>,
    forwarding: bool,
    pub child: Child,
    pub input: Option<tokio::process::ChildStdin>,
    pub output: Arc<Mutex<Output>>,
    pub started: u64,
    pub flow: String,
    pub snapshot: Value,
    pub request_id: String,
}
pub enum LoginInput {
    EmailCode(String),
    Phone(String, u32),
    SmsCode(String),
}

pub fn sms_feedback(value: &Value) -> Option<String> {
    let text = value["smsError"].as_str()?;
    (text.starts_with("HTTP ")
        && text.chars().count() <= 400
        && !text.chars().any(char::is_control)
        && !text.contains(['<', '>', '{', '}', '@'])
        && !text.contains("://")
        && !text
            .as_bytes()
            .windows(6)
            .any(|w| w.iter().all(u8::is_ascii_digit)))
    .then(|| text.to_owned())
}

impl Worker {
    // HostClient 只在当前宿主调用内有效，不能交给跨调用的 stdout 读取协程
    pub async fn forward_requests(
        &mut self,
        host: &HostClient,
        lifetime_ms: u64,
    ) -> Result<(), PluginFault> {
        let Some((id, revision)) = &self.managed else {
            return Ok(());
        };
        // 上次宿主调用若在转发中取消，无法确认请求是否已发送
        if self.forwarding {
            return self.stop_proxy("proxy_interrupted");
        }
        let start = tokio::time::Instant::now();
        for _ in 0..6 {
            let remaining =
                lifetime_ms.saturating_sub(crate::host::now().saturating_sub(self.started));
            if remaining == 0 || start.elapsed().as_secs() >= 2 {
                break;
            }
            let Some(request) = self
                .output
                .lock()
                .map_err(|_| fault("协议进度读取失败"))?
                .proxy_request
                .take()
            else {
                break;
            };
            self.forwarding = true;
            let reply = tokio::time::timeout(
                std::time::Duration::from_millis(remaining.min(45_000)),
                async {
                    let bytes = crate::proxy_http::exchange(host, id, *revision, request).await?;
                    self.input
                        .as_mut()
                        .ok_or("managed_proxy_failed")?
                        .write_all(&bytes)
                        .await
                        .map_err(|_| "managed_proxy_failed")
                },
            )
            .await;
            self.forwarding = false;
            match reply {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => return self.stop_proxy(reason),
                Err(_) => return self.stop_proxy("proxy_timeout"),
            }
            // 快速连续的跳转可在同一轮处理，输入验证码时立即让出
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Ok(())
    }

    fn stop_proxy(&mut self, reason: &'static str) -> Result<(), PluginFault> {
        let _ = self.child.start_kill();
        self.output
            .lock()
            .map_err(|_| fault("协议进度读取失败"))?
            .result = Some(json!({
            "event":"error", "code":"proxy",
            "diagnostic":{"stage":"managed_proxy","reason":reason}
        }));
        Ok(())
    }

    pub async fn submit_login_input(&mut self, value: LoginInput) -> Result<(), PluginFault> {
        let valid_code = |code: &str| code.len() == 6 && code.bytes().all(|c| c.is_ascii_digit());
        let attempt = match &value {
            LoginInput::Phone(_, attempt) => Some(*attempt),
            _ => None,
        };
        let (expected, next, message, payload) = match value {
            LoginInput::Phone(phone, _) => {
                if !phone.strip_prefix('+').is_some_and(|digits| {
                    (8..=15).contains(&digits.len())
                        && !digits.starts_with('0')
                        && digits.bytes().all(|c| c.is_ascii_digit())
                }) {
                    return Err(fault(
                        "请输入带国家或地区代码的手机号，以 + 开头，包含 8 至 15 位数字",
                    ));
                }
                (
                    "import_phone",
                    "import_sms_sending",
                    "正在请求短信验证码",
                    json!({"phone":phone}),
                )
            }
            LoginInput::SmsCode(code) => {
                if !valid_code(&code) {
                    return Err(fault("请输入六位短信验证码"));
                }
                (
                    "import_sms_code",
                    "import_sms_verifying",
                    "已提交短信验证码，继续本次导入",
                    json!({"code":code}),
                )
            }
            LoginInput::EmailCode(code) => {
                if !valid_code(&code) {
                    return Err(fault("请输入六位邮箱验证码"));
                }
                (
                    "reauth_email_code",
                    "reauth_email_verifying",
                    "已提交邮箱验证码，继续本次授权",
                    json!({"code":code}),
                )
            }
        };
        let mut command = serde_json::to_vec(&payload).map_err(|_| fault("验证信息编码失败"))?;
        command.push(b'\n');
        let mut input = {
            let mut output = self.output.lock().map_err(|_| fault("协议进度读取失败"))?;
            if output.closed
                || output.result.is_some()
                || output.step != expected
                || attempt.is_some_and(|attempt| attempt != output.phone_attempt)
            {
                return Err(fault("当前验证步骤已变更，请查看任务进度"));
            }
            let input = self.input.take().ok_or_else(|| fault("授权会话不可用"))?;
            output.sms_error = None;
            output.step = next.into();
            output.logs.push(crate::diagnostics::lifecycle(message));
            input
        };
        input
            .write_all(&command)
            .await
            .map_err(|_| fault("验证信息未能送达授权进程，请查看任务结果"))?;
        if self.managed.is_some() || expected == "import_phone" {
            self.input = Some(input);
        }
        Ok(())
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}
pub struct Runtime {
    directory: Option<tempfile::TempDir>,
    ready: bool,
}
const RUNTIME_CHECK: &str = "from selfcheck import check_runtime; check_runtime()";

fn unpack_error(error: io::Error) -> PluginFault {
    fault(match error.kind() {
        io::ErrorKind::StorageFull => "协议运行目录空间不足，请检查插件数据盘",
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem => {
            "协议运行目录不可写，请检查插件数据目录权限"
        }
        _ => "协议运行包解包失败",
    })
}

fn unpack_runtime<R: Read>(archive: R, root: &Path) -> Result<tempfile::TempDir, PluginFault> {
    // 使用宿主已能执行插件的数据盘，不占用可能很小且禁止执行的系统临时盘
    let directory = tempfile::Builder::new()
        .prefix(".reauth-runtime-")
        .tempdir_in(root)
        .map_err(unpack_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(unpack_error)?;
    }
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive));
    let mut expanded = 0u64;
    for entry in tar.entries().map_err(|_| fault("协议运行包无效"))? {
        let mut entry = entry.map_err(|_| fault("协议运行包无效"))?;
        expanded = expanded.saturating_add(entry.size());
        if expanded > 256 * 1024 * 1024
            || !(entry.header().entry_type().is_file() || entry.header().entry_type().is_dir())
            || !entry.unpack_in(directory.path()).map_err(unpack_error)?
        {
            return Err(fault("协议运行包路径或大小无效"));
        }
    }
    Ok(directory)
}

#[cfg(debug_assertions)]
fn test_command() -> Option<Command> {
    let python = std::env::var("RS_REAUTH_TEST_PYTHON").ok()?;
    let script = std::env::var("RS_REAUTH_TEST_WORKER").ok()?;
    let mut command = Command::new(python);
    command.arg("-B").arg(script);
    Some(command)
}

impl Runtime {
    pub fn new() -> Self {
        Self {
            directory: None,
            ready: false,
        }
    }
    pub fn cleanup(&mut self) -> Result<(), PluginFault> {
        self.ready = false;
        if let Some(directory) = self.directory.take() {
            directory
                .close()
                .map_err(|_| fault("协议运行目录清理失败"))?;
        }
        Ok(())
    }
    fn python(&mut self) -> Result<Command, PluginFault> {
        if self.directory.is_none() {
            let root = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent()?.parent().map(PathBuf::from))
                .ok_or_else(|| fault("插件资源目录不可用"))?;
            let archive = std::fs::File::open(root.join("runtime/runtime.tar.gz"))
                .map_err(|_| fault("协议运行包缺失"))?;
            self.directory = Some(unpack_runtime(archive, &root)?);
        }
        let root = self
            .directory
            .as_ref()
            .ok_or_else(|| fault("运行环境未就绪"))?
            .path();
        let mut command = Command::new(root.join("usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"));
        command
            .arg("--library-path")
            .arg(format!(
                "{}/usr/local/lib:{}/usr/lib/x86_64-linux-gnu",
                root.display(),
                root.display()
            ))
            .arg(root.join("usr/local/bin/python3.11"))
            .arg("-B");
        command
            .env_clear()
            .env("PYTHONHOME", root.join("usr/local"))
            .env("PYTHONPATH", root.join("protocol"))
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("TMPDIR", root)
            .env(
                "SSL_CERT_FILE",
                root.join("etc/ssl/certs/ca-certificates.crt"),
            )
            .env("HOME", root)
            .env("LANG", "C.UTF-8");
        Ok(command)
    }
    pub async fn prepare(&mut self) -> Result<(), PluginFault> {
        if self.ready {
            return Ok(());
        }
        #[cfg(debug_assertions)]
        if test_command().is_some() {
            self.ready = true;
            return Ok(());
        }
        let mut command = self.python()?;
        let mut child = command
            .arg("-c")
            .arg(RUNTIME_CHECK)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| fault("协议进程无法启动，请检查插件数据盘的执行权限"))?;
        let status =
            match tokio::time::timeout(std::time::Duration::from_secs(20), child.wait()).await {
                Ok(Ok(status)) => status,
                _ => {
                    let _ = child.kill().await;
                    return Err(fault("协议运行环境自检超时或进程异常"));
                }
            };
        if !status.success() {
            return Err(fault("协议依赖自检失败，尚未发起账号登录"));
        }
        self.ready = true;
        Ok(())
    }
    fn command(&mut self) -> Result<Command, PluginFault> {
        #[cfg(debug_assertions)]
        if let Some(command) = test_command() {
            return Ok(command);
        }
        let mut command = self.python()?;
        let root = self
            .directory
            .as_ref()
            .ok_or_else(|| fault("运行环境未就绪"))?
            .path();
        command.arg(root.join("protocol/runner.py"));
        Ok(command)
    }
    pub async fn start(
        &mut self,
        mut input: Value,
        route: Route,
        flow: String,
        snapshot: Value,
        request_id: String,
    ) -> Result<Worker, PluginFault> {
        self.prepare().await?;
        let mut command = self.command()?;
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| fault("协议进程启动失败"))?;
        let stdout = child.stdout.take().ok_or_else(|| fault("协议通道不可用"))?;
        let mut stdin = child.stdin.take().ok_or_else(|| fault("协议通道不可用"))?;
        let managed = match route {
            Route::Local(address) => {
                input["proxy"] = Value::String(address);
                None
            }
            Route::Cpr { id, revision } => {
                input["proxy"] = json!("cpr");
                Some((id, revision))
            }
        };
        let bytes = serde_json::to_vec(&input).map_err(|_| fault("协议请求无效"))?;
        stdin
            .write_all(&bytes)
            .await
            .map_err(|_| fault("协议进程不可用"))?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|_| fault("协议进程不可用"))?;
        let interactive = managed.is_some()
            || matches!(
                input["mode"].as_str(),
                Some("change_email" | "reauth" | "import")
            );
        let input = if interactive {
            Some(stdin)
        } else {
            stdin
                .shutdown()
                .await
                .map_err(|_| fault("协议进程不可用"))?;
            None
        };
        let output = Arc::new(Mutex::new(Output::default()));
        let target = Arc::clone(&output);
        let allow_proxy = managed.is_some();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout);
            let mut event_bytes = 0;
            let mut requests = 0;
            let mut line = String::new();
            loop {
                line.clear();
                if !matches!(
                    (&mut reader).take(262145).read_line(&mut line).await,
                    Ok(1..=262144)
                ) || !line.ends_with('\n')
                {
                    break;
                }
                let Ok(mut value) = serde_json::from_str::<Value>(&line) else {
                    break;
                };
                let Ok(mut data) = target.lock() else {
                    break;
                };
                if value["event"] == "proxy_http" {
                    requests += 1;
                    if !allow_proxy || requests > 80 || data.proxy_request.is_some() {
                        break;
                    }
                    let Some(request) = value.get_mut("request") else {
                        break;
                    };
                    data.proxy_request = Some(request.take());
                    continue;
                }
                event_bytes += line.len();
                if event_bytes > 131072 {
                    break;
                }
                match value["event"].as_str() {
                    Some("diagnostic") => {
                        if data.logs.len() < 96
                            && let Some(entry) = crate::diagnostics::trace(&value["entry"])
                        {
                            data.logs.push(entry);
                        }
                    }
                    Some("step") => {
                        if value["step"] == "import_phone" && data.step == "import_sms_sending" {
                            data.phone_attempt += 1;
                            data.sms_error =
                                Some(sms_feedback(&value).unwrap_or_else(|| "短信发送失败".into()));
                        }
                        data.step = match value["step"].as_str() {
                            Some("session") => "session",
                            Some("login") => "login",
                            Some("mfa") => "mfa",
                            Some("reauth_email_code") => "reauth_email_code",
                            Some("import_phone") => "import_phone",
                            Some("import_sms_code") => "import_sms_code",
                            Some("logout") => "logout",
                            Some("email_code") => "email_code",
                            Some("email_begin") => "email_begin",
                            Some("email_verify") => "email_verify",
                            _ => "running",
                        }
                        .into();
                        if data.logs.len() < 96 {
                            let message = match data.step.as_str() {
                                "session" => "建立登录会话",
                                "login" => "进入协议登录流程",
                                "mfa" => "生成并提交 2FA 动态码",
                                "reauth_email_code" => "等待手动输入账号邮箱收到的验证码",
                                "import_phone" if data.phone_attempt > 0 => {
                                    "短信发送失败，等待重新填写手机号"
                                }
                                "import_phone" => "等待填写手机号并发送短信验证码",
                                "import_sms_code" => "短信已发送，等待填写六位验证码",
                                "logout" => "使用现有授权发送退出请求",
                                "email_begin" => "开始发送新邮箱换绑验证码",
                                "email_code" => "等待手动输入新邮箱换绑验证码",
                                "email_verify" => "开始提交新邮箱换绑确认",
                                _ => "协议进程正在处理",
                            };
                            data.logs.push(crate::diagnostics::lifecycle(message));
                        }
                    }
                    Some(
                        "complete" | "free_fallback" | "forced_workspace" | "forced_free"
                        | "logout_complete" | "email_complete" | "original_workspace"
                        | "workspace_choices" | "error",
                    ) => {
                        data.result = Some(value);
                        break;
                    }
                    _ => break,
                }
            }
            if let Ok(mut data) = target.lock() {
                if allow_proxy && data.result.is_none() {
                    data.proxy_request = None;
                    data.result = Some(json!({"event":"error","code":"protocol"}));
                }
                data.closed = true;
            }
        });
        Ok(Worker {
            managed,
            forwarding: false,
            child,
            input,
            output,
            started: crate::host::now(),
            flow,
            snapshot,
            request_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn package(link: bool) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o644);
        if link {
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_link_name("/outside").unwrap();
        } else {
            header.set_size(7);
        }
        header.set_cksum();
        tar.append_data(
            &mut header,
            "protocol/test.py",
            if link { &b""[..] } else { &b"fixture"[..] },
        )
        .unwrap();
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn runtime_uses_private_plugin_directory_and_cleans_it_up() {
        let package_root = tempfile::tempdir().unwrap();
        let runtime = unpack_runtime(package(false).as_slice(), package_root.path()).unwrap();
        let extracted = runtime.path().to_owned();
        assert_eq!(extracted.parent(), Some(package_root.path()));
        assert_eq!(
            std::fs::read(extracted.join("protocol/test.py")).unwrap(),
            b"fixture"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&extracted).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        drop(runtime);
        assert!(!extracted.exists());
    }
    #[test]
    fn invalid_and_link_archives_leave_no_partial_runtime() {
        let package_root = tempfile::tempdir().unwrap();
        assert!(unpack_runtime(package(true).as_slice(), package_root.path()).is_err());
        assert!(unpack_runtime(&b"invalid"[..], package_root.path()).is_err());
        assert_eq!(std::fs::read_dir(package_root.path()).unwrap().count(), 0);
    }
    #[test]
    fn explicit_cleanup_removes_runtime_even_if_manager_is_retained() {
        let package_root = tempfile::tempdir().unwrap();
        let directory = unpack_runtime(package(false).as_slice(), package_root.path()).unwrap();
        let extracted = directory.path().to_owned();
        let mut runtime = Runtime {
            directory: Some(directory),
            ready: true,
        };
        runtime.cleanup().unwrap();
        assert!(!extracted.exists());
        assert!(!runtime.ready);
        assert!(runtime.directory.is_none());
        runtime.cleanup().unwrap();
    }
    #[test]
    fn disk_and_permission_errors_are_actionable_without_private_paths() {
        assert!(
            unpack_error(io::Error::from(io::ErrorKind::StorageFull))
                .message
                .contains("空间不足")
        );
        assert!(
            unpack_error(io::Error::from(io::ErrorKind::PermissionDenied))
                .message
                .contains("不可写")
        );
    }
}
