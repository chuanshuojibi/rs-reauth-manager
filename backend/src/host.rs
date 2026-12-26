//! 原生宿主请求与插件私有状态的版本校验

use gateway_plugin_sdk::{
    ErrorCode, PluginFault,
    call::{
        host::{StateGetResult, StatePutResult},
        middleware::{MiddlewareHeader, http::Version},
    },
    client::{HostClient, HttpBody, HttpFrame, HttpRequest},
};
use serde_json::{Value, json};

pub fn fault(message: &str) -> PluginFault {
    PluginFault::new(ErrorCode::Rejected, message)
}
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub fn query(path: &str, pairs: &[(&str, &str)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.extend_pairs(pairs.iter().copied());
    format!("{path}?{}", query.finish())
}
pub async fn state_get(
    host: &HostClient,
    namespace: &str,
    key: &str,
) -> Result<Option<(Value, u64)>, PluginFault> {
    let reply = host
        .call(
            "host.state.get",
            json!({"namespace": namespace, "key": key}),
            vec![],
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    let data: StateGetResult =
        serde_json::from_value(reply.result).map_err(|_| fault("插件状态读取失败"))?;
    Ok(data.record.map(|r| (r.value, r.version)))
}
pub async fn state_put(
    host: &HostClient,
    namespace: &str,
    key: &str,
    value: Value,
    expected_version: Option<u64>,
) -> Result<(), PluginFault> {
    let reply = host
        .call(
            "host.state.put",
            json!({"namespace": namespace, "key": key, "value": value, "expected_version": expected_version}),
            vec![],
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    let _: StatePutResult =
        serde_json::from_value(reply.result).map_err(|_| fault("插件状态保存失败"))?;
    Ok(())
}
pub async fn load(host: &HostClient) -> Result<(crate::Queue, Option<u64>), PluginFault> {
    let reply = host
        .call(
            "host.state.get",
            json!({"namespace":"reauth-manager","key":"queue"}),
            vec![],
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    let data: StateGetResult =
        serde_json::from_value(reply.result).map_err(|_| fault("任务状态读取失败"))?;
    match data.record {
        Some(record) => {
            let mut value = record.value;
            if let Some(config) = value.get_mut("automation").and_then(Value::as_object_mut)
                && let Some(hours) = config.remove("cooldownHours")
            {
                let hours = hours.as_u64().filter(|h| (1..=168).contains(h))
                    .ok_or_else(|| fault("旧版冷却时间无效"))?;
                config.entry("cooldownMinutes").or_insert(json!(hours * 60));
            }
            let mut queue: crate::Queue =
                serde_json::from_value(value).map_err(|_| fault("任务状态格式无效"))?;
            queue.automation.validate()?;
            crate::trim_log_history(&mut queue);
            Ok((queue, Some(record.version)))
        }
        None => Ok((crate::Queue::default(), None)),
    }
}
pub async fn save(
    host: &HostClient,
    queue: &crate::Queue,
    version: Option<u64>,
) -> Result<(), PluginFault> {
    let mut saved = queue.clone();
    crate::trim_log_history(&mut saved);
    let reply = host.call("host.state.put", json!({"namespace":"reauth-manager","key":"queue","value":saved,"expected_version":version}), vec![]).await.map_err(|e| e.into_plugin_fault())?;
    let _: StatePutResult =
        serde_json::from_value(reply.result).map_err(|_| fault("任务保存失败"))?;
    Ok(())
}
pub async fn admin(
    host: &HostClient,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<Value, PluginFault> {
    let (headers, body) = match body {
        Some(data) => (
            vec![MiddlewareHeader {
                name: "content-type".into(),
                value: b"application/json".to_vec(),
            }],
            HttpBody::from_bytes(serde_json::to_vec(&data).map_err(|_| fault("请求编码失败"))?),
        ),
        None => (vec![], HttpBody::empty()),
    };
    let mut reply = host
        .dispatch_http(HttpRequest {
            settings: Value::Null,
            method: method.into(),
            uri: path.into(),
            version: Version::Http11,
            headers,
            timeout_ms: Some(20000),
            body,
        })
        .await?;
    let mut bytes = Vec::new();
    while let Some(frame) = reply.body.read().await? {
        if let HttpFrame::Data(chunk) = frame {
            if bytes.len() + chunk.len() > 2097152 {
                reply.body.close().await?;
                return Err(fault("宿主响应过大"));
            }
            bytes.extend(chunk);
        }
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| fault("宿主响应格式无效"))?;
    if !(200..300).contains(&reply.status) || value["code"] != 200 {
        // 上游正文可能包含凭据或回调，不直接透传到页面
        let code = value["code"].as_u64().unwrap_or_default();
        let mut error = fault(&format!(
            "RS 操作失败（HTTP {} / {}），请检查原账号授权状态",
            reply.status, code
        ));
        error.http_status = Some(reply.status);
        return Err(error);
    }
    value
        .get("data")
        .cloned()
        .ok_or_else(|| fault("宿主响应缺少数据"))
}

/// 宿主账号分组列表（id + name），供降智闭环页下拉选择分组，
/// 免得用户手填界面上看不到的内部分组 ID
pub async fn account_groups(host: &HostClient) -> Result<Vec<Value>, PluginFault> {
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for page in 1..=1000 {
        let data = admin(
            host,
            "GET",
            &format!("/api/admin/account-groups/options?page={page}&pageSize=200"),
            None,
        )
        .await?;
        let items = data["items"]
            .as_array()
            .ok_or_else(|| fault("分组列表缺少items"))?;
        for item in items {
            let (Some(id), Some(name)) = (item["id"].as_str(), item["name"].as_str()) else {
                continue;
            };
            if seen.insert(id.to_owned()) {
                result.push(json!({ "id": id, "name": name }));
            }
        }
        if items.len() < 200
            || data["page"]["totalPages"]
                .as_u64()
                .is_some_and(|total| page >= total)
        {
            return Ok(result);
        }
    }
    Err(fault("分组数量过多"))
}
