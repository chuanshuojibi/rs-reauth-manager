//! Project the worker response into the two public OmniMail settings responses.
use super::normalize_host;
use crate::host::fault;
use gateway_plugin_sdk::PluginFault;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const MAX_DOMAINS: usize = 256;

pub(super) fn project(result: &Value, authenticated: bool) -> Result<Value, PluginFault> {
    let invalid = || fault("OmniMail 响应格式错误");
    if !authenticated {
        let interval = result["mailRefreshInterval"]
            .as_u64()
            .filter(|value| matches!(*value, 0 | 5 | 10 | 30 | 60 | 120))
            .ok_or_else(invalid)?;
        return Ok(json!({"mailRefreshInterval":interval}));
    }
    let mut domains = BTreeSet::new();
    for name in result["domains"].as_array().ok_or_else(invalid)? {
        let name = name.as_str().ok_or_else(invalid)?;
        if name.trim() != name {
            return Err(invalid());
        }
        domains.insert(normalize_host(name).map_err(|_| invalid())?);
        if domains.len() > MAX_DOMAINS {
            return Err(fault("OmniMail 启用域名超过 256 个"));
        }
    }
    Ok(json!({"domains":domains}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_config_is_strict_and_cannot_expose_private_fields() {
        for seconds in [0, 5, 10, 30, 60, 120] {
            let value = json!({"mailRefreshInterval":seconds,"other":"private"});
            assert_eq!(project(&value, false).unwrap(), json!({"mailRefreshInterval":seconds}));
        }
        for bad in [json!(true), json!(null), json!(1), json!(-1), json!("5"), json!(5.5)] {
            assert!(project(&json!({"mailRefreshInterval":bad}), false).is_err());
        }
    }

    #[test]
    fn domain_list_is_sorted_unique_and_bounded_after_normalization() {
        let raw = json!({"domains":["B.Example","a.example","b.example"], "other":"private"});
        assert_eq!(project(&raw, true).unwrap(), json!({"domains":["a.example","b.example"]}));
        let mut names: Vec<_> = (0..MAX_DOMAINS).map(|i| format!("d{i}.example")).collect();
        names.push("D0.EXAMPLE".into());
        assert!(project(&json!({"domains":names}), true).is_ok());
        names.push("extra.example".into());
        assert!(project(&json!({"domains":names}), true).is_err());
    }

    #[test]
    fn malformed_domains_fail_the_whole_response() {
        for bad in ["", " a.example", "@a.example", "a@b.example", "127.0.0.1", "a..example"] {
            assert!(project(&json!({"domains":["ok.example",bad]}), true).is_err());
        }
        assert!(project(&json!({"domains":[false]}), true).is_err());
        assert!(project(&json!({"domains":"a.example"}), true).is_err());
    }
}
