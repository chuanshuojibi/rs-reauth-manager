//! Run against the actual release archive on the GitHub-hosted runner.
use flate2::read::GzDecoder;
use gateway_plugin_sdk::Manifest;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Read, path::Path};
use tar::Archive;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
const SOURCE: &[u8] = include_bytes!("../../plugin.json");

#[test]
fn host_versions() {
    let source = Manifest::from_author_slice(SOURCE).unwrap();
    assert_eq!(source.version.to_string(), env!("CARGO_PKG_VERSION"));
    for (version, accepted) in [
        ("3.69.0", false),
        ("3.70.0-rc.3", false),
        ("3.70.0-rc.4", true),
        ("3.70.0", true),
        ("3.70.1-rc.1", true),
        ("3.70.1-rc.2", true),
        ("3.70.1-rc.3", true),
        ("3.70.1", false),
        ("3.71.0", false),
    ] {
        assert_eq!(
            source.engines.codex_proxy_rs.matches(&version.parse().unwrap()),
            accepted,
            "{version}"
        );
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn read_files(bytes: &[u8], prefix: &str) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in Archive::new(GzDecoder::new(bytes)).entries().unwrap() {
        let mut entry = entry.unwrap();
        let path = entry.path().unwrap().to_str().unwrap().to_owned();
        if !path.starts_with(prefix) {
            continue;
        }
        assert!(entry.header().entry_type().is_file(), "{path}");
        let mut data = Vec::new();
        entry.read_to_end(&mut data).unwrap();
        assert!(files.insert(path, data).is_none(), "duplicate entry");
    }
    files
}

fn check_protocol(root: &Path, dir: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.ends_with("__pycache__") || path.extension().is_some_and(|ext| ext == "pyc") {
            continue;
        }
        if path.is_dir() {
            check_protocol(root, &path, files);
        } else {
            let name = path.strip_prefix(root).unwrap().to_str().unwrap();
            let mut source = fs::read(&path).unwrap();
            if name.ends_with(".py") || name.ends_with(".txt")
                || path.file_name().unwrap().to_string_lossy().starts_with("LICENSE")
            {
                source = String::from_utf8(source).unwrap().replace("\r\n", "\n").into_bytes();
            }
            let data = files.remove(name).unwrap_or_else(|| panic!("missing {name}"));
            assert_eq!(digest(&data), digest(&source), "{name}");
        }
    }
}

#[test]
#[ignore = "requires the packaged plugin"]
fn release_archive() {
    let root = Path::new(ROOT);
    let source = Manifest::from_author_slice(SOURCE).unwrap();
    let id = source.plugin_id().unwrap();
    assert_eq!(id, "personal.reauth-manager");
    let file = format!("dist/{id}-{}-x86_64-unknown-linux-gnu.tar.gz", source.version);
    let archive = fs::read(root.join(&file)).unwrap();
    let sha = digest(&archive);
    let checksum = fs::read_to_string(root.join(format!("{file}.sha256"))).unwrap();
    assert_eq!(checksum.split_whitespace().next(), Some(sha.as_str()));
    let mut files = read_files(&archive, "");
    let raw = files.remove("plugin.json").unwrap();
    let mut manifest = Manifest::from_json_slice(&raw).unwrap();
    for version in ["3.70.0-rc.4", "3.70.0", "3.70.1-rc.2", "3.70.1-rc.3"] {
        manifest.package_for(&version.parse().unwrap(), "linux", "x86_64").unwrap();
    }
    let package = manifest.package.take().unwrap();
    assert_eq!(package.protocol_version, 9);
    assert_eq!(manifest, source);
    let normalized = serde_json::to_value(&manifest).unwrap();
    assert_eq!(normalized["contributes"]["management"]["version"], 2);
    assert_eq!(normalized["contributes"]["maintenance"]["version"], 1);
    assert_eq!(files.len(), package.files.len());
    for (name, expected) in &package.files {
        let data = &files[name];
        assert_eq!(&digest(data), expected, "{name}");
        if name == &manifest.main {
            assert!(data.starts_with(b"\x7fELF"));
            for marker in ["RS_REAUTH_TEST_WORKER", "RS_REAUTH_TEST_PYTHON", "fixture-password"] {
                assert!(!data.windows(marker.len()).any(|w| w == marker.as_bytes()));
            }
        }
        if let Some(asset) = name.strip_prefix("web/") {
            assert_eq!(digest(&fs::read(root.join("frontend/dist").join(asset)).unwrap()), *expected);
            if asset == "app.js" {
                let script = std::str::from_utf8(data).unwrap();
                assert!(!script.contains("acct_preview_") && !script.contains("fixture-password"));
            }
        }
    }
    let mut protocol = read_files(&files["runtime/runtime.tar.gz"], "protocol/");
    check_protocol(root, &root.join("protocol"), &mut protocol);
    assert!(protocol.is_empty(), "unexpected protocol files");
    let result = json!({
        "pluginId":id, "version":manifest.version, "bytes":archive.len(), "sha256":sha,
        "fileDigestsVerified":files.len(), "sdkRevision":std::env::var("SDK_REVISION").unwrap(),
        "hostVersionsChecked":["3.70.0-rc.4","3.70.0","3.70.1-rc.2","3.70.1-rc.3"],
        "protocolSourceRevision":"db8251817fd1baefc83c14c851135fb6078bc001"
    });
    let report = serde_json::to_string_pretty(&result).unwrap();
    fs::write(root.join("verification/artifact.json"), format!("{report}\n")).unwrap();
    println!("{report}");
}
