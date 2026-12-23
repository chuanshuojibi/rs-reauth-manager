//! Process counters only. No account data or child-process inspection.
use serde_json::{Value, json};
use std::{sync::Mutex, time::Instant};

fn rss(status: &str) -> Option<u64> {
    let mut fields = status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))?
        .split_whitespace();
    let kb = fields.next()?.parse::<u64>().ok()?;
    if fields.next()? != "kB" {
        return None;
    }
    kb.checked_mul(1024)
}

pub fn sample() -> Value {
    static LAST: Mutex<Option<(Instant, f64, Option<f64>)>> = Mutex::new(None);
    let mut last = LAST.lock().unwrap();
    let now = Instant::now();
    let cpu = rustix::time::clock_gettime(rustix::time::ClockId::ProcessCPUTime);
    let total = cpu.tv_sec as f64 + cpu.tv_nsec as f64 / 1e9;
    let pct = match *last {
        Some((t, _, previous)) if now.duration_since(t).as_secs() < 10 => previous,
        Some((t, old, _)) => {
            let value = Some((total - old).max(0.) * 100. / now.duration_since(t).as_secs_f64());
            *last = Some((now, total, value));
            value
        }
        None => {
            *last = Some((now, total, None));
            None
        }
    };
    drop(last);
    let bytes = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| rss(&s));
    json!({"cpu":pct,"rss":bytes})
}
#[test]
fn memory_units() {
    assert_eq!(rss("Name: test\nVmRSS:\t 2048 kB\n"), Some(2097152));
    assert_eq!(rss("VmRSS: 42 MB"), None);
    assert_eq!(rss("VmSize: 1 kB"), None);
}
