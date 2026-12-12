//! `diagnose_host`: a structured evidence bundle (§10.2).
//!
//! Every collector is best-effort: a failure produces partial data rather than
//! failing the bundle. Collection is bounded so it completes quickly.

use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Default, Serialize)]
pub struct DiagnoseBundle {
    pub collected_at: i64,
    pub services: ServicesFinding,
    pub resources: ResourcesFinding,
    pub recent_changes: RecentChanges,
    pub symptom_hints: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ServicesFinding {
    pub failed: Vec<String>,
    pub flapping: Vec<String>,
    pub recent_logs: BTreeMap<String, String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ResourcesFinding {
    pub disk: Vec<String>,
    pub memory: BTreeMap<String, String>,
    pub load: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct RecentChanges {
    pub packages: Vec<String>,
    pub configs: Vec<String>,
    pub users: Vec<String>,
    pub listening_ports: Vec<String>,
}

fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn collect(symptom: Option<&str>) -> DiagnoseBundle {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut bundle = DiagnoseBundle {
        collected_at: now,
        ..Default::default()
    };
    bundle.services = collect_services();
    bundle.resources = collect_resources();
    bundle.recent_changes = collect_recent_changes();
    bundle.symptom_hints = hint(symptom, &bundle);
    bundle
}

fn collect_services() -> ServicesFinding {
    let mut f = ServicesFinding::default();
    if let Some(out) = run(
        "systemctl",
        &["--failed", "--no-legend", "--no-pager", "--plain"],
    ) {
        for line in out.lines() {
            if let Some(name) = line.split_whitespace().next() {
                if name.ends_with(".service") {
                    f.failed.push(name.to_string());
                }
            }
        }
    }
    if let Some(out) = run("journalctl", &["-p", "err", "-n", "50", "--no-pager"]) {
        f.recent_logs.insert("journal_err".into(), out);
    }
    f
}

fn collect_resources() -> ResourcesFinding {
    let mut r = ResourcesFinding::default();
    if let Some(out) = run("df", &["-P", "-x", "tmpfs", "-x", "devtmpfs"]) {
        r.disk = out.lines().skip(1).map(|s| s.to_string()).collect();
    }
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        for line in mem.lines().take(6) {
            if let Some((k, v)) = line.split_once(':') {
                r.memory.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    if let Ok(load) = std::fs::read_to_string("/proc/loadavg") {
        r.load = load.split_whitespace().map(|s| s.to_string()).collect();
    }
    r
}

fn collect_recent_changes() -> RecentChanges {
    let mut c = RecentChanges::default();
    // Debian package history, if present (read-only, best effort).
    if let Ok(log) = std::fs::read_to_string("/var/log/dpkg.log") {
        c.packages = log
            .lines()
            .rev()
            .take(20)
            .map(|s| s.to_string())
            .collect();
    }
    if let Ok(inv) = std::fs::read_to_string("/etc/passwd") {
        c.users = inv
            .lines()
            .filter_map(|l| l.split(':').next().map(|s| s.to_string()))
            .collect();
    }
    let inv = super::inventory::collect();
    c.listening_ports = inv
        .listening_ports
        .iter()
        .map(|p| format!("{}/{}", p.port, p.proto))
        .collect();
    c
}

fn hint(symptom: Option<&str>, bundle: &DiagnoseBundle) -> Vec<String> {
    let mut hints = Vec::new();
    if let Some(s) = symptom {
        hints.push(format!("reported symptom: {s}"));
    }
    if !bundle.services.failed.is_empty() {
        hints.push(format!(
            "{} failed systemd unit(s): {}",
            bundle.services.failed.len(),
            bundle.services.failed.join(", ")
        ));
    }
    for line in &bundle.resources.disk {
        // df use% is the 5th field.
        if let Some(pct) = line.split_whitespace().nth(4) {
            if let Some(num) = pct.trim_end_matches('%').parse::<u32>().ok() {
                if num >= 90 {
                    hints.push(format!("disk pressure: {line}"));
                }
            }
        }
    }
    hints
}
