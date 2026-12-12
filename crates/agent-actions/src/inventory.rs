//! `inventory`: OS, kernel, packages, listening ports, users, services (§10).

use serde::Serialize;

#[derive(Debug, Default, Serialize)]
pub struct Inventory {
    pub os: OsInfo,
    pub packages: Vec<Package>,
    pub listening_ports: Vec<ListeningPort>,
    pub users: Vec<User>,
    pub services: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct OsInfo {
    pub pretty_name: Option<String>,
    pub version_id: Option<String>,
    pub kernel: Option<String>,
    pub machine: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Package {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct ListeningPort {
    pub port: u16,
    pub proto: &'static str,
}

#[derive(Debug, Serialize)]
pub struct User {
    pub name: String,
    pub uid: u32,
}

fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program).args(args).output().ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        None
    }
}

pub fn collect() -> Inventory {
    let mut inv = Inventory::default();
    inv.os = collect_os();
    inv.packages = collect_packages();
    inv.listening_ports = collect_ports();
    inv.users = collect_users();
    inv.services = collect_services();
    inv
}

fn collect_os() -> OsInfo {
    let mut os = OsInfo::default();
    if let Ok(release) = std::fs::read_to_string("/etc/os-release") {
        for line in release.lines() {
            if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                os.pretty_name = Some(v.trim_matches('"').to_string());
            } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
                os.version_id = Some(v.trim_matches('"').to_string());
            }
        }
    }
    os.kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_string());
    os.machine = run("uname", &["-m"]).map(|s| s.trim().to_string());
    os
}

fn collect_packages() -> Vec<Package> {
    // Debian family.
    if let Some(out) = run(
        "dpkg-query",
        &["-W", "-f=${Package} ${Version}\n"],
    ) {
        return parse_packages(&out);
    }
    // RHEL family.
    if let Some(out) = run("rpm", &["-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"]) {
        return parse_packages(&out);
    }
    Vec::new()
}

fn parse_packages(out: &str) -> Vec<Package> {
    out.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let name = it.next()?;
            let version = it.next().unwrap_or("").to_string();
            Some(Package {
                name: name.to_string(),
                version,
            })
        })
        .collect()
}

fn collect_ports() -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for (path, proto) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")] {
        if let Ok(contents) = std::fs::read_to_string(path) {
            for line in contents.lines().skip(1) {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if fields.len() < 4 {
                    continue;
                }
                // st == 0A is TCP_LISTEN.
                if fields[3] != "0A" {
                    continue;
                }
                if let Some(port_hex) = fields[1].split(':').nth(1) {
                    if let Ok(port) = u16::from_str_radix(port_hex, 16) {
                        ports.push(ListeningPort { port, proto });
                    }
                }
            }
        }
    }
    ports.sort_by_key(|p| (p.port, p.proto));
    ports.dedup_by_key(|p| (p.port, p.proto));
    ports
}

fn collect_users() -> Vec<User> {
    let mut users = Vec::new();
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut it = line.split(':');
            let name = it.next().unwrap_or("");
            let _pw = it.next();
            if let Some(uid) = it.next().and_then(|s| s.parse::<u32>().ok()) {
                if uid >= 1000 && name != "nobody" {
                    users.push(User {
                        name: name.to_string(),
                        uid,
                    });
                }
            }
        }
    }
    users
}

fn collect_services() -> Vec<String> {
    let mut services = Vec::new();
    if let Some(out) = run(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--state=running",
            "--no-legend",
            "--no-pager",
        ],
    ) {
        for line in out.lines() {
            if let Some(name) = line.split_whitespace().next() {
                services.push(name.to_string());
            }
        }
    }
    services
}
