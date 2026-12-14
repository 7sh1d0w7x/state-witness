//! state-witness — effective-state Linux security audit with provenance.
//!
//! Library: the core logic (probes, facts, findings).
//! CLI entry point is in `main.rs`.

use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

/// The outcome of a single check.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The effective state is secure.
    Pass,
    /// Partially secure / worth attention (not a hard failure).
    Warn,
    /// The effective state is insecure.
    Fail,
    /// Could not be determined (requires root, unsupported, etc.).
    Skip,
}

/// Where an effective value came from (file + line), when known.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub path: String,
    pub line: Option<u32>,
}

/// A single finding: what we checked, the effective value, and the verdict.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub status: Status,
    pub value: Option<String>,
    pub provenance: Option<Provenance>,
}

impl Finding {
    pub fn pass(id: impl Into<String>, title: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Status::Pass,
            value: Some(value.into()),
            provenance: None,
        }
    }

    pub fn fail(id: impl Into<String>, title: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Status::Fail,
            value: Some(value.into()),
            provenance: None,
        }
    }

    pub fn warn(id: impl Into<String>, title: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Status::Warn,
            value: Some(value.into()),
            provenance: None,
        }
    }

    pub fn skip(
        id: impl Into<String>,
        title: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            title: title.into(),
            status: Status::Skip,
            value: Some(reason.into()),
            provenance: None,
        }
    }

    /// Attach provenance (chainable).
    ///
    /// Every finding this crate emits must say where it came from — including
    /// `Skip` findings: "unknown because the probe was unavailable" is itself a
    /// fact worth citing. Constructors start with `None` so callers must be
    /// explicit; this helper keeps that explicit without extra boilerplate.
    pub fn with_provenance(mut self, path: impl Into<String>) -> Self {
        self.provenance = Some(Provenance {
            path: path.into(),
            line: None,
        });
        self
    }
}

/// Parse `sshd -T` output into findings.
///
/// Pure so the checks can be tested against fixtures without a running daemon.
pub fn parse_sshd_effective(cfg: &str) -> Vec<Finding> {
    // `sshd -T` printed lowercase keys (`permitrootlogin no`) for years;
    // OpenSSH 10.x prints the config keywords with their original capitalisation
    // (`PermitRootLogin no`). Compare case-insensitively so both work.
    let pairs: Vec<(String, String)> = cfg
        .lines()
        .filter_map(|line| {
            let (key, value) = line.trim().split_once(char::is_whitespace)?;
            Some((key.to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect();

    let get = |key: &str| -> Option<String> {
        pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    };

    let mut findings = Vec::new();

    if let Some(v) = get("permitrootlogin") {
        // no = best; prohibit-password / without-password = key-only (warn); yes = fail
        let f = match v.as_str() {
            "no" => Finding::pass("SSH-001", "PermitRootLogin", v.clone()),
            "prohibit-password" | "without-password" => {
                Finding::warn("SSH-001", "PermitRootLogin", v.clone())
            }
            _ => Finding::fail("SSH-001", "PermitRootLogin", v.clone()),
        };
        findings.push(f.with_provenance("(effective, sshd -T)"));
    }

    if let Some(v) = get("passwordauthentication") {
        let f = if v == "no" {
            Finding::pass("SSH-002", "PasswordAuthentication", v.clone())
        } else {
            Finding::fail("SSH-002", "PasswordAuthentication", v.clone())
        };
        findings.push(f.with_provenance("(effective, sshd -T)"));
    }

    if let Some(v) = get("permitemptypasswords") {
        let f = if v == "no" {
            Finding::pass("SSH-003", "PermitEmptyPasswords", v.clone())
        } else {
            Finding::fail("SSH-003", "PermitEmptyPasswords", v.clone())
        };
        findings.push(f.with_provenance("(effective, sshd -T)"));
    }

    if let Some(v) = get("maxauthtries") {
        let n = v.parse::<u32>().ok();
        let f = match n {
            Some(n) if n <= 4 => Finding::pass("SSH-004", "MaxAuthTries", v.clone()),
            Some(n) if n <= 6 => Finding::warn("SSH-004", "MaxAuthTries", v.clone()),
            _ => Finding::fail("SSH-004", "MaxAuthTries", v.clone()),
        };
        findings.push(f.with_provenance("(effective, sshd -T)"));
    }

    if let Some(v) = get("x11forwarding") {
        let f = if v == "no" {
            Finding::pass("SSH-005", "X11Forwarding", v.clone())
        } else {
            Finding::warn("SSH-005", "X11Forwarding", v.clone())
        };
        findings.push(f.with_provenance("(effective, sshd -T)"));
    }

    let allow_users = get("allowusers");
    let allow_groups = get("allowgroups");
    if allow_users.is_some() || allow_groups.is_some() {
        let value = [allow_users, allow_groups]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ; ");
        findings.push(
            Finding::pass("SSH-006", "AllowUsers / AllowGroups", value)
                .with_provenance("(effective, sshd -T)"),
        );
    } else {
        findings.push(
            Finding::warn("SSH-006", "AllowUsers / AllowGroups", "unset")
                .with_provenance("(effective, sshd -T)"),
        );
    }

    let listens: Vec<String> = pairs
        .iter()
        .filter(|(k, _)| k == "listenaddress")
        .map(|(_, v)| v.clone())
        .collect();
    let is_loopback = |addr: &str| {
        addr.starts_with("127.") || addr.starts_with("[::1]") || addr.starts_with("::1")
    };
    let f = if listens.is_empty() {
        Finding::skip("SSH-007", "ListenAddress", "unset (binds all interfaces)")
    } else if listens.iter().all(|a| is_loopback(a)) {
        Finding::pass("SSH-007", "ListenAddress", listens.join(" "))
    } else {
        Finding::warn("SSH-007", "ListenAddress", listens.join(" "))
    };
    findings.push(f.with_provenance("(effective, sshd -T)"));

    // Only clearly broken primitives. Borderline ones (*-cbc, group14-sha1) are
    // deliberately not flagged: they appear in stock defaults and would make the
    // tool cry wolf on every Fedora host.
    const BROKEN: [&str; 5] = [
        "arcfour",
        "3des-cbc",
        "hmac-md5",
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group-exchange-sha1",
    ];
    let mut lists_seen = false;
    let mut weak: Vec<String> = Vec::new();
    for key in ["kexalgorithms", "ciphers", "macs"] {
        if let Some(v) = get(key) {
            lists_seen = true;
            for item in v.split(',') {
                let item = item.trim();
                if BROKEN
                    .iter()
                    .any(|b| item == *b || (b.ends_with('-') && item.starts_with(b)))
                {
                    weak.push(format!("{key}:{item}"));
                }
            }
        }
    }
    let f = if !lists_seen {
        Finding::skip("SSH-008", "Weak crypto", "no algorithm lists in sshd -T")
    } else if weak.is_empty() {
        Finding::pass("SSH-008", "Weak crypto", "no known-broken primitives")
    } else {
        Finding::warn("SSH-008", "Weak crypto", weak.join(" "))
    };
    findings.push(f.with_provenance("(effective, sshd -T)"));

    findings
}

/// Run the SSH effective-state checks.
///
/// v0.0.1: reads the effective config of the running OpenSSH daemon via
/// `sshd -T` (not the on-disk file), and reports the key authentication knobs.
///
/// NOTE: `sshd -T` typically requires root to read host keys. If it fails,
/// we return `Skip` findings rather than false results.
pub fn ssh_effective() -> Vec<Finding> {
    let output = std::process::Command::new("sshd").arg("-T").output();

    let Ok(out) = output else {
        return vec![
            Finding::skip("SSH-000", "SSH effective config", "sshd not available")
                .with_provenance("(effective, sshd -T)"),
        ];
    };

    if !out.status.success() {
        return vec![Finding::skip(
            "SSH-000",
            "SSH effective config",
            "sshd -T failed (try as root)",
        )
        .with_provenance("(effective, sshd -T)")];
    }

    let cfg = String::from_utf8_lossy(&out.stdout);
    let mut findings = parse_sshd_effective(&cfg);

    if findings.is_empty() {
        findings.push(
            Finding::skip("SSH-000", "SSH effective config", "no known keys parsed")
                .with_provenance("(effective, sshd -T)"),
        );
    }

    findings
}

/// Facts about an ostree/bootc deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployment {
    pub image: Option<String>,
    pub version: Option<String>,
    /// `Some(true)` signed, `Some(false)` unsigned, `None` unknown.
    pub signed: Option<bool>,
    pub pinned: bool,
    /// Command this came from (effective provenance).
    pub source: String,
}

/// Parse `rpm-ostree status` text into deployment facts (pure; testable).
///
/// We parse defensively: real output varies by version, so we pick out the
/// keys we recognize and ignore the rest. When several deployments are listed,
/// the **booted** one (marked `●`) is preferred; otherwise the first.
/// Returns `None` if the text doesn't look like a deployment listing.
pub fn parse_rpm_ostree_status(text: &str) -> Option<Deployment> {
    let mut deployments: Vec<(bool, Deployment)> = Vec::new();
    let mut cur_booted = false;
    let mut cur: Option<Deployment> = None;

    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let booted = trimmed.starts_with('●');
        let cleaned = trimmed.trim_start_matches('●').trim();

        // A deployment image/ref line, e.g.
        //   "ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable"
        //   "fedora:fedora/41/x86_64/silverblue"
        // Heuristic: no whitespace, contains both ':' and '/'.
        if cleaned.contains('/') && cleaned.contains(':') && !cleaned.contains(char::is_whitespace)
        {
            if let Some(d) = cur.take() {
                deployments.push((cur_booted, d));
            }
            cur_booted = booted;
            cur = Some(Deployment {
                // "ostree-image-signed:" / "ostree-unverified-registry:" are
                // container-image deployments; the prefix records signature state.
                signed: Some(cleaned.starts_with("ostree-image-signed:")),
                image: Some(cleaned.to_string()),
                version: None,
                pinned: false,
                source: "(effective, rpm-ostree status)".to_string(),
            });
            continue;
        }

        if let Some(d) = cur.as_mut() {
            if let Some(v) = cleaned.strip_prefix("Version:") {
                d.version = Some(v.trim().to_string());
            } else if let Some(v) = cleaned.strip_prefix("GPGSignature:") {
                d.signed = Some(v.trim().to_ascii_lowercase().starts_with("valid"));
            } else if let Some(v) = cleaned.strip_prefix("Pinned:") {
                d.pinned = v.trim().eq_ignore_ascii_case("yes");
            }
        }
    }
    if let Some(d) = cur.take() {
        deployments.push((cur_booted, d));
    }

    match deployments.iter().find(|(booted, _)| *booted) {
        Some((_, d)) => Some(d.clone()),
        None => deployments.first().map(|(_, d)| d.clone()),
    }
}

/// Parse `bootc status --json` output into deployment facts (pure; testable).
///
/// Schema (org.containers.bootc): `status.booted.image.image.image` is the
/// image ref, `status.booted.image.version` the version, `status.booted.pinned`
/// the pin flag. Signature state is only reported when present.
pub fn parse_bootc_status_json(text: &str) -> Option<Deployment> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    let booted = &v["status"]["booted"];
    if booted.is_null() {
        return None;
    }
    let img = &booted["image"];
    let image = img["image"]["image"].as_str().map(String::from);
    let version = img["version"].as_str().map(String::from);
    let pinned = booted["pinned"].as_bool().unwrap_or(false);
    // Optional: some versions expose a signature status object/string.
    let signed = img
        .get("signature")
        .and_then(|s| {
            s.get("status")
                .and_then(|x| x.as_str())
                .or_else(|| s.as_str())
        })
        .map(|s| {
            let l = s.to_ascii_lowercase();
            l.contains("signed") && !l.contains("un")
        });

    if image.is_none() && version.is_none() {
        return None;
    }
    Some(Deployment {
        image,
        version,
        signed,
        pinned,
        source: "(effective, bootc status --json)".to_string(),
    })
}

/// Parse `ostree admin config-diff` output into a list of drifted `/etc` paths.
///
/// Output lines look like `M   /etc/ssh/sshd_config` (M/A/D/T + path).
pub fn parse_config_diff(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|raw| {
            let line = raw.trim_start();
            let mut chars = line.chars();
            match chars.next() {
                Some('M') | Some('A') | Some('D') | Some('T') => {
                    let rest = chars.as_str().trim();
                    if rest.is_empty() {
                        None
                    } else {
                        Some(rest.to_string())
                    }
                }
                _ => None,
            }
        })
        .collect()
}

/// Run the immutable/atomic (ostree / bootc) checks.
///
/// Detects whether the running host is an ostree-based (immutable) deployment
/// and, if so, reports deployment facts with provenance: the image, whether it
/// is signed, whether it is pinned, and any preserved `/etc` drift.
///
/// On mutable hosts this returns a single `Skip` finding.
pub fn ostree_effective() -> Vec<Finding> {
    use std::path::Path;

    if !Path::new("/run/ostree-booted").exists() {
        return vec![Finding::skip(
            "OSTREE-000",
            "Immutable/atomic host",
            "not an ostree/bootc host (mutable)",
        )
        .with_provenance("(effective, /run/ostree-booted absent)")];
    }

    let provenance = |p: &str| {
        Some(Provenance {
            path: p.into(),
            line: None,
        })
    };
    let mut findings = Vec::new();

    // Deployment facts: prefer `rpm-ostree status`, fall back to `bootc status`.
    let deployment: Option<Deployment> = std::process::Command::new("rpm-ostree")
        .arg("status")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_rpm_ostree_status(&String::from_utf8_lossy(&o.stdout)))
        .or_else(|| {
            std::process::Command::new("bootc")
                .args(["status", "--json"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| parse_bootc_status_json(&String::from_utf8_lossy(&o.stdout)))
        });

    if let Some(d) = deployment {
        let mut f = Finding::pass(
            "OSTREE-001",
            "Deployment",
            d.image.clone().unwrap_or_else(|| "unknown".into()),
        );
        f.provenance = provenance(&d.source);
        findings.push(f);

        match d.signed {
            Some(true) => {
                let mut sig = Finding::pass("OSTREE-002", "Deployment signature", "valid");
                sig.provenance = provenance(&d.source);
                findings.push(sig);
            }
            Some(false) => {
                let mut sig = Finding::warn(
                    "OSTREE-002",
                    "Deployment signature",
                    "unverified (no valid signature)",
                );
                sig.provenance = provenance(&d.source);
                findings.push(sig);
            }
            None => {
                let mut sig = Finding::skip(
                    "OSTREE-002",
                    "Deployment signature",
                    "unknown (not reported by this tool/version)",
                );
                sig.provenance = provenance(&d.source);
                findings.push(sig);
            }
        }

        if d.pinned {
            let mut p = Finding::warn(
                "OSTREE-003",
                "Deployment pinned",
                "pinned to this version (rollback target)",
            );
            p.provenance = provenance(&d.source);
            findings.push(p);
        }
    }

    // `/etc` drift vs the deployment (`/usr/etc`).
    match std::process::Command::new("ostree")
        .args(["admin", "config-diff"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let drift = parse_config_diff(&String::from_utf8_lossy(&out.stdout));
            let mut f = if drift.is_empty() {
                Finding::pass("OSTREE-004", "Preserved /etc drift", "none")
            } else {
                Finding::warn(
                    "OSTREE-004",
                    "Preserved /etc drift",
                    format!("{} modified path(s) vs /usr/etc", drift.len()),
                )
            };
            f.provenance = provenance("(effective, ostree admin config-diff)");
            findings.push(f);
        }
        _ => {
            // `config-diff` needs root. A check that cannot run is a skip with a
            // reason, not a missing finding — same contract as every other check.
            let mut f = Finding::skip(
                "OSTREE-004",
                "Preserved /etc drift",
                "ostree admin config-diff failed (try as root)",
            );
            f.provenance = provenance("(effective, ostree admin config-diff)");
            findings.push(f);
        }
    }

    if findings.is_empty() {
        findings.push(
            Finding::skip(
                "OSTREE-000",
                "Immutable/atomic host",
                "ostree-booted, but no facts gathered (try as root)",
            )
            .with_provenance("(effective, rpm-ostree status / bootc status)"),
        );
    }

    findings
}

/// Docker sets `net.ipv4.ip_forward=1`, so a Docker host will legitimately have
/// forwarding enabled. Detect Docker to avoid a false-positive on SYS-001.
fn docker_present() -> bool {
    std::path::Path::new("/run/docker.sock").exists()
        || std::path::Path::new("/var/run/docker.sock").exists()
}

/// Run the sysctl effective-state checks.
///
/// Reads the *runtime* kernel parameters via `sysctl -n <key>` (what the kernel
/// actually enforces now), not the on-disk config, and reports the key knobs.
///
/// A mismatch is reported as `Fail`; an unreadable/missing key as `Skip`.
pub fn sysctl_effective() -> Vec<Finding> {
    // (sysctl key, finding id, title, expected-good value)
    let checks: &[(&str, &str, &str, &str)] = &[
        ("net.ipv4.ip_forward", "SYS-001", "IP forwarding", "0"),
        (
            "kernel.randomize_va_space",
            "SYS-002",
            "ASLR (randomize_va_space)",
            "2",
        ),
        (
            "net.ipv4.conf.all.rp_filter",
            "SYS-003",
            "Reverse-path filtering",
            "1",
        ),
        ("kernel.dmesg_restrict", "SYS-004", "dmesg restrict", "1"),
        (
            "kernel.kptr_restrict",
            "SYS-005",
            "kptr_restrict (hide kernel pointers)",
            "1",
        ),
        (
            "kernel.yama.ptrace_scope",
            "SYS-006",
            "Yama ptrace scope (block ptrace)",
            "1",
        ),
        (
            "net.ipv4.tcp_syncookies",
            "SYS-007",
            "TCP SYN cookies (SYN-flood protection)",
            "1",
        ),
    ];

    let mut findings = Vec::new();

    for (key, id, title, good) in checks {
        let output = std::process::Command::new("sysctl")
            .arg("-n")
            .arg(key)
            .output();

        let Ok(out) = output else {
            findings.push(
                Finding::skip(*id, *title, "sysctl not available")
                    .with_provenance("(effective, sysctl -n)"),
            );
            continue;
        };

        if !out.status.success() {
            findings.push(
                Finding::skip(*id, *title, format!("{key} not readable"))
                    .with_provenance(format!("(effective, sysctl -n {key})")),
            );
            continue;
        }

        let value = String::from_utf8_lossy(&out.stdout).trim().to_string();

        let ok = match *key {
            // 2 is stricter than the expected 1 (more secure) → accept any value >= 1.
            "kernel.kptr_restrict" => value.parse::<i32>().map(|v| v >= 1).unwrap_or(false),
            // Docker requires ip_forward=1 → accept it only when Docker is present.
            "net.ipv4.ip_forward" => value == *good || docker_present(),
            _ => value == *good,
        };

        let mut f = if ok {
            Finding::pass(*id, *title, format!("{key} = {value}"))
        } else {
            Finding::fail(*id, *title, format!("{key} = {value} (expected {good})"))
        };
        f.provenance = Some(Provenance {
            path: "(effective, sysctl -n)".into(),
            line: None,
        });
        findings.push(f);
    }

    findings
}

/// Run the firewall effective-state checks.
///
/// Detects the active packet filter (nftables / ufw / firewalld) and reports
/// whether the host has an active ruleset. Reports `Skip` if none is found.
pub fn firewall_effective() -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. nftables (the modern default on Fedora/Atomic)
    if let Ok(out) = std::process::Command::new("nft")
        .arg("list")
        .arg("ruleset")
        .output()
    {
        if out.status.success() {
            let ruleset = String::from_utf8_lossy(&out.stdout);
            let rules = ruleset
                .lines()
                .filter(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with("table")
                })
                .count();
            let mut f = if rules > 0 {
                Finding::pass(
                    "FW-001",
                    "nftables ruleset",
                    format!("{rules} rules active"),
                )
            } else {
                Finding::fail("FW-001", "nftables ruleset", "no rules (inactive)")
            };
            f.provenance = Some(Provenance {
                path: "(effective, nft list ruleset)".into(),
                line: None,
            });
            findings.push(f);
            return findings;
        }
    }

    // 2. ufw (Ubuntu/Debian)
    if let Ok(out) = std::process::Command::new("ufw").arg("status").output() {
        if out.status.success() {
            let status = String::from_utf8_lossy(&out.stdout);
            let active = status.to_lowercase().contains("status: active");
            let mut f = if active {
                Finding::pass("FW-002", "ufw", "active")
            } else {
                Finding::fail("FW-002", "ufw", "inactive")
            };
            f.provenance = Some(Provenance {
                path: "(effective, ufw status)".into(),
                line: None,
            });
            findings.push(f);
            return findings;
        }
    }

    // 3. firewalld (RHEL/CentOS)
    if let Ok(out) = std::process::Command::new("firewall-cmd")
        .arg("--state")
        .output()
    {
        if out.status.success() {
            let state = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let running = state == "running";
            let mut f = if running {
                Finding::pass("FW-003", "firewalld", "running")
            } else {
                Finding::fail("FW-003", "firewalld", &state)
            };
            f.provenance = Some(Provenance {
                path: "(effective, firewall-cmd --state)".into(),
                line: None,
            });
            findings.push(f);
            return findings;
        }
    }

    // 4. Nothing detected
    findings.push(
        Finding::skip(
            "FW-000",
            "Firewall",
            "no known firewall detected (nft/ufw/firewalld)",
        )
        .with_provenance("(effective, nft/ufw/firewalld not detected)"),
    );
    findings
}

/// Bounds for sudoers include traversal. Sudo itself permits 128 nested files;
/// this audit is deliberately smaller and reports a limit hit as incomplete.
const MAX_SUDOERS_DEPTH: usize = 64;
const MAX_SUDOERS_FILES: usize = 256;
const MAX_SUDOERS_BYTES: usize = 1_000_000;
const MAX_SUDOERS_DIR_ENTRIES: usize = 1024;

/// Open a regular file without following a final symlink. The canonical path
/// and the handle metadata close the usual path-based check/open race for the
/// file itself; replacement of a parent directory remains outside the
/// unprivileged audit threat model.
#[cfg(unix)]
fn open_readonly_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;

        // O_NOFOLLOW | O_NONBLOCK
        options.custom_flags(0o400000 | 0o4000);
    }
    options.open(path)
}

#[cfg(not(unix))]
fn open_readonly_nofollow(path: &Path) -> std::io::Result<fs::File> {
    fs::File::open(path)
}

/// Parse `NOPASSWD` entries from a sudoers file body.
///
/// Pure so the readers can be tested without touching `/etc`.
fn parse_sudoers_nopasswd(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| line.contains("NOPASSWD"))
        .map(str::to_string)
        .collect()
}

/// Build the `USR-002` finding from readable sudoers sources.
///
/// An empty `sources` list means we could not read any sudoers file: that is
/// an unknown state, not "no NOPASSWD entries". The same applies when some
/// sources were unreadable and the readable ones contain no entry: a partial
/// scan cannot prove absence. This is the difference between a false PASS and
/// an honest SKIP.
fn sudoers_finding(sources: &[(String, String)], incomplete: bool) -> Finding {
    if sources.is_empty() {
        return Finding::skip(
            "USR-002",
            "sudoers NOPASSWD",
            "sudoers unreadable (try as root)",
        )
        .with_provenance("/etc/sudoers and active includes");
    }

    let nopasswd: Vec<String> = sources
        .iter()
        .flat_map(|(_, text)| parse_sudoers_nopasswd(text))
        .collect();

    if nopasswd.is_empty() && incomplete {
        return Finding::skip(
            "USR-002",
            "sudoers NOPASSWD",
            "sudoers partially unreadable (try as root)",
        )
        .with_provenance("/etc/sudoers and active includes");
    }

    let mut f = if nopasswd.is_empty() {
        Finding::pass("USR-002", "sudoers NOPASSWD", "none")
    } else {
        let mut value = format!("{} entr(y/ies)", nopasswd.len());
        if incomplete {
            value.push_str("; include graph incomplete");
        }
        Finding::warn("USR-002", "sudoers NOPASSWD", value)
    };

    let paths = sources
        .iter()
        .map(|(path, _)| path.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    f.provenance = Some(Provenance {
        path: paths,
        line: None,
    });
    f
}

#[derive(Debug)]
struct IncludeDirective {
    directory: bool,
    path: String,
}

fn directive_rest<'a>(line: &'a str, directive: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(directive)?;
    if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        Some(rest.trim_start())
    } else {
        None
    }
}

/// Parse the paths of one include directive, honouring sudoers quoting and
/// backslash escaping. The remainder after the path may be empty or a comment.
fn parse_include_path(input: &str) -> Result<String, ()> {
    let input = input.trim_start();
    if input.is_empty() {
        return Err(());
    }
    let quoted = input.starts_with('"');
    let mut chars = input.char_indices();
    if quoted {
        chars.next();
    }
    let mut out = String::new();
    let mut escaped = false;
    let mut closed = !quoted;
    let mut end = None;

    for (index, ch) in chars {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if quoted {
            if ch == '"' {
                closed = true;
                end = Some(index + ch.len_utf8());
                break;
            }
            out.push(ch);
        } else if ch == '#' || ch.is_whitespace() {
            end = Some(index);
            break;
        } else {
            out.push(ch);
        }
    }

    if escaped || !closed || out.is_empty() {
        return Err(());
    }
    if let Some(end) = end {
        let rest = input[end..].trim();
        if !rest.is_empty() && !rest.starts_with('#') {
            return Err(());
        }
    }
    Ok(out)
}

/// Expand the `%h` hostname escape. Only `%h` and `%%` are supported; every
/// other percent escape is left unresolved and marks the evidence incomplete.
fn expand_include_path(path: &str, hostname: Option<&str>) -> Result<String, ()> {
    let mut out = String::new();
    let mut chars = path.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('h') => {
                let host = hostname.ok_or(())?;
                let short = short_hostname_from(host).ok_or(())?;
                out.push_str(&short.replace('/', "_"));
            }
            Some('%') => out.push('%'),
            _ => return Err(()),
        }
    }
    Ok(out)
}

fn parse_include_directives(text: &str) -> (Vec<IncludeDirective>, bool) {
    let mut directives = Vec::new();
    let mut incomplete = false;

    for line in text.lines() {
        let line = line.trim_start();
        let found = if let Some(rest) = directive_rest(line, "#includedir") {
            Some((true, rest))
        } else if let Some(rest) = directive_rest(line, "#include") {
            Some((false, rest))
        } else if let Some(rest) = directive_rest(line, "@includedir") {
            Some((true, rest))
        } else {
            directive_rest(line, "@include").map(|rest| (false, rest))
        };

        if let Some((directory, rest)) = found {
            match parse_include_path(rest) {
                Ok(path) => directives.push(IncludeDirective { directory, path }),
                Err(()) => incomplete = true,
            }
        } else if line.starts_with('@') {
            // An unknown @ directive may affect policy; never silently ignore it.
            incomplete = true;
        }
    }

    (directives, incomplete)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir => out.push("/"),
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

fn short_hostname_from(name: &str) -> Option<String> {
    name.trim()
        .split('.')
        .next()
        .filter(|part| !part.is_empty())
        .map(str::to_string)
}

fn short_hostname() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .and_then(|name| short_hostname_from(&name))
}

struct SudoersResolver<'a> {
    root: PathBuf,
    hostname: Option<&'a str>,
    denied: HashSet<PathBuf>,
    sources: Vec<(String, String)>,
    incomplete: bool,
    seen: HashSet<PathBuf>,
    visiting: HashSet<PathBuf>,
    bytes: usize,
}

impl<'a> SudoersResolver<'a> {
    fn resolve_include(&self, including: &Path, raw: &str) -> PathBuf {
        let candidate = if Path::new(raw).is_absolute() {
            self.root.join(raw.trim_start_matches('/'))
        } else {
            including.parent().unwrap_or(&self.root).join(raw)
        };
        normalize_path(&candidate)
    }

    fn load_file(&mut self, path: &Path, depth: usize) {
        if depth > MAX_SUDOERS_DEPTH {
            self.incomplete = true;
            return;
        }
        let path = normalize_path(path);
        if !path.starts_with(&self.root) || self.denied.contains(&path) {
            self.incomplete = true;
            return;
        }

        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                self.incomplete = true;
                return;
            }
        };
        if !metadata.file_type().is_file() {
            // Directories, FIFOs and device nodes must never be opened as text.
            self.incomplete = true;
            return;
        }
        if self.sources.len() >= MAX_SUDOERS_FILES {
            self.incomplete = true;
            return;
        }

        let canonical = match fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            Err(_) => {
                self.incomplete = true;
                return;
            }
        };
        if !canonical.starts_with(&self.root) || self.denied.contains(&canonical) {
            self.incomplete = true;
            return;
        }
        if self.seen.contains(&canonical) {
            if self.visiting.contains(&canonical) {
                self.incomplete = true;
            }
            return;
        }
        let remaining = MAX_SUDOERS_BYTES.saturating_sub(self.bytes);
        if metadata.len() as usize > remaining {
            self.incomplete = true;
            return;
        }

        // Open the canonical path without following a final symlink, then read
        // from the handle with a hard cap. The handle metadata is authoritative;
        // a file that grows after the metadata check still cannot exceed the
        // remaining byte budget in memory.
        let file = match open_readonly_nofollow(&canonical) {
            Ok(file) => file,
            Err(_) => {
                self.incomplete = true;
                return;
            }
        };
        let metadata = match file.metadata() {
            Ok(metadata) => metadata,
            Err(_) => {
                self.incomplete = true;
                return;
            }
        };
        if !metadata.file_type().is_file() || metadata.len() as usize > remaining {
            self.incomplete = true;
            return;
        }
        let mut limited = file.take(remaining as u64 + 1);
        let mut text = String::new();
        if limited.read_to_string(&mut text).is_err() || text.len() > remaining {
            self.incomplete = true;
            return;
        }

        self.bytes += text.len();
        self.seen.insert(canonical.clone());
        self.visiting.insert(canonical.clone());

        let (directives, malformed) = parse_include_directives(&text);
        if malformed {
            self.incomplete = true;
        }
        self.sources.push((path.display().to_string(), text));

        for directive in directives {
            if self.sources.len() >= MAX_SUDOERS_FILES || self.bytes >= MAX_SUDOERS_BYTES {
                self.incomplete = true;
                break;
            }
            let raw = match expand_include_path(&directive.path, self.hostname) {
                Ok(path) => path,
                Err(()) => {
                    self.incomplete = true;
                    continue;
                }
            };
            let target = self.resolve_include(&canonical, &raw);
            if directive.directory {
                self.load_dir(&target, depth);
            } else {
                self.load_file(&target, depth + 1);
            }
        }

        self.visiting.remove(&canonical);
    }

    fn load_dir(&mut self, path: &Path, depth: usize) {
        if depth > MAX_SUDOERS_DEPTH {
            self.incomplete = true;
            return;
        }
        let path = normalize_path(path);
        if !path.starts_with(&self.root) || self.denied.contains(&path) {
            self.incomplete = true;
            return;
        }

        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(_) => {
                self.incomplete = true;
                return;
            }
        };
        if !metadata.is_dir() {
            self.incomplete = true;
            return;
        }
        let canonical = match fs::canonicalize(&path) {
            Ok(canonical) => canonical,
            Err(_) => {
                self.incomplete = true;
                return;
            }
        };
        if !canonical.starts_with(&self.root) || self.denied.contains(&canonical) {
            self.incomplete = true;
            return;
        }

        let entries = match fs::read_dir(&canonical) {
            Ok(entries) => entries,
            Err(_) => {
                self.incomplete = true;
                return;
            }
        };
        let mut files = Vec::new();
        let mut entries_seen = 0usize;
        for entry in entries {
            entries_seen += 1;
            if entries_seen > MAX_SUDOERS_DIR_ENTRIES {
                self.incomplete = true;
                break;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    self.incomplete = true;
                    continue;
                }
            };
            let name = entry.file_name();
            let name_text = name.to_string_lossy();
            if name_text.starts_with('.') || name_text.contains('.') || name_text.ends_with('~') {
                continue;
            }
            files.push((name, entry.path()));
        }
        files.sort_by(|left, right| left.0.cmp(&right.0));

        for (_, child) in files {
            if self.sources.len() >= MAX_SUDOERS_FILES || self.bytes >= MAX_SUDOERS_BYTES {
                self.incomplete = true;
                break;
            }
            self.load_file(&child, depth + 1);
        }
    }
}

/// Read the effective sudoers include graph under a filesystem root.
///
/// `denied` is a deterministic test seam for permission failures: paths in it
/// behave as unreadable without relying on the test process's uid. Production
/// callers pass an empty slice.
fn sudoers_sources_from(
    root: &Path,
    hostname: Option<&str>,
    denied: &[PathBuf],
) -> (Vec<(String, String)>, bool) {
    let root = match fs::canonicalize(root) {
        Ok(root) => root,
        Err(_) => return (Vec::new(), true),
    };
    let mut resolver = SudoersResolver {
        root,
        hostname,
        denied: denied.iter().map(|path| normalize_path(path)).collect(),
        sources: Vec::new(),
        incomplete: false,
        seen: HashSet::new(),
        visiting: HashSet::new(),
        bytes: 0,
    };
    resolver.load_file(&resolver.root.join("etc/sudoers"), 0);
    (resolver.sources, resolver.incomplete)
}

/// Read `/etc/sudoers` and its active include graph.
///
/// sudo reads drop-ins only through `#include`/`#includedir` (or the `@`
/// spellings). A conventional `/etc/sudoers.d` directory is not effective
/// policy unless the main file includes it. Unreadable or unsupported evidence
/// is marked incomplete; the caller turns that into `Skip` when no
/// `NOPASSWD` entry was found.
fn sudoers_sources() -> (Vec<(String, String)>, bool) {
    let hostname = short_hostname();
    sudoers_sources_from(Path::new("/"), hostname.as_deref(), &[])
}

/// Run the users & sudo effective-state checks.
///
/// Detects: extra uid-0 accounts, `NOPASSWD` sudoers entries, and empty
/// password fields in `/etc/shadow`. Reports `Skip` where unreadable.
pub fn users_effective() -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Extra uid-0 accounts (only "root" should have uid 0)
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        let extra: Vec<&str> = passwd
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter(|l| l.split(':').nth(2) == Some("0"))
            .filter_map(|l| l.split(':').next())
            .filter(|name| *name != "root")
            .collect();

        let mut f = if extra.is_empty() {
            Finding::pass("USR-001", "uid 0 accounts", "only root")
        } else {
            Finding::fail(
                "USR-001",
                "uid 0 accounts",
                format!("extra uid-0: {}", extra.join(", ")),
            )
        };
        f.provenance = Some(Provenance {
            path: "/etc/passwd".into(),
            line: None,
        });
        findings.push(f);
    } else {
        findings.push(
            Finding::skip("USR-001", "uid 0 accounts", "/etc/passwd unreadable")
                .with_provenance("/etc/passwd"),
        );
    }

    // 2. NOPASSWD sudoers entries. Read the main file and the drop-in
    // directory; if nothing is readable, or part of it is unreadable and no
    // entry was found, report unknown instead of "none".
    let (sudoers, incomplete) = sudoers_sources();
    findings.push(sudoers_finding(&sudoers, incomplete));

    // 3. Empty password fields in /etc/shadow (needs root)
    match std::fs::read_to_string("/etc/shadow") {
        Ok(shadow) => {
            let empty: Vec<&str> = shadow
                .lines()
                .filter(|l| {
                    let mut it = l.split(':');
                    it.next(); // user
                    it.next() == Some("") // empty password field
                })
                .filter_map(|l| l.split(':').next())
                .collect();
            let mut f = if empty.is_empty() {
                Finding::pass("USR-003", "empty passwords", "none")
            } else {
                Finding::fail(
                    "USR-003",
                    "empty passwords",
                    format!("{} account(s)", empty.len()),
                )
            };
            f.provenance = Some(Provenance {
                path: "/etc/shadow".into(),
                line: None,
            });
            findings.push(f);
        }
        Err(_) => {
            let mut f = Finding::skip(
                "USR-003",
                "empty passwords",
                "/etc/shadow unreadable (try as root)",
            );
            f.provenance = Some(Provenance {
                path: "/etc/shadow".into(),
                line: None,
            });
            findings.push(f);
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "state-witness-sudoers-{}-{}",
                std::process::id(),
                TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).expect("create sudoers fixture root");
            let path = fs::canonicalize(path).expect("canonicalize sudoers fixture root");
            Self(path)
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.0.join(relative)
        }

        fn mkdir(&self, relative: &str) {
            fs::create_dir_all(self.path(relative)).expect("create fixture directory");
        }

        fn write(&self, relative: &str, text: &str) {
            let path = self.path(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create fixture parent");
            }
            fs::write(path, text).expect("write fixture file");
        }

        fn scan(
            &self,
            hostname: Option<&str>,
            denied: &[PathBuf],
        ) -> (Vec<(String, String)>, bool) {
            sudoers_sources_from(&self.0, hostname, denied)
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn source_paths(sources: &[(String, String)]) -> Vec<&str> {
        sources.iter().map(|(path, _)| path.as_str()).collect()
    }

    fn has_source(sources: &[(String, String)], suffix: &str) -> bool {
        sources.iter().any(|(path, _)| path.ends_with(suffix))
    }

    #[test]
    fn finding_constructors_set_status() {
        assert_eq!(Finding::pass("a", "t", "v").status, Status::Pass);
        assert_eq!(Finding::fail("a", "t", "v").status, Status::Fail);
        assert_eq!(Finding::warn("a", "t", "v").status, Status::Warn);
        assert_eq!(Finding::skip("a", "t", "v").status, Status::Skip);
    }

    #[test]
    fn warn_serializes_to_json() {
        let f = Finding::warn("SSH-001", "PermitRootLogin", "prohibit-password");
        let j = serde_json::to_string(&f).unwrap();
        assert!(j.contains("\"status\":\"warn\""));
    }

    #[test]
    fn finding_serializes_to_json() {
        let f = Finding::pass("SSH-001", "PermitRootLogin", "no");
        let j = serde_json::to_string(&f).unwrap();
        assert!(j.contains("\"status\":\"pass\""));
        assert!(j.contains("SSH-001"));
    }

    fn by_id<'a>(findings: &'a [Finding], id: &str) -> &'a Finding {
        findings
            .iter()
            .find(|f| f.id == id)
            .unwrap_or_else(|| panic!("missing finding {id}"))
    }

    #[test]
    fn ssh003_flags_empty_passwords_allowed() {
        let cfg = "\
port 22
passwordauthentication no
permitemptypasswords yes
";
        let findings = parse_sshd_effective(cfg);
        let f = by_id(&findings, "SSH-003");
        assert_eq!(f.status, Status::Fail);
        assert_eq!(f.value.as_deref(), Some("yes"));
    }

    #[test]
    fn ssh004_maps_maxauthtries_to_severity() {
        assert_eq!(
            by_id(&parse_sshd_effective("maxauthtries 3\n"), "SSH-004").status,
            Status::Pass
        );
        assert_eq!(
            by_id(&parse_sshd_effective("maxauthtries 6\n"), "SSH-004").status,
            Status::Warn
        );
        assert_eq!(
            by_id(&parse_sshd_effective("maxauthtries 10\n"), "SSH-004").status,
            Status::Fail
        );
    }

    #[test]
    fn ssh005_warns_on_x11_forwarding() {
        assert_eq!(
            by_id(&parse_sshd_effective("x11forwarding yes\n"), "SSH-005").status,
            Status::Warn
        );
        assert_eq!(
            by_id(&parse_sshd_effective("x11forwarding no\n"), "SSH-005").status,
            Status::Pass
        );
    }

    #[test]
    fn ssh006_warns_when_no_allowlist_is_set() {
        assert_eq!(
            by_id(&parse_sshd_effective("permitrootlogin no\n"), "SSH-006").status,
            Status::Warn
        );
        assert_eq!(
            by_id(&parse_sshd_effective("allowusers deploy\n"), "SSH-006").status,
            Status::Pass
        );
        assert_eq!(
            by_id(&parse_sshd_effective("allowgroups wheel\n"), "SSH-006").status,
            Status::Pass
        );
    }

    #[test]
    fn ssh007_flags_non_loopback_listen_address() {
        assert_eq!(
            by_id(
                &parse_sshd_effective("listenaddress 127.0.0.1:22\n"),
                "SSH-007"
            )
            .status,
            Status::Pass
        );
        assert_eq!(
            by_id(
                &parse_sshd_effective("listenaddress 0.0.0.0:22\n"),
                "SSH-007"
            )
            .status,
            Status::Warn
        );
        assert_eq!(
            by_id(&parse_sshd_effective("port 22\n"), "SSH-007").status,
            Status::Skip
        );
    }

    #[test]
    fn ssh008_warns_on_known_broken_primitives() {
        let weak = parse_sshd_effective("ciphers 3des-cbc,aes256-ctr\n");
        assert_eq!(by_id(&weak, "SSH-008").status, Status::Warn);
        assert!(by_id(&weak, "SSH-008")
            .value
            .as_deref()
            .unwrap_or_default()
            .contains("3des-cbc"));

        let clean = parse_sshd_effective(
            "kexalgorithms curve25519-sha256\nciphers chacha20-poly1305@openssh.com\nmacs hmac-sha2-512-etm@openssh.com\n",
        );
        assert_eq!(by_id(&clean, "SSH-008").status, Status::Pass);
    }

    #[test]
    fn parses_openssh_10_capitalised_keys() {
        // OpenSSH 10.x `sshd -T` prints the config keywords capitalised:
        // `PermitRootLogin no`, `ListenAddress 0.0.0.0:22`. The parser must not
        // depend on the casing.
        let cfg = "\
Port 22
ListenAddress 0.0.0.0:22
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
AllowUsers alice
Ciphers aes256-ctr,3des-cbc
MACs hmac-sha2-256
KexAlgorithms curve25519-sha256
";
        let f = parse_sshd_effective(cfg);
        assert_eq!(by_id(&f, "SSH-001").status, Status::Pass);
        assert_eq!(by_id(&f, "SSH-002").status, Status::Pass);
        assert_eq!(by_id(&f, "SSH-003").status, Status::Pass);
        assert_eq!(by_id(&f, "SSH-004").status, Status::Pass);
        assert_eq!(by_id(&f, "SSH-005").status, Status::Pass);
        assert_eq!(by_id(&f, "SSH-006").status, Status::Pass);
        assert_eq!(by_id(&f, "SSH-007").status, Status::Warn);
        assert_eq!(by_id(&f, "SSH-008").status, Status::Warn);
    }

    #[test]
    fn ssh001_maps_permitrootlogin_to_severity() {
        assert_eq!(
            by_id(&parse_sshd_effective("permitrootlogin no\n"), "SSH-001").status,
            Status::Pass
        );
        assert_eq!(
            by_id(
                &parse_sshd_effective("permitrootlogin prohibit-password\n"),
                "SSH-001"
            )
            .status,
            Status::Warn
        );
        assert_eq!(
            by_id(&parse_sshd_effective("permitrootlogin yes\n"), "SSH-001").status,
            Status::Fail
        );
    }

    #[test]
    fn ssh002_maps_passwordauthentication_to_severity() {
        assert_eq!(
            by_id(
                &parse_sshd_effective("passwordauthentication no\n"),
                "SSH-002"
            )
            .status,
            Status::Pass
        );
        assert_eq!(
            by_id(
                &parse_sshd_effective("passwordauthentication yes\n"),
                "SSH-002"
            )
            .status,
            Status::Fail
        );
    }

    #[test]
    fn ssh_effective_returns_findings_or_skip() {
        // On CI/dev machines sshd may be missing or may fail without root;
        // either way we must return at least one finding, never panic.
        let findings = ssh_effective();
        assert!(!findings.is_empty());
    }

    #[test]
    fn parses_signed_pinned_deployment() {
        let sample = "\
State: idle
Deployments:
● fedora:fedora/41/x86_64/silverblue
                  Version: 41.20241020.0 (2024-10-20T00:31:29Z)
               BaseCommit: abcdef123456
             GPGSignature: Valid signature by 1234567890ABCDEF
                   Pinned: yes
";
        let d = parse_rpm_ostree_status(sample).expect("should parse");
        assert_eq!(
            d.image.as_deref(),
            Some("fedora:fedora/41/x86_64/silverblue")
        );
        assert_eq!(
            d.version.as_deref(),
            Some("41.20241020.0 (2024-10-20T00:31:29Z)")
        );
        assert_eq!(d.signed, Some(true));
        assert!(d.pinned);
    }

    #[test]
    fn parses_unverified_registry_image() {
        let sample = "\
Deployments:
● ostree-unverified-registry:ghcr.io/ublue-os/bazzite:stable
                  Version: 40.20241010.0
             GPGSignature: (unsigned)
";
        let d = parse_rpm_ostree_status(sample).expect("should parse");
        assert_eq!(
            d.image.as_deref(),
            Some("ostree-unverified-registry:ghcr.io/ublue-os/bazzite:stable")
        );
        assert_eq!(d.signed, Some(false));
        assert!(!d.pinned);
    }

    #[test]
    fn parses_container_image_signed_deployment() {
        let sample = "\
State: idle
Deployments:
  ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable
                   Digest: sha256:aaaa
                  Version: 44.20260929 (2026-09-29T20:03:27Z)
● ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable
                   Digest: sha256:bbbb
                  Version: 44.20260928.1 (2026-09-28T17:21:46Z)
";
        let d = parse_rpm_ostree_status(sample).expect("should parse");
        // container-image signature prefix counts as signed
        assert_eq!(d.signed, Some(true));
        // the booted (●) deployment is preferred
        assert_eq!(
            d.version.as_deref(),
            Some("44.20260928.1 (2026-09-28T17:21:46Z)")
        );
    }

    #[test]
    fn parse_status_rejects_non_deployment_text() {
        assert!(parse_rpm_ostree_status("random text\nwith no keys").is_none());
    }

    #[test]
    fn parses_bootc_status_json() {
        let sample = r#"{
    "apiVersion":"org.containers.bootc/v1",
    "kind":"BootcHost",
    "status":{
        "staged": null,
        "booted":{
            "image":{
                "image":{"image":"quay.io/fedora/fedora-bootc:41","transport":"registry"},
                "version":"41.20241020.0",
                "timestamp": null
            },
            "incompatible":false,
            "pinned":true
        }
    }
}"#;
        let d = parse_bootc_status_json(sample).expect("should parse");
        assert_eq!(d.image.as_deref(), Some("quay.io/fedora/fedora-bootc:41"));
        assert_eq!(d.version.as_deref(), Some("41.20241020.0"));
        assert!(d.pinned);
        assert_eq!(d.signed, None); // not reported in this schema version
        assert!(d.source.contains("bootc"));
    }

    #[test]
    fn bootc_json_without_booted_returns_none() {
        let sample = r#"{"status":{"staged":null,"booted":null}}"#;
        assert!(parse_bootc_status_json(sample).is_none());
    }

    #[test]
    fn parses_config_diff_entries() {
        let sample = "\
M   /etc/ssh/sshd_config
A   /etc/motd.d/99-brand
D   /etc/issue
not a diff line
";
        let drift = parse_config_diff(sample);
        assert_eq!(
            drift,
            vec![
                "/etc/ssh/sshd_config".to_string(),
                "/etc/motd.d/99-brand".to_string(),
                "/etc/issue".to_string(),
            ]
        );
    }

    #[test]
    fn config_diff_empty_is_empty() {
        assert!(parse_config_diff("").is_empty());
    }

    #[test]
    fn ostree_effective_returns_findings_or_skip() {
        // On a mutable host this is a single Skip; on an atomic host it must
        // return facts. Either way: never panic, never empty.
        let findings = ostree_effective();
        assert!(!findings.is_empty());
    }

    #[test]
    fn sysctl_effective_returns_findings() {
        // Must always return one finding per checked key; never panic, never empty.
        let findings = sysctl_effective();
        assert!(!findings.is_empty());
        assert!(findings.iter().all(|f| f.provenance.is_some()));
    }

    #[test]
    fn firewall_effective_returns_findings() {
        // Always at least one finding; never panic, never empty.
        let findings = firewall_effective();
        assert!(!findings.is_empty());
        assert!(findings.iter().all(|f| f.provenance.is_some()));
    }

    #[test]
    fn users_effective_returns_findings() {
        // Always findings (or skips); never panic, never empty.
        let findings = users_effective();
        assert!(!findings.is_empty());
        assert!(findings.iter().all(|f| f.provenance.is_some()));
    }

    #[test]
    fn sudoers_parser_flags_nopasswd_and_ignores_comments() {
        let text = "\
# %wheel ALL=(ALL) NOPASSWD: ALL
root ALL=(ALL) ALL
%wheel ALL=(ALL) NOPASSWD: ALL
";
        let found = parse_sudoers_nopasswd(text);
        assert_eq!(found, vec!["%wheel ALL=(ALL) NOPASSWD: ALL"]);
    }

    #[test]
    fn sudoers_finding_skips_when_no_source_is_readable() {
        let f = sudoers_finding(&[], true);
        assert_eq!(f.status, Status::Skip);
        assert!(f
            .value
            .as_deref()
            .unwrap_or_default()
            .contains("unreadable"));
    }

    #[test]
    fn sudoers_finding_skips_when_sources_are_partially_readable_and_clean() {
        let sources = vec![(
            "/etc/sudoers".to_string(),
            "root ALL=(ALL) ALL\n".to_string(),
        )];
        let f = sudoers_finding(&sources, true);
        assert_eq!(f.status, Status::Skip);
        assert!(f
            .value
            .as_deref()
            .unwrap_or_default()
            .contains("partially unreadable"));
    }

    #[test]
    fn sudoers_finding_warns_when_partial_scan_finds_nopasswd() {
        let sources = vec![(
            "/etc/sudoers".to_string(),
            "%wheel ALL=(ALL) NOPASSWD: ALL\n".to_string(),
        )];
        let f = sudoers_finding(&sources, true);
        assert_eq!(f.status, Status::Warn);
        assert!(f
            .value
            .as_deref()
            .unwrap_or_default()
            .contains("include graph incomplete"));
    }

    #[test]
    fn sudoers_finding_does_not_echo_rule_text() {
        let sources = vec![(
            "/etc/sudoers".to_string(),
            "%wheel ALL=(ALL) NOPASSWD: ALL\n".to_string(),
        )];
        let f = sudoers_finding(&sources, false);
        let value = f.value.unwrap_or_default();
        assert!(!value.contains("wheel"));
        assert!(!value.contains("NOPASSWD"));
        assert_eq!(f.provenance.expect("provenance").path, "/etc/sudoers");
    }

    #[test]
    fn sudoers_finding_warns_on_dropin_nopasswd() {
        let sources = vec![
            (
                "/etc/sudoers".to_string(),
                "root ALL=(ALL) ALL\n".to_string(),
            ),
            (
                "/etc/sudoers.d/90-wheel".to_string(),
                "%wheel ALL=(ALL) NOPASSWD: ALL\n".to_string(),
            ),
        ];
        let f = sudoers_finding(&sources, false);
        assert_eq!(f.status, Status::Warn);
        assert!(f
            .provenance
            .as_ref()
            .map(|p| p.path.contains("sudoers.d"))
            .unwrap_or(false));
    }

    #[test]
    fn sudoers_finding_passes_when_all_sources_are_clean() {
        let sources = vec![
            (
                "/etc/sudoers".to_string(),
                "root ALL=(ALL) ALL\n".to_string(),
            ),
            (
                "/etc/sudoers.d/90-wheel".to_string(),
                "%wheel ALL=(ALL) ALL\n".to_string(),
            ),
        ];
        let f = sudoers_finding(&sources, false);
        assert_eq!(f.status, Status::Pass);
    }

    #[test]
    fn sudoers_include_directives_are_followed() {
        let root = TempRoot::new();
        root.write(
            "etc/sudoers",
            "@include /etc/inc1\n#include inc2\n@includedir /etc/drop1\n#includedir drop2\n",
        );
        root.write("etc/inc1", "%wheel ALL=(ALL) NOPASSWD: ALL\n");
        root.write("etc/inc2", "root ALL=(ALL) ALL\n");
        root.write("etc/drop1/20-b", "root ALL=(ALL) ALL\n");
        root.write("etc/drop1/10-a", "root ALL=(ALL) ALL\n");
        root.write("etc/drop2/50-b", "# clean\n");

        let (sources, incomplete) = root.scan(Some("testhost"), &[]);
        assert!(!incomplete);
        assert!(has_source(&sources, "etc/inc1"));
        assert!(has_source(&sources, "etc/inc2"));
        assert!(has_source(&sources, "etc/drop1/10-a"));
        assert!(has_source(&sources, "etc/drop1/20-b"));
        assert!(has_source(&sources, "etc/drop2/50-b"));
        let paths = source_paths(&sources);
        let pos = |suffix: &str| {
            paths
                .iter()
                .position(|path| path.ends_with(suffix))
                .expect("included source")
        };
        assert!(pos("etc/drop1/10-a") < pos("etc/drop1/20-b"));
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Warn);
    }

    #[test]
    fn relative_nested_includes_are_followed() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include sub/one\n");
        root.write("etc/sub/one", "#include two\n");
        root.write("etc/sub/two", "%wheel ALL=(ALL) NOPASSWD: ALL\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(!incomplete);
        assert!(has_source(&sources, "etc/sub/two"));
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Warn);
    }

    #[test]
    fn quoted_and_escaped_include_paths_are_supported() {
        let root = TempRoot::new();
        root.write(
            "etc/sudoers",
            "@include \"/etc/path with space\"\n#include /etc/other\\ path\n",
        );
        root.write("etc/path with space", "%wheel ALL=(ALL) NOPASSWD: ALL\n");
        root.write("etc/other path", "root ALL=(ALL) ALL\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(!incomplete);
        assert!(has_source(&sources, "etc/path with space"));
        assert!(has_source(&sources, "etc/other path"));
    }

    #[test]
    fn quoted_backslash_and_quote_are_literal_in_paths() {
        let root = TempRoot::new();
        root.write(
            "etc/sudoers",
            r#"@include "/etc/back\\slash"
@include "/etc/quote\"name"
"#,
        );
        root.write("etc/back\\slash", "root ALL=(ALL) ALL\n");
        root.write("etc/quote\"name", "root ALL=(ALL) ALL\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(!incomplete);
        assert!(has_source(&sources, "etc/back\\slash"));
        assert!(has_source(&sources, "etc/quote\"name"));
    }

    #[test]
    fn hostname_substitution_is_expanded() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include /etc/sudoers.%h\n");
        root.write("etc/sudoers.testhost", "%wheel ALL=(ALL) NOPASSWD: ALL\n");

        let (sources, incomplete) = root.scan(Some("testhost"), &[]);
        assert!(!incomplete);
        assert!(has_source(&sources, "etc/sudoers.testhost"));
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Warn);
    }

    #[test]
    fn short_hostname_uses_first_label_and_replaces_separators() {
        assert_eq!(
            short_hostname_from("testhost.example.com"),
            Some("testhost".to_string())
        );
        assert_eq!(
            short_hostname_from("testhost."),
            Some("testhost".to_string())
        );
        assert_eq!(short_hostname_from(".example"), None);
        assert_eq!(
            expand_include_path("/etc/%h", Some("testhost.example.com")),
            Ok("/etc/testhost".to_string())
        );
        assert_eq!(
            expand_include_path("/etc/%h", Some("test/host.example.com")),
            Ok("/etc/test_host".to_string())
        );
    }

    #[test]
    fn include_path_comments_are_not_part_of_the_path() {
        let root = TempRoot::new();
        root.write(
            "etc/sudoers",
            "@include /etc/included#comment\n@include \"/etc/quoted\" # comment\n",
        );
        root.write("etc/included", "%wheel ALL=(ALL) NOPASSWD: ALL\n");
        root.write("etc/included#comment", "root ALL=(ALL) ALL\n");
        root.write("etc/quoted", "root ALL=(ALL) ALL\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(!incomplete);
        assert!(has_source(&sources, "etc/included"));
        assert!(!has_source(&sources, "etc/included#comment"));
        assert!(has_source(&sources, "etc/quoted"));
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Warn);
    }

    #[test]
    fn unsupported_hostname_escape_marks_evidence_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include /etc/sudoers.%H\n");

        let (sources, incomplete) = root.scan(Some("testhost"), &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn unavailable_hostname_and_malformed_paths_are_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include /etc/sudoers.%h\n");
        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);

        let root = TempRoot::new();
        root.write("etc/sudoers", "@include \"unterminated\n");
        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn missing_include_marks_evidence_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include /etc/missing\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn missing_includedir_marks_evidence_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@includedir /etc/missing.d\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn nopasswd_with_incomplete_include_warns_and_retains_evidence() {
        let root = TempRoot::new();
        root.write(
            "etc/sudoers",
            "%wheel ALL=(ALL) NOPASSWD: ALL\n@include /etc/missing\n",
        );

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        let finding = sudoers_finding(&sources, incomplete);
        assert_eq!(finding.status, Status::Warn);
        assert!(finding
            .value
            .as_deref()
            .unwrap_or_default()
            .contains("include graph incomplete"));
        assert!(finding
            .provenance
            .as_ref()
            .map(|p| p.path.ends_with("etc/sudoers"))
            .unwrap_or(false));
    }

    #[test]
    fn missing_main_file_is_incomplete_and_does_not_read_inactive_dropin() {
        let root = TempRoot::new();
        root.write("etc/sudoers.d/90-wheel", "%wheel ALL=(ALL) NOPASSWD: ALL\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert!(sources.is_empty());
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn simulated_unreadable_include_marks_evidence_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include /etc/secret\n");
        root.write("etc/secret", "root ALL=(ALL) ALL\n");
        let denied = vec![root.path("etc/secret")];

        let (sources, incomplete) = root.scan(None, &denied);
        assert!(incomplete);
        assert!(!has_source(&sources, "etc/secret"));
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn inactive_conventional_dropin_is_not_effective_policy() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "root ALL=(ALL) ALL\n");
        root.write("etc/sudoers.d/90-wheel", "%wheel ALL=(ALL) NOPASSWD: ALL\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(!incomplete);
        assert_eq!(source_paths(&sources).len(), 1);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Pass);
    }

    #[test]
    fn includedir_skips_backups_but_explicit_files_are_read() {
        let root = TempRoot::new();
        root.write(
            "etc/sudoers",
            "@includedir /etc/sudoers.d\n#include /etc/sudoers.d/explicit.conf\n",
        );
        root.write("etc/sudoers.d/90-wheel", "root ALL=(ALL) ALL\n");
        root.write(
            "etc/sudoers.d/90-wheel.bak",
            "%wheel ALL=(ALL) NOPASSWD: ALL\n",
        );
        root.write("etc/sudoers.d/.hidden", "%wheel ALL=(ALL) NOPASSWD: ALL\n");
        root.write(
            "etc/sudoers.d/explicit.conf",
            "%wheel ALL=(ALL) NOPASSWD: ALL\n",
        );

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(!incomplete);
        assert!(has_source(&sources, "etc/sudoers.d/90-wheel"));
        assert!(has_source(&sources, "etc/sudoers.d/explicit.conf"));
        assert!(!has_source(&sources, "etc/sudoers.d/90-wheel.bak"));
        assert!(!has_source(&sources, "etc/sudoers.d/.hidden"));
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Warn);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_and_directory_targets_are_incomplete() {
        let root = TempRoot::new();
        root.write(
            "etc/sudoers",
            "@include /etc/special\n@include /etc/directory\n",
        );
        root.mkdir("etc/directory");
        std::os::unix::fs::symlink("/dev/null", root.path("etc/special"))
            .expect("create escape symlink");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert!(!has_source(&sources, "etc/special"));
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn include_cycles_are_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include a\n");
        root.write("etc/a", "@include sudoers\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn depth_limit_is_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include f0\n");
        for index in 0..=MAX_SUDOERS_DEPTH {
            root.write(
                &format!("etc/f{index}"),
                &format!("@include f{}\n", index + 1),
            );
        }

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn file_limit_is_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@includedir /etc/many\n");
        root.mkdir("etc/many");
        for index in 0..=MAX_SUDOERS_FILES {
            root.write(&format!("etc/many/{index:04}"), "root ALL=(ALL) ALL\n");
        }

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn directory_entry_limit_is_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@includedir /etc/many\n");
        root.mkdir("etc/many");
        for index in 0..=MAX_SUDOERS_DIR_ENTRIES {
            root.write(&format!("etc/many/{index:05}.bak"), "root ALL=(ALL) ALL\n");
        }

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn byte_limit_is_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include /etc/big\n");
        root.write("etc/big", &"x".repeat(MAX_SUDOERS_BYTES + 1));

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn unsupported_directives_are_incomplete() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@unknown /etc/x\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Skip);
    }

    #[test]
    fn clean_include_graph_passes() {
        let root = TempRoot::new();
        root.write("etc/sudoers", "@include /etc/clean\n");
        root.write("etc/clean", "root ALL=(ALL) ALL\n");

        let (sources, incomplete) = root.scan(None, &[]);
        assert!(!incomplete);
        assert_eq!(sudoers_finding(&sources, incomplete).status, Status::Pass);
    }
}
