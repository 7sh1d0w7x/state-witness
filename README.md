<div align="center">

![state-witness](assets/banner.png)

[![status](https://img.shields.io/badge/status-v0.2.2-blue)](CHANGELOG.md)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green)](#license)
[![rust](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org)
[![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen)](#contributing)

![demo](assets/demo.gif)

</div>

# state-witness

An **effective-state** security auditor for Linux — with extra awareness of
immutable/atomic hosts (Fedora Atomic, Bazzite, `bootc` / RHEL Image Mode).

It reports the **effective** value of each setting, and says which mechanism produced
it. The mechanisms differ, and the difference matters:

| source | what it proves |
|---|---|
| `sshd -T` | the configuration `sshd` evaluates from disk, with the relevant connection parameters. It does not query the running daemon and does not prove that a reload happened. |
| `sysctl -n` | the kernel value in force right now. |
| `nft list ruleset` | the ruleset loaded in the kernel right now. |
| `/etc/passwd`, `/etc/shadow` | the file contents on disk, read directly. |

So "it does not read a config file and assume it is in effect" is true for the first
three. For the account checks it is exactly what happens, which is why they are
labelled as file reads and not as runtime state.

**Status:** v0.2.2 · 5 commands · 25 checks · text and JSON output.

---

## Install

```bash
# prebuilt static binary (x86_64, no Rust needed)
curl -fsSL https://github.com/7sh1d0w7x/state-witness/releases/latest/download/state-witness-x86_64-linux-musl \
  -o state-witness-x86_64-linux-musl
curl -fsSL https://github.com/7sh1d0w7x/state-witness/releases/latest/download/state-witness-x86_64-linux-musl.sha256 \
  -o state-witness.sha256
sha256sum -c state-witness.sha256        # must print: OK
chmod +x state-witness-x86_64-linux-musl
sudo install -m 0755 state-witness-x86_64-linux-musl /usr/local/bin/state-witness

# or from source (needs a Rust toolchain)
cargo install --git https://github.com/7sh1d0w7x/state-witness

# or from a clone
git clone https://github.com/7sh1d0w7x/state-witness
cd state-witness
cargo build --release

# crates.io — planned, not published yet
# cargo install state-witness
```

The binary is a single executable with no runtime engine.

### Static build (musl)

A statically linked build runs on any Linux distribution, including minimal
containers. The musl target has to be installed first:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl

podman run --rm \
  -v "$PWD/target/x86_64-unknown-linux-musl/release/state-witness:/sw:ro,Z" \
  alpine:latest sh -c '/sw sysctl; /sw users'
```

> **SELinux note (Fedora/RHEL):** mount with `:Z` (or copy the binary into the
> container). Without it the container cannot execute the file.

---

## Usage

```bash
state-witness ssh          # effective SSH daemon configuration
state-witness atomic       # ostree/bootc deployment + /etc drift
state-witness sysctl       # effective kernel parameters
state-witness firewall     # active packet filter
state-witness users        # uid-0 accounts, NOPASSWD, empty passwords

state-witness <command> --json   # machine-readable output
state-witness <command> --quiet  # no attribution footer (text output only)
```

Real output from a Bazzite host:

```console
$ state-witness sysctl
✗ IP forwarding: net.ipv4.ip_forward = 1 (expected 0)
  └─ from (effective, sysctl -n)
✓ ASLR (randomize_va_space): kernel.randomize_va_space = 2
  └─ from (effective, sysctl -n)
✗ kptr_restrict (hide kernel pointers): kernel.kptr_restrict = 0 (expected 1)
  └─ from (effective, sysctl -n)

$ state-witness ssh
– SSH effective config: sshd -T failed (try as root)
  └─ from (effective, sshd -T)

$ state-witness atomic
✓ Deployment: ostree-image-signed:docker://ghcr.io/ublue-os/bazzite:stable
  └─ from (effective, rpm-ostree status)
✓ Deployment signature: valid
  └─ from (effective, rpm-ostree status)
```

`sshd -T` reads host keys, so the `ssh` check usually needs root. Without it the
check returns `Skip` **with a reason** — never a failure.

### In CI

A composite action downloads the release binary and its published checksum,
verifies SHA-256 before executing it, then runs one check. The step fails on
findings (exit 1). The hardened action is not part of the `v0.2.2` release;
older tags predate these checks. Pin a reviewed full commit SHA (the example
pins the hardening commit); `@main` is mutable.

```yaml
- uses: 7sh1d0w7x/state-witness@5fa78c8df6ae3e947a44cb6abba9f6d616d62af3
  with:
    command: ssh
    args: --json
```

`command` accepts `ssh`, `sysctl`, `firewall`, `users` or `atomic`; `args`
accepts space-separated `--json` and/or `--quiet` (default `--json`); `version`
accepts `latest` or a `vX.Y.Z` tag. `fail-on-findings: false` suppresses only
exit 1 (`fail-on-findings: true` is the default). Invalid inputs, download
failures, checksum failures, exit 2 and unexpected exit codes always fail the
step.

The checksum verifies the downloaded binary against the SHA-256 asset in the
same GitHub release; it is an integrity check, not a signature, and does not by
itself establish publisher authenticity. Consumer-side verification in the
composite action is checksum-only today: the release pipeline attaches a build
provenance attestation bundle, but verifying that attestation in the action is
not implemented yet (tracked as SW-SUPPLY-003). `version: latest` (the default)
follows the latest release; pin a release tag for reproducible CI.

The repository workflows pin external Actions to full commit SHAs, declare
least-privilege `GITHUB_TOKEN` permissions (`contents: read` in CI and the
release build job; only `id-token: write` and `attestations: write` in the
attestation job; `contents: write` only in the publish job), and disable
persisted checkout credentials. The release pipeline validates the pushed tag
against `Cargo.toml`, verifies the freshly built binary reports that version,
builds and tests the binary once, creates a GitHub Artifact Attestation in a
separate job, and publishes a draft release only after verifying the checksum,
attestation bundle, and certificate repository ID. Release immutability must be
enabled in repository settings; workflow YAML alone cannot enforce it. The Rust
toolchain stays on the intentionally mutable `stable` policy.

### Exit codes

The same policy applies to text and JSON output:

| Code | Meaning |
|---|---|
| `0` | The audit ran; every finding is `pass`, `warn` or `skip` |
| `1` | The audit ran; at least one finding is `fail` |
| `2` | The audit could not produce a result (usage error, unreadable input, serialization failure) |

Exit codes `1` and `2` mean different things on purpose: "the system has findings"
is not "the tool broke".

### Output contract

- **stdout** carries the report only — text, or a single JSON array.
- **stderr** carries diagnostics.
- JSON is a plain array of findings:

```json
[
  {
    "id": "FW-003",
    "title": "firewalld",
    "status": "pass",
    "value": "running",
    "provenance": {
      "path": "(effective, firewall-cmd --state)",
      "line": null
    }
  }
]
```

`status` is one of `pass`, `warn`, `fail`, `skip`.

> **Not versioned yet.** The JSON shape is stable in practice but there is no
> schema version field — that is tracked in the roadmap. Pin the tool version if
> you consume the output in CI.

---

## What it checks (v0.2.2)

25 checks across 5 commands. Every finding carries `provenance`: the command or
file that produced the value.

| Command | Checks | Source |
|---|---|---|
| `ssh` | `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`, `AllowUsers`/`AllowGroups`, `ListenAddress`, weak crypto | `sshd -T` |
| `sysctl` | IP forwarding, ASLR, reverse-path filtering, `dmesg_restrict`, `kptr_restrict`, Yama `ptrace_scope`, TCP syncookies | `sysctl -n` |
| `firewall` | nftables ruleset, ufw state, firewalld state | `nft list ruleset`, `ufw status`, `firewall-cmd --state` |
| `users` | extra uid-0 accounts, `NOPASSWD` sudoers entries, empty password fields | `/etc/passwd`, `/etc/sudoers` and its active includes, `/etc/shadow` |
| `atomic` | deployment image, signature status, pin state, `/etc` drift | `rpm-ostree status`, `bootc status --json`, `ostree admin config-diff` |

📄 **[`docs/CHECKS.md`](docs/CHECKS.md)** — per-check detail and implementation
status · **[`docs/DESIGN.md`](docs/DESIGN.md)** — architecture.

📊 **[`docs/COMPARISON.md`](docs/COMPARISON.md)** — where this fits next to Lynis
and OpenSCAP, without pretending to be either.
🧾 **[`docs/EXAMPLE-REPORT.md`](docs/EXAMPLE-REPORT.md)** — a real run, annotated,
including what the skips do and do not prove.

📘 **[`docs/runbooks/`](docs/runbooks/)** — procedures that use the tool for a real
change, with the evidence from the run that produced them.

📗 **[`docs/case-studies/`](docs/case-studies/)** — the same sessions written up for
a reader who was not there: what the count found, what was changed, what the proof
looked like.

### What "provenance" means here

Each finding names **the command or file its value came from** — for example
`(effective, sysctl -n)` or `/etc/passwd`.

It does **not** yet emit a line number inside the file that set the value. The
include graph is followed for `USR-002` detection, but per-line attribution is
not implemented in v0.2.2; the `line` field exists in the JSON and is currently
always `null`.

---

## Limits

Stated plainly, so you can decide whether the tool fits:

- **Focused, not exhaustive.** 25 checks. It is not a compliance framework and
  not a SCAP implementation.
- **No remediation.** `state-witness` never modifies the host. It reports; changes
  are yours to apply.
- **No compliance mapping.** NIST/CRA/BSI control mapping is not implemented.
- **No SARIF yet.** Text and JSON only.
- **Heuristic rules are simple.** Thresholds such as "ASLR should be 2" are
  defaults, not a policy engine. Expect to interpret results, not just consume
  a grade.
- **`Skip` is not `pass`.** If a check cannot run (missing tool, no permission),
  it says so. A report full of `skip` findings means "not checked", not "clean".
- **Sudoers includes are bounded.** `USR-002` follows `#include`, `#includedir`,
  `@include` and `@includedir` within depth/file/byte/directory-entry limits.
  Unsupported syntax,
  missing/unreadable targets, cycles and limit hits are `Skip` unless a
  `NOPASSWD` entry was actually found.

Other tools exist in this space with broader rule sets and formal compliance
content — [`docs/COMPARISON.md`](docs/COMPARISON.md) puts the three side by side.
`state-witness` does not claim parity with them; it targets a narrower question —
*what does this host enforce right now, and where did that value come from* — with
awareness of immutable hosts.

---

## Design in one screen

```
Finding = id, title, status (pass|warn|fail|skip), value, provenance
```

- **Effective over declared.** Ask the daemon or the kernel, not the file.
- **Provenance always.** Every finding says where the value came from — including
  `skip` findings ("unknown because X was unavailable" is a fact worth citing).
- **Skip, never false-fail.** A check that cannot run returns `Skip(reason)`.
- **Read-only.** Checks never modify the host.
- **Structured output.** Text for humans, JSON for CI, same exit-code policy.

---

## AI usage & authorship

AI assistance is used in this project. The repository documents verification steps,
known limitations, and what remains unverified.

- **Verification:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`
  and `cargo test` (see `CONTRIBUTING.md`), plus the transcripts shipped next to each
  runbook in [`docs/runbooks/`](docs/runbooks/).
- **Known limitations:** [`docs/CHECKS.md`](docs/CHECKS.md) separates implemented
  checks from planned ones, and the roadmap below is explicitly "planned, not
  implemented".
- **Unverified:** no independent audit, and no third party has reproduced these
  results.

---

## Roadmap

Planned, not implemented — listed so the README cannot drift ahead of the code:

- more checks (listening sockets, SUID/SGID, file capabilities, SELinux/AppArmor
  enforcement, systemd hardening, audit subsystem)
- a versioned JSON schema
- SARIF 2.1.0 output
- remediation planning (`--plan` / `--apply`) with rollback
- compliance control mapping

## Publication boundary

`scripts/boundary_guard.py` checks Git staging/tree, Cargo package contents,
npm packages, Tauri resources and release archives for private/commercial
paths, credential files and non-allowlisted artifacts:

```bash
python3 scripts/boundary_guard.py check --root . --config publication-boundary.json
```

`Cargo.toml` also excludes private directories explicitly from `cargo package`.
The guard is standard-library only and embeds no credentials or private data.

## License

MIT OR Apache-2.0 (Rust convention).

## Contributing

Issues and pull requests are welcome. See `CONTRIBUTING.md`.

---

*Design brief: 29 September 2026.*
