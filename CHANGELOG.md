# Changelog

All notable changes to this project are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- Publication-boundary guard (`scripts/boundary_guard.py`) with regression
  tests for Git staging/tree, npm package, Cargo package, Tauri resources and
  release archive scans; `Cargo.toml` excludes private directories from
  `cargo package`, and CI/release workflows run the guard.
- GitHub release workflow: pushing a `v*` tag validates that the exact tag
  matches the `Cargo.toml` package version, builds and tests the static musl
  binary once, verifies the freshly built binary reports that version, creates a
  GitHub Artifact Attestation (SLSA build provenance) in a separate attestation
  job, verifies the artifact checksum, attestation bundle, and certificate
  repository ID, and publishes the binary, SHA-256 checksum, and attestation
  bundle through a draft release. Repository-level release immutability must be
  enabled to lock the published tag and assets. The composite action still
  verifies checksums only; consumer-side attestation verification is tracked as
  SW-SUPPLY-003.
- Composite action regression tests (`tests/test_action.py`) and a CI smoke test
  against the locally built release binary; CI requires that smoke test to run
  rather than skip.

### Fixed
- Composite action hardening: all inputs are passed through environment
  variables, `command`, `args`, `version` and `fail-on-findings` are validated
  before download, the release binary's SHA-256 checksum is verified before
  execution, and only exit 1 is suppressed when `fail-on-findings: false`.
  Operational errors (exit 2) and unexpected exits are preserved.
- CI workflow now pins external Actions to verified commit SHAs, declares
  `contents: read` permissions, disables persisted checkout credentials, and
  requires the local-build action smoke test to run instead of skipping.
- Release workflow now pins external Actions to verified commit SHAs and
  declares least-privilege `GITHUB_TOKEN` permissions (`contents: read` for the
  build job; `id-token: write` and `attestations: write` only on the attestation
  job; `contents: write` only on the publish job), with persisted checkout
  credentials disabled. The Rust toolchain remains the intentionally mutable
  `stable` policy, now stated explicitly.
- `USR-002` now starts at `/etc/sudoers` and follows a bounded include graph:
  `#include`, `#includedir`, `@include` and `@includedir`, including relative,
  quoted, escaped and `%h` paths. Missing/unreadable includes, unsupported
  syntax, cycles and traversal limits produce `Skip` when no `NOPASSWD` entry is
  found; inactive `/etc/sudoers.d` files are no longer treated as effective.
  Reads are byte-capped through a canonical no-follow handle, and directory
  enumeration is bounded.

## [0.2.2] - 2026-11-09

### Fixed
- SSH checks on OpenSSH 10.x. `sshd -T` now prints the configuration keywords
  capitalised (`PermitRootLogin no`, `ListenAddress 0.0.0.0:22`), while the parser
  only matched lowercase. On Fedora 45 / OpenSSH 10.5, five of the eight SSH
  findings were dropped and `AllowUsers` was reported as unset without the config
  having been read. Key matching is now case-insensitive, with a regression test
  built from a real OpenSSH 10.5 transcript.

## [0.2.1] - 2026-11-09

### Added
- Prebuilt static `x86_64-unknown-linux-musl` binary attached to the release, so
  installing no longer requires a Rust toolchain. SHA-256 published alongside it.
- `docs/COMPARISON.md` — `state-witness`, Lynis and OpenSCAP side by side: the
  question each answers, source of truth, scope, output, remediation and license.
- `docs/EXAMPLE-REPORT.md` — an unedited non-root run on Bazzite, with the skips
  explained and a section on what the run does not prove.
- `cargo install --git …` as the one-line install in the README.
- `docs/runbooks/ssh-baseline-hardening.md` — drop-in baseline (X11, MaxAuthTries,
  AllowUsers) with the four-connection proof and the renamed-file trap that made a
  second drop-in invisible to everything except `sshd`.
- `docs/runbooks/sudoers-least-privilege.md` — removing a privilege-bearing rule
  from `sudoers` through a validated copy, with `diff` and `sudo -l` as the proof
  that nothing else moved.
- `docs/case-studies/2026-10-27-four-doors-to-root.md` — the session both runbooks
  came from, written up for a reader who was not there.

### Fixed
- `atomic`: when `ostree admin config-diff` cannot run (for example without root),
  `OSTREE-004` now returns a `skip` with a reason instead of being omitted. The
  documented contract says a check that cannot run is a skip, never a missing
  finding.

## [0.2.0] - 2026-10-25

### Fixed
- `--json` applies the same exit-code policy as text output. The JSON path
  printed the report and returned before the exit code was computed, so
  `--json` always exited `0` even when findings failed.
- Every `Skip` finding now carries provenance. Several fallback paths (missing
  `sshd`, no packet filter detected, unreadable `/etc/passwd`, unavailable
  `sysctl`) emitted findings without it, breaking the documented contract and
  failing the suite on hosts where those fallbacks apply.
- Serialization failures exit `2` with a message on stderr instead of panicking.

### Added
- SSH coverage expanded from 2 to 8 checks, all from `sshd -T`:
  `PermitEmptyPasswords` (SSH-003), `MaxAuthTries` (SSH-004), `X11Forwarding`
  (SSH-005), `AllowUsers`/`AllowGroups` (SSH-006), `ListenAddress` (SSH-007), and
  a deliberately narrow weak-crypto check (SSH-008) that flags only primitives we
  are willing to call broken.
- `parse_sshd_effective()`: the `sshd -T` parser is now pure and unit-testable,
  so every SSH check is covered by fixture tests that need neither root nor a
  running daemon.
- Process-level CLI tests (`tests/cli.rs`): JSON validity on stdout, exit-code
  agreement between text and JSON, and the documented `0` / `1` contract.
- README and `docs/CHECKS.md` realigned with the implementation — 19 checks
  across 5 commands, no SARIF/remediation/compliance claims, and
  `provenance.line` documented as not yet emitted.

### Planned
- More checks (permissions, updates, TLS, logging, network)
- Evidence mode (compliance report)
- Fleet mode (scan 100 hosts)

## [0.1.0] - 2026-10-07

### Added
- `sysctl` check: effective kernel parameters (runtime, via `sysctl -n`) —
  IP forwarding, ASLR, reverse-path filtering, dmesg restrict.
- `firewall` check: detects the active packet filter (nftables / ufw /
  firewalld) and reports whether it is running.
- `users` check: extra uid-0 accounts, `NOPASSWD` sudoers entries, and empty
  password fields in `/etc/shadow`.
- Every finding now carries provenance for all four checks.

### Notes
- 16 unit tests; `cargo fmt` + `cargo clippy -D warnings` clean.

## [0.0.1] - 2026-10-02

### Added
- Initial scaffold (Rust)
- `ssh` check: effective SSH daemon state via `sshd -T`
- `Status::{Pass, Warn, Fail, Skip}` with provenance (which file+line)
- Text + `--json` output
- Demo GIF + banner
- CI workflow
- `ADR.md`, `CONTRIBUTING.md`, `SECURITY.md`
- `atomic` command: immutable/atomic host (ostree, bootc) detection + deployment facts (image, signature, pin) from `rpm-ostree status`, plus `/etc` drift via `ostree admin config-diff`.
