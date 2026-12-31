# Evidence report examples

`evidence-report-example.html` is a self-contained, print-friendly sample
evidence report built from a genuine read-only, non-root run of
`state-witness 0.2.2` on a local Bazzite desktop (kernel
`7.3.9-ogc1.1.fc45.x86_64`).

The report uses the existing text/JSON output contract only. It does not add a
schema, engine, GUI framework, monitoring, remediation, or provenance
attestation.

## Reproduce the source data

From the repository root (on a Linux host):

```bash
cargo build --release
./target/release/state-witness ssh --json
./target/release/state-witness atomic --json
./target/release/state-witness sysctl --json
./target/release/state-witness firewall --json
./target/release/state-witness users --json
```

The HTML embeds the resulting JSON arrays verbatim (under "Available
evidence") and preserves every finding, skip reason, provenance path and exit
code. Host identifiers are omitted; the sample is not a client engagement, not
a compliance certification, and not a claim of continuous monitoring or
remediation.
