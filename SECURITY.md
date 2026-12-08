# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately via
[GitHub private vulnerability reporting](https://github.com/oleg-vdv/proofbyte/security/advisories/new).
Do not open public issues for security problems. We aim to acknowledge reports within 72 hours.

## Security posture of pqc-radar

pqc-radar is designed to be safe to run on sensitive codebases:

- **Local discovery.** Source discovery reads the selected tree locally. Live TLS checks connect to explicitly named endpoints. The optional assistant can contact a configured model provider.
- **Production dependencies.** CI generates a CycloneDX software bill of materials for the npm workspaces from the committed lockfile. Download the `proofbyte-production-sbom` artifact from the CI run for the revision you deploy. To reproduce it at the repository root, run `npm sbom --package-lock-only --omit=dev --sbom-format=cyclonedx > proofbyte-sbom.cdx.json`. Its scope is the production npm dependency graph. Container images, the host runtime and build tools require separate inventories.
- **Source evidence.** Discovery reports contain locations and cryptographic metadata. Review paths and operational details before sharing an export.
- **Symlinks are not followed** during directory walks; files larger than 1 MB and
  well-known dependency/build directories are skipped.
- **Read-only by design.** The scanner never modifies the code it analyzes.

## Scope notes

Detection coverage depends on the scan mode, language and API. Consult the [coverage and limitations](docs/LIMITATIONS.md) when interpreting a scan with no findings.
