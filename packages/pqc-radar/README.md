# pqc-radar

> Cryptographic inventory (CycloneDX CBOM) + post-quantum migration report for your codebase.
> Part of [ProofByte](https://github.com/oleg-vdv/proofbyte): *Vanta proves your processes — we prove your bytes.*

Use the [migration guide](https://github.com/oleg-vdv/proofbyte/blob/main/docs/PQC_MIGRATION_GUIDE.md)
to interpret findings and select migration paths by cryptographic purpose.

## Usage

```bash
npx @proofbyte/pqc-radar scan ./my-repo --cbom cbom.json --report report.md --sarif findings.sarif
```

On the development branch, from the repository root:

```bash
npm ci && npm run build
node packages/pqc-radar/dist/index.js scan ./my-repo --mode hybrid --evidence evidence.json
```

Use `fast` for cross-language text candidates, `deep` for supported JS/TS APIs and TLS config, or `hybrid` for both. Fast remains the default.

Outputs:

| Flag | Artifact |
|---|---|
| `--cbom <file>` | [CycloneDX 1.6 CBOM](https://cyclonedx.org/capabilities/cbom/) JSON — the auditor-facing inventory |
| `--report <file>` | Markdown findings report with ML-KEM / ML-DSA migration recommendations |
| `--sarif <file>` | SARIF 2.1.0 log for GitHub code scanning |
| `--evidence <file>` | Evidence, inventory groups, coverage and diagnostics JSON |
| `--fail-on-findings` | Exit 1 on a quantum-vulnerable/protocol result or 2 on a detected coverage gap |

## Live TLS endpoint check

```bash
npx @proofbyte/pqc-radar scan-tls your-api.example.com github.com:443 [--json out.json]
```

The TLS probe validates trust and hostname by default and records one negotiated
session per named endpoint. Use `--diagnostic` for untrusted endpoints and review
validation status in JSON. See [infrastructure inventory](https://github.com/oleg-vdv/proofbyte/blob/main/docs/INFRASTRUCTURE.md) for SSH, PKI,
dependency scanning and supported TLS evidence.


## CI gate example

```yaml
- run: npx @proofbyte/pqc-radar scan . --sarif findings.sarif --fail-on-findings
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: findings.sarif
```

## Security posture

Repository discovery runs offline and skips symlinks. It reads supported files and writes requested exports. See [SECURITY.md](https://github.com/oleg-vdv/proofbyte/blob/main/SECURITY.md).

## Caveats

JS/TS coverage uses file-local resolution for selected Node crypto APIs. Unknown values remain explicit, and reported usage does not establish runtime execution. See the [coverage details](https://github.com/oleg-vdv/proofbyte/blob/main/docs/LIMITATIONS.md).

## License

MIT
