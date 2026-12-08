# ProofByte

> Vanta proves your processes. **ProofByte proves your bytes.** 

ProofByte is a technical-evidence engine for the 2027–2028 regulatory wave: it scans your
actual code, containers and runtime, and produces **machine-verifiable, auditor-ready
artifacts** — not questionnaires.

## Packs

| Pack | Status | Regulatory driver |
|---|---|---|
| **pqc-radar** — cryptographic inventory (CBOM) + post-quantum migration guidance | Trustworthy Discovery | [Migration guide](docs/PQC_MIGRATION_GUIDE.md) |
| **agent-trace** — AI-agent inventory + tamper-evident action-log verification | 🚧 v0 | EU AI Act Art. 12 (high-risk deadline 2027-12-02), Kazakhstan AI Law 230-VIII |

## Quick start

```bash
npx @proofbyte/pqc-radar scan ./my-repo --cbom cbom.json --report report.md --sarif findings.sarif
```

`agent-trace` inventories the agents a codebase declares (MCP server configs,
agent-framework imports, workflow files) and independently verifies a
hash-chained action log — the evidence an auditor asks for when the question is
"what did the agent actually do":

```bash
npx proofbyte-agent-trace scan ./my-repo --out agents.json
npx proofbyte-agent-trace verify ./journal.jsonl
npx proofbyte-agent-trace evidence --inventory agents.json --journal journal.jsonl --report evidence.md
```

The verifier is deliberately a separate implementation from the writer: proof
that only its own author can check is not proof. The package's test suite
verifies a journal produced by a Python writer.

`pqc-radar` inventories cryptography with text rules, supported JS/TS and Java analysis and narrow TLS configuration checks. Build the development branch with `npm ci && npm run build`, then run:

```bash
node packages/pqc-radar/dist/index.js scan ./my-repo --mode hybrid --evidence evidence.json --cbom cbom.json --report report.md --sarif findings.sarif
```

- `fast` (default) reports text candidates across the supported languages.
- `deep` resolves supported Node crypto APIs in JS/TS, checks Java digest selections and reads explicit TLS configuration.
- `hybrid` applies semantic analysis for JS/TS and combines Java digest checks with the existing pattern rules. Other supported source languages use patterns.

Evidence JSON exposes confidence, source location, stable inventory groups and coverage diagnostics. Existing CBOM, SARIF and Markdown flags remain available. See the [CLI coverage](docs/LIMITATIONS.md), [architecture](docs/ARCHITECTURE.md), and [benchmark results](docs/BENCHMARK_RESULTS.md).

### Live TLS endpoint check

```bash
npx @proofbyte/pqc-radar scan-tls your-api.example.com github.com:443
```

The TLS probe validates trust and hostname by default and records one negotiated
session per named endpoint. Use `--diagnostic` for untrusted endpoints and review
validation status in JSON. See [infrastructure inventory](docs/INFRASTRUCTURE.md) for SSH, PKI,
dependency scanning and supported TLS evidence.


### CI gate — one line via the GitHub Action

```yaml
- uses: oleg-vdv/proofbyte@v1
  with:
    fail-on-findings: 'true'
```

Or with plain npx:

```yaml
- run: npx @proofbyte/pqc-radar scan . --sarif findings.sarif --fail-on-findings
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: findings.sarif
```

Add the badge to show your repo is scanned:

```markdown
[![PQC-scanned](https://img.shields.io/badge/PQC-scanned-2ea44f?logo=github)](https://github.com/oleg-vdv/proofbyte)
```

## Security

The code scanner is **fully offline** (no network calls), uses the TypeScript Compiler API for JS/TS,
never modifies scanned code, skips symlinks, and only writes the output files you name.
`scan-tls` is the one network feature: it connects only to endpoints you explicitly list
and sends no payload beyond the TLS handshake. See [SECURITY.md](SECURITY.md).

## Status & roadmap

See the [roadmap](docs/ROADMAP.md), [baseline audit](docs/AUDIT.md), and [benchmark methodology](docs/BENCHMARK_METHODOLOGY.md). Use discovery results to plan verification and migration. Deployment, ownership and business risk require additional evidence.

## Migration management

Use `inventory` to combine repository evidence with SSH, PKI, TLS and dependency reports. Use `plan`, `policy` and `diff` with the combined inventory or with repository evidence alone.
See [migration management](docs/MIGRATION_MANAGEMENT.md) for scenario weights, policy gates and export formats.

## Dashboard

The self-hosted dashboard archives ProofByte exports with per-tenant access, snapshot history and a curated threat catalog. See [dashboard setup](docs/ENTERPRISE_DASHBOARD.md).

## Migration assistant

Create evidence-linked drafts with `assist` and record a decision with `assist-review`. See the [assistant guide](docs/AI_MIGRATION_ASSISTANT.md) and [implementation status by milestone](docs/IMPLEMENTATION_STATUS.md).

## Development

```bash
npm install
npm run build
npm test
```

Golden-fixture tests live in `packages/pqc-radar/test/fixtures` — small repos with
deliberately planted crypto; every scanner change is verified against them. CI also
dogfoods: the repo scans itself on every push.

## Read more

- [The post-quantum deadlines are closer than your roadmap thinks — so I built a CBOM scanner](https://dev.to/olegvdv/the-post-quantum-deadlines-are-closer-than-your-roadmap-thinks-so-i-built-a-cbom-scanner-55l9) (dev.to)
- [Benchmark vs PQCA CBOMkit](docs/BENCHMARK.md) · [Real-world corpus](docs/CORPUS.md)

## License

MIT
