# ProofByte discovery audit

Baseline `c2db497` on `main`. [PR #19](https://github.com/oleg-vdv/proofbyte/pull/19) is merged. Its regression covers TLS version boundaries. [PR #20](https://github.com/oleg-vdv/proofbyte/pull/20) is open and covers migration guidance. This milestone independently updates evidence and links the migration guide. Reconcile the report and regression test when integrating both branches. The [Habr discussion](https://habr.com/ru/articles/1116242/comments/) raises analysis precision, TLS version handling and the comparability of CBOMkit outputs.

| Severity | Baseline location | Finding and disposition |
|---|---|---|
| High | `scanner.ts`, `report.ts` | Line-only matches were presented as actual use. Fast now emits candidates. Deep JS/TS resolves supported Node crypto imports, respects shadowing and locates multiline calls. |
| High | `scanner.ts`, `index.ts` | Unreadable targets and skipped files could look like successful empty scans in CI. Exports now show diagnostics, and detected incomplete scans fail the CLI gate with exit 2. |
| High | `scanner.ts`, `report.ts` | Raw source snippets could disclose credentials. Scanner output now contains locations and controlled metadata. Paths can still carry sensitive names. |
| Medium | `patterns.ts`, `config.ts` | The old TLS rule matched comments and explicitly excluded versions. Parse supported nginx and Apache directives and require a legacy version to be explicitly enabled. |
| Medium | `patterns.ts`, `registry.ts` | Curve25519 grouped signature and key agreement together. Track Ed25519 and X25519 separately. RSA key generation leaves purpose unknown until additional evidence exists. |
| Medium | `cbom.ts`, `sarif.ts` | CBOM emitted unsupported properties/enums and SARIF implied confirmed severity. Use schema values, retain locations and report evidence status. |
| Medium | `scanner.ts` | Oversized files were silently skipped. Add bounded reads, depth and entry limits, and report skips. Existing symlinks are skipped. Concurrent directory swaps and hardlinks remain outside the threat model. |
| Medium | `patterns.ts` | Regex sees strings and comments in fast mode, can miss multiline or dynamic calls and can be slow on contrived text. Deep coverage addresses supported JS/TS calls. Bound input and pattern line length. |
| Medium | `tls.ts` | The live TLS command observes one negotiated session. Certificate validation and runtime coverage semantics need a dedicated Milestone 2 review. |
| Medium | `docs/BENCHMARK.md` | Historical counts mixed granularity and language coverage. Keep that run as historical and measure against labeled cases in Benchmark Lab. |
