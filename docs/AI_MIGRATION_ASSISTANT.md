# Migration assistant

The assistant creates a draft for a confirmed asset in a ProofByte repository inventory. Build with `npm ci && npm run build` and use the resulting `pqc-radar` CLI.

```sh
pqc-radar scan ./project --mode hybrid --evidence inventory.json
pqc-radar assist inventory.json --asset '<asset ID>' --output draft.json
pqc-radar assist-review draft.json --reviewer 'reviewer-name' --decision approve --note 'Compatibility investigation approved' --output review.json
```

Find the asset identifier in the inventory's `occurrences` array. The draft links the observed locations to registry guidance, primary standards, compatibility checks and a rollback plan. For a verified Node.js MD5 or SHA-1 digest it can show a SHA-256 code example. Consider all consumers and persisted values before editing the implementation. Other operations produce a protocol or design review. For example, RSA with unknown purpose requires additional evidence before selecting a replacement.

The review command records an operator-supplied decision and a SHA-256 digest of the draft's JSON representation. Approval authorizes the proposal for the team's review workflow. The reviewed artifact still records verification as `not-executed`. The CLI never applies a change or runs tests on the inventoried project. Run compatibility and migration tests independently and retain actual results in your release workflow. Draft and review output files must be new paths.

## Offline and local model modes

By default the CLI uses deterministic rules with no network calls. Use `--ollama-model <installed-model>` to let a locally running Ollama model prioritize the checklist. The built-in adapter contacts only `127.0.0.1:11434`, rejects redirects and transmits only allowlisted algorithm and purpose labels plus predefined check identifiers. Source code, paths, owner data, keys and free-form evidence stay outside the model request. The model can reorder known checks. The assistant retains all required checks and constructs explanations, sources and code examples from local rules.

Other adapters can implement the typed `AssistantProvider` interface. The CLI exposes only the offline rules and fixed local Ollama adapter. Review artifacts are local records with self-reported reviewer names. Organizational identity and signed approvals require integration with a trusted review system.


## Local model acceptance check

With Ollama listening on `127.0.0.1:11434`, install the selected model, build ProofByte and run the acceptance script:

```sh
ollama pull qwen2.5:0.5b
npm run build
node scripts/check-ollama-assistant.mjs qwen2.5:0.5b
```

The script uses a synthetic Node.js digest call in a temporary directory. It compares the real local-model draft against the offline draft, checks that all required steps, citations and the proposal are kept, records a review decision and verifies that the source bytes are unchanged. Output includes the runtime and model versions, model manifest digest, elapsed time and the two checklist orders.

### Recorded result

On 8 December 2026, Ollama 0.40.21 and `qwen2.5:0.5b` passed twice on Linux x86-64 in a CPU-only container limited to two CPUs. Model manifest SHA-256 was `a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67`. The local-model CLI step took 2.71 and 2.84 seconds. These are smoke-test timings for this fixture and environment.

In both runs, the model moved interoperability ahead of digest-format compatibility. All seven checks remained pending. The proposal, references, evidence, compatibility requirements and rollback matched the offline draft. The synthetic source file was unchanged and the review record reported verification as `not-executed`.

### Authenticated dashboard review

In a dashboard project, open **Migration draft reviews** and import the CLI draft JSON as an analyst or administrator. Select the snapshot to inspect its full proposal and checks. An administrator can record one approval or rejection with a rationale. The server binds the authenticated identity, immutable draft snapshot and SHA-256 digest to the decision, and commits the audit event and decision together. A changed draft requires a new snapshot. The record keeps verification at `not-executed`; it records a human decision and does not deploy the proposal.

For the API, upload the JSON to `POST /api/projects/{id}/drafts`, then read `GET /api/projects/{id}/drafts?snapshot={snapshotId}`. Submit its `draftSha256`, numeric `snapshotId`, `decision` (approve or reject) and `note` to `POST /api/projects/{id}/reviews`. Retrieve the decision with `GET /api/projects/{id}/reviews?snapshot={snapshotId}`. Tenant isolation and local dashboard credentials apply. A repeated identical decision by the same reviewer returns the original record. An incompatible decision or digest returns HTTP 409.
