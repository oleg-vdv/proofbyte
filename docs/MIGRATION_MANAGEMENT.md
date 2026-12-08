# Migration management

Build the repository with `npm ci && npm run build`. The commands below use `pqc-radar` from that build.

```sh
pqc-radar scan ./project --mode hybrid --evidence inventory.json --cbom inventory-cbom.json
pqc-radar inventory --source inventory.json --ssh ssh.json --pki pki.json --tls tls.json --deps deps.json --output unified.json
pqc-radar plan unified.json --context context.yaml --horizon 5,10,15,20 --output plan.json --report plan.md --csv plan.csv
pqc-radar policy unified.json --policy policy.yaml --baseline baseline.json --output policy-result.json --sarif policy.sarif
pqc-radar diff baseline.json unified.json --policy policy.yaml --output diff.json
```

The commands accept either version 1 repository evidence or a combined report from `pqc-radar inventory`. Supply any combination of input files. The utility reads JSON produced by the scanner commands and saves provenance and per-report diagnostics. An explicit output path must be new. Discovery retains CBOM export. Use policy SARIF for findings with file or endpoint locations and JSON, Markdown or CSV for planning.

- SSH public-key records preserve declared roles and fingerprints. Configuration operations remain review candidates because inclusion and effective settings can vary. Revoked entries are retained for review.
- PKI creates separate records for the subject key and the issuer signature. The subject key size is not assigned to the issuer signature. Recognized objects and algorithms count as observations from the certificate, with separate trust and chain checks still required.
- TLS imports the protocol and recognized negotiated group. A successful trusted handshake with hostname verification can produce confirmed runtime evidence. Failed or diagnostic handshakes without validation remain unconfirmed. Endpoint SARIF findings use a logical location.
- Dependencies retain package, ecosystem, resolved version and relationship. Presence remains a review candidate for cryptographic use.

File-level and endpoint observations use a null line. Use the `inputs` diagnostics when judging completeness. Baselines should use the same project scope and report inputs.

## Risk scenarios

Without business context, confirmed classical public-key findings receive preliminary scores. Candidate evidence and algorithms outside the threat model receive `UNKNOWN`. The default 5-, 10-, 15- and 20-year horizons are scenarios. For key establishment or public-key encryption, the timing factor applies when confidentiality lifetime plus migration lead time exceeds the horizon. Long-lived signatures receive a separate factor.

| Factor | Default weight | Reason |
|---|---:|---|
| Classical public-key primitive | 20 | Captures the structural exposure to a capable quantum adversary |
| Timing pressure | 25 | Prioritizes confidentiality or migration windows that exceed the horizon |
| Criticality | 15 | Captures the consequences to the business |
| Internet exposure | 10 | Accounts for collection opportunities |
| Long-lived signatures | 10 | Accounts for verification lifetimes |
| Upgrade difficulty | 8 | Captures rollout constraints |
| Vendor dependency | 6 | Captures external blockers |
| Alternatives unavailable | 6 | Captures constraints on adoption |

The engine normalizes configurable weights to 100. A missing factor contributes zero and is disclosed, so preliminary results are lower bounds under the chosen settings. P0 starts at 80, P1 at 60, P2 at 40 and P3 at 20. P4 covers 0–19. The score supports prioritization. It carries no CVSS interpretation or breach probability.

```yaml
weights:
  timePressure: 30
assets:
  crypto/replace-with-an-inventory-id:
    confidentialityYears: 12
    migrationYears: 2
    criticality: 5
    internetFacing: true
    difficultUpgrade: false
    vendorConstraint: true
    alternativeAvailable: true
    owner: platform-security
    due: "2028-06-30"
```

The planner creates proposed cards for confirmed groups and lists candidates for evidence review. Recommendations distinguish signatures and key establishment. RSA with unresolved purpose requires validation before choosing a replacement. The CLI never edits the inventoried project.

## Policy and baselines

```yaml
policy:
  name: internal-pqc
  prohibited: [MD5, SHA-1, TLS-1.0, TLS-1.1]
  minimum_rsa_bits: 2048
  minimum_evidence: HIGH
  require_review_for_quantum_vulnerable: true
  fail_on_confirmed_policy_violation: true
  unknown_result: review
```

This policy is an internal example. Check applicable standards and jurisdiction separately. The gate exits 1 for new confirmed violations when enabled and 2 for invalid input. Text candidates, unverified TLS configuration and unresolved parameters can generate reviews. A baseline suppresses existing confirmed violations. Expired exceptions remain eligible to fail the gate. Exceptions match `asset_id` and `rule` and require `reason`, `owner`, `expires` (inclusive UTC date), `compensating_measures` and a nonempty `approval_history`.

Diff ignores line movement for stable asset IDs. An unambiguous key-size change can be paired using algorithm, purpose, library, mode and file set. Ambiguous changes appear as additions and removals. Policy diff optionally lists new and resolved confirmed violations.

### Transport policy

Two optional settings apply to unified TLS and SSH inventory. Both are disabled by default.

```yaml
policy:
  name: transport-example
  require_pqc_tls_kex: true
  prohibited_ssh_kex: [diffie-hellman-group1-sha1]
  minimum_evidence: HIGH
  unknown_result: review
  fail_on_confirmed_policy_violation: true
```

A validated handshake with recognized classical key exchange can produce a `tls-pqc-kex` violation. A recognized hybrid or ML-KEM observation satisfies this rule for that handshake. Multiple observations for an endpoint are evaluated together; any qualifying classical observation supplies the evidence for its violation. Incomplete or unvalidated evidence goes to review when requested. A baseline suppresses previously recorded violations. TLS version alone cannot establish which key exchange was used.

The `ssh-prohibited-kex` rule checks exact, case-sensitive OpenSSH names in configured replacement, appended or prepended lists. It also applies to imported effective configurations. A listed algorithm yields a review with its source location. Removal directives and public-key records do not assert an offered key exchange.
