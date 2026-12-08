# Migration management

Build the repository with `npm ci && npm run build`. The commands below use `pqc-radar` from that build.

```sh
pqc-radar scan ./project --mode hybrid --evidence inventory.json --cbom inventory-cbom.json
pqc-radar plan inventory.json --context context.yaml --horizon 5,10,15,20 --output plan.json --report plan.md --csv plan.csv
pqc-radar policy inventory.json --policy policy.yaml --baseline baseline.json --output policy-result.json --sarif policy.sarif
pqc-radar diff baseline.json inventory.json --policy policy.yaml --output diff.json
```

The commands consume version 1 repository-discovery evidence. SSH, PKI, dependency and TLS endpoint reports have separate schemas. Consolidating those reports into migration inventory requires an explicit integration step. Discovery retains CBOM export. Use policy SARIF for findings with source locations and JSON, Markdown or CSV for planning.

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
