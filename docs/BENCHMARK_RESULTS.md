# Initial Benchmark Lab results

Local run on 7 December 2026. Node 24.22.3, Linux x86-64, AMD EPYC 9V74. Run `npm run build && node benchmarks/run.mjs` against the checked-in corpus.

| Mode | TP | FP | TN | FN | Precision | Recall | F1 | Scan time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Fast | 120 | 40 | 140 | 100 | 75.0% | 54.5% | 63.2% | 26 ms |
| Deep | 200 | 0 | 180 | 20 | 100% | 90.9% | 95.2% | 255 ms |
| Hybrid | 220 | 0 | 180 | 0 | 100% | 100% | 100% | 155 ms |

The table measures candidate-or-better algorithm and location. Deep and hybrid matched all 140 verified outcomes and 20 expected key-size measurements. Deep omitted the 20 Java text candidates by design. Fast reported zero verified outcomes. Hybrid analyzed 260 JS/TS files semantically and 100 files in pattern mode, including 80 with TLS directive analysis. It classified 20 files as unsupported and listed 20 material paths. Process peak RSS observed after each successive mode was 101, 212 and 284 MiB. Warmup and cumulative memory make this run unsuitable for comparing isolated mode overhead.

These are synthetic regression results for 20 families. No new CBOMkit comparison or independent accuracy estimate was measured.

## Okio independent Java wrapper comparison

Eight unmodified Java files from Square Okio 1.17.5, commit `147e8e3db2d3cc0fdba85dd3e627add2a0c33368`. ProofByte 0.2.0 at `9bfe4de`, hybrid mode, Node 24.22.3. CBOMkit-action 2.3.0, Java source-only mode. Linux x86-64 on an AMD EPYC 9V74. Elapsed wall time includes CLI or container start and excludes download and container creation. Each tool was timed once.

| Scanner | TP | FP | FN | TN | Precision | Recall | F1 | Wall time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ProofByte | 0 | 0 | 8 | 8 | undefined | 0% | 0% | 0.433 s |
| CBOMkit | 4 | 2 | 4 | 8 | 66.7% | 50% | 57.1% | 4.765 s |

ProofByte missed both helper and constructor wrappers. CBOMkit found both helper forms and missed the constructor forms. Two additional SHA-1 locations pointed to HMAC calls. The score counts these according to the unkeyed-digest labeling convention. See the [scoring method](BENCHMARK_METHODOLOGY.md#independent-java-source-slice) and [per-location results](../benchmarks/okio/results.json).

### Follow-up after adding Java digest wrapper analysis

Repeating the same source-only comparison with the frozen labels gave ProofByte 8 TP, 0 FP, 0 FN and 8 TN (0.581 s). CBOMkit again recorded 4 TP, 2 FP, 4 FN and 8 TN (5.596 s). ProofByte reported all eight as MEDIUM-confidence candidates. The implementation was informed by the baseline misses, so this follow-up measures regression coverage on a known corpus. It does not estimate general Java accuracy. [Per-location follow-up](../benchmarks/okio/java-wrapper-results.json)

### Purpose and policy decisions on the 400-case regression corpus

| Mode | Purpose TP / FP / FN / TN | Purpose F1 | Policy TP / FP / FN / TN | Policy F1 |
|---|---|---:|---|---:|
| fast | 60 / 100 / 160 / 140 | 0.316 | 60 / 60 / 64 / 236 | 0.492 |
| deep | 200 / 0 / 20 / 180 | 0.952 | 104 / 0 / 20 / 276 | 0.912 |
| hybrid | 220 / 0 / 0 / 180 | 1.000 | 124 / 0 / 0 / 276 | 1.000 |

Measured with `node benchmarks/run.mjs`. The 124 expected decisions comprise 24 violations and 100 reviews across 400 isolated scenarios. These counts measure regression behavior on the generated corpus. Protocol-specific handshake and SSH configuration decisions have separate integration tests.
