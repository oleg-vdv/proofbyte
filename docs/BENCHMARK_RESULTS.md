# Initial Benchmark Lab results

Local run on 7 December 2026. Node 24.22.3, Linux x86-64, AMD EPYC 9V74. Run `npm run build && node benchmarks/run.mjs` against the checked-in corpus.

| Mode | TP | FP | TN | FN | Precision | Recall | F1 | Scan time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Fast | 120 | 40 | 140 | 100 | 75.0% | 54.5% | 63.2% | 26 ms |
| Deep | 200 | 0 | 180 | 20 | 100% | 90.9% | 95.2% | 255 ms |
| Hybrid | 220 | 0 | 180 | 0 | 100% | 100% | 100% | 155 ms |

The table measures candidate-or-better algorithm and location. Deep and hybrid matched all 140 verified outcomes and 20 expected key-size measurements. Deep omitted the 20 Java text candidates by design. Fast reported zero verified outcomes. Hybrid analyzed 260 JS/TS files semantically and 100 files in pattern mode, including 80 with TLS directive analysis. It classified 20 files as unsupported and listed 20 material paths. Process peak RSS observed after each successive mode was 101, 212 and 284 MiB. Warmup and cumulative memory make this run unsuitable for comparing isolated mode overhead.

These are synthetic regression results for 20 families. No new CBOMkit comparison or independent accuracy estimate was measured.
