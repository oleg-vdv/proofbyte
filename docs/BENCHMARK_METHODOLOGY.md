# Benchmark Lab methodology

Run `npm ci`, `npm run build`, then `node benchmarks/run.mjs`. Use `--smoke` for the hybrid regression check.

`benchmarks/corpus.mjs` labels 400 generated files from 20 hand-defined families. Scenarios vary source location and, where applicable, identifier names and numeric key sizes. Coverage includes modern and legacy crypto, unused imports, shadowing, comments, strings, dynamic selection, multiline calls, configuration and unsupported material and SSH formats. Labels record the expected algorithm, location, status and selected key sizes with a rationale. The files are synthetic and never executed.

Match findings within each scenario on algorithm and line, with independent views for candidate-or-better, verified-only, explicit key size, and status. Unmatched actual findings are FP, unmatched expected findings are FN, and a correctly empty file is TN. Precision and recall are null for a zero denominator. Timing covers scanner invocation, and RSS is a cumulative process high-water mark. Run a single mode per process for isolated memory comparisons. Policy accuracy requires the policy engine.

The regression corpus overlaps engine design. Treat scores as coverage of these cases. A representative holdout corpus and cross-tool run remain necessary for product-level accuracy estimates. Compare CBOMkit only on shared file/API coverage, using the same expected labels and a declared unit of comparison. The historical `docs/BENCHMARK.md` compares counts and versions from an earlier run.
