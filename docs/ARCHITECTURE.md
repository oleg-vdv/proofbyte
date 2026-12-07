# Cryptographic discovery architecture

`scanner.ts` walks the selected root and dispatches regular files to the fast pattern engine, JS/TS semantic engine or supported TLS directive parser. Material files contribute paths only. The scanner keeps diagnostics and coverage counters alongside findings.

Fast is the compatible default. Deep uses the TypeScript 5.9 Compiler API (Apache-2.0) with an in-memory, single-file host. It binds identifiers and verifies supported APIs through explicit Node crypto imports. Hybrid uses deep for JS/TS and fast for the remaining supported language files. This prevents duplicate text candidates for verified JS/TS calls. The TypeScript 7 build toolchain remains in use. Tree-sitter is an option for later language parsing, but each added analysis engine also needs bindings, API models and independently labeled coverage.

Evidence includes rule and asset IDs, provenance, ranges, parameter values and confidence. Asset IDs group equivalent algorithm, purpose, library, key size and mode independently of line numbers. Multiple occurrences can belong to one group. Groups describe observed properties and do not uniquely identify deployed keys. Future infrastructure inventory can add stronger asset identity. Registry metadata separates classical and quantum risks from protocol, implementation and policy assessments.

`--evidence` provides the full record and diagnostics. Markdown combines coverage and recommendations. SARIF keeps located results and confidence in result properties. CBOM retains one component per detected algorithm or protocol category with occurrences, and includes extension-based material paths. Evidence JSON is the interface for inventory grouping and parameter detail.
