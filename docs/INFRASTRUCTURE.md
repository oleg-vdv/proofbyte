# Infrastructure inventory

Build from the repository root with `npm ci && npm run build`. Run the commands below through `node packages/pqc-radar/dist/index.js`.

| Command | Observations |
|---|---|
| `scan-ssh ./ssh-inventory --json ssh.json` | OpenSSH public-key algorithms, sizes, SHA-256 fingerprints, configured KEX, ciphers, MACs and signature algorithms |
| `scan-pki ./certificates --json pki.json --cbom pki-cbom.json` | PEM bundles and DER X.509 certificates, public-key and signature data, validity, CA flag, KU/EKU, issuer candidates and CBOM occurrences |
| `scan-deps ./project --json deps.json` | Locked packages and SBOM components with source, version, relationship and crypto capability hints |
| `scan-tls api.example.com:443 --json tls.json` | One negotiated TLS session per named endpoint, certificate and client metadata, status and validation |

SSH reports explicit configuration deltas and distinguishes host, user, CA and revoked keys. It checks root-relative Includes against discovered configuration files and records unresolved Includes without reading outside the inventory. Conditions, defaults, host matching and effective configuration are outside the coverage. Comments, hostnames in key files, raw public blobs and private-key contents are excluded from results. See the OpenSSH manuals for directive semantics. [ssh_config](https://man.openbsd.org/ssh_config.5) · [sshd_config](https://man.openbsd.org/sshd_config.5)

For settings already evaluated by OpenSSH for one specific context, pass an operator-supplied dump to `scan-ssh client.txt --effective-config client` (output from `ssh -G`) or `scan-ssh server.txt --effective-config server` (output from `sshd -T` for the intended connection context). This captures inherited settings, host matches and defaults as evaluated by the operator's OpenSSH version. ProofByte reads a regular file and retains only the ordered cryptographic settings and source locations. It rejects incomplete dumps, duplicate algorithm lists, unevaluated Include/Match directives and list modifiers. These records describe configured choices. Negotiated algorithms require separate session evidence. Generate dumps only from trusted configuration because OpenSSH configuration evaluation can run external commands.

PKI identifies certificates by parsing their content within the selected file types. It does not open key containers or prompt for passwords. PKCS#7, PKCS#12 and unsupported formats produce diagnostics. An issuer link requires matching issuer data and successful verification of the certificate signature using a local candidate. This does not establish trust, chain validity, or revocation status.

Dependency discovery covers npm lock v2–3, pnpm v9, Yarn classic and Berry, pinned or bare requirements, Poetry and Cargo locks, Go module requirements, Gradle lockfiles, NuGet locks and JSON CycloneDX/SPDX. For Maven, supply a generated SBOM. Requirements includes, arbitrary specifiers and build tool execution are outside coverage. Relationship and version-specific PQC support remain `UNKNOWN` where the input gives insufficient evidence. Capability hints describe libraries, while actual use requires separate call or runtime evidence.

TLS validates certificate trust and hostname by default. Use `--diagnostic` to inspect a handshake with a self-signed or otherwise untrusted certificate. Diagnostic results expose validation status and cannot pass the gate without trust and hostname verification. The gate also requires an observed PQC or hybrid group and evaluates just one handshake. Node/OpenSSL sometimes cannot name the negotiated group. Those results remain inconclusive even with a modern TLS version. No fallback guesses are made from offered groups or cipher suites.

File inventory skips symlinks and common dependency directories. It limits reads to 8 MB per file, depth to 32 and traversal to 20,000 entries. Use an inventory snapshot and review diagnostics and paths before sharing exported metadata.
