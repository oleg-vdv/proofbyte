# Post-quantum migration guide

1. Run hybrid discovery and review diagnostics. Assign candidates to owners and verify deployment, dependencies and protocol roles separately.
2. Record cryptographic purpose, data lifetime, exposure, migration lead time and vendor support. Prioritize long-lived confidential traffic and systems that take longer to update.
3. Match the migration to the purpose. Evaluate ML-KEM in supported key establishment protocols. Evaluate ML-DSA or SLH-DSA for signatures. RSA key generation alone gives insufficient context for choosing a replacement. Review MD5 and SHA-1 according to their actual hash, signature or integrity role.
4. Test interoperability, wire formats, key and signature sizes, certificate profiles, performance, downgrade handling, rollout and rollback. Track exceptions with a responsible owner and expiry.
5. Repeat discovery and verify the deployed profile. Record operational evidence before closing migrations.

Primary sources reviewed on 7 December 2026 include [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [final NIST IR 8547 (October 2026)](https://doi.org/10.6028/NIST.IR.8547), and the [UK NCSC migration timeline](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines). [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370.html) specifies multiple key exchanges for IKEv2. Apply specifications within their named protocol and jurisdiction. Consult [CISA's PQC resources](https://www.cisa.gov/quantum) for US guidance. The CISA page returned HTTP 403 from the verification environment.
