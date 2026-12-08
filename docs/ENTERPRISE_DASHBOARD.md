# ProofByte dashboard

The dashboard is a self-hosted viewer and archive for JSON exported by ProofByte. It runs locally with Node.js 24 and SQLite, or with Docker Compose.

## Local setup

```sh
mkdir -m 700 -p dashboard/data dashboard/data/database
node dashboard/credentials.mjs example administrator admin
```

Store the command's `configuration` array in `dashboard/data/credentials.json` with permissions `0600`. Keep the generated access token in your credential manager. Add each user as a separate entry to the same array. Users with the same tenant identifier see the same organization data. Restart the application after credential changes or revocation.

```sh
node dashboard/server.mjs
```

Open `http://127.0.0.1:3000` and sign in with the token. For Docker Compose, use `PROOFBYTE_UID=$(id -u) PROOFBYTE_GID=$(id -g) docker compose up --build` on Linux. The default mapping is UID/GID 1000 and host port 3000. Set `PROOFBYTE_PORT` to change the Compose host port. The server defaults to loopback. For remote access, terminate HTTPS at a trusted proxy and keep the dashboard port private.

## Import reports

Create a project as an administrator. Demo projects are explicitly marked and contain synthetic discovery evidence. Select a section and import the JSON from the corresponding command.

| Section | Import |
|---|---|
| Cryptographic inventory | `scan --evidence` |
| TLS | `scan-tls --json` |
| SSH | `scan-ssh --json` |
| Certificates | `scan-pki --json` |
| Dependencies | `scan-deps --json` |
| Migration roadmap and quantum exposure | `plan --output` |
| Policies | `policy --output` |
| Reports | An archived JSON report, such as `diff --output` or a CBOM |

Every import creates a snapshot. Use the snapshot selector to review history and Download JSON to export the selected copy. The dashboard summarizes latest snapshots by project. The long-lived exposure metric counts cards marked with harvest-now-decrypt-later exposure in at least one imported horizon.

## Permissions and storage

- **Viewer** reads and downloads snapshots within the assigned tenant.
- **Analyst** also imports snapshots.
- **Administrator** also creates projects and reads the tenant audit history.

Access tokens are random 256-bit values. The server stores digests in operator-managed configuration. The browser holds its token in memory until sign-out or page reload. The server scopes queries to the authenticated tenant. Project creation and snapshot imports write audit events in the same SQLite transaction as the data.

The SQLite database contains imported JSON and needs host filesystem access controls, volume encryption if required, and backups. Audit entries are application records. Database administrators can change them. The default deployment is a single host and uses static credentials. SSO, externally anchored audit logs, retention automation, tenant removal and HA require separate deployment work.

## Threat intelligence

The curated, versioned catalog in `dashboard/threats.json` uses primary sources. Review source dates and classifications before replacing it. Set `PROOFBYTE_THREATS` to a reviewed local snapshot and restart for a controlled update. The server serves the snapshot from disk and performs no intelligence collection over the network.

## Verification

Run `node --test dashboard/test/dashboard.test.mjs` for the API integration check. It covers login, RBAC, two-tenant isolation, snapshot history, persistent data and audit records.

The 2026.12.08 snapshot adds the joint CISA, NSA and NIST readiness guidance, ENISA’s protocol integration study, OpenSSL 3.5.0 release evidence and a published RSA resource estimate. The table shows each source’s review date. Vendor guidance describes the named release. Research entries document assumptions and support scenario analysis. The catalog does not change scan evidence or risk scores.
