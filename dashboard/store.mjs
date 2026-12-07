import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';

export const sections = new Set(['inventory', 'tls', 'ssh', 'certificates', 'dependencies', 'plan', 'policy', 'reports']);

export function openStore(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS projects (
      tenant TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL, demo INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (tenant, id)
    );
    CREATE TABLE IF NOT EXISTS snapshots (
      tenant TEXT NOT NULL, project TEXT NOT NULL, section TEXT NOT NULL,
      id INTEGER PRIMARY KEY AUTOINCREMENT, imported_at TEXT NOT NULL, body TEXT NOT NULL,
      FOREIGN KEY (tenant, project) REFERENCES projects (tenant, id)
    );
    CREATE INDEX IF NOT EXISTS snapshots_scope ON snapshots (tenant, project, section, id DESC);
    CREATE TABLE IF NOT EXISTS audit (
      id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, actor TEXT NOT NULL,
      action TEXT NOT NULL, project TEXT NOT NULL, detail TEXT NOT NULL, occurred_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS audit_scope ON audit (tenant, id DESC);
  `);
  const audit = db.prepare('INSERT INTO audit (tenant, actor, action, project, detail, occurred_at) VALUES (?, ?, ?, ?, ?, ?)');
  const project = db.prepare('SELECT id, name, demo FROM projects WHERE tenant = ? AND id = ?');
  const addProject = db.prepare('INSERT INTO projects (tenant, id, name, demo) VALUES (?, ?, ?, ?)');
  const addSnapshot = db.prepare('INSERT INTO snapshots (tenant, project, section, imported_at, body) VALUES (?, ?, ?, ?, ?)');
  function transaction(callback) {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = callback();
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }
  return {
    close: () => db.close(),
    projects: (tenant) => db.prepare('SELECT id, name, demo FROM projects WHERE tenant = ? ORDER BY name, id LIMIT 500').all(tenant),
    project: (tenant, id) => project.get(tenant, id),
    create(user, name, demo = false, sample) {
      return transaction(() => {
        const id = randomUUID();
        addProject.run(user.tenant, id, name, Number(demo));
        const now = new Date().toISOString();
        if (sample) addSnapshot.run(user.tenant, id, 'inventory', now, JSON.stringify(sample));
        audit.run(user.tenant, user.id, 'project.created', id, demo ? 'demo' : 'project', now);
        return project.get(user.tenant, id);
      });
    },
    import(user, id, section, document) {
      return transaction(() => {
        const now = new Date().toISOString();
        const result = addSnapshot.run(user.tenant, id, section, now, JSON.stringify(document));
        audit.run(user.tenant, user.id, 'snapshot.imported', id, section, now);
        return { id: result.lastInsertRowid, importedAt: now };
      });
    },
    history: (tenant, id, section) => db.prepare(`
      SELECT id, imported_at AS importedAt FROM snapshots
      WHERE tenant = ? AND project = ? AND section = ? ORDER BY id DESC LIMIT 50
    `).all(tenant, id, section),
    snapshot: (tenant, id, section, snapshotId) => {
      const base = 'SELECT id, body, imported_at AS importedAt FROM snapshots WHERE tenant = ? AND project = ? AND section = ?';
      const row = snapshotId === undefined
        ? db.prepare(base + ' ORDER BY id DESC LIMIT 1').get(tenant, id, section)
        : db.prepare(base + ' AND id = ?').get(tenant, id, section, snapshotId);
      return row ? { id: row.id, importedAt: row.importedAt, document: JSON.parse(row.body) } : null;
    },
    audit: (tenant) => db.prepare(`
      SELECT id, actor, action, project, detail, occurred_at AS occurredAt
      FROM audit WHERE tenant = ? ORDER BY id DESC LIMIT 200
    `).all(tenant),
  };
}
