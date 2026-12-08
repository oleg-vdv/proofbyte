const $ = (id) => document.getElementById(id);
const titles = {
  overview: 'Overview', projects: 'Projects', inventory: 'Cryptographic inventory', exposure: 'Quantum exposure',
  tls: 'TLS', ssh: 'SSH', certificates: 'Certificates', dependencies: 'Dependencies',
  plan: 'Migration roadmap', policy: 'Policies', threats: 'Threat intelligence',
  drafts: 'Migration draft reviews', reports: 'Reports', audit: 'Audit history', settings: 'Settings',
};
const columns = {
  inventory: ['algorithm', 'purpose', 'keySize', 'status', 'confidence', 'file', 'line'],
  tls: ['host', 'port', 'protocol', 'cipher', 'status', 'validation'],
  ssh: ['file', 'role', 'algorithm', 'bits', 'operation', 'fingerprint'],
  certificates: ['subject', 'issuer', 'publicKeyAlgorithm', 'publicKeyBits', 'signatureAlgorithm', 'validTo'],
  dependencies: ['ecosystem', 'name', 'version', 'relation', 'cryptoCapabilities', 'pqcSupport'],
  plan: ['algorithm', 'purpose', 'owner', 'due', 'status', 'alternative'],
  policy: ['algorithm', 'rule', 'status', 'reason'],
  audit: ['occurredAt', 'actor', 'action', 'project', 'detail'],
  threats: ['title', 'publisher', 'classification', 'publishedOn', 'verifiedOn', 'algorithms', 'description', 'applicability', 'guidance', 'source'],
};
let token;
let user;
let projects = [];
let page = 'overview';
let revision = 0;

function node(tag, text, className) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (className) element.className = className;
  return element;
}

async function api(path, document) {
  const headers = { Authorization: 'Bearer ' + token };
  if (document !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch('/api/' + path, {
    headers, method: document === undefined ? 'GET' : 'POST',
    body: document === undefined ? undefined : JSON.stringify(document),
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error ?? 'Request failed.');
  return data;
}

function fillProjects(selected) {
  $('project').replaceChildren(...projects.map((project) => new Option(project.name, project.id)));
  if (projects.some((project) => project.id === selected)) $('project').value = selected;
  $('project').disabled = !projects.length;
}

function table(host, rows, fields) {
  if (!rows.length) {
    host.append(node('p', 'No records in this snapshot.', 'panel'));
    return;
  }
  const wrap = node('div', undefined, 'table');
  const grid = node('table');
  const heading = grid.createTHead().insertRow();
  for (const field of fields) heading.append(node('th', field.replace(/([A-Z])/g, ' $1').replace(/^./, (c) => c.toUpperCase())));
  const body = grid.createTBody();
  for (const row of rows.slice(0, 500)) {
    const tr = body.insertRow();
    for (const field of fields) {
      const value = row[field];
      const cell = tr.insertCell();
      if (field === 'source' && typeof value === 'string' && value.startsWith('https://')) {
        const anchor = node('a', 'Open source');
        anchor.href = value;
        anchor.target = '_blank';
        anchor.rel = 'noopener noreferrer';
        cell.append(anchor);
      } else {
        cell.textContent = value == null ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value);
      }
    }
  }
  if (rows.length > 500) host.append(node('p', `Showing 500 of ${rows.length} records. Download JSON for the full snapshot.`));
  wrap.append(grid);
  host.append(wrap);
}

function renderOverview(host, data, exposure) {
  const labels = exposure ? { longLivedExposure: 'Long-lived exposure', confirmed: 'Confirmed occurrences' } : {
    projects: 'Projects', uniqueAssets: 'Crypto asset groups', candidates: 'Candidates', confirmed: 'Confirmed occurrences',
    violations: 'Policy violations', migrated: 'Migrated groups', longLivedExposure: 'Long-lived exposure',
  };
  const cards = node('div', undefined, 'cards');
  for (const [key, label] of Object.entries(labels)) {
    const card = node('div', undefined, 'metric');
    card.append(node('span', label), node('strong', data[key]));
    cards.append(card);
  }
  const panel = node('section', undefined, 'panel');
  panel.append(node('h2', 'Migration priorities'));
  const chart = node('div', undefined, 'bars');
  const maximum = Math.max(1, ...Object.values(data.priorities));
  for (const [key, count] of Object.entries(data.priorities)) {
    const meter = node('meter');
    meter.max = maximum;
    meter.value = count;
    meter.setAttribute('aria-label', `${key}: ${count}`);
    chart.append(node('span', key), meter, node('span', count));
  }
  panel.append(chart);
  host.append(cards, panel);
}

function download(document, name) {
  const data = new Blob([JSON.stringify(document, null, 2)], { type: 'application/json' });
  const href = URL.createObjectURL(data);
  const anchor = node('a');
  anchor.href = href;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}

function showDraft(host, data, projectId, reload) {
  host.append(node('pre', JSON.stringify(data.document, null, 2), 'panel'));
  if (data.review) {
    table(host, [data.review], ['decision', 'reviewer', 'reviewedAt', 'note', 'verification']);
    return;
  }
  if (user.role !== 'admin') {
    host.append(node('p', 'Awaiting administrator review.'));
    return;
  }
  const form = node('form', undefined, 'actions');
  const note = node('textarea');
  note.required = true;
  note.maxLength = 4000;
  const label = node('label', 'Decision rationale');
  label.append(note);
  form.append(label);
  for (const decision of ['approve', 'reject']) {
    const button = node('button', decision === 'approve' ? 'Approve draft' : 'Reject draft');
    button.type = 'submit';
    button.value = decision;
    form.append(button);
  }
  const message = node('p');
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (!event.submitter || !note.value.trim()) return;
    const decision = event.submitter.value;
    for (const button of form.querySelectorAll('button')) button.disabled = true;
    try {
      await api(`projects/${projectId}/reviews`, {
        snapshotId: data.id, draftSha256: data.draftSha256, decision, note: note.value.trim(),
      });
      if (host.isConnected) await reload();
    } catch (error) {
      message.textContent = error.message;
      for (const button of form.querySelectorAll('button')) button.disabled = false;
    }
  });
  host.append(form, message);
}

async function refresh() {
  const version = ++revision;
  const host = node('div');
  const project = projects.find((candidate) => candidate.id === $('project').value);
  const activePage = page;
  $('title').textContent = titles[page];
  $('subtitle').textContent = project && !['projects', 'threats', 'audit', 'settings'].includes(page) ? project.name : '';
  $('demo').hidden = !project?.demo || ['projects', 'threats', 'audit', 'settings'].includes(page);
  $('notice').textContent = '';
  $('content').replaceChildren(node('p', 'Loading…'));
  for (const button of $('navigation').children) {
    if (button.dataset.page === page) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  try {
    if (page === 'projects') {
      const list = projects.map((project) => ({ name: project.name, id: project.id, data: project.demo ? 'Demo' : 'Imported' }));
      table(host, list, ['name', 'id', 'data']);
    } else if (page === 'settings') {
      table(host, [user], ['id', 'tenant', 'role']);
    } else if (page === 'threats') {
      const catalog = await api('threats');
      host.append(node('p', `Snapshot ${catalog.version} · checked ${catalog.verifiedOn}`));
      table(host, catalog.entries, columns.threats);
    } else if (page === 'audit') {
      table(host, await api('audit'), columns.audit);
    } else if (!project) {
      host.append(node('p', 'No projects yet.', 'panel'));
    } else if (page === 'overview' || page === 'exposure') {
      renderOverview(host, await api(`projects/${project.id}/overview`), activePage === 'exposure');
    } else {
      const path = `projects/${project.id}/${activePage}`;
      const history = await api(path + '/history');
      if (revision !== version) return;
      const actions = node('div', undefined, 'actions');
      const snapshot = node('select');
      snapshot.setAttribute('aria-label', 'Snapshot history');
      for (const row of history) snapshot.add(new Option(new Date(row.importedAt).toLocaleString(), row.id));
      actions.append(snapshot);
      const exportButton = node('button', 'Download JSON');
      exportButton.disabled = true;
      actions.append(exportButton);
      if (user.role !== 'viewer') {
        const upload = node('input');
        upload.type = 'file';
        upload.accept = '.json,application/json';
        upload.setAttribute('aria-label', 'Import JSON snapshot');
        upload.addEventListener('change', async () => {
          try {
            const [file] = upload.files;
            if (!file) return;
            if (file.size > 4 * 1024 * 1024) throw new Error('JSON exceeds 4 MiB.');
            upload.disabled = true;
            await api(path, JSON.parse(await file.text()));
            if (revision === version) await refresh();
          } catch (error) {
            if (revision === version) $('notice').textContent = error.message;
          } finally {
            upload.disabled = false;
          }
        });
        actions.append(upload);
      }
      const records = node('div');
      host.append(actions, records);
      let load = 0;
      async function renderSnapshot() {
        const request = ++load;
        records.replaceChildren();
        exportButton.disabled = true;
        const data = snapshot.value ? await api(path + '?snapshot=' + snapshot.value) : null;
        if (revision !== version || request !== load) return;
        records.replaceChildren();
        if (!data) {
          records.append(node('p', 'No snapshot imported for this project.', 'panel'));
          return;
        }
        exportButton.disabled = false;
        exportButton.onclick = () => download(data.document, activePage + '-' + data.id + '.json');
        const result = data.document;
        const rows = result.occurrences ?? result.cards ?? result.decisions ?? result.records ?? result;
        if (activePage === 'drafts') showDraft(records, data, project.id, renderSnapshot);
        else if (activePage === 'reports') records.append(node('p', 'Report archived. Use Download JSON to retrieve it.', 'panel'));
        else table(records, rows, columns[activePage]);
      }
      snapshot.addEventListener('change', () => renderSnapshot().catch((error) => {
        if (revision === version) $('notice').textContent = error.message;
      }));
      await renderSnapshot();
    }
    if (revision === version) $('content').replaceChildren(host);
  } catch (error) {
    if (revision === version) $('content').replaceChildren(node('p', error.message, 'panel'));
  }
}

$('login').addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = $('login').querySelector('button');
  submit.disabled = true;
  token = $('access').value.trim();
  $('login-error').textContent = '';
  try {
    user = await api('session');
    projects = await api('projects');
    fillProjects();
    $('identity').textContent = `${user.tenant} · ${user.role}`;
    $('navigation').replaceChildren(...Object.entries(titles).filter(([key]) => key !== 'audit' || user.role === 'admin')
      .map(([key, label]) => {
        const button = node('button', label);
        button.dataset.page = key;
        button.addEventListener('click', () => { page = key; refresh(); });
        return button;
      }));
    $('add-project').hidden = user.role !== 'admin';
    $('access').value = '';
    $('signin').hidden = true;
    $('workspace').hidden = false;
    await refresh();
  } catch (error) {
    token = undefined;
    $('login-error').textContent = error.message;
  } finally {
    submit.disabled = false;
  }
});
$('logout').addEventListener('click', () => location.reload());
$('project').addEventListener('change', refresh);
$('add-project').addEventListener('click', () => { $('project-error').textContent = ''; $('project-dialog').showModal(); });
$('cancel-project').addEventListener('click', () => $('project-dialog').close());
$('project-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const submit = $('project-form').querySelector('.primary');
  submit.disabled = true;
  try {
    const project = await api('projects', { name: $('project-name').value, demo: $('project-demo').checked });
    projects = await api('projects');
    fillProjects(project.id);
    $('project-dialog').close();
    $('project-form').reset();
    page = 'overview';
    await refresh();
  } catch (error) {
    $('project-error').textContent = error.message;
  } finally {
    submit.disabled = false;
  }
});
