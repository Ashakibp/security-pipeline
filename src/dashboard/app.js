/**
 * Dashboard client — polls the API and updates the UI in real time.
 */

const POLL_INTERVAL = 5000;
let currentFilter = 'all';
let allRemediations = [];

// ── Data fetching ────────────────────────────────────────────────

async function fetchJSON(url) {
    try {
        const res = await fetch(url);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return await res.json();
    } catch (e) {
        console.error(`Failed to fetch ${url}:`, e);
        return null;
    }
}

async function checkHealth() {
    const data = await fetchJSON('/health');
    const dot = document.getElementById('health-indicator');
    const text = document.getElementById('health-text');
    if (!data) {
        dot.className = 'status-dot unhealthy';
        text.textContent = 'Disconnected';
        return;
    }
    dot.className = 'status-dot healthy';
    const parts = [];
    if (data.devin_configured) parts.push('Devin');
    if (data.github_configured) parts.push('GitHub');
    if (data.devin_enabled === false) parts.push('paused');
    text.textContent = parts.length
        ? `${parts.join(' + ')} · ${data.repos_tracked} repo(s)`
        : `${data.repos_tracked} repo(s)`;

    const issuesLink = document.getElementById('nav-issues-link');
    if (issuesLink && data.repo) {
        issuesLink.href = `https://github.com/${data.repo}/issues`;
    }
    updateDevinToggle(data.devin_enabled);
}

function updateDevinToggle(enabled) {
    const btn = document.getElementById('devin-toggle-btn');
    if (!btn) return;
    if (enabled === true) {
        btn.textContent = 'Devin: On — click to stop';
        btn.dataset.state = 'on';
    } else if (enabled === false) {
        btn.textContent = 'Devin: Off — click to start';
        btn.dataset.state = 'off';
    } else {
        btn.textContent = 'Devin: —';
        btn.dataset.state = 'unknown';
    }
}

async function toggleDevin() {
    const btn = document.getElementById('devin-toggle-btn');
    if (btn) btn.disabled = true;
    try {
        const res = await fetch('/api/devin/toggle', { method: 'POST' });
        const data = await res.json();
        updateDevinToggle(data.devin_enabled);
        if (data.devin_enabled === false) {
            addLog(`Devin stopped${data.paused ? ` — paused ${data.paused} session(s)` : ''}`, 'warn');
        } else {
            addLog('Devin started — paused sessions will resume on the 5-min cooldown', 'success');
        }
        setTimeout(refreshData, 500);
    } catch (e) {
        addLog(`Failed to toggle Devin: ${e.message}`, 'error');
    } finally {
        if (btn) btn.disabled = false;
    }
}

// ── Posture Score ────────────────────────────────────────────────

function updatePosture(m) {
    if (!m) return;
    const total = m.total_vulnerabilities || 0;
    const resolved = m.remediations_succeeded || 0;  // succeeded = merged
    const score = total > 0 ? Math.round((resolved / total) * 100) : 100;

    setText('posture-score', score);

    const arc = document.getElementById('posture-arc');
    if (arc) {
        const circumference = 326.7;
        arc.style.strokeDashoffset = circumference - (circumference * score / 100);
        if (score >= 80) arc.style.stroke = '#22c55e';
        else if (score >= 50) arc.style.stroke = '#f59e0b';
        else arc.style.stroke = '#ef4444';
    }

    const desc = document.getElementById('posture-desc');
    if (desc) {
        if (total === 0) desc.textContent = 'No vulnerabilities detected';
        else if (score === 100) desc.textContent = 'All vulnerabilities resolved';
        else desc.textContent = `${total - resolved} of ${total} vulnerabilities unresolved`;
    }
}

// ── KPI Metrics ──────────────────────────────────────────────────

function updateMetrics(m) {
    if (!m) return;
    setText('m-vulns', m.total_vulnerabilities);
    setText('m-vulns-sub', `across ${m.total_dependencies} packages`);
    setText('m-progress', m.remediations_in_progress);
    setText('m-pr-ready', m.remediations_pr_ready || 0);
    setText('m-succeeded', m.remediations_succeeded);
    setText('m-rate-sub', `${m.success_rate}% success rate`);

    // MTTR
    const mttr = m.avg_remediation_time_seconds;
    if (mttr && mttr > 0) {
        if (mttr < 60) setText('m-mttr', `${Math.round(mttr)}s`);
        else if (mttr < 3600) setText('m-mttr', `${Math.round(mttr / 60)}m`);
        else setText('m-mttr', `${(mttr / 3600).toFixed(1)}h`);
    } else {
        setText('m-mttr', '—');
    }

    // Pipeline flow
    setText('flow-deps', m.total_dependencies);
    setText('flow-vulns', `${m.total_vulnerabilities} CVEs`);
    const merged = m.remediations_succeeded || 0;          // succeeded = merged in new lifecycle
    const prReady = m.remediations_pr_ready || 0;
    const totalRem = (m.remediations_pending || 0)
        + (m.remediations_in_progress || 0)
        + prReady
        + merged
        + (m.remediations_failed || 0);
    setText('flow-issues', totalRem);
    setText('flow-sessions', (m.remediations_in_progress || 0) + prReady + merged + (m.remediations_failed || 0));
    setText('flow-prs', `${m.prs_opened || 0} (${merged} merged)`);

    toggleActive('step-index', m.total_dependencies > 0);
    toggleActive('step-scan', m.total_vulnerabilities > 0);
    toggleActive('step-issue', totalRem > 0);
    toggleActive('step-devin', m.remediations_in_progress > 0);
    toggleActive('step-pr', (m.prs_opened || 0) > 0);

    // Progress bar — three active segments (resolved / PR ready / in progress) on a pending track
    const resolved = merged;
    const inProg = m.remediations_in_progress || 0;
    const pbTotal = Math.max(totalRem, 1);
    document.getElementById('pb-succeeded').style.width = `${(resolved / pbTotal) * 100}%`;
    document.getElementById('pb-pr-ready').style.width = `${(prReady / pbTotal) * 100}%`;
    document.getElementById('pb-inprogress').style.width = `${(inProg / pbTotal) * 100}%`;
    setText('progress-stats', `${resolved} resolved · ${prReady} PR ready · ${inProg} in progress`);

    updatePosture(m);
}

// ── Severity Breakdown ───────────────────────────────────────────

function updateSeverity(rems) {
    if (!rems) return;
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    rems.forEach(r => {
        const sev = (r.severity || 'medium').toLowerCase();
        if (counts[sev] !== undefined) counts[sev]++;
    });
    const total = Math.max(rems.length, 1);
    for (const sev of ['critical', 'high', 'medium', 'low']) {
        const bar = document.getElementById(`sev-${sev}`);
        const num = document.getElementById(`sev-${sev}-n`);
        if (bar) bar.style.width = `${(counts[sev] / total) * 100}%`;
        if (num) num.textContent = counts[sev];
    }
}

// ── Repos Table ──────────────────────────────────────────────────

function updateRepos(repos) {
    const tbody = document.getElementById('repos-body');
    const countEl = document.getElementById('repo-count');
    if (countEl) countEl.textContent = repos ? repos.length : 0;

    if (!repos || repos.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No repos tracked yet.</td></tr>';
        return;
    }
    tbody.innerHTML = repos.map(r => `<tr>
        <td><a href="${r.url || '#'}" target="_blank">${r.name}</a></td>
        <td>${r.dependency_count || 0}</td>
        <td>${r.vulnerability_count || 0}</td>
        <td>${r.last_indexed_at ? timeAgo(r.last_indexed_at) : 'Never'}</td>
    </tr>`).join('');
}

// ── Remediations Table with Filters ──────────────────────────────

function updateRemediations(rems) {
    if (!rems) return;
    allRemediations = rems;

    const counts = { all: rems.length, pending: 0, in_progress: 0, paused: 0, pr_ready: 0, succeeded: 0, failed: 0 };
    rems.forEach(r => { if (counts[r.status] !== undefined) counts[r.status]++; });
    for (const [key, val] of Object.entries(counts)) {
        const el = document.getElementById(`tab-${key}`);
        if (el) el.textContent = val;
    }

    renderRemediations();
    updateSeverity(rems);
}

function renderRemediations() {
    const tbody = document.getElementById('remediations-body');
    let rems = allRemediations;

    if (currentFilter !== 'all') {
        rems = rems.filter(r => r.status === currentFilter);
    }

    if (rems.length === 0) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No remediations match this filter.</td></tr>';
        return;
    }

    const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    const statusOrder = { in_progress: 0, paused: 1, pr_ready: 2, pending: 3, failed: 4, succeeded: 5 };
    rems.sort((a, b) => {
        const sd = (statusOrder[a.status] ?? 5) - (statusOrder[b.status] ?? 5);
        if (sd !== 0) return sd;
        return (sevOrder[(a.severity || 'medium').toLowerCase()] ?? 3) - (sevOrder[(b.severity || 'medium').toLowerCase()] ?? 3);
    });

    tbody.innerHTML = rems.map(r => {
        const issueLink = r.github_issue_url
            ? `<a href="${r.github_issue_url}" target="_blank" onclick="event.stopPropagation()">#${r.github_issue_number}</a>` : '—';
        const sessionLink = r.devin_session_url
            ? `<a href="${r.devin_session_url}" target="_blank" onclick="event.stopPropagation()">${(r.devin_session_id || '').substring(0, 8)}...</a>` : '—';
        const prLink = r.pr_url
            ? `<a href="${r.pr_url}" target="_blank" onclick="event.stopPropagation()">View PR</a>` : '—';

        return `<tr class="rem-row" data-rem-id="${r.id}" onclick="openDrawer(${r.id})">
            <td><code>${r.cve_id || '—'}</code></td>
            <td>${r.package || '—'} <span style="color:var(--text-muted)">${r.version || ''}</span></td>
            <td><span class="severity-${r.severity || 'medium'}">${(r.severity || 'medium').toUpperCase()}</span></td>
            <td>${r.fixed_version || 'N/A'}</td>
            <td><span class="badge badge-${r.status}">${statusLabel(r.status)}</span></td>
            <td>${issueLink}</td>
            <td>${sessionLink}</td>
            <td>${prLink}</td>
        </tr>`;
    }).join('');
}

const STATUS_LABELS = {
    pending: 'pending',
    in_progress: 'in progress',
    paused: 'paused',
    pr_ready: 'PR ready',
    succeeded: 'resolved',
    failed: 'failed',
};

function statusLabel(s) {
    return STATUS_LABELS[s] || (s || '').replace('_', ' ');
}

// ── Detail Drawer ────────────────────────────────────────────────

const PIPELINE_STAGES = [
    { key: 'pending', label: 'Indexed' },
    { key: 'in_progress', label: 'Devin working' },
    { key: 'pr_ready', label: 'PR ready' },
    { key: 'succeeded', label: 'Merged' },
];
const STAGE_INDEX = { pending: 0, in_progress: 1, paused: 1, pr_ready: 2, succeeded: 3, failed: -1 };

function renderStepper(status) {
    const reached = STAGE_INDEX[status] ?? -1;
    const failed = status === 'failed';
    const paused = status === 'paused';
    const cls = ['drawer-stepper'];
    if (failed) cls.push('stepper-failed');
    if (paused) cls.push('stepper-paused');
    return `<ol class="${cls.join(' ')}">
        ${PIPELINE_STAGES.map((s, i) => {
            const state = failed ? 'idle' : i < reached ? 'done' : i === reached ? 'active' : 'idle';
            const label = (paused && i === reached) ? 'Devin paused' : s.label;
            return `<li class="step step-${state}">
                <span class="step-dot"></span>
                <span class="step-label">${label}</span>
            </li>`;
        }).join('')}
    </ol>`;
}

function openDrawer(remId) {
    const rem = allRemediations.find(r => r.id === remId);
    if (!rem) return;
    document.getElementById('drawer-cve').textContent = rem.cve_id || '—';
    document.getElementById('drawer-title').textContent =
        `${rem.package || 'unknown'} ${rem.version || ''} → ${rem.fixed_version || 'no fix'}`;

    const sev = (rem.severity || 'medium').toLowerCase();
    const sevLabel = sev.toUpperCase();
    const status = rem.status || 'pending';
    const statusText = statusLabel(status);

    const issueRow = rem.github_issue_url
        ? `<a href="${rem.github_issue_url}" target="_blank">#${rem.github_issue_number} on GitHub →</a>`
        : '<span class="muted">no issue yet</span>';
    const sessionRow = rem.devin_session_url
        ? `<a href="${rem.devin_session_url}" target="_blank">${(rem.devin_session_id || '').substring(0, 16)}… →</a>`
        : '<span class="muted">no session</span>';
    const prRow = rem.pr_url
        ? `<a href="${rem.pr_url}" target="_blank">${rem.pr_url.replace('https://github.com/', '')} →</a>`
        : '<span class="muted">no PR yet</span>';

    const referenceRow = rem.reference_url
        ? `<a href="${rem.reference_url}" target="_blank">${rem.reference_url.replace(/^https?:\/\//, '')} →</a>`
        : '<span class="muted">none</span>';

    let aliases = [];
    if (rem.aliases) {
        try { aliases = JSON.parse(rem.aliases); } catch (_) { aliases = []; }
    }
    const aliasRow = aliases.length
        ? aliases.map(a => `<code>${escapeHtml(a)}</code>`).join(' ')
        : '<span class="muted">none</span>';

    // Sibling CVEs sharing the same Devin session (CVE-collapse case)
    const siblings = rem.devin_session_id
        ? allRemediations.filter(r =>
            r.id !== rem.id && r.devin_session_id === rem.devin_session_id
          )
        : [];
    const siblingsBlock = siblings.length
        ? `<section class="drawer-section">
            <h3>Other CVEs in this PR (${siblings.length})</h3>
            <ul class="sibling-list">
                ${siblings.map(s =>
                    `<li onclick="openDrawer(${s.id})">
                        <code>${escapeHtml(s.cve_id || '')}</code>
                        <span class="severity-${(s.severity||'medium').toLowerCase()} sev-mini">${escapeHtml((s.severity||'medium').toUpperCase())}</span>
                        <span class="muted">${escapeHtml(s.fixed_version || 'no fix')}</span>
                    </li>`
                ).join('')}
            </ul>
        </section>` : '';

    const summaryBlock = rem.summary
        ? `<p class="drawer-desc">${escapeHtml(rem.summary)}</p>`
        : '<p class="drawer-desc muted">No description available.</p>';
    const details = rem.details
        ? `<section class="drawer-section">
              <h3>Details</h3>
              <p class="drawer-desc">${escapeHtml(rem.details)}</p>
           </section>` : '';
    const errorBlock = rem.error_message
        ? `<div class="drawer-error"><strong>Error:</strong> ${escapeHtml(rem.error_message)}</div>`
        : '';

    document.getElementById('drawer-body').innerHTML = `
        <div class="drawer-meta">
            <span class="severity-${sev} sev-pill">${sevLabel}</span>
            <span class="badge badge-${status}">${statusText}</span>
            ${rem.source ? `<span class="source-tag">source: ${escapeHtml(rem.source)}</span>` : ''}
        </div>

        ${renderStepper(status)}

        <section class="drawer-section">
            <h3>Summary</h3>
            ${summaryBlock}
        </section>

        ${details}

        <section class="drawer-section">
            <h3>Vulnerability</h3>
            <dl class="drawer-dl">
                <dt>CVE</dt><dd><code>${escapeHtml(rem.cve_id || '—')}</code></dd>
                <dt>Aliases</dt><dd>${aliasRow}</dd>
                <dt>Package</dt><dd><code>${escapeHtml(rem.package || '—')}</code></dd>
                <dt>Installed</dt><dd><code>${escapeHtml(rem.version || '—')}</code></dd>
                <dt>Fixed in</dt><dd><code>${escapeHtml(rem.fixed_version || 'N/A')}</code></dd>
                <dt>Ecosystem</dt><dd>${escapeHtml(rem.ecosystem || 'PyPI')}</dd>
                <dt>Severity</dt><dd>${sevLabel}</dd>
                <dt>Advisory</dt><dd>${referenceRow}</dd>
            </dl>
        </section>

        ${siblingsBlock}

        <section class="drawer-section">
            <h3>Lifecycle</h3>
            <dl class="drawer-dl">
                <dt>Repo</dt><dd>${escapeHtml(rem.repo_name || '—')}</dd>
                <dt>Status</dt><dd>${statusText}</dd>
                <dt>Created</dt><dd>${rem.created_at ? timeAgo(rem.created_at) : '—'}</dd>
                <dt>Updated</dt><dd>${rem.updated_at ? timeAgo(rem.updated_at) : '—'}</dd>
            </dl>
        </section>

        <section class="drawer-section">
            <h3>Links</h3>
            <ul class="drawer-links">
                <li><span class="muted-label">GitHub issue:</span> ${issueRow}</li>
                <li><span class="muted-label">Devin session:</span> ${sessionRow}</li>
                <li><span class="muted-label">Pull request:</span> ${prRow}</li>
            </ul>
        </section>

        ${errorBlock}
    `;

    document.getElementById('drawer').classList.add('open');
    document.getElementById('drawer-overlay').classList.add('open');
    document.getElementById('drawer').setAttribute('aria-hidden', 'false');
}

function closeDrawer() {
    document.getElementById('drawer').classList.remove('open');
    document.getElementById('drawer-overlay').classList.remove('open');
    document.getElementById('drawer').setAttribute('aria-hidden', 'true');
}

function escapeHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

document.addEventListener('keydown', e => {
    if (e.key === 'Escape') closeDrawer();
});

function filterRem(filter) {
    currentFilter = filter;
    document.querySelectorAll('.tab').forEach(t => {
        t.classList.toggle('active', t.dataset.filter === filter);
    });
    renderRemediations();
}

// ── Helpers ──────────────────────────────────────────────────────

function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
}

function toggleActive(id, active) {
    const el = document.getElementById(id);
    if (!el) return;
    if (active) el.classList.add('active');
    else el.classList.remove('active');
}

function timeAgo(iso) {
    const diff = (Date.now() - new Date(iso + 'Z').getTime()) / 1000;
    if (diff < 60) return `${Math.floor(diff)}s ago`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
}

function addLog(msg, level = 'info') {
    const container = document.getElementById('event-log');
    const entry = document.createElement('div');
    entry.className = `timeline-entry t-${level}`;
    const time = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    entry.innerHTML = `<span class="t-time">${time}</span><span class="t-dot"></span><span class="t-msg">${msg}</span>`;
    container.prepend(entry);
    while (container.children.length > 50) container.removeChild(container.lastChild);
}

// ── Actions ──────────────────────────────────────────────────────

async function runPipeline() {
    addLog('Triggering full pipeline...', 'info');
    try {
        const res = await fetch('/api/run', { method: 'POST' });
        const data = await res.json();
        addLog(`Pipeline started for ${data.repo || 'default repo'}`, 'success');
    } catch (e) {
        addLog(`Failed to start pipeline: ${e.message}`, 'error');
    }
    setTimeout(refreshData, 3000);
}

async function refreshData() {
    const [metrics, repos, rems, sessions] = await Promise.all([
        fetchJSON('/api/metrics'),
        fetchJSON('/api/repos'),
        fetchJSON('/api/remediations'),
        fetchJSON('/api/sessions/status'),
    ]);
    updateMetrics(metrics);
    updateRepos(repos);
    updateRemediations(rems);
    updateSessions(sessions);
}

// ── Polling ──────────────────────────────────────────────────────

let prevVulnCount = 0;
let prevRemCount = 0;
let prevInProgressCount = 0;

// ── Session Telemetry ────────────────────────────────────────────

function updateSessions(sessions) {
    const tbody = document.getElementById('sessions-body');
    const countEl = document.getElementById('session-count');
    if (!sessions || sessions.length === 0) {
        if (countEl) countEl.textContent = '0 active';
        if (tbody) tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No active sessions.</td></tr>';
        return;
    }
    if (countEl) countEl.textContent = `${sessions.length} active`;
    tbody.innerHTML = sessions.map(s => {
        const statusClass = s.status === 'running' ? 'badge-in_progress'
            : s.status === 'suspended' ? 'badge-skipped'
            : s.status === 'resuming' ? 'badge-in_progress'
            : 'badge-pending';
        return `<tr>
            <td><a href="${s.url}" target="_blank">${(s.session_id || '').substring(0, 10)}...</a></td>
            <td><code>${s.cve_id || '—'}</code></td>
            <td>${s.package || '—'}</td>
            <td><span class="badge ${statusClass}">${s.status}</span></td>
        </tr>`;
    }).join('');
}

async function poll() {
    await checkHealth();
    const [metrics, repos, rems, sessions] = await Promise.all([
        fetchJSON('/api/metrics'),
        fetchJSON('/api/repos'),
        fetchJSON('/api/remediations'),
        fetchJSON('/api/sessions/status'),
    ]);
    updateMetrics(metrics);
    updateRepos(repos);
    updateRemediations(rems);
    updateSessions(sessions);

    if (metrics) {
        if (metrics.total_vulnerabilities > prevVulnCount && prevVulnCount > 0)
            addLog(`${metrics.total_vulnerabilities - prevVulnCount} new vulnerability(s) found`, 'warn');
        prevVulnCount = metrics.total_vulnerabilities;

        const totalRem = (metrics.remediations_pending || 0)
            + (metrics.remediations_in_progress || 0)
            + (metrics.remediations_pr_ready || 0)
            + (metrics.remediations_succeeded || 0)
            + (metrics.remediations_failed || 0);
        if (totalRem > prevRemCount && prevRemCount > 0)
            addLog(`${totalRem - prevRemCount} new remediation(s) queued`, 'success');
        prevRemCount = totalRem;

        // Only log the working banner when the count actually changes,
        // otherwise it floods the timeline on every poll.
        if ((metrics.remediations_in_progress || 0) !== prevInProgressCount) {
            if ((metrics.remediations_in_progress || 0) > 0)
                addLog(`${metrics.remediations_in_progress} Devin session(s) working`, 'info');
            prevInProgressCount = metrics.remediations_in_progress || 0;
        }
    }
}

poll();
setInterval(poll, POLL_INTERVAL);
