/*
 * CloudTrace dashboard (Stage 15). Plain JavaScript, no framework, no build step, no internet.
 * It only calls the CloudTrace REST API on the same server, so everything it shows is exactly
 * what Postman would show. All data is inserted with textContent, never as HTML.
 */
(function () {
    'use strict';

    const state = { caseId: null, timeline: [], suspiciousIds: new Set() };
    const $ = (id) => document.getElementById(id);

    // ---- helpers -----------------------------------------------------------------------------

    /** Creates an element; children may be strings (added as text) or elements. */
    function el(tag, attrs, ...children) {
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([k, v]) => {
            if (v === null || v === undefined || v === false) return;
            if (k === 'class') node.className = v;
            else if (k === 'onclick') node.addEventListener('click', v);
            else node.setAttribute(k, v === true ? '' : v);
        });
        children.flat().forEach((c) => {
            if (c === null || c === undefined) return;
            node.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
        });
        return node;
    }

    function clear(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
        return node;
    }

    async function api(method, path, body, isForm) {
        const options = { method, headers: {} };
        if (body !== undefined) {
            if (isForm) {
                options.body = body;
            } else {
                options.headers['Content-Type'] = 'application/json';
                options.body = JSON.stringify(body);
            }
        }
        const response = await fetch(path, options);
        const text = await response.text();
        let json = null;
        try { json = text ? JSON.parse(text) : null; } catch (e) { json = null; }
        if (!response.ok) {
            const message = json && json.message ? json.message : 'HTTP ' + response.status;
            const error = new Error(message);
            error.status = response.status;
            throw error;
        }
        return json;
    }

    let toastTimer;
    function toast(message, isError) {
        const t = $('toast');
        t.textContent = message;
        t.className = 'toast' + (isError ? ' error' : '');
        t.hidden = false;
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => { t.hidden = true; }, isError ? 8000 : 4000);
    }

    function setBusy(message) {
        $('action-status').textContent = message || '';
        ['analyze-btn'].forEach((id) => { $(id).disabled = !!message; });
    }

    function time(iso) {
        return iso ? iso.replace('T', ' ').replace(/\.\d+/, '').replace('Z', ' UTC') : '-';
    }

    function sev(level) {
        return el('span', { class: 'sev sev-' + level }, level || '-');
    }

    function table(headers, rows) {
        return el('div', { class: 'table-wrap' },
            el('table', {},
                el('thead', {}, el('tr', {}, headers.map((h) => el('th', {}, h)))),
                el('tbody', {}, rows)));
    }

    // ---- header badges -----------------------------------------------------------------------

    async function loadStatus() {
        try {
            const h = await api('GET', '/api/health');
            $('health-badge').textContent = 'Server UP · ' + (h.databaseProduct || 'database') + ' ' + h.database;
            $('health-badge').className = 'badge ok';
        } catch (e) {
            $('health-badge').textContent = 'Server unreachable';
            $('health-badge').className = 'badge bad';
        }
        try {
            const a = await api('GET', '/api/aws/status');
            $('aws-badge').textContent = a.acquisitionEnabled ? 'AWS acquisition ON' : 'AWS acquisition off';
            $('aws-note').textContent = a.note + ' Credentials: ' + a.credentialsSource + '. Endpoint: ' + a.endpoint
                + '. API used: ' + a.apiCallsUsed.join(', ') + ' (read-only).';
        } catch (e) {
            $('aws-badge').textContent = 'AWS: not available';
        }
    }

    // ---- cases ---------------------------------------------------------------------------------

    async function loadCases() {
        const list = clear($('case-list'));
        const cases = await api('GET', '/api/cases');
        if (cases.length === 0) {
            list.appendChild(el('li', { class: 'muted' }, 'No cases yet.'));
        }
        cases.forEach((c) => {
            list.appendChild(el('li', {
                class: c.id === state.caseId ? 'selected' : null,
                'data-case-id': c.id,
                onclick: () => selectCase(c.id)
            }, el('div', { class: 'num' }, c.caseNumber), el('div', {}, c.caseName),
                el('div', { class: 'muted' }, c.investigator + ' · ' + c.status)));
        });
    }

    async function createCase(event) {
        event.preventDefault();
        const form = event.target;
        const data = Object.fromEntries(new FormData(form).entries());
        try {
            const created = await api('POST', '/api/cases', data);
            form.reset();
            toast('Created ' + created.caseNumber);
            await selectCase(created.id);
        } catch (e) {
            toast('Could not create the case: ' + e.message, true);
        }
    }

    async function selectCase(caseId) {
        state.caseId = caseId;
        $('empty-state').hidden = true;
        $('case-view').hidden = false;
        $('report-link').href = '/api/cases/' + caseId + '/report.pdf';
        await Promise.all([loadCases(), refreshCase()]);
    }

    // ---- case data -----------------------------------------------------------------------------

    async function refreshCase() {
        const id = state.caseId;
        const [c, summary, risk, evidence, timeline, findings, incidents] = await Promise.all([
            api('GET', '/api/cases/' + id),
            api('GET', '/api/cases/' + id + '/summary'),
            api('GET', '/api/cases/' + id + '/risk'),
            api('GET', '/api/cases/' + id + '/evidence'),
            api('GET', '/api/cases/' + id + '/timeline'),
            api('GET', '/api/cases/' + id + '/findings'),
            api('GET', '/api/cases/' + id + '/incidents')
        ]);
        state.timeline = timeline;
        state.suspiciousIds = new Set(findings.map((f) => f.eventId));

        $('case-number').textContent = c.caseNumber;
        $('case-name').textContent = c.caseName;
        $('case-meta').textContent = 'Investigator ' + c.investigator + ' · ' + c.status
            + (c.region ? ' · ' + c.region : '') + (c.suspectedUser ? ' · reported suspect ' + c.suspectedUser : '');
        clear($('case-risk')).append(
            el('div', { class: 'score sev-' + risk.riskLevel }, String(risk.riskScore)),
            el('div', {}, sev(risk.riskLevel), ' risk'));

        renderOverview(summary, risk);
        renderEvidence(evidence);
        renderTimeline();
        renderFindings(findings);
        renderIncidents(incidents);
        renderMitre(risk);
    }

    function renderOverview(s, risk) {
        const kpi = (value, label) => el('div', { class: 'kpi' },
            el('div', { class: 'value' }, String(value)), el('div', { class: 'label' }, label));
        const max = Math.max(1, ...Object.values(s.findingSeverityBreakdown));
        const bars = Object.entries(s.findingSeverityBreakdown).map(([level, count]) =>
            el('div', { class: 'bar-row' }, sev(level),
                el('div', { class: 'bar-track' },
                    el('div', { class: 'bar-fill bg-' + level, style: 'width:' + (100 * count / max) + '%' })),
                el('span', {}, String(count))));
        clear($('tab-overview')).append(
            el('div', { class: 'kpis' },
                kpi(s.evidenceCount, 'Evidence items'),
                kpi(s.eventCount, 'Normalized events'),
                kpi(s.suspiciousEventCount, 'Suspicious events'),
                kpi(s.findingCount, 'Findings'),
                kpi(s.incidentCount, 'Incidents'),
                kpi(risk.riskScore + ' ' + risk.riskLevel, 'Case risk')),
            el('p', {}, el('strong', {}, 'Risk basis: '), risk.basis),
            el('p', {}, el('strong', {}, 'Suspected principal: '), s.suspectedPrincipal || '-',
                el('span', { class: 'muted' }, ' (' + s.suspectedPrincipalBasis + ')')),
            el('h2', {}, 'Findings by severity'), el('div', { class: 'bars' }, bars),
            el('h2', { style: 'margin-top:14px' }, 'ATT&CK tactics observed'),
            el('div', { class: 'chips' }, s.tacticsObserved.length
                ? s.tacticsObserved.map((t) => el('span', { class: 'chip' }, t))
                : el('span', { class: 'muted' }, 'None yet. Run the analysis.')),
            el('h2', { style: 'margin-top:14px' }, 'Affected services'),
            el('div', { class: 'chips' }, s.affectedServices.map((t) => el('span', { class: 'chip' }, t))),
            el('ul', { class: 'muted' }, s.notes.map((n) => el('li', {}, n))));
    }

    function renderEvidence(items) {
        const tab = clear($('tab-evidence'));
        if (items.length === 0) {
            tab.appendChild(el('p', { class: 'muted' }, 'No evidence yet. Use "Upload evidence" above.'));
            return;
        }
        const rows = [];
        items.forEach((e) => {
            rows.push(el('tr', {},
                el('td', {}, e.evidenceNumber), el('td', {}, e.fileName), el('td', {}, e.evidenceType),
                el('td', {}, e.acquisitionMode), el('td', {}, time(e.acquiredAt)), el('td', {}, String(e.sizeBytes)),
                el('td', {}, el('strong', { class: e.integrityStatus === 'TAMPERED' || e.integrityStatus === 'MISSING'
                    ? 'sev sev-CRITICAL' : '' }, e.integrityStatus)),
                el('td', {}, el('button', { type: 'button', class: 'small', onclick: () => verify(e.id) }, 'Verify'))));
            rows.push(el('tr', { class: 'detail' }, el('td', { colspan: 8, class: 'hash' },
                'SHA-256 ' + e.sha256 + (e.sourceDetail ? '  ·  ' + e.sourceDetail : ''))));
        });
        tab.appendChild(table(['Evidence', 'File', 'Type', 'Mode', 'Acquired', 'Bytes', 'Integrity', ''], rows));
    }

    function renderTimeline() {
        const source = $('tl-source').value;
        const onlySuspicious = $('tl-suspicious').checked;
        const q = $('tl-search').value.trim().toLowerCase();
        const shown = state.timeline.filter((e) =>
            (!source || e.sourceType === source)
            && (!onlySuspicious || state.suspiciousIds.has(e.id))
            && (!q || [e.action, e.principal, e.sourceIp, e.service, e.resource]
                .some((v) => v && v.toLowerCase().includes(q))));
        $('tl-count').textContent = shown.length + ' of ' + state.timeline.length + ' events';
        const tableNode = clear($('tl-table'));
        tableNode.append(
            el('thead', {}, el('tr', {}, ['Time', 'Source', 'Service', 'Action', 'Principal', 'Source IP', 'Resource',
                'Record'].map((h) => el('th', {}, h)))),
            el('tbody', {}, shown.map((e) => el('tr', { class: state.suspiciousIds.has(e.id) ? 'suspicious' : null },
                el('td', {}, time(e.timestamp)), el('td', {}, e.sourceType), el('td', {}, e.service || '-'),
                el('td', {}, e.action), el('td', {}, e.principal || '-'), el('td', {}, e.sourceIp || '-'),
                el('td', {}, e.resource || '-'), el('td', {}, 'EV ' + e.evidenceId + ' #' + e.rawEventIndex)))));
    }

    function renderFindings(findings) {
        const tab = clear($('tab-findings'));
        if (findings.length === 0) {
            tab.appendChild(el('p', { class: 'muted' }, 'No findings. Upload evidence and run the analysis.'));
            return;
        }
        const sorted = findings.slice().sort((a, b) => b.riskScore - a.riskScore
            || (a.timestamp || '').localeCompare(b.timestamp || ''));
        const rows = [];
        sorted.forEach((f) => {
            rows.push(el('tr', {},
                el('td', {}, f.findingNumber), el('td', {}, f.ruleId), el('td', {}, f.title), el('td', {}, sev(f.severity)),
                el('td', {}, el('span', { class: 'sev sev-' + f.riskLevel }, f.riskScore + ' ' + f.riskLevel)),
                el('td', {}, time(f.timestamp)), el('td', {}, f.principal || '-'),
                el('td', {}, f.mitreUrl ? el('a', { href: f.mitreUrl, target: '_blank', rel: 'noopener' }, f.mitreTechniqueId)
                    : (f.mitreTechniqueId || '-')),
                el('td', {}, f.incidentId ? 'yes' : '-')));
            rows.push(el('tr', { class: 'detail' }, el('td', { colspan: 9 },
                f.reason + '  [' + f.evidenceNumber + ', rawEventIndex ' + f.rawEventIndex + ']')));
        });
        tab.append(el('p', { class: 'muted' }, 'Sorted by risk: review from the top.'),
            table(['Finding', 'Rule', 'Title', 'Severity', 'Risk', 'Time', 'Principal', 'MITRE', 'Incident'], rows));
    }

    function renderIncidents(incidents) {
        const tab = clear($('tab-incidents'));
        if (incidents.length === 0) {
            tab.appendChild(el('p', { class: 'muted' }, 'No incidents. Incidents appear when findings form a known pattern.'));
            return;
        }
        incidents.forEach((i) => {
            tab.appendChild(el('div', { class: 'incident sev-border-' + i.severity },
                el('h3', {}, i.incidentNumber + '  ' + i.classification),
                el('div', {}, sev(i.severity), ' · confidence ' + i.confidence + ' · risk ',
                    el('span', { class: 'sev sev-' + i.riskLevel }, i.riskScore + ' ' + i.riskLevel),
                    ' · principal ' + i.principal),
                el('div', { class: 'muted' }, time(i.firstEventAt) + ' to ' + time(i.lastEventAt) + ' · ' + i.status),
                el('div', { class: 'chips', style: 'margin:6px 0' }, i.tactics.map((t) => el('span', { class: 'chip' }, t))),
                el('p', {}, i.reason),
                table(['Finding', 'Rule', 'Title', 'Severity', 'Time', 'Evidence', 'Record'],
                    i.linkedFindings.map((f) => el('tr', {},
                        el('td', {}, f.findingNumber), el('td', {}, f.ruleId), el('td', {}, f.title),
                        el('td', {}, sev(f.severity)), el('td', {}, time(f.timestamp)),
                        el('td', {}, f.evidenceNumber || '-'), el('td', {}, '#' + f.rawEventIndex))))));
        });
    }

    function renderMitre(risk) {
        const tab = clear($('tab-mitre'));
        tab.appendChild(el('p', { class: 'muted' }, 'Techniques checked on attack.mitre.org (' + risk.attackVersion
            + ', ' + risk.mitreCheckedOn + ').'));
        if (risk.tacticCoverage.length === 0) {
            tab.appendChild(el('p', { class: 'muted' }, 'No tactics observed yet.'));
        } else {
            tab.appendChild(table(['Tactic', 'Techniques', 'Findings'], risk.tacticCoverage.map((c) => el('tr', {},
                el('td', {}, el('strong', {}, c.tactic)),
                el('td', {}, c.techniques.map((t) => el('div', {}, t))),
                el('td', {}, c.findingNumbers.join(', '))))));
        }
        tab.appendChild(el('h2', { style: 'margin-top:14px' }, 'Risk formula'));
        tab.appendChild(el('ul', {}, risk.formula.map((f) => el('li', {}, f))));
    }

    // ---- actions -------------------------------------------------------------------------------

    async function upload(event) {
        const file = event.target.files[0];
        event.target.value = '';
        if (!file) return;
        const form = new FormData();
        form.append('file', file);
        setBusy('Uploading ' + file.name + '...');
        try {
            const e = await api('POST', '/api/cases/' + state.caseId + '/evidence', form, true);
            toast(e.evidenceNumber + ' preserved: ' + e.parsing.recordsParsed + ' of ' + e.parsing.recordsReceived
                + ' records parsed. Run the analysis next.');
            await refreshCase();
        } catch (e) {
            toast('Upload failed: ' + e.message, true);
        } finally {
            setBusy('');
        }
    }

    async function analyze() {
        setBusy('Analyzing...');
        try {
            const r = await api('POST', '/api/cases/' + state.caseId + '/analyze');
            toast('Analysis complete: ' + r.findingsCreated + ' findings, ' + r.incidentsCreated + ' incidents.');
            await refreshCase();
        } catch (e) {
            toast('Analysis failed: ' + e.message, true);
        } finally {
            setBusy('');
        }
    }

    async function verify(evidenceId) {
        try {
            const v = await api('POST', '/api/evidence/' + evidenceId + '/verify');
            toast(v.evidenceNumber + ': ' + v.integrityStatus + '. ' + v.message, v.integrityStatus !== 'VERIFIED');
            await refreshCase();
        } catch (e) {
            toast('Verify failed: ' + e.message, true);
        }
    }

    async function acquireAws(event) {
        event.preventDefault();
        const data = Object.fromEntries(new FormData(event.target).entries());
        Object.keys(data).forEach((k) => { if (data[k] === '') delete data[k]; });
        if (data.maxEvents) data.maxEvents = Number(data.maxEvents);
        setBusy('Calling AWS CloudTrail...');
        try {
            const e = await api('POST', '/api/cases/' + state.caseId + '/acquisitions/cloudtrail', data);
            toast(e.evidenceNumber + ' acquired from AWS: ' + e.parsing.recordsParsed + ' records.');
            await refreshCase();
        } catch (e) {
            toast('AWS acquisition: ' + e.message, true);
        } finally {
            setBusy('');
        }
    }

    function showTab(name) {
        document.querySelectorAll('.tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
        document.querySelectorAll('.tab').forEach((t) => { t.hidden = t.id !== 'tab-' + name; });
    }

    // ---- start ---------------------------------------------------------------------------------

    document.addEventListener('DOMContentLoaded', () => {
        $('case-form').addEventListener('submit', createCase);
        $('refresh-cases').addEventListener('click', () => loadCases());
        $('evidence-file').addEventListener('change', upload);
        $('analyze-btn').addEventListener('click', analyze);
        $('aws-form').addEventListener('submit', acquireAws);
        ['tl-source', 'tl-suspicious', 'tl-search'].forEach((id) => $(id).addEventListener('input', renderTimeline));
        document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.tab)));
        loadStatus();
        loadCases().catch((e) => toast('Could not load cases: ' + e.message, true));
    });
}());
