// SPDX-License-Identifier: Apache-2.0
// Copyright 2022-2026 Kaan Gültekin
/* Web controls and evidence inspector. Opening a report never replays probes. */
(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const escape = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
  const severity = value => ['high','medium','low','info'].includes(value) ? value : 'info';
  const confidence = value => ['candidate','advisory','observation'].includes(value) ? value : 'observation';
  const pending = {};
  const renderedPanels = new WeakMap();
  const limitLabel = key => window.i18n.t('web.limit.' + key);
  // The check names come from the server catalog in English; the dictionary has the translation of each known one.
  const checkLabel = (key, label) => { const id = 'web.check.' + key; const text = window.i18n.t(id); return text === id ? label : text; };
  const speedLabel = index => window.i18n.t('web.speed.' + index);
  let resumeJob = null, resumeBusy = false;
  let catalog = null, offline = false, rows = [], jobs = [], busy = false;
  let severityFilter = '';
  let selected = null, detailRevision = 0, pocRevision = 0, detailBusy = false, displayedPoc = '', activePanel = 'overview', opened = '';

  async function request(url, options) {
    const response = await fetch(url, options);
    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error((body.code ? window.i18n.tErrorCode(body.code, body.error) : body.error) || window.i18n.t('toast.request_failed', {status: response.status}));
    }
    return response;
  }
  const json = async (url, options) => (await request(url, options)).json();
  function notify(message, ok = true) { if (typeof toast === 'function') toast(message, ok); }
  const endpoint = row => `/api/web/findings/${encodeURIComponent(row.scan_id)}/${encodeURIComponent(row.id)}`;
  const word = (text, tone = '') => `<span${tone ? ` class="${escape(tone)}"` : ''}>${escape(text)}</span>`;
  const severityText = value => window.i18n.t('web.' + severity(value));
  const confidenceText = value => window.i18n.t('web.confidence_' + confidence(value));
  const verificationText = value => ['running','reproduced','not_reproduced','inconclusive','needs_input'].includes(value) ? window.i18n.t('web.verification_' + value) : value;
  const pretty = value => JSON.stringify(value, null, 2);
  function safeReference(ref) {
    try {
      const url = new URL(ref.url);
      if (!['https:','http:'].includes(url.protocol)) return '';
      return `<a href="${escape(url.href)}" target="_blank" rel="noopener noreferrer">${escape(ref.title)}</a>`;
    } catch (_) { return ''; }
  }

  function renderDisclosurePanel(node, markup, scope, rememberMissingChoices = false) {
    const previous = renderedPanels.get(node);
    const sameScope = previous?.scope === scope;
    // Polls must not replace unchanged DOM, including a user's selection and focus.
    if (sameScope && previous.markup === markup) return;
    // A new verification briefly omits its exchanges while the replay is running.
    const choices = sameScope && rememberMissingChoices ? new Map(previous.choices) : new Map();
    if (sameScope) node.querySelectorAll('details[data-web-disclosure]').forEach(detail => {
      choices.set(detail.dataset.webDisclosure, detail.open);
    });
    const at = document.activeElement, held = at && node.contains?.(at), key = held && at.closest('details[data-web-disclosure]')?.dataset.webDisclosure;
    node.innerHTML = markup;
    if (sameScope) node.querySelectorAll('details[data-web-disclosure]').forEach(detail => {
      if (choices.has(detail.dataset.webDisclosure)) detail.open = choices.get(detail.dataset.webDisclosure);
    });
    const kept = key && [...node.querySelectorAll('details[data-web-disclosure]')].find(detail => detail.dataset.webDisclosure === key);
    if (held) (kept ? kept.querySelector('summary') : node.closest('.p'))?.focus({preventScroll: true});
    renderedPanels.set(node, {scope, markup, choices});
  }
  // The finding list and its chips are drawn again every few seconds; an unchanged one stays, and focus is handed back.
  const drawn = {};
  function draw(id, markup) {
    if (drawn[id] === markup) return;
    drawn[id] = markup;
    const node = $(id), key = node.contains?.(document.activeElement) ? document.activeElement.dataset.key : '';
    node.innerHTML = markup;
    if (key) [...node.querySelectorAll('[data-key]')].find(item => item.dataset.key === key)?.focus();
  }
  const findingScope = row => `${detailRevision}:${endpoint(row)}`;

  function limitFields(prefix) {
    return Object.entries(catalog.limits).map(([key,bounds]) => `<label>${escape(limitLabel(key))}${key === 'speed'
      ? `<select id="${prefix}-web-limit-speed">${[0,1,2,3,4,5].map(index => `<option value="${index}">${escape(speedLabel(index))}</option>`).join('')}</select>`
      : `<input id="${prefix}-web-limit-${escape(key)}" type="number" step="1" min="${bounds[1]}" max="${bounds[2]}">`}</label>`).join('');
  }

  function mount(prefix) {
    const root = $(`${prefix}-web-controls`);
    if (!root || !catalog) return;
    const t = window.i18n.t;
    const preset = name => `<button type="button" class="q" data-web-action="preset" data-prefix="${prefix}" data-preset="${name}">${escape(t('web.preset_' + name))}</button>`;
    root.innerHTML = `<div class="fg">
      <h3>${escape(t('web.checks_title'))}</h3>
      <label class="ck"><input type="checkbox" id="${prefix}-web-enabled"><span>${escape(t('web.enable_checks'))} <span class="mu" id="${prefix}-web-count"></span></span></label>
      <label class="fr opt scope"><span>${escape(t('web.scan_scope_label'))}</span><select id="${prefix}-web-scope"><option value="network">${escape(t('web.scope_network'))}</option><option value="web">${escape(t('web.scope_web_only'))}</option></select></label>
      <p class="web-control-warning" id="${prefix}-web-warning" hidden></p>
      <div class="web-fields opt"><div class="web-presets" role="group" aria-label="${escape(t('web.select_checks'))}">${['all','light','none'].map(preset).join('')}</div>
        <div class="web-check-grid">${Object.entries(catalog.checks).map(([key,label]) => `<label class="ck"><input type="checkbox" id="${prefix}-web-check-${escape(key)}"><span>${escape(checkLabel(key, label))}</span></label>`).join('')}</div></div>
      </div>
      <div class="fg opt"><h3>${escape(t('web.speed_limits_crawl'))}</h3>
        <div class="web-fields"><div class="web-limit-grid">${limitFields(prefix)}</div><p class="s-row-hint">${escape(t('web.speed_note'))}</p>
          <label class="ck web-insecure-tls"><input type="checkbox" id="${prefix}-web-insecure-tls"><span>${escape(t('web.insecure_tls'))}</span></label>
          <p class="s-row-hint">${escape(t('web.insecure_tls_note'))}</p></div>
      </div>`;
    setControls(prefix, pending[prefix] || {});
  }
  function setControls(prefix, config = {}) {
    pending[prefix] = config;
    if (!catalog || !$(`${prefix}-web-enabled`)) return;
    const controls = config.web_options || {};
    $(`${prefix}-web-enabled`).checked = config.scan_web === true;
    $(`${prefix}-web-scope`).value = config.scan_ports === false ? 'web' : 'network';
    Object.keys(catalog.checks).forEach(key => { $(`${prefix}-web-check-${key}`).checked = controls.checks?.[key] ?? catalog.defaults.checks[key]; });
    Object.keys(catalog.limits).forEach(key => { $(`${prefix}-web-limit-${key}`).value = controls[key] ?? catalog.defaults[key]; });
    $(`${prefix}-web-insecure-tls`).checked = (controls.verify_tls ?? catalog.defaults.verify_tls) === false;
    syncControls(prefix);
  }
  function sourceOffline(prefix) { return offline || $(`${prefix}-vuln-source`)?.value === 'offline'; }
  function syncControls(prefix) {
    const enabled = $(`${prefix}-web-enabled`);
    if (!enabled || !catalog) return;
    const blocked = sourceOffline(prefix);
    const webOnly = $(`${prefix}-web-scope`).value === 'web';
    if ($(`${prefix}-network-controls`)) $(`${prefix}-network-controls`).hidden = webOnly;
    enabled.disabled = blocked;
    const count = Object.keys(catalog.checks).filter(key => $(`${prefix}-web-check-${key}`).checked).length;
    $(`${prefix}-web-count`).textContent = window.i18n.t('web.checks_selected', {count, total: Object.keys(catalog.checks).length});
    const warning = $(`${prefix}-web-warning`);
    warning.hidden = !blocked;
    warning.textContent = window.i18n.t('web.offline_warning');
    $(`${prefix}-web-controls`).querySelectorAll('.web-fields input, .web-fields select, .web-fields button').forEach(node => { node.disabled = blocked || !enabled.checked; });
    if (prefix !== 'f') return;
    $('f-target').placeholder = webOnly ? window.i18n.t('scan.target_placeholder_web') : window.i18n.t('scan.target_placeholder_network');
    // A website scan runs no Nmap. The scope select, otherwise under "All options", stays in view to switch back.
    $('f-command').hidden = webOnly;
    $('scan-form').classList.toggle('only-web', webOnly);
  }
  const validLimit = (raw, bounds) => /^\d+$/.test(raw) && Number(raw) >= bounds[1] && Number(raw) <= bounds[2];
  function readControls(prefix) {
    if (!catalog || !$(`${prefix}-web-enabled`)) return {};
    const webOnly = $(`${prefix}-web-scope`).value === 'web';
    const scanWeb = $(`${prefix}-web-enabled`).checked && (prefix === 'pf' || !sourceOffline(prefix));
    const options = {checks:{}, verify_tls: !$(`${prefix}-web-insecure-tls`).checked};
    Object.keys(catalog.checks).forEach(key => { options.checks[key] = $(`${prefix}-web-check-${key}`).checked; });
    Object.entries(catalog.limits).forEach(([key,bounds]) => {
      const raw = $(`${prefix}-web-limit-${key}`).value;
      // The server checks the limits of a network scan too, but its fields are disabled: do not let a wrong one block the scan.
      options[key] = scanWeb || validLimit(raw, bounds) ? raw : catalog.defaults[key];
    });
    return {scan_web: scanWeb,
      scan_ports: !webOnly, web_options:options, ...(webOnly ? {scan_vulns:false,skip_discovery:true} : {})};
  }
  // What is wrong with the controls, and the id of the field when it is the value of one; null when nothing is.
  function validateControls(prefix) {
    if (!catalog) return pending[prefix]?.scan_web ? {message: window.i18n.t('toast.web_controls_not_loaded')} : null;
    const controls = readControls(prefix);
    if (prefix === 'f' && controls.scan_ports === false && sourceOffline(prefix)) return {message: window.i18n.t('toast.web_only_requires_online')};
    if (!controls.scan_ports && !controls.scan_web) return {message: window.i18n.t('toast.enable_web_for_website_scan')};
    if (!controls.scan_web) return null;
    if (!Object.values(controls.web_options.checks).some(Boolean)) return {message: window.i18n.t('toast.select_at_least_one_check')};
    for (const [key, bounds] of Object.entries(catalog.limits)) {
      if (!validLimit(controls.web_options[key], bounds)) return {field: `${prefix}-web-limit-${key}`,
        message: window.i18n.t('toast.limit_out_of_range', {label: limitLabel(key), min: bounds[1], max: bounds[2]})};
    }
    return null;
  }
  function setOffline(value) {
    offline = !!value;
    if ($('web-offline-note')) $('web-offline-note').hidden = !offline;
    ['f','pf'].forEach(syncControls);
    if (selected) renderVerification(selected);
  }

  async function resume(scanId) {
    try {
      resumeJob = await json(`/api/scans/${encodeURIComponent(scanId)}`);
      if (!resumeJob.can_resume) throw new Error(window.i18n.t('toast.scan_already_running_or_completed'));
      if (offline && resumeJob.config?.scan_web) throw new Error(window.i18n.t('toast.web_checks_disabled_offline'));
      $('scan-resume-target').textContent = resumeJob.target;
      $('scan-resume-limits').hidden = !resumeJob.config?.scan_web;
      if (resumeJob.config?.scan_web) {
        if (!catalog) throw new Error(window.i18n.t('toast.web_controls_not_loaded_short'));
        $('scan-resume-limits').innerHTML = limitFields('rs');
        const controls = resumeJob.resume_web_options || resumeJob.config.web_options || {};
        Object.keys(catalog.limits).forEach(key => { $(`rs-web-limit-${key}`).value = controls[key] ?? catalog.defaults[key]; });
      }
      $('scan-resume-submit').disabled = false;
      $('scan-resume-error').textContent = '';
      $('scan-resume-dialog').showModal();
    } catch (error) { notify(window.i18n.t('toast.could_not_resume_scan', {detail: error.message}),false); }
  }
  async function submitResume() {
    if (!resumeJob || resumeBusy) return;
    const problem = $('scan-resume-error');  // a toast is behind the dialog
    problem.textContent = '';
    const body = {};
    if (resumeJob.config?.scan_web) {
      body.web_options = {};
      for (const [key,bounds] of Object.entries(catalog.limits)) {
        const raw = String($(`rs-web-limit-${key}`).value);
        if (!validLimit(raw, bounds)) {
          problem.textContent = window.i18n.t('toast.limit_out_of_range', {label: limitLabel(key), min: bounds[1], max: bounds[2]});
          $(`rs-web-limit-${key}`).focus(); return;
        }
        body.web_options[key] = Number(raw);
      }
    }
    resumeBusy = true; $('scan-resume-submit').disabled = true;
    try {
      await json(`/api/scans/${encodeURIComponent(resumeJob.id)}/resume`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      $('scan-resume-dialog').close(); notify(window.i18n.t('toast.scan_resumed'));
      await refresh(); if (typeof pollNow === 'function') await pollNow();
    } catch (error) { problem.textContent = window.i18n.t('toast.could_not_resume_scan', {detail: error.message}); }
    finally { resumeBusy = false; $('scan-resume-submit').disabled = false; }
  }

  function searchedRows() {
    const search = $('web-search').value.trim().toLowerCase();
    return rows.filter(row => (!$('web-confidence').value || confidence(row.confidence) === $('web-confidence').value)
      && (!$('web-scan-filter').value || row.scan_id === $('web-scan-filter').value)
      && (!search || [row.title,row.type,row.url,row.host,row.parameter,row.evidence].join(' ').toLowerCase().includes(search)));
  }
  const worstFirst = (a, b) => ({high:0,medium:1,low:2,info:3}[severity(a.severity)] - {high:0,medium:1,low:2,info:3}[severity(b.severity)])
    || ({candidate:0,advisory:1,observation:2}[confidence(a.confidence)] - {candidate:0,advisory:1,observation:2}[confidence(b.confidence)])
    || (Date.parse(b.observed_at) || 0) - (Date.parse(a.observed_at) || 0);
  function filteredRows() {
    return searchedRows().filter(row => !severityFilter || severity(row.severity) === severityFilter).sort(worstFirst);
  }
  // The evidence tells findings of one kind at one address apart; the age tells the scans apart when more than one is listed.
  function rowHtml(row, withAge) {
    const t = window.i18n.t;
    const age = withAge && typeof timeAgo === 'function' ? timeAgo(row.observed_at) : '';
    const state = row.verification?.status === 'reproduced' ? word(t('web.evidence_reproduced'), 'gr') : word(confidenceText(row.confidence), 'mu');
    return `<span class="sc"><span class="bl" aria-hidden="true"><i class="k-${severity(row.severity)}"></i></span>${word(severityText(row.severity), 't-' + severity(row.severity))}</span>`
      + `<span>${word(row.title || row.type)}${word(row.url + (row.parameter ? t('web.detail_parameter', {parameter: row.parameter}) : ''), 'mu')}${row.evidence ? `<span class="mu ev" title="${escape(row.evidence)}">${escape(row.evidence)}</span>` : ''}</span>`
      + `<span>${state}${age ? `<span class="mu" title="${escape(t('web.scan_pill', {id: row.scan_id.slice(0,8)}))}">${escape(age)}</span>` : ''}</span>`;
  }
  function coverageRow(tone, mark, title, note) {
    return `<span class="${tone}" aria-hidden="true">${mark}</span><span>${escape(title)}</span><span class="mu">${escape(note)}</span>`;
  }
  function render() {
    const visible = filteredRows(), scanFilter = $('web-scan-filter').value, manyScans = new Set(visible.map(row => row.scan_id)).size > 1;
    const scopedJobs = jobs.filter(job => job.config?.scan_web && (!scanFilter || job.id === scanFilter));
    $('badge-web').textContent = rows.length;
    $('badge-web').classList.toggle('show', rows.length > 0);
    const t = window.i18n.t, searched = searchedRows();
    $('web-export').hidden = !rows.length && !scopedJobs.length;
    draw('web-chips', ['', 'high', 'medium', 'low', 'info'].map(key => `<button type="button" class="q" data-key="${key || 'all'}" data-web-action="severity" data-severity="${key}" aria-pressed="${severityFilter === key}">${escape(key ? severityText(key) : t('host.filter_all'))} ${searched.filter(row => !key || severity(row.severity) === key).length}</button>`).join(''));
    $('web-result-count').textContent = rows.length ? t('web.result_count', {shown: visible.length, total: rows.length}) : '';
    $('web-empty').hidden = !!visible.length;
    $('web-empty-title').textContent = rows.length ? t('web.empty_no_match_title') : scopedJobs.length ? t('web.empty_no_findings_title') : t('web.empty_title');
    $('web-empty-hint').textContent = rows.length ? t('web.empty_no_match_hint') : scopedJobs.length ? t('web.empty_no_findings_hint') : t('web.empty_hint');
    draw('web-findings-list', visible.map(row => `<button type="button" class="tr w" data-key="${escape(`${row.scan_id} ${row.id}`)}" data-web-action="open" data-scan="${escape(row.scan_id)}" data-id="${escape(row.id)}" aria-pressed="${opened === `${row.scan_id}/${row.id}`}">${rowHtml(row, manyScans)}</button>`).join(''));
    $('web-coverage-none').hidden = scopedJobs.length > 0;
    renderDisclosurePanel($('web-coverage'), scopedJobs.map(job => {
      const coverage = job.web_coverage || [], active = ['running','stopping'].includes(job.status);
      const resumeButton = job.can_resume ? `<button type="button" class="btn btn-sm cov-resume" data-web-action="resume" data-scan="${escape(job.id)}" ${offline ? 'disabled' : ''}>${escape(t('web.resume_scan'))}</button>` : '';
      if (!coverage.length) return `<div class="cov cov-line">${coverageRow(active ? 'cy on' : 'or', active ? '[*]' : '[!]', job.target, t('scan_status.' + job.status) + (job.status === 'completed' ? t('web.coverage_not_recorded') : ''))}</div>${resumeButton}`;
      return coverage.map(item => {
        const incomplete = item.status !== 'completed';
        const checks = Object.entries(item.controls?.checks || {}).filter(([,enabled]) => enabled).map(([key]) => checkLabel(key, catalog?.checks[key] || key));
        const issues = item.issues || [];
        const note = `${incomplete ? t('scan_status.' + item.status) : t('web.checked')}, ${t('web.requests_count', {count: (item.total_requests ?? item.requests ?? 0).toLocaleString(window.i18n.getLang())})}${item.attempts > 1 ? t('web.over_attempts', {count: item.attempts}) : ''}`;
        return `<details class="cov" data-web-disclosure="${escape(JSON.stringify([job.id,item.host,item.endpoint || item.target]))}"><summary>${coverageRow(incomplete ? 'or' : 'gr', incomplete ? '[!]' : '[+]', item.endpoint || item.target, note)}</summary><ul>${checks.length ? `<li>${escape(t('web.enabled_checks', {checks: checks.join(', ')}))}</li>` : ''}${issues.map(issue => `<li>${escape(issue)}</li>`).join('')}${!issues.length ? `<li>${escape(t('web.coverage_complete'))}</li>` : ''}</ul></details>`;
      }).join('') + resumeButton;
    }).join(''), 'coverage');
    if (typeof renderSide === 'function') renderSide();  // the host detail lists the findings of its host
  }
  async function refresh() {
    if (busy) return;
    busy = true;
    try {
      [rows,jobs] = await Promise.all([json('/api/web/findings'),json('/api/scans')]);
      const filter = $('web-scan-filter'), previous = filter.value;
      draw('web-scan-filter', `<option value="">${escape(window.i18n.t('web.all_scans'))}</option>` + jobs.filter(job => job.config?.scan_web || job.web_finding_count).map(job => `<option value="${escape(job.id)}">${escape(job.target)} #${escape(job.id.slice(0,8))}</option>`).join(''));
      const kept = jobs.some(job => job.id === previous) ? previous : '';
      if (filter.value !== kept) filter.value = kept;
      render();
      const updated = selected && rows.find(row => row.id === selected.id && row.scan_id === selected.scan_id);
      if (selected && !detailBusy
          && (selected.verification?.status === 'running' || pretty(updated?.verification) !== pretty(selected.verification))) await refreshDetail();
    } catch (error) {
      $('web-result-count').textContent = window.i18n.t('toast.could_not_refresh_findings', {detail: error.message});
    } finally { busy = false; }
  }
  function part(key, value) { return `<section><h3>${escape(window.i18n.t(key))}</h3><p>${escape(value || window.i18n.t('web.not_recorded'))}</p></section>`; }
  function renderDetail(row) {
    const info = row.details || {}, t = window.i18n.t;
    $('web-detail-title').textContent = info.title || row.type;
    $('web-detail-url').textContent = `${row.url}${row.parameter ? t('web.detail_parameter', {parameter: row.parameter}) : ''}`;
    $('web-detail-badges').innerHTML = word(severityText(row.severity), 't-' + severity(row.severity)) + word(confidenceText(row.confidence)) + (row.verification?.status === 'reproduced' ? word(t('web.evidence_reproduced'), 'gr') : '')
      + (info.cwe ? word(info.cwe, 'mu') : '') + word(t('web.scan_pill', {id: row.scan_id.slice(0,8)}), 'mu');
    $('web-panel-overview').innerHTML = part('web.observed_evidence', row.evidence) + part('web.detection', info.detection) + part('web.impact', info.impact) + part('web.remediation', info.remediation) + part('web.limitations', info.limitations)
      + `<section><h3>${escape(t('web.verification_steps'))}</h3><ol>${(info.verification_steps || []).map(step => `<li>${escape(step)}</li>`).join('')}</ol></section><section><h3>${escape(t('web.references'))}</h3>${(info.references || []).map(safeReference).join('')}</section><p class="mu prose">${escape(t('web.observed_host', {time: row.observed_at ? window.i18n.dateTime(row.observed_at) : t('web.time_not_recorded'), host: row.host}))}</p>`;
    const observations = row.observations || [];
    renderDisclosurePanel($('web-panel-evidence'), observations.map((record,index) => {
      const req = record.request || {}, res = record.response || {};
      return `<details class="web-request" data-web-disclosure="observation-${index}"${index === 0 ? ' open' : ''}><summary>${word(req.role || t('web.probe_role'), 'mu')} ${escape(req.method)} <span class="web-request-uri">${escape(req.url)}</span> ${word(`HTTP ${res.status}`, 'cy')}</summary><pre>${escape(pretty({request:req,response:res,phase:record.phase}))}</pre></details>`;
    }).join('') + (observations.length ? '' : `<p class="mu prose">${escape(t('web.no_exchanges'))}</p>`)
      + (row.reproduction?.certificate ? `<details class="web-request" data-web-disclosure="certificate" open><summary>${escape(t('web.certificate_metadata'))}</summary><pre>${escape(pretty(row.reproduction.certificate))}</pre></details>` : '')
      + `<details class="web-request" data-web-disclosure="complete-finding"><summary>${escape(t('web.complete_finding'))}</summary><pre>${escape(pretty(row))}</pre></details><p class="mu prose">${escape(t('web.evidence_note'))}</p>`, findingScope(row));
    renderVerification(row);
  }
  function replayBlocked(row) {
    if (offline) return window.i18n.t('web.replay_blocked_offline_server');
    const job = jobs.find(item => item.id === row.scan_id);
    if (job?.config?.vulnerability_source === 'offline') return window.i18n.t('web.replay_blocked_offline_source');
    if (!row.type.startsWith('TLS_') && pretty(row.reproduction || {}).includes('REDACTED')) return window.i18n.t('web.replay_blocked_redacted');
    return '';
  }
  function renderVerification(row) {
    const result = row.verification || {}, blocked = replayBlocked(row);
    const button = $('web-verify-button');
    button.disabled = !!blocked || result.status === 'running';
    button.textContent = result.status === 'running' ? window.i18n.t('web.verifying') : window.i18n.t('web.verify_button');
    button.title = blocked || window.i18n.t('web.verify_title_hint');
    const node = $('web-verification-result');
    node.className = `web-verification-result ${result.status === 'reproduced' ? 'reproduced' : ''}`;
    renderDisclosurePanel(node, `${blocked ? `<p>${escape(blocked)}</p>` : ''}${result.status ? `<strong>${escape(verificationText(result.status))}</strong> <span>${escape(result.summary)}</span>${result.checked_at ? `<p class="mu">${escape(window.i18n.dateTime(result.checked_at))}</p>` : ''}` : `<p>${escape(window.i18n.t('web.no_verification_yet'))}</p>`}<p class="mu">${escape(window.i18n.t('web.verification_disclaimer'))}</p>${result.observations?.length ? `<details class="web-request" data-web-disclosure="verification-exchanges"><summary>${escape(window.i18n.t('web.verification_exchanges', {count: result.observations.length}))}</summary><pre>${escape(pretty(result.observations))}</pre></details>` : ''}`, findingScope(row), true);
  }
  async function refreshDetail() {
    if (!selected) return;
    const row = selected, revision = detailRevision;
    detailBusy = true;
    try {
      const fresh = await json(endpoint(row));
      if (revision !== detailRevision) return;
      selected = fresh;
      renderDetail(fresh);
    } finally { detailBusy = false; }
  }
  async function openFinding(scanId, findingId) {
    const revision = ++detailRevision;
    opened = `${scanId}/${findingId}`;
    render();
    ++pocRevision;
    selected = null;
    displayedPoc = '';
    $('web-detail-title').textContent = window.i18n.t('web.loading_finding');
    $('web-detail-url').textContent = '';
    $('web-detail-badges').innerHTML = '';
    $('web-panel-overview').innerHTML = `<p class="mu">${escape(window.i18n.t('web.loading_evidence'))}</p>`;
    $('web-panel-evidence').innerHTML = '';
    $('web-poc-code').textContent = '';
    $('web-verification-result').textContent = '';
    $('web-poc-help').textContent = '';
    $('web-poc-download').removeAttribute('href');
    $('web-verify-button').disabled = true;
    panel('overview');
    $('web-detail').hidden = false;
    $('web-detail-none').hidden = true;
    $('p-finding').scrollIntoView({block:'nearest'});  // below the list in a small window
    try {
      const row = await json(endpoint({scan_id:scanId,id:findingId}));
      if (revision !== detailRevision) return;
      selected = row;
      renderDetail(row);
      const html = $('web-poc-format').querySelector('option[value="html"]');
      html.disabled = !['CORS','XSS'].includes(row.type);
      $('web-poc-format').value = 'python';
      if (activePanel === 'poc') loadPoc();
    } catch (error) { if (revision === detailRevision) $('web-panel-overview').textContent = error.message; }
  }
  function panel(name) {
    if (!['overview','evidence','poc'].includes(name)) return;
    activePanel = name;
    document.querySelectorAll('.web-detail-panel').forEach(node => { node.hidden = node.id !== `web-panel-${name}`; });
    document.querySelectorAll('[data-web-action="detail-tab"]').forEach(node => { node.setAttribute('aria-pressed', String(node.dataset.panel === name)); });
    if (name === 'poc' && selected) loadPoc();
  }
  async function loadPoc() {
    if (!selected) return;
    const revision = ++pocRevision, row = selected, format = $('web-poc-format').value;
    displayedPoc = '';
    $('web-poc-code').textContent = window.i18n.t('web.loading_poc');
    $('web-poc-download').removeAttribute('href');
    try {
      const url = endpoint(row) + '/poc?format=' + encodeURIComponent(format);
      const code = await (await request(url)).text();
      if (revision !== pocRevision) return;
      displayedPoc = code;
      $('web-poc-code').textContent = code;
      $('web-poc-download').href = url;
      const notes = {python:window.i18n.t('web.poc_note_python'),curl:window.i18n.t('web.poc_note_curl'),html:window.i18n.t('web.poc_note_html'),json:window.i18n.t('web.poc_note_json')};
      $('web-poc-help').textContent = notes[format];
    } catch (error) { if (revision === pocRevision) $('web-poc-code').textContent = error.message; }
  }
  async function verify() {
    if (!selected || replayBlocked(selected) || selected.verification?.status === 'running') return;
    const row = selected, revision = detailRevision;
    $('web-verify-button').disabled = true;
    try {
      await json(endpoint(row) + '/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
      if (revision === detailRevision) { selected.verification = {status:'running',summary:window.i18n.t('web.replaying')}; renderVerification(selected); }
      refresh();
    } catch (error) { notify(error.message,false); if (revision === detailRevision) renderVerification(selected); }
  }
  async function exportReport() {
    const visible = filteredRows();
    if (!visible.length) { notify(window.i18n.t('toast.no_matching_findings_to_export'),false); return; }
    try {
      const full = [];
      // Keep the inspector responsive and avoid flooding the dashboard server.
      for (let index = 0; index < visible.length; index += 4) full.push(...await Promise.all(visible.slice(index,index+4).map(row => json(endpoint(row)))));
      const scanIds = new Set(visible.map(row => row.scan_id));
      const report = {exported_at:new Date().toISOString(),scans:jobs.filter(job => scanIds.has(job.id)),web_findings:full};
      const url = URL.createObjectURL(new Blob([pretty(report)],{type:'application/json'}));
      const anchor = document.createElement('a'); anchor.href = url; anchor.download = `autopwn-web-report-${new Date().toISOString().slice(0,10)}.json`;
      document.body.appendChild(anchor); anchor.click(); anchor.remove(); setTimeout(() => URL.revokeObjectURL(url),1000);
      notify(window.i18n.t('toast.exported_findings', {count: full.length}));
    } catch (error) { notify(window.i18n.t('toast.could_not_export_report', {detail: error.message}),false); }
  }

  document.addEventListener('click', async event => {
    const node = event.target.closest('[data-web-action]');
    if (!node) return;
    const action = node.dataset.webAction;
    if (action === 'open') openFinding(node.dataset.scan,node.dataset.id);
    else if (action === 'severity') { severityFilter = node.dataset.severity; render(); }
    else if (action === 'detail-tab') panel(node.dataset.panel);
    else if (action === 'verify') verify();
    else if (action === 'export') exportReport();
    else if (action === 'resume') resume(node.dataset.scan);
    else if (action === 'resume-close') $('scan-resume-dialog').close();
    else if (action === 'resume-submit') submitResume();
    else if (action === 'copy-poc' && displayedPoc) {
      try { await navigator.clipboard.writeText(displayedPoc); notify(window.i18n.t('toast.poc_copied')); }
      catch (_) { notify(window.i18n.t('toast.clipboard_unavailable'),false); }
    } else if (action === 'preset' && catalog) {
      Object.keys(catalog.checks).forEach(key => { $(`${node.dataset.prefix}-web-check-${key}`).checked = node.dataset.preset === 'all' || (node.dataset.preset === 'light' && ['headers','tls'].includes(key)); });
      syncControls(node.dataset.prefix);
    } else if (action === 'configure') {
      if (!catalog) return;
      switchTab('scans');
      $('f-web-scope').value = 'web'; $('f-web-enabled').checked = true; syncControls('f');
      $('f-target').focus();
    }
  });
  document.addEventListener('change', event => {
    const id = event.target.id;
    if (id === 'web-poc-format') loadPoc();
    else if (['web-confidence','web-scan-filter'].includes(id)) render();
    else if (/^(f|pf)-(web-|vuln-source)/.test(id)) {
      const prefix = id.startsWith('pf-') ? 'pf' : 'f';
      if (id.endsWith('web-scope') && event.target.value === 'web') $(`${prefix}-web-enabled`).checked = true;
      syncControls(prefix);
    }
  });
  document.addEventListener('input', event => { if (event.target.id === 'web-search') render(); });
  document.addEventListener('DOMContentLoaded', async () => {
    try {
      catalog = await json('/api/web/catalog');
      ['f','pf'].forEach(mount); setOffline(catalog.offline); await refresh();
    } catch (error) { $('web-result-count').textContent = window.i18n.t('toast.could_not_load_web_controls', {detail: error.message}); }
    setInterval(() => { if (!document.hidden) refresh(); },5000);
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && catalog) refresh(); });
  // What the host detail shows about a host, and how it opens one of these findings ("scan id/finding id").
  const findingsFor = (host, scanId) => rows.filter(row => row.host === host && (!scanId || row.scan_id === scanId)).sort(worstFirst)
    .map(row => ({id: row.id, scan_id: row.scan_id, title: row.title || row.type, tone: severity(row.severity), label: severityText(row.severity)}));
  const open = key => openFinding(key.slice(0, key.indexOf('/')), key.slice(key.indexOf('/') + 1));
  window.webSecurity = {setControls,readControls,validateControls,setOffline,refresh,resume,findingsFor,open,severityText,confidenceText,verificationText};
})();
