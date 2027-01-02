// SPDX-License-Identifier: Apache-2.0
// Copyright 2022-2026 Kaan Gültekin
// ── State ──────────────────────────────────────────────────────────────────────
let scans    = {};
let hosts    = {};
let profiles = {};
let schedules= {};
let selIp    = null;
let hostPicked = false;      // the operator picked the open host; otherwise it is chosen for them
let activeTab = 'scans';
let selScan  = '';           // the scan the operator picked; none picked shows the first of the list
let scanHosts = {};          // the hosts of the shown scan as that scan saw them (`hosts` has the latest of every scan)
let scanHostsOf = '';        // the scan that `scanHosts` belongs to, once it is loaded
let hostTab  = 'cves';
let selVuln  = '';
let dockOnly = false;
const views  = {scans: {sev: 'all', sort: 'ip'}, hosts: {sev: 'all', sort: 'ip'}};
let es       = null;
let pollT    = null;
let lastScansStr = '';
let lastHostsStr = '';
let pollBusy = false;
let pollAgain = false;  // a poll was asked for while one was running

// ── Utilities ──────────────────────────────────────────────────────────────────
function _buildNmapBase(target, mode, speed, to, technique, osDetection) {
  // Pick the scan type flag: user-selected technique replaces default -sS
  const scanType = technique || '-sS';
  // -O sits where the scanner puts it, between -Pn and -T, and only when OS detection is on.
  const os = osDetection ? ' -O' : '';
  let cmd = `nmap ${target} ${scanType} -sV --host-timeout ${to}s -Pn${os} -T ${speed}`;
  if (mode === 'evade') cmd += ' -f -g 53 --data-length 10';
  return cmd;
}
function _withNmapFlags(base, flags) {
  // The preview shows the arguments the scanner builds: its own base, then the structured flags once.
  const combined = flags.join(' ').trim();
  return combined ? `${base} ${combined}` : base;
}
// Seconds Nmap waits between two probes to a host at speeds 0, 1 and 2, where the default timeout ends a scan early.
const DEFAULT_TIMEOUT = 240, PROBE_DELAY = [300, 15, 0.4];
const MAX_TIMEOUT = 2147483;  // Nmap on Windows refuses more: it counts milliseconds in 32 bits
function probeTime(form) {
  // Nmap sends one probe at a time at these speeds, and a second one to every port that does not answer.
  const delay = PROBE_DELAY[document.getElementById(form + '-speed').value] || 0;
  const ports = document.getElementById(form + '-ports').value.trim();
  const count = !ports || portsError(ports) ? 1000 : ports.split(',').reduce((sum, range) => {
    const [first, last = first] = range.split('-').map(Number);
    return sum + last - first + 1;
  }, 0);
  return Math.min(MAX_TIMEOUT, Math.ceil(2 * count * delay));
}
function neededTimeout(form) { return Math.max(DEFAULT_TIMEOUT, probeTime(form)); }
// The timeout follows the speed and the ports until the user, or a saved profile, sets another value.
function adjustTimeout(form) {
  const field = document.getElementById(form + '-timeout');
  if (!field.value || field.value === (field.dataset.auto || String(DEFAULT_TIMEOUT))) field.value = String(neededTimeout(form));
  markAutoTimeout(form);
}
function markAutoTimeout(form) { document.getElementById(form + '-timeout').dataset.auto = String(neededTimeout(form)); }
function durationText(seconds) {
  const minutes = Math.ceil(seconds / 60);
  return [[Math.floor(minutes / 1440), 'time.unit_days'], [Math.floor(minutes / 60) % 24, 'time.unit_hours'], [minutes % 60, 'time.unit_minutes']]
    .filter(([n]) => n).map(([n, key]) => window.i18n.t(key, {n})).join(' ');
}
function updateTimeoutHint(form) {
  const speed = document.getElementById(form + '-speed').value;
  const needed = probeTime(form);
  const timeout = parseInt(document.getElementById(form + '-timeout').value) || DEFAULT_TIMEOUT;
  const hint = document.getElementById(form + '-timeout-hint-text');
  hint.hidden = needed <= DEFAULT_TIMEOUT ? timeout >= needed : timeout > needed;
  const text = hint.hidden ? '' : window.i18n.t(timeout === needed ? 'scan.timeout_adjusted' : 'scan.timeout_short',
    {speed, delay: PROBE_DELAY[speed].toLocaleString(window.i18n.getLang()), timeout, needed, duration: durationText(needed)});
  if (hint.textContent !== text) hint.textContent = text;  // a screen reader announces every change
}
function updateNmapPreview() {
  const target = document.getElementById('f-target').value.trim() || '<target>';
  const mode = document.getElementById('f-mode').value;
  const speed = document.getElementById('f-speed').value;
  document.querySelectorAll('#f-speed-pick input').forEach(input=>{ input.checked = input.value === speed; });
  updateTimeoutHint('f');
  const to = document.getElementById('f-timeout').value || 240;
  const tech = document.getElementById('f-scantech');
  const technique = (tech && tech.value) ? tech.value : '';
  const os = document.getElementById('f-os');

  const base = _buildNmapBase(target, mode, speed, to, technique, !!(os && os.checked));

  const flags = [];
  const ports = document.getElementById('f-ports');
  if (ports && ports.value.trim()) flags.push('-p ' + ports.value.trim());
  const vint = document.getElementById('f-vint');
  if (vint && vint.value) flags.push('--version-intensity ' + vint.value);

  const previewCmd = _withNmapFlags(base, flags);

  const previewEl = document.getElementById('f-nmap-preview');
  if (previewEl) previewEl.value = previewCmd.trim();
  // Only a "Website only" scan takes a URL, so the short form shows that choice for one.
  document.getElementById('scan-form').classList.toggle('url', /^https?:\/\//i.test(target));
}
function pickSpeed(value) {
  document.getElementById('f-speed').value = value;
  adjustTimeout('f');
  updateNmapPreview();
}
function updateProfilePreview() {
  const mode = document.getElementById('pf-mode').value;
  const speed = document.getElementById('pf-speed').value;
  updateTimeoutHint('pf');
  const to = document.getElementById('pf-timeout').value || 240;
  const tech = document.getElementById('pf-scantech');
  const technique = (tech && tech.value) ? tech.value : '';
  const os = document.getElementById('pf-os');

  const base = _buildNmapBase('<target>', mode, speed, to, technique, !!(os && os.checked));

  const flags = [];
  const ports = document.getElementById('pf-ports');
  if (ports && ports.value.trim()) flags.push('-p ' + ports.value.trim());
  const vint = document.getElementById('pf-vint');
  if (vint && vint.value) flags.push('--version-intensity ' + vint.value);

  const previewCmd = _withNmapFlags(base, flags);

  const previewEl = document.getElementById('pf-nmap-preview');
  if (previewEl) previewEl.value = previewCmd.trim();
}
function esc(s){ return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
function shortId(id){ return id ? id.slice(0,8) : ''; }
// Severity comes from the vulnerability database, which a copied mirror can fill with anything: it only
// ever reaches a class attribute or the page as one of these words, and a CVSS score is escaped as text.
const SEVERITIES = ['critical','high','medium','low','unknown'];
function sevClass(s){ const k = String(s ?? '').toLowerCase(); return SEVERITIES.includes(k) ? k : 'unknown'; }
function cvssText(c){ return c ? esc(c) : '—'; }
// The same rule for the categories of a finding: they are saved with the scan, and only these words ever reach the page.
// A finding saved before categories existed has none, so it appears only under "All".
const VULN_CATEGORIES = ['rce','privilege_escalation','injection','xss','auth_bypass','info_disclosure','dos','memory_corruption','other'];
let vulnCategoryFilter = '';
let vulnTally = {shown: 0, total: 0};
function vulnCategories(v){ return Array.isArray(v.categories) ? VULN_CATEGORIES.filter(c => v.categories.includes(c)) : []; }
function categoryLabel(c){ return window.i18n.t('vuln.cat_' + c); }
function categoryText(v){ return vulnCategories(v).map(categoryLabel).join(', '); }
function categoryCounts(rows){
  const counts = {};
  rows.forEach(v => vulnCategories(v).forEach(c => { counts[c] = (counts[c] || 0) + 1; }));
  return counts;
}
function renderCategoryBar(rows){
  const counts = categoryCounts(rows);
  if(vulnCategoryFilter && !counts[vulnCategoryFilter]) vulnCategoryFilter = '';
  const pane = document.getElementById('p-vcats');
  if(pane.hidden === !!rows.length){ pane.hidden = !rows.length; numberPanes(); }
  const tile = (cat, label, list) => `<button type="button" class="tr" data-key="${cat || 'all'}" data-cat="${cat}" aria-pressed="${vulnCategoryFilter === cat}"><span><span>${esc(label)}</span> <span class="mu">${list.length}</span></span>${sevBlocks(list, 11, true, rows.length)}</button>`;
  setHtml('vuln-cats', !rows.length ? '' : tile('', window.i18n.t('vuln.cat_all'), rows)
    + VULN_CATEGORIES.filter(c => counts[c]).map(c => tile(c, categoryLabel(c), rows.filter(v => vulnCategories(v).includes(c)))).join(''));
}
function pickVulnCategory(event){
  const button = event.target.closest('button[data-cat]');
  if(!button) return;
  const cat = button.dataset.cat;
  vulnCategoryFilter = cat && cat !== vulnCategoryFilter ? cat : '';
  renderVulnTable();
  // A screen reader hears what the press did to the table, which it cannot see change.
  document.getElementById('vuln-cat-status').textContent = vulnCategoryFilter
    ? window.i18n.t('vuln.cat_status', {category: categoryLabel(vulnCategoryFilter), shown: vulnTally.shown, total: vulnTally.total})
    : window.i18n.t('vuln.cat_status_all', {total: vulnTally.total});
}
// ── Markup that is only rewritten when it changed ─────────────────────────────
// Progress events and polls arrive several times a second. An update must not replace a button under a click or
// under the keyboard focus, close a CVE someone is reading, or move a scrolled list.
const shownHtml = new Map();
function setHtml(id, html){
  if(shownHtml.get(id) === html) return;
  shownHtml.set(id, html);
  const el = document.getElementById(id);
  const at = document.activeElement, held = at && el.contains?.(at) ? at.closest('[data-key]') || el : null;
  const open = new Map();
  el.querySelectorAll('details[data-key]').forEach(d=>open.set(d.dataset.key, d.open));
  el.innerHTML = html;
  el.querySelectorAll('details[data-key]').forEach(d=>{ if(open.has(d.dataset.key)) d.open = open.get(d.dataset.key); });
  if(!held) return;
  const node = [...el.querySelectorAll('[data-key]')].find(n=>n.dataset.key === held.dataset.key);
  (node && held !== at ? node.querySelector('summary') : node || el.closest('.p'))?.focus({preventScroll: true});
}
function setText(id, text){ const el = document.getElementById(id); if(el.textContent !== text) el.textContent = text; }
// For one line that ends in "…" when it is too long.
function setLine(id, text){ setText(id, text); document.getElementById(id).title = text; }
function isHidden(el){ return el.getClientRects?.().length === 0; }
// The control that was pressed can be gone after its action. The keyboard then goes on from the given element.
function keepFocus(id){
  const at = document.activeElement;
  if(!at || at === document.body || isHidden(at)) document.getElementById(id).focus();
}
// A list keeps one button per row for as long as the row is listed; only the rows that changed are touched.
const rowCaches = {};
function syncRows(id, rows){
  const list = document.getElementById(id), cache = rowCaches[id] ||= new Map(), listed = new Set();
  const focused = document.activeElement, held = list.contains?.(focused);
  let previous = null;
  rows.forEach(row=>{
    let part = cache.get(row.key);
    if(!part){
      part = {node: document.createElement('button'), html: ''};
      part.node.type = 'button';
      part.node.dataset.action = row.action;
      part.node.dataset.id = row.key;
      cache.set(row.key, part);
    }
    if(part.html !== row.html){ part.html = row.html; part.node.innerHTML = row.html; }
    if(part.node.className !== row.className) part.node.className = row.className;
    part.node.ariaPressed = String(row.on);
    listed.add(row.key);
    const next = previous ? previous.nextSibling : list.children[0] || null;
    if(next !== part.node) list.insertBefore(part.node, next);
    previous = part.node;
  });
  cache.forEach((part,key)=>{ if(!listed.has(key)){ part.node.remove(); cache.delete(key); } });
  if(held && focused !== document.activeElement) (list.contains(focused) ? focused : list.closest('.p')).focus({preventScroll: true});
}

// ── Severity marks ────────────────────────────────────────────────────────────
function worstOf(vulns){ return SEVERITIES.find(k => vulns.some(v => sevClass(v.severity) === k)) || ''; }
function sevLabel(k){ return window.i18n.t('vuln.' + k); }
function sevCounts(vulns){
  return SEVERITIES.map(k => [k, vulns.filter(v => sevClass(v.severity) === k).length]).filter(([,n]) => n);
}
// One block for each entry, worst first; when the longest row of a list (peak) has more than fit, every row shrinks in
// proportion. The number is always beside it.
function blocks(kinds, most, wide, peak = kinds.length){
  const n = peak <= most ? kinds.length : Math.ceil(kinds.length * most / peak);
  const shown = Array.from({length: n}, (_, i) => kinds[Math.floor(i * kinds.length / n)]);
  return `<span class="bl${wide ? ' wd' : ''}" aria-hidden="true">${shown.map(k => `<i class="k-${k}"></i>`).join('')}</span>`;
}
function sevBlocks(vulns, most, wide, peak){ return blocks(sevCounts(vulns).flatMap(([k, n]) => Array(n).fill(k)), most, wide, peak); }
function portVulns(host, port){
  return (host.vulns||[]).filter(v => Number(v.port) === Number(port.port) && (v.protocol||'tcp') === (port.protocol||'tcp'));
}
function openReportWindow(){
  const win = window.open('', '_blank');
  if(!win) toast(window.i18n.t('toast.popup_blocked'), false);
  return win;
}
async function fetchJson(url){
  const response = await fetch(url);
  if(!response.ok) throw new Error(window.i18n.t('toast.request_failed', {status: response.status}));
  return response.json();
}
function latestHostObservations(rows){
  const latest = {};
  rows.forEach(h=>{
    const prev = latest[h.ip];
    const observed = Date.parse(h.observed_at || scans[h.scan_id]?.started_at || '') || 0;
    const previous = Date.parse(prev?.observed_at || scans[prev?.scan_id]?.started_at || '') || 0;
    if(!prev || observed >= previous) latest[h.ip] = h;
  });
  return latest;
}
function isHostDone(h){
  if(h.latest_attempt) return false;
  if(h.scan_status === 'scanning') return false;
  if(h.scan_status === 'failed' || h.scan_status === 'error') return false;
  if(h.scan_status === 'stopped') return false;
  if(h.scan_status === 'not_observed') return false;
  if(h.scan_status === 'partial' || h.lookup_status === 'partial') return false;
  if(h.lookup_status === 'skipped' || h.lookup_status === 'not_run') return false;
  return h.scan_status === 'completed';
}
function hostScanLabel(h){
  if(h.latest_attempt) return window.i18n.t('host.latest_scan', {status: hostScanLabel({...h.latest_attempt, latest_attempt:null})});
  if(h.scan_status === 'scanning') return window.i18n.t('host.scanning');
  if(h.scan_status === 'failed' || h.scan_status === 'error') return window.i18n.t('host.scan_failed');
  if(h.scan_status === 'stopped') return window.i18n.t('host.stopped');
  if(h.scan_status === 'not_observed') return window.i18n.t('host.not_observed');
  if(h.scan_status === 'partial' || h.lookup_status === 'partial') return window.i18n.t('host.incomplete');
  if(h.lookup_status === 'skipped' || h.lookup_status === 'not_run') return window.i18n.t('host.cves_not_checked');
  return h.scan_status === 'completed' ? window.i18n.t('host.done') : window.i18n.t('host.status_unknown');
}
// ── Printable reports ─────────────────────────────────────────────────────────
// The four reports share their frame and tables, and take every label from the dictionary.
function reportStart(titleKey, subject){
  const title = esc(window.i18n.t(titleKey));
  return `<!DOCTYPE html><html lang="${window.i18n.getLang()}"><head><title>${title}${subject ? ' - ' + esc(subject) : ''}</title>
  <style>
    body{font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; padding: 20px; color: #333; line-height: 1.5;}
    h1, h2, h3, h4{color: #111; margin-bottom: 8px;}
    table{width: 100%; border-collapse: collapse; margin-bottom: 20px; font-size: 13px;}
    th, td{border: 1px solid #ddd; padding: 10px; text-align: left;}
    th{background-color: #f5f5f5;}
    .meta{background: #f9f9f9; padding: 15px; border-radius: 6px; margin-bottom: 20px; border: 1px solid #eee;}
    .meta p{margin: 5px 0;}
    .sev-critical{color: #d32f2f; font-weight: bold;}
    .sev-high{color: #f57c00; font-weight: bold;}
    .sev-medium{color: #fbc02d; font-weight: bold;}
    .sev-low{color: #388e3c; font-weight: bold;}
    .sev-unknown{color: #777;}
    @media print { body { padding: 0; } }
  </style>
  </head><body>
  <div style="display: flex; align-items: center; margin-bottom: 20px; border-bottom: 2px solid #eee; padding-bottom: 10px;">
    <img src="${window.location.origin}/favicon.ico" style="width: 40px; height: 40px; margin-right: 15px;" alt="">
    <h1 style="margin: 0; color: #111;">AutoPWN Suite <span style="color: #777; font-weight: normal;">— ${title}</span></h1>
  </div>`;
}
function reportField(key, value){ return `<strong>${esc(window.i18n.t(key))}:</strong> ${esc(value)}`; }
function reportMeta(rows){ return `<div class="meta">${rows.map(row => `<p>${row}</p>`).join('')}</div>`; }
function reportHead(keys){ return `<tr>${keys.map(key => `<th>${esc(window.i18n.t(key))}</th>`).join('')}</tr>`; }
function reportHostFields(h){ return [reportField('report.mac', h.mac || '—'), reportField('report.os', h.os || '—'), reportField('report.vendor', h.vendor || '—')]; }
// The open ports and CVEs of one host, under headings of the given level.
function reportHostTables(h, level, noPorts = 'host.no_open_ports'){
  const ports = h.ports || [], vulns = h.vulns || [];
  let html = `<p>${esc(window.i18n.t(noPorts))}</p>`;
  if(ports.length) html = `<h${level}>${esc(window.i18n.t('report.ports', {count: ports.length}))}</h${level}><table>${reportHead(['report.port','report.service','report.product','report.version'])}${
    ports.map(p => `<tr><td>${esc(p.protocol||'tcp')}/${esc(p.port)}</td><td>${esc(p.service || '')}</td><td>${esc(p.product || '')}</td><td>${esc(p.version || '')}</td></tr>`).join('')}</table>`;
  if(vulns.length) html += `<h${level}>${esc(window.i18n.t('report.vulns', {count: vulns.length}))}</h${level}><table>${reportHead(['vuln.col_cve','vuln.col_severity','vuln.col_cvss','report.description'])}${
    vulns.map(v => `<tr><td>${esc(v.cve)}</td>${reportSeverity(v)}<td>${cvssText(v.cvss)}</td><td>${esc(v.description)}</td></tr>`).join('')}</table>`;
  return html;
}
function reportSeverity(v){ const sev = sevClass(v.severity); return `<td class="sev-${sev}">${esc(sevLabel(sev))}</td>`; }
const REPORT_RULE = '<hr style="border:0; border-top:2px dashed #eee; margin:30px 0;">';
function printReport(win, html){
  win.document.write(html + '</body></html>');
  win.document.close();
  setTimeout(() => { win.print(); }, 500);
}
async function printScan(scanId) {
  const job = scans[scanId];
  if(!job) return;
  // Open while the click still has user activation, before the download awaits.
  const win = openReportWindow();
  if(!win) return;
  let saved;
  try {
    saved = await fetchJson(`/api/scans/${encodeURIComponent(scanId)}/download`);
  } catch(e){
    win.close();
    toast(window.i18n.t('toast.could_not_load_scan_report', {detail: e.message}), false);
    return;
  }
  if(win.closed) return;
  let html = reportStart('report.title_scan', job.target) + reportMeta([
    reportField('report.target', job.target),
    reportField('report.scan_id', job.id),
    reportField('report.status', window.i18n.t('scan_status.' + job.status)),
    reportField('scan.vuln_source', vulnSourceText(job.config || {})),
    reportField('report.started', window.i18n.dateTime(job.started_at)),
    reportField('report.finished', job.finished_at ? window.i18n.dateTime(job.finished_at) : '—'),
  ]) + `<h2>${esc(window.i18n.t('report.hosts', {count: job.host_count}))}</h2>`;
  const scanHosts = (saved.hosts||[]).map(h=>({...h, vulns:h.vulns || (h.ports||[]).flatMap(p=>p.vulnerabilities||[]).concat(h.unmapped_vulnerabilities||[])}));
  scanHosts.forEach(h => {
    html += `<h3>${esc(window.i18n.t('report.host', {ip: h.ip}))}</h3>` + reportMeta([reportHostFields(h).join(' &nbsp;|&nbsp; ')])
      + reportHostTables(h, 4, job.config?.scan_ports === false ? 'host.no_port_scan' : undefined) + REPORT_RULE;
  });
  if(!scanHosts.length) html += `<p>${esc(window.i18n.t('report.no_hosts'))}</p>`;
  if(saved.web_findings?.length){
    const {severityText, confidenceText, verificationText} = window.webSecurity;
    html += `<h2>${esc(window.i18n.t('report.web_findings', {count: saved.web_findings.length}))}</h2><p>${esc(window.i18n.t('report.web_note'))}</p>`;
    saved.web_findings.forEach(row=>{
      const detail = row.details || {}, check = row.verification || {};
      html += `<h3>${esc(detail.title || row.type)}</h3><p><strong>${esc(severityText(row.severity))}, ${esc(confidenceText(row.confidence))}</strong> &nbsp;|&nbsp; ${esc(row.url)}</p>`
        + [reportField('report.evidence', row.evidence),
          reportField('web.remediation', detail.remediation || window.i18n.t('report.review_context')),
          reportField('report.limitations', detail.limitations || window.i18n.t('report.impact_unverified')),
          reportField('report.verification', (check.status ? verificationText(check.status) : window.i18n.t('report.not_run')) + (check.summary ? '. ' + check.summary : ''))].map(line => `<p>${line}</p>`).join('');
    });
  }
  if(saved.web_coverage?.length){
    html += `<h2>${esc(window.i18n.t('report.web_coverage'))}</h2>` + saved.web_coverage.map(item => `<p>${esc([item.endpoint || item.target, window.i18n.t('scan_status.' + item.status),
      window.i18n.t('web.requests_count', {count: item.total_requests ?? item.requests}) + (item.attempts > 1 ? window.i18n.t('web.over_attempts', {count: item.attempts}) : '')].join(', '))}</p>${
      item.issues?.length ? `<ul>${item.issues.map(issue => `<li>${esc(issue)}</li>`).join('')}</ul>` : ''}`).join('');
  }
  printReport(win, html);
}

function printHost(ip) {
  const h = findHost(ip);
  if(!h) return;
  const win = openReportWindow();
  if(!win) return;
  printReport(win, reportStart('report.title_host', h.ip) + reportMeta([reportField('report.host_ip', h.ip), ...reportHostFields(h)]) + reportHostTables(h, 2));
}

function printAllVulns() {
  const fSearch = document.getElementById('vuln-search').value.toLowerCase();
  const fHost = document.getElementById('vuln-host').value;
  const fScan = document.getElementById('vuln-scanid').value;
  const fSev = document.getElementById('vuln-sev').value;

  const filtered = allVulns().filter(v => (!fHost || v.hostBase === fHost) && (!fSev || sevClass(v.severity) === fSev) && (!fSearch || `${v.cve} ${v.keyword} ${v.description} ${v.host}`.toLowerCase().includes(fSearch))).filter(v => !vulnCategoryFilter || vulnCategories(v).includes(vulnCategoryFilter));
  filtered.sort((a,b)=>(b.cvss||0)-(a.cvss||0));

  if(!filtered.length) {
    toast(window.i18n.t('toast.no_vulns_to_export'), false);
    return;
  }

  const catCounts = categoryCounts(filtered);
  const catSummary = VULN_CATEGORIES.filter(c => catCounts[c]).map(c => `${esc(categoryLabel(c))}: ${catCounts[c]}`).join(' &nbsp;|&nbsp; ') || '—';
  const filters = [['vuln.col_host', fHost || window.i18n.t('vuln.all_hosts')], ['vuln.col_scan', fScan || window.i18n.t('vuln.all_scans')],
    ['vuln.col_severity', fSev ? sevLabel(fSev) : window.i18n.t('vuln.all_severities')],
    ['vuln.col_category', vulnCategoryFilter ? categoryLabel(vulnCategoryFilter) : window.i18n.t('vuln.cat_all')], ['report.search', fSearch || window.i18n.t('report.none')]];
  const html = reportStart('report.title_vulns') + reportMeta([
    reportField('report.total_vulns', filtered.length),
    `<strong>${esc(window.i18n.t('report.filters'))}:</strong> ${filters.map(([key, value]) => `${esc(window.i18n.t(key))}: ${esc(value)}`).join(' &nbsp;|&nbsp; ')}`,
    `<strong>${esc(window.i18n.t('vuln.categories_label'))}:</strong> ${catSummary}`,
  ]) + `<table>${reportHead(['vuln.col_cve','vuln.col_severity','vuln.col_cvss','vuln.col_host','report.keyword','vuln.col_category','report.description'])}${
    filtered.map(v => `<tr>
      <td style="white-space:nowrap;">${esc(v.cve)}</td>
      ${reportSeverity(v)}
      <td>${cvssText(v.cvss)}</td>
      <td style="white-space:nowrap;">${esc(v.host)}</td>
      <td>${esc(v.keyword || '')}</td>
      <td>${esc(categoryText(v))}</td>
      <td>${esc(v.description)}</td>
    </tr>`).join('')}</table>`;
  const win = openReportWindow();
  if(!win) return;
  printReport(win, html);
}

function printAllHosts() {
  const list = Object.values(hosts);
  if(!list.length) {
    toast(window.i18n.t('toast.no_hosts_to_export'), false);
    return;
  }
  const html = reportStart('report.title_hosts') + reportMeta([
    reportField('report.total_hosts', list.length), reportField('report.export_date', window.i18n.dateTime(Date.now()))])
    + list.map(h => `<h2>${esc(window.i18n.t('report.host', {ip: h.ip}))}</h2>` + reportMeta([reportHostFields(h).join(' &nbsp;|&nbsp; ')]) + reportHostTables(h, 3) + REPORT_RULE).join('');
  const win = openReportWindow();
  if(!win) return;
  printReport(win, html);
}

function downloadHostJson(ip) {
  const h = findHost(ip);
  if(!h) return;
  const portList = (h.ports||[]).map(p => {
    const portVulns = (h.vulns||[]).filter(v => Number(v.port) === Number(p.port) && (v.protocol||'tcp') === (p.protocol||'tcp'));
    return {
      port: p.port,
      protocol: p.protocol||'tcp',
      service: p.service,
      product: p.product,
      version: p.version,
      vulnerabilities: portVulns
    };
  });
  const data = {
    ip: h.ip,
    scan_status: h.scan_status,
    lookup_status: h.lookup_status,
    observed_at: h.observed_at,
    latest_attempt: h.latest_attempt,
    mac: h.mac,
    vendor: h.vendor,
    os: h.os,
    ports: portList
  };
  const mappedVulns = portList.flatMap(p => p.vulnerabilities);
  const unmappedVulns = (h.vulns||[]).filter(v => !mappedVulns.includes(v));
  if (unmappedVulns.length) data.unmapped_vulnerabilities = unmappedVulns;
  
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `host_${ip.replace(/\./g, '_')}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
function timeAgo(iso){
  if(!iso) return '';
  const ms = Date.now() - new Date(iso).getTime();
  if(isNaN(ms)) return '';
  const s = Math.floor(ms / 1000);
  if(s<60) return window.i18n.t('time.just_now');
  const m = Math.floor(s/60);
  if(m<60) return window.i18n.t('time.minutes_ago', {m});
  const h = Math.floor(m/60);
  const rm = m % 60;
  if(h<24) return rm ? window.i18n.t('time.hours_minutes_ago', {h, m:rm}) : window.i18n.t('time.hours_ago', {h});
  const d = Math.floor(h/24);
  return window.i18n.t('time.days_ago', {d});
}
function clockText(ms){
  const s = Math.max(0, Math.floor(ms / 1000));
  return s < 3600 ? window.i18n.t('time.min_sec', {m: Math.floor(s / 60), s: s % 60})
    : window.i18n.t('time.hour_min', {h: Math.floor(s / 3600), m: Math.floor(s / 60) % 60});
}

let _toastTimer = null;
function toast(msg, ok=true){
  // #toast-el is a polite live region (role="status") in index.html; it must already be in the page for
  // assistive technology to announce a change, so it is filled here and never created here.
  const el = document.getElementById('toast-el');
  el.textContent = msg;
  el.className = 'toast ' + (ok?'ok':'err');
  el.style.opacity='1';
  clearTimeout(_toastTimer);
  _toastTimer = setTimeout(()=>{ el.style.opacity='0'; }, 3000);
}

// ── Refused form values ───────────────────────────────────────────────────────
// The message stands below its field and belongs to it (aria-describedby) until the value changes. A message without
// a field that can be shown (the ports of a website scan, a form on a tab that was left meanwhile) is a toast.
const fieldErrors = new Map();  // field id → takes its message away
function clearFieldErrors(form){ for(const [id, clear] of [...fieldErrors]) if(id.startsWith(form + '-')) clear(); }
function showFieldError(id, message){
  const field = id ? document.getElementById(id) : null, pane = field?.closest('.p');
  if(!field || field.closest('[hidden]') || (pane && isHidden(pane))){ toast(message, false); return; }
  fieldErrors.get(id)?.();
  if(isHidden(field) && pane) zoomPane(pane);  // one of "All options"
  const error = document.createElement('p'), described = field.getAttribute('aria-describedby');
  error.id = id + '-error';
  error.className = 'field-error';
  error.setAttribute('role', 'alert');
  (field.closest('label') || field).after(error);  // inside the label it would become part of the field's name
  error.textContent = message;
  field.setAttribute('aria-invalid', 'true');
  field.setAttribute('aria-describedby', described ? described + ' ' + error.id : error.id);
  const clear = ()=>{
    fieldErrors.delete(id);
    field.removeEventListener('input', clear);
    error.remove();
    field.removeAttribute('aria-invalid');
    if(described) field.setAttribute('aria-describedby', described); else field.removeAttribute('aria-describedby');
  };
  field.addEventListener('input', clear);
  fieldErrors.set(id, clear);
  field.focus();
}

// ── Tabs and panes ────────────────────────────────────────────────────────────
// A log that was left scrolled up is found again where it was; the others show their newest line.
const following = {term: true, dock: true};
function switchTab(name){
  Object.keys(following).forEach(id=>{ const el = document.getElementById(id); if(el.clientHeight) following[id] = atLogEnd(el); });
  activeTab = name;
  document.querySelectorAll('.tab[data-tab]').forEach(tab=>{
    const on = tab.dataset.tab === name;
    tab.classList.toggle('active', on);
    if(on) tab.setAttribute('aria-current', 'page'); else tab.removeAttribute('aria-current');
  });
  document.querySelectorAll('.tc').forEach(t=>t.classList.toggle('active', t.id === 'tc-' + name));
  document.getElementById('app').classList.toggle('web-focus', name !== 'scans' && name !== 'hosts');
  zoomPane(null);
  numberPanes();
  renderHostViews();
  scrollLogsToEnd(Object.keys(following).filter(id=>following[id]));
  if(name === 'web') window.webSecurity?.refresh();
}
const SHORTCUTS_KEY = 'autopwn-shortcuts';
function shortcutsOn(){ try{ return localStorage.getItem(SHORTCUTS_KEY) !== 'off'; }catch(_){ return true; } }
function setShortcuts(on){
  try{ localStorage.setItem(SHORTCUTS_KEY, on ? 'on' : 'off'); }catch(_){ /* localStorage may be unavailable */ }
  showHints();
}
// The status bar names only the keys that do something here.
function showHints(){
  const on = shortcutsOn();
  document.querySelectorAll('.hint').forEach(el=>{ el.hidden = !on; });
  document.getElementById('hint-filter').hidden = !on || !filterInputs().length;
  document.getElementById('hint-zoom').hidden = !on || !currentPane()?.querySelector('.zm');
}
// The panes of the open tab in page order, without the one a small window leaves out (--off in styles.css); the number
// in a pane's title is the key that jumps to it.
function shownPanes(){
  return [...document.querySelectorAll('.tc.active .p, #app:not(.web-focus) #right .p')]
    .filter(p=>!p.hidden && !getComputedStyle(p).getPropertyValue('--off'));
}
// The filter boxes of the open tab, without the one of a list that is not shown because it is empty.
function filterInputs(){ return shownPanes().map(p=>p.querySelector('[data-filter]')).filter(i=>i && !i.closest('[hidden]')); }
function numberPanes(){
  const panes = shownPanes();
  panes.forEach((pane,i)=>{ pane.querySelector('kbd').textContent = String(i + 1); });
  if(panes.length && !panes.some(p=>p.classList.contains('act'))) markPane(panes.find(p=>p.id === 'p-scan') || panes[0]);
  const range = panes.length > 1 ? `1-${panes.length}` : '1';
  setText('bar-panes', range);
  setText('help-panes', range);
  showHints();
}
function markPane(pane){
  document.querySelectorAll('#app .p.act').forEach(p=>{ if(p !== pane) p.classList.remove('act'); });
  pane.classList.add('act');
  showHints();
}
function currentPane(){ return shownPanes().find(p=>p.classList.contains('act')); }
function zoomedPane(){ return shownPanes().find(p=>p.classList.contains('zoomed')); }
function zoomPane(pane){
  const atEnd = ['term', 'dock'].filter(id=>{ const el = document.getElementById(id); return el.clientHeight && atLogEnd(el); });
  document.querySelectorAll('#app .p').forEach(p=>{
    p.classList.toggle('zoomed', p === pane);
    p.querySelector('.zm')?.setAttribute('aria-pressed', String(p === pane));
  });
  setText('bar-zoom', pane ? 'Esc' : 'z');
  setText('bar-zoom-text', window.i18n.t(pane ? 'bar.unzoom' : 'bar.zoom'));
  scrollLogsToEnd(atEnd);
}
// Keeps the focus where it was when an enlarged pane shrinks, or moves it into the pane that is enlarged.
function toggleZoom(pane){
  if(!pane.querySelector('.zm')) return;
  const target = zoomedPane() === pane ? null : pane;
  zoomPane(target);
  markPane(pane);
  if(!pane.contains(document.activeElement) || isHidden(document.activeElement)) pane.focus();
}
function toggleHelp(){
  const dialog = document.getElementById('help-dialog');
  if(dialog.open){ dialog.close(); return; }
  document.getElementById('keys-on').checked = shortcutsOn();
  dialog.showModal();
}
window.addEventListener('resize', numberPanes);
document.addEventListener('focusin', event=>{ const pane = event.target.closest?.('#app .p'); if(pane) markPane(pane); });
document.addEventListener('keydown', event=>{
  if(event.ctrlKey || event.metaKey || event.altKey || event.isComposing) return;
  if(event.key === 'Enter' && event.target.tagName === 'INPUT' && !event.repeat){
    const at = event.target, send = at.id === 'f-target' ? startScan
      : at.closest('#profile-form') ? saveProfile : at.closest('#schedule-form') ? saveSchedule : null;
    if(send){ send(); return; }
  }
  const field = event.target.matches?.('input:not([type=checkbox],[type=radio]),select,textarea') ? event.target : null;
  if(document.querySelector('dialog[open]')){  // Esc closes a dialog by itself
    if(event.key === '?' && !field && document.getElementById('help-dialog').open){ event.preventDefault(); toggleHelp(); }
    return;
  }
  if(event.key === 'Escape'){
    if(field) (field.closest('.p') || document.getElementById('main')).focus();
    else if(zoomedPane()) toggleZoom(zoomedPane());
    return;
  }
  if(field || !shortcutsOn()) return;
  const act = {
    z: ()=>{ const pane = currentPane(); if(pane) toggleZoom(pane); },
    '?': toggleHelp,
    '/': ()=>{
      const inputs = filterInputs();
      const input = inputs.find(i=>i.closest('.p') === zoomedPane()) || inputs[0];
      if(!input) return;
      if(zoomedPane() && zoomedPane() !== input.closest('.p')) zoomPane(null);
      input.focus();
    },
    n: ()=>{ switchTab('scans'); document.getElementById('f-target').focus(); },
  }[event.key.toLowerCase()];
  const number = /^[1-9]$/.test(event.key) ? shownPanes()[Number(event.key) - 1] : null;
  if(!act && !number) return;
  event.preventDefault();
  if(act){ act(); return; }
  if(zoomedPane()) zoomPane(number.querySelector('.zm') ? number : null);
  number.focus();
  number.scrollIntoView({block: 'nearest'});
});

// ── Profile loader (scan form) ─────────────────────────────────────────────────
// A profile saved by an earlier release can still hold free-text Nmap options. The dashboard no longer
// accepts them, shows no field for them and never applies them.
function hasLegacyOptions(c){ return typeof c.nmap_flags === 'string' && c.nmap_flags.trim() !== ''; }
// The ports field takes what the server accepts: port numbers from 1 to 65535, ranges and comma lists.
function portsError(ports){
  if(!ports) return '';
  const ranges = ports.match(/[0-9]+-[0-9]+/g) || [];
  const valid = ports.length <= 2048
    && /^[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?(,[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?)*$/.test(ports)
    && ports.match(/[0-9]+/g).every(number => Number(number) <= 65535)
    && ranges.every(range => Number(range.split('-')[0]) <= Number(range.split('-')[1]));
  return valid ? '' : window.i18n.t('profile.ports_invalid');
}
// A website-only scan runs no Nmap and its form hides the ports, so a value typed before is neither checked nor sent.
function formPorts(form){
  return window.webSecurity?.readControls(form).scan_ports === false ? '' : document.getElementById(form + '-ports').value.trim();
}
function loadProfile(){
  const pid = document.getElementById('f-profile').value;
  if(!pid || !profiles[pid]) return;
  const config = profiles[pid].config || {};
  fillScanForm(config);
  if(hasLegacyOptions(config)) toast(window.i18n.t('profile.legacy_loaded'), false);
}
function fillScanForm(c){
  clearFieldErrors('f');
  if(c.mode)       document.getElementById('f-mode').value    = c.mode;
  if(c.speed != null) document.getElementById('f-speed').value = String(c.speed);
  if(c.scan_type !== undefined) document.getElementById('f-scantype').value = c.scan_type || '';
  document.getElementById('f-scantech').value = c.scan_technique || '-sS';  // what the scanner uses when none is given
  document.getElementById('f-ports').value = c.ports || '';
  document.getElementById('f-vint').value = c.version_intensity != null ? String(c.version_intensity) : '';
  document.getElementById('f-os').checked = !!c.os_detection;
  if(c.host_timeout) document.getElementById('f-timeout').value = String(c.host_timeout);
  document.getElementById('f-skipd').checked  = !!c.skip_discovery;
  document.getElementById('f-vulns').checked  = c.scan_vulns !== false;
  document.getElementById('f-vuln-source').value = offlineServer ? 'offline' : (c.vulnerability_source || 'auto');
  window.webSecurity?.setControls('f', c);
  markAutoTimeout('f');
  updateNmapPreview();
}

function refreshProfileSelects(){
  const options = none => `<option value="">${esc(window.i18n.t(none))}</option>` +
    Object.values(profiles).map(p=>`<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
  document.getElementById('f-profile').innerHTML = options('settings.no_profile_placeholder');
  document.getElementById('sf-profile').innerHTML = options('settings.select_profile_placeholder');
}

// ── Start scan ────────────────────────────────────────────────────────────────
// The Terminal tab is rarely the one in view, so a failed start or stop is toasted as well as logged.
function reportScanError(message){ addLog(null,message,'error'); toast(message,false); }
function reportTargetError(message){ addLog(null,message,'error'); showFieldError('f-target',message); }
function reportUnreachable(e){ reportScanError(window.i18n.t('toast.cannot_reach_server',{detail:e.message})); }

let startingScan = false;
async function startScan(){
  if(startingScan) return;  // the form is only cleared once the server answers, so a second click would start a second scan
  const target = document.getElementById('f-target').value.trim();
  clearFieldErrors('f');
  if(!target){ reportTargetError(window.i18n.t('toast.please_enter_target')); return; }
  const webError = window.webSecurity?.validateControls('f');
  if(webError){ showFieldError(webError.field, webError.message); return; }
  const portsProblem = portsError(formPorts('f'));
  if(portsProblem){ showFieldError('f-ports', portsProblem); return; }

  const body = {target, ...scanFormConfig()};
  startingScan = true;
  const startButton = document.getElementById('start-scan');
  const hadFocus = document.activeElement === startButton;  // disabling a focused button drops focus to <body>
  startButton.disabled = true;
  try{
    const r = await fetch('/api/scan/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    // A proxy or crash can answer with an HTML page; that is a server answer, not an unreachable server.
    const d = await r.json().catch(()=>null);
    if(d?.code === 'invalid_target'){ reportTargetError(window.i18n.tErrorCode(d.code, d.error)); return; }
    if(!r.ok || !d){ reportScanError(d ? window.i18n.tErrorCode(d.code, d.error||window.i18n.t('toast.failed_to_start_scan')) : window.i18n.t('toast.failed_to_start_scan_http', {status: r.status})); return; }
    document.getElementById('f-target').value='';
    updateNmapPreview();
    addTermFilterOption(d.scan_id, target);
    selScan = d.scan_id;
    switchTab(body.scan_web && body.scan_ports === false ? 'web' : 'scans');
    pollNow();
  }catch(e){ reportUnreachable(e); }
  finally{
    startingScan = false;
    startButton.disabled = false;
    // Give focus back only if nothing else took it meanwhile, so a keyboard user stays where they were.
    if(hadFocus && (!document.activeElement || document.activeElement === document.body)) startButton.focus();
  }
}
function scanFormConfig(){
  return {
    mode:           document.getElementById('f-mode').value,
    speed:          parseInt(document.getElementById('f-speed').value),
    scan_type:      document.getElementById('f-scantype').value || null,
    scan_technique: document.getElementById('f-scantech').value,
    ports:          formPorts('f'),
    version_intensity: document.getElementById('f-vint').value ? parseInt(document.getElementById('f-vint').value) : null,
    os_detection:   document.getElementById('f-os').checked,
    host_timeout:   parseInt(document.getElementById('f-timeout').value)||240,
    scan_vulns:     document.getElementById('f-vulns').checked,
    vulnerability_source: document.getElementById('f-vuln-source').value,
    skip_discovery: document.getElementById('f-skipd').checked,
    ...(window.webSecurity?.readControls('f') || {}),
  };
}
// The host with the settings of the scan that found it goes into the form. The operator reads them and presses Start.
// A website scan needs its whole address; the server hides query values in it, so the operator has to fill those in.
// A host that was scanned by its name is scanned by it again: its address can be the home of another website.
function rescanHost(ip){
  const job = scans[findHost(ip)?.scan_id], byName = /^[^\s,/:]*[a-z][^\s,/:]*$/i.test(job?.target || '');
  const target = byName || job?.config?.scan_ports === false ? job.target : ip;
  const redacted = target.includes('REDACTED');
  switchTab('scans');
  if(job) fillScanForm(job.config || {});
  document.getElementById('f-profile').value = '';
  document.getElementById('f-target').value = target;
  updateNmapPreview();
  document.getElementById(redacted ? 'f-target' : 'start-scan').focus();
  toast(window.i18n.t(redacted ? 'toast.rescan_redacted' : 'toast.rescan_ready', {host: ip}), !redacted);
}
function saveScanFormAsProfile(){
  clearFieldErrors('f');
  const portsProblem = portsError(formPorts('f'));
  if(portsProblem){ showFieldError('f-ports', portsProblem); return; }
  const config = scanFormConfig();
  openSettings('profiles');
  showProfileForm();
  fillProfileForm(config);
}
async function stopScan(scanId){
  if(scans[scanId]?.status === 'stopping') return;
  try{
    const r = await fetch('/api/scan/stop',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({scan_id:scanId})});
    if(!r.ok){
      const d = await r.json().catch(()=>({}));
      reportScanError(d.code ? window.i18n.tErrorCode(d.code, d.error||d.message) : (d.error||d.message||window.i18n.t('toast.stop_failed')));
    }
  }catch(e){ reportUnreachable(e); }
}

// ── SSE ────────────────────────────────────────────────────────────────────────
// Log entries carry an increasing id. The stream is opened after the newest one the page has (the history
// from /api/log, then every entry received), so a line logged while the page was loading or reconnecting
// arrives once, from the server's replay, and nothing is shown twice.
let lastLogId = 0;
let sseRetryT = null;
let sseRetryDelay = 1000;
function connectSSE(){
  clearTimeout(sseRetryT);
  if(es){ es.close(); es=null; }
  const source = es = new EventSource(`/api/events?after=${lastLogId}&lang=${window.i18n.getLang()}`);
  source.onopen = ()=>{ sseRetryDelay = 1000; };
  source.onerror = ()=>{
    // The browser reconnects a dropped connection by itself (sending Last-Event-ID) but gives up for good
    // after an HTTP error, for example a 502 from a proxy that is restarting the dashboard. Open it again.
    if(es !== source || source.readyState !== EventSource.CLOSED) return;
    sseRetryT = setTimeout(connectSSE, sseRetryDelay);
    sseRetryDelay = Math.min(sseRetryDelay * 2, 30000);
  };
  source.onmessage = ev => {
    const d = JSON.parse(ev.data);
    if(typeof d.id === 'number') lastLogId = d.id;
    if(d.level==='__scan_progress__'){
      const job = scans[d.scan_id];
      if(job && (d.progress?.revision ?? 0) > (job.progress?.revision ?? -1)){
        job.progress = d.progress;
        job.status = d.status;
        job.finished_at = d.finished_at;
        renderScans();
      }
      return;
    }
    if(d.level==='__scan_done__'){ pollNow(); window.webSecurity?.refresh(); return; }
    if(d.level==='__web_finding__'){ window.webSecurity?.refresh(); return; }
    addLog(d.scan_id, d.msg, d.level, d.ts, d.host);
    if(d.event === 'schedule_fired'){ loadSchedulesFromServer(); pollNow(); }
    // The scheduler switches off a schedule that no longer validates: show it as disabled without a reload.
    else if(d.event === 'schedule_disabled') loadSchedulesFromServer();
  };
}

// ── Poll ───────────────────────────────────────────────────────────────────────
// Every poll downloads all scans and every host with its CVEs. Progress and completion arrive over the event
// stream, so polling is quick (1.5 s) only while a scan is active, slow (10 s) otherwise, and skipped while
// the tab is hidden. A scan this page starts, or a schedule that fires, is fetched at once (see startScan and
// connectSSE), and a tab that becomes visible polls immediately.
function pollDelay(){
  return Object.values(scans).some(j=>j.status==='running'||j.status==='stopping') ? 1500 : 10000;
}
let pollScheduledDelay = 0;
function schedulePoll(){
  clearTimeout(pollT);
  pollScheduledDelay = pollDelay();
  pollT = setTimeout(async()=>{ if(!document.hidden) await poll(); schedulePoll(); }, pollScheduledDelay);
}
document.addEventListener('visibilitychange', ()=>{ if(!document.hidden) poll(); });
// For something that just happened, such as a scan started now: a poll that is already running was sent before it,
// so another one follows when it ends.
function pollNow(){
  if(pollBusy){ pollAgain = true; return; }
  return poll();
}
async function poll(){
  if(pollBusy) return;
  pollBusy = true;
  try{
    const [scansR, hostsR] = await Promise.all([
      fetchJson('/api/scans'),
      fetchJson('/api/hosts'),
    ]);
    const scansStr = JSON.stringify(scansR);
    const hostsStr = JSON.stringify(hostsR);
    if(scansStr === lastScansStr && hostsStr === lastHostsStr){
      renderScans();  // the data is the same, but "Finished 1m ago" is not: only the parts whose text changed are rewritten
      if(scanHostsFailed) loadScanHosts();
      return;
    }
    lastScansStr = scansStr; lastHostsStr = hostsStr;
    announceScans(scansR);
    const previousScans = scans;
    scans={}; scansR.forEach(s=>{
      const previous = previousScans[s.id];
      if((previous?.progress?.revision ?? -1) > (s.progress?.revision ?? -1)){
        s.progress = previous.progress;
        s.status = previous.status;
        s.finished_at = previous.finished_at;
      }
      scans[s.id]=s;
      addTermFilterOption(s.id,s.target);  // also lists scans this page did not start, such as scheduled ones
    });
    hosts = latestHostObservations(hostsR);
    renderScans(); renderHosts(); renderVulnTable(); updateBadges();
    loadScanHosts(); loadVulnScan();
    // The pending timer was set before this scan started (or finished): replace it at once instead of
    // letting a 10 s idle wait run out while a scan is active.
    if(pollT !== null && pollDelay() !== pollScheduledDelay) schedulePoll();
    renderSide();
  }catch(_){}
  finally{
    pollBusy = false;
    if(pollAgain){ pollAgain = false; poll(); }
  }
}

// ── Render: Active Scans ──────────────────────────────────────────────────────
// The server words its progress details in English; the fixed ones and the keyword ones are shown in the active language.
function progressDetail(detail){
  const fixed = {'Preparing scan':'progress.preparing', 'Discovering hosts':'progress.discovering', 'Port and service scan':'progress.port_scan',
    'Searching service vulnerabilities':'progress.searching', 'No searchable service versions':'progress.nothing_searchable',
    'Resuming unfinished work':'progress.resuming', 'Scan completed':'progress.completed', 'Scan failed':'progress.failed'};
  if(fixed[detail]) return window.i18n.t(fixed[detail]);
  const keyword = {Querying:'progress.querying', Checked:'progress.checked'};
  const match = /^(Querying|Checked) (.+)$/.exec(detail || '');
  if(match) return window.i18n.t(keyword[match[1]], {keyword: match[2]});
  const failed = /^Lookup failed: (.+)$/.exec(detail || '');
  return failed ? window.i18n.t('progress.lookup_failed', {keyword: failed[1]}) : detail;
}
function isActive(job){ return job.status === 'running' || job.status === 'stopping'; }
function stagePercent(job){
  const percent = job.progress?.percent;
  if(job.status === 'completed') return 100;
  return typeof percent === 'number' && Number.isFinite(percent) ? Math.max(0, Math.min(100, percent)) : null;
}
function stageLabel(job){
  const progress = job.progress || {};
  const labelKeys = {preparing:'status.preparing', discovery:'status.discovery', port_scan:'status.port_scan',
    vulnerabilities:'status.vulnerabilities', web_checks:'status.web_checks', completed:'status.completed', partial:'status.partial',
    stopped:'status.stopped', error:'status.error'};
  const phase = progress.phase || job.status;
  let label = labelKeys[phase] ? window.i18n.t(labelKeys[phase]) : window.i18n.t(isActive(job) ? 'status.scanning_generic' : 'status.finished_generic');
  if(phase === 'vulnerabilities' && progress.total != null) label += ` ${progress.completed || 0}/${progress.total}`;
  return job.status === 'stopping' ? window.i18n.t('status.stopping_prefix', {label}) : label;
}
// One segment per target up to 60 of them, and one bar for a single target or a larger scan. The segment of the
// target that is being scanned fills with the percent of its current stage.
function scanProgressMarkup(job){
  const progress = job.progress || {};
  const active = isActive(job);
  const percent = stagePercent(job);
  let label = stageLabel(job);
  const detail = progressDetail(progress.detail);
  if(detail && active && !label.endsWith(detail)) label += ': ' + detail;
  const total = progress.targets_total || 0;
  // The percent is that of one target's stage: it says nothing about a scan of several that has ended.
  const percentText = !active && total > 1 && job.status !== 'completed' ? '' : percent === null ? (active ? window.i18n.t('status.working') : '') : `${Math.floor(percent)}%`;
  const done = job.status === 'completed' ? total : progress.targets_completed || 0;
  const overall = total > 1 ? Math.floor(100 * done / total) : percent;
  const fill = (width, kind) => `<div class="sc-bar"><div class="sc-bar-fill ${kind}" style="width:${width}%"></div></div>`;
  const status = esc(job.status);
  const bars = total > 1 && total <= 60
    ? Array.from({length: total}, (_, i) => fill(i < done ? 100 : i === done && active ? percent || 0 : 0, status)).join('')
    : active && overall === null ? fill(30, 'indeterminate') : fill(overall || 0, status);
  const doneText = total > 1 ? window.i18n.t('scans.targets_finished', {completed: done, total}) : '';
  const line = esc(active && progress.host ? progress.host + ', ' + label : label);
  return `<div class="hb" role="progressbar" aria-label="${esc(window.i18n.t('scans.current_stage_aria'))}" aria-valuemin="0" aria-valuemax="100"
      ${overall === null ? '' : `aria-valuenow="${overall}"`} aria-valuetext="${esc([doneText, label, percentText].filter(Boolean).join(', '))}">${bars}</div>
    <div class="sc-progress-label"><span title="${line}">${line}</span><span>${esc(percentText)}</span></div>`;
}
function sortedJobs(){
  return Object.values(scans).sort((a,b)=>isActive(b)-isActive(a) || new Date(b.started_at)-new Date(a.started_at));
}
function currentJob(){ return scans[selScan] || sortedJobs()[0] || null; }
function scanCommand(job){
  const c = job.config || {};
  if(c.scan_ports === false && c.scan_web) return window.i18n.t('scan.website_scan_summary', {count: Object.values(c.web_options?.checks || {}).filter(Boolean).length});
  let command = _buildNmapBase(job.target, c.mode||'normal', c.speed??3, c.host_timeout||240, c.scan_technique||'', !!c.os_detection);
  if(c.ports) command += ' -p ' + c.ports;
  if(c.version_intensity != null && c.version_intensity !== '') command += ' --version-intensity ' + c.version_intensity;
  return command;
}
const SCAN_MARKS = {running: ['cy on', '[*]'], stopping: ['or on', '[*]'], partial: ['or', '[!]'], error: ['re', '[!]'], stopped: ['mu', '[!]'], completed: ['gr', '[+]']};
function markHtml([tone, mark], label){
  return `<span class="${tone}"${label ? ` title="${esc(label)}"` : ''}><span aria-hidden="true">${mark}</span>${label ? `<span class="sr-only">${esc(label)}</span>` : ''}</span>`;
}
function scanNote(job){
  const progress = job.progress || {};
  if(job.status === 'running') return progress.targets_total > 1
    ? window.i18n.t('scans.targets_finished', {completed: progress.targets_completed || 0, total: progress.targets_total}) : stageLabel(job);
  if(job.status === 'stopping') return window.i18n.t('scan_status.stopping');
  return window.i18n.t('scans.note_' + (SCAN_MARKS[job.status] ? job.status : 'completed'), {time: timeAgo(job.finished_at || job.started_at)});
}
// The number of a phrase such as "10 open ports" stands out from its words.
function stat(count, key, tone){
  return `<span>${esc(window.i18n.t(key, {count: '\u0000'})).replace('\u0000', `<b${tone ? ` class="${tone}"` : ''}>${Number(count) || 0}</b>`)}</span>`;
}
function counted(count, key){ return window.i18n.t(key + (Number(count) === 1 ? '_one' : '_other'), {count}); }
// The CVE source a scan used, by the name it has in the scan form.
function vulnSourceText(c){
  const source = c.vulnerability_source_used || c.vulnerability_source;
  return window.i18n.t('scan.vuln_' + (['auto','offline'].includes(source) ? source : 'online'))
    + (c.vulnerability_database_updated_at ? window.i18n.t('scans.updated_suffix', {time: window.i18n.dateTime(c.vulnerability_database_updated_at)}) : '');
}
function scanMoreHtml(job){
  const c = job.config || {};
  const rows = [[window.i18n.t('scans.detail_id'), '#' + shortId(job.id)], [window.i18n.t('scans.detail_command'), scanCommand(job)],
    [window.i18n.t('scan.vuln_source'), vulnSourceText(c)],
    [window.i18n.t('scans.detail_started'), window.i18n.dateTime(job.started_at)]];
  if(job.finished_at) rows.push([window.i18n.t('scans.detail_took'), clockText(new Date(job.finished_at) - new Date(job.started_at))]);
  return `<details class="scan-more" data-key="scan-more"><summary>${esc(window.i18n.t('scans.details'))}</summary>
      <dl>${rows.map(([k,v])=>`<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl></details>`;
}
function scanTopHtml(job){
  const c = job.config || {}, progress = job.progress || {};
  const plural = (count, key, tone) => stat(count, key + (Number(count) === 1 ? '_one' : '_other'), tone);
  return `<div class="stats">
      ${progress.targets_total > 1 ? `<span>${esc(window.i18n.t('scans.targets_finished', {completed: job.status === 'completed' ? progress.targets_total : progress.targets_completed || 0, total: progress.targets_total}))}</span>` : plural(job.host_count, 'host.count')}
      ${plural(job.port_count, 'host.port_count')}
      ${plural(job.vuln_count, 'host.cve_count', job.vuln_count ? 're' : '')}
      ${c.scan_web ? plural(job.web_finding_count || 0, 'web.count') : ''}
      <span class="mu" id="scan-time"></span>
    </div>
    ${scanProgressMarkup(job)}
    ${job.error ? `<p class="scan-error">${esc(job.error)}</p>` : ''}`;
}
function scanActionsHtml(job){
  const button = (action, text, more = '') => `<button type="button" class="q" data-key="${action}" data-action="${action}" data-id="${esc(job.id)}"${more}>${esc(text)}</button>`;
  // aria-disabled keeps the focus on the button, which "disabled" would drop.
  const active = isActive(job), off = ' aria-disabled="true"';
  // PDF and JSON have their places from the start: a click on Stop that comes when the scan has just ended must not download a file.
  return (active ? button('stop-scan', window.i18n.t('scans.stop'), job.status === 'stopping' ? off : '')
      : job.can_resume ? button('resume-scan', window.i18n.t('scans.resume')) : '')
    + button('print-scan', 'PDF', ` title="${esc(window.i18n.t('scans.export_pdf'))}"${active ? off : ''}`)
    + `<a class="q" data-key="json" ${active ? 'role="link"' + off : `href="/api/scans/${encodeURIComponent(job.id)}/download" download`} title="${esc(window.i18n.t('scans.export_json'))}">JSON</a>`;
}
let filteredScan = '';
function renderScans(){
  const jobs = sortedJobs(), job = currentJob();
  document.getElementById('scans-empty').hidden = jobs.length > 0;
  syncRows('scan-list', jobs.map(j=>({key: j.id, action: 'select-scan', className: 'tr scan-row', on: j === job,
    html: `${markHtml(SCAN_MARKS[j.status] || SCAN_MARKS.completed)}<span title="${esc(j.target)}">${esc(j.target)}</span><span class="mu">${esc(scanNote(j))}</span>`})));
  document.getElementById('scan-none').hidden = !!job;
  document.getElementById('scan-body').hidden = !job;
  if(job){
    setLine('scan-title', job.target);
    setHtml('scan-actions', scanActionsHtml(job));
    setHtml('scan-top', scanTopHtml(job));
    setHtml('scan-more', scanMoreHtml(job));
    setText('scan-time', isActive(job) ? clockText(Date.now() - new Date(job.started_at))
      : window.i18n.t('scans.finished_ago', {time: timeAgo(job.finished_at)}));
    if(filteredScan !== job.id){  // a filter was set for the hosts of one scan
      filteredScan = job.id;
      document.getElementById('scans-filter').value = '';
      views.scans.sev = 'all';
    }
    renderScanHosts(job);
  }
  renderBar(jobs);
}
// The selected scan as it saw its hosts. `hosts` holds only the latest observation of an address, so another scan of
// the same address would replace this scan's result there. Until this request answers, those rows stand in.
let scanHostsRequest = 0, scanHostsFailed = false, dockScan = '';
const reached = new Map();   // for each scan, the hosts it went on to since its hosts were last read
async function loadScanHosts(){
  const job = currentJob(), request = ++scanHostsRequest;
  if(!job) return;
  if(dockScan !== job.id){ dockScan = job.id; renderDock(); }
  let rows;
  const known = [...reached.get(job.id) || []];
  scanHostsFailed = false;
  try{ rows = await fetchJson(`/api/scans/${encodeURIComponent(job.id)}/hosts`); }
  catch(_){ if(request === scanHostsRequest) scanHostsFailed = true; return; }
  if(request !== scanHostsRequest) return;
  known.forEach(ip=>reached.get(job.id).delete(ip));
  scanHosts = {}; rows.forEach(h=>{ scanHosts[h.ip] = h; });
  if(scanHostsOf !== job.id && !hostPicked && activeTab === 'scans') selIp = null;  // chosen from the rows that stood in
  scanHostsOf = job.id;
  renderScanHosts(job);
  renderSide();
}
function selectScan(id){
  selScan = id;
  selIp = null;
  hostPicked = false;
  renderScans(); renderSide();
  loadScanHosts();
}
// Screen readers hear when a scan ends; the progress of a running one is on its progress bar. The jobs come from the
// server's list, whose counts belong to the status; a progress event brings the new status before them.
const announced = new Map();
function announceScans(jobs){
  jobs.forEach(job=>{
    const before = announced.get(job.id);
    announced.set(job.id, job.status);
    if(!before || before === job.status || isActive(job)) return;
    const region = document.getElementById('scan-announce'), text = window.i18n.t('scans.announce',
      {target: job.target, status: window.i18n.t('scan_status.' + job.status), hosts: counted(job.host_count, 'host.count'), cves: counted(job.vuln_count, 'host.cve_count')});
    region.textContent = region.textContent === text ? text + '\u00a0' : text;  // the same text again would not be read out
  });
}
function renderBar(jobs){
  const active = jobs.filter(isActive), first = active[0] || jobs[0];
  const state = document.getElementById('bar-state');
  state.className = active.length ? 'busy' : '';
  setText('bar-state', window.i18n.t(active.length ? 'status.scanning_generic' : 'bar.idle'));
  let text = '';
  if(active.length){
    const percent = stagePercent(first);
    text = [first.progress?.host || first.target, stageLabel(first), percent === null ? '' : Math.floor(percent) + '%'].filter(Boolean).join(', ');
    if(active.length > 1) text += ' ' + window.i18n.t('bar.more_scans', {count: active.length - 1});
  }else if(first) text = `${first.target}, ${scanNote(first)}`;
  setLine('bar-text', text);
}

// ── Render: host tables ───────────────────────────────────────────────────────
// Rows for hosts that a running scan has not finished: the one it is on, then the ones it has yet to reach.
function scanRows(job){
  const seen = scanHostsOf === job.id ? scanHosts : {};
  if(scanHostsOf !== job.id) Object.values(hosts).forEach(h=>{ if(h.scan_id === job.id) seen[h.ip] = h; });
  const list = Object.values(seen), started = reached.get(job.id) || new Set(), {host, phase} = job.progress || {};
  if(!isActive(job)) return list;
  // During discovery, and for a website or a range, this is the target and not a host.
  if(host && phase !== 'discovery' && !host.includes('/')) reached.set(job.id, started.add(host));
  started.forEach(ip=>{ if(!seen[ip]) list.push({ip, scan_id: job.id, scan_status: 'scanning', ports: [], vulns: []}); });
  (job.waiting || []).forEach(ip=>{ if(!seen[ip] && !started.has(ip)) list.push({ip, scan_id: job.id, waiting: true, ports: [], vulns: []}); });
  return list;
}
function findHost(ip){
  const job = activeTab === 'scans' ? currentJob() : null;
  return (job && scanRows(job).find(h=>h.ip === ip)) || hosts[ip];
}
function isBusy(h){ return h.scan_status === 'scanning'; }
// A host whose scan failed or stopped may have open ports that nobody saw.
function arePortsKnown(h){ return !['failed', 'error', 'stopped', 'partial', 'not_observed'].includes(h.scan_status); }
function hasNoPortScan(h){ return scans[h.scan_id]?.config?.scan_ports === false; }
function hostMark(h){
  if(isBusy(h)) return ['cy on', '[*]'];
  if(h.waiting) return ['mu', '[ ]'];
  return h.scan_status === 'completed' && h.lookup_status !== 'partial' && !h.latest_attempt ? ['gr', '[+]'] : ['or', '[!]'];
}
// What the last column says: the worst severity found, or honestly why there is none.
function hostNote(h){
  const [worst, count] = sevCounts(h.vulns || [])[0] || [];
  if(worst) return ['t-' + worst, `${count} ${sevLabel(worst)}`];
  if(isBusy(h) || h.waiting) return ['mu', ''];
  if(!isHostDone(h)) return ['mu', hostScanLabel(h.latest_attempt || h)];
  const ports = h.ports || [];
  return ['mu', window.i18n.t(ports.length && ports.every(p=>p.searched === false) ? 'host.not_checked' : 'host.clean')];
}
const MAX_ROW_PORTS = 14;
function portsCell(h){
  const ports = h.ports || [];
  if(isBusy(h) && !ports.length){
    const job = scans[h.scan_id], percent = job?.progress?.host === h.ip ? stagePercent(job) : null;
    if(!job || percent === null) return `<span class="mu">${esc(window.i18n.t('host.scanning'))}</span>`;
    return `<span class="mini"><span class="sc-bar"><span class="sc-bar-fill" style="width:${percent}%"></span></span>${esc(stageLabel(job))} ${Math.floor(percent)}%</span>`;
  }
  if(h.waiting) return `<span class="mu">${esc(window.i18n.t('host.waiting'))}</span>`;
  if(!ports.length && !arePortsKnown(h)) return '';
  if(!ports.length) return `<span class="mu">${esc(window.i18n.t(hasNoPortScan(h) ? 'host.no_port_scan' : 'host.no_open_ports'))}</span>`;
  const marks = ports.slice(0, MAX_ROW_PORTS).map(p=>{
    const worst = worstOf(portVulns(h, p));
    return `<span${worst ? ` class="u t-${worst}"` : ''} title="${esc(`${p.port}/${p.protocol || 'tcp'} ${p.service || ''}${worst ? ', ' + sevLabel(worst) : ''}`)}">${esc(p.port)}${worst ? `<span class="sr-only"> ${esc(sevLabel(worst))}</span>` : ''}</span>`;
  });
  if(ports.length > MAX_ROW_PORTS) marks.push(`<span>${esc(window.i18n.t('host.more_ports', {count: ports.length - MAX_ROW_PORTS}))}</span>`);
  return marks.join('');
}
function hostRowHtml(h, withSeen){
  const [tone, note] = hostNote(h), counts = sevCounts(h.vulns || []);
  const all = counts.map(([k,n])=>`${n} ${sevLabel(k)}`).join(', ');
  return `${markHtml(hostMark(h), h.waiting ? window.i18n.t('host.waiting') : hostScanLabel(h))}<span title="${esc(h.ip)}">${esc(h.ip)}</span><span class="sy mu" title="${esc(h.os || h.vendor || '')}">${esc(h.os || h.vendor || '')}</span><span class="ps">${portsCell(h)}</span><span title="${esc(all)}">${sevBlocks(h.vulns || [], 7)}<span class="sr-only">${esc(all)}</span></span><span class="${tone}" title="${esc(note)}">${esc(note)}</span>${withSeen ? `<span class="mu">${esc(timeAgo(h.observed_at))}</span>` : ''}`;
}
const HOST_FILTERS = {
  all: ()=>true,
  critical: h=>(h.vulns || []).some(v=>sevClass(v.severity) === 'critical'),
  high: h=>(h.vulns || []).some(v=>sevClass(v.severity) === 'high'),
  clean: h=>isHostDone(h) && !(h.vulns || []).length,
};
// ":22" or ":22/tcp" is a port and nothing else; any other text is looked for everywhere.
function hostMatches(h, text){
  const port = /^:(\d+)(?:\/(\w+))?$/.exec(text);
  if(port) return (h.ports || []).some(p=>String(p.port) === port[1] && (!port[2] || (p.protocol || 'tcp') === port[2]));
  return !text || [h.ip, h.os, h.vendor].some(v=>String(v || '').toLowerCase().includes(text))
    || (h.ports || []).some(p=>String(p.port) === text || `${p.service} ${p.product} ${p.version}`.toLowerCase().includes(text))
    || (h.vulns || []).some(v=>String(v.cve).toLowerCase().includes(text));
}
// 192.0.2.10 comes after 192.0.2.9; hostnames follow the addresses.
function addressOrder(a, b){ return a.ip.localeCompare(b.ip, 'en', {numeric: true}); }
const SEVERITY_WEIGHT = {critical: 1e9, high: 1e6, medium: 1e3, low: 1, unknown: .001};
function hostRank(h){ return sevCounts(h.vulns || []).reduce((sum,[k,n])=>sum + n * SEVERITY_WEIGHT[k], 0); }
function renderHostTable(view, list, waitingMore){
  const state = views[view], text = document.getElementById(view + '-filter').value.trim().toLowerCase();
  setHtml(view + '-chips', Object.keys(HOST_FILTERS).map(key=>`<button type="button" class="q" data-key="${key}" data-action="filter-hosts" data-id="${key}" aria-pressed="${state.sev === key}">${esc(key === 'all' ? window.i18n.t('host.filter_all') : key === 'clean' ? window.i18n.t('host.clean') : sevLabel(key))} ${list.filter(HOST_FILTERS[key]).length}</button>`).join(''));
  const shown = list.filter(h=>HOST_FILTERS[state.sev](h) && hostMatches(h, text)).sort(addressOrder);
  // Hosts a scan has yet to reach stay below the ones with results, whichever column sorts the table.
  if(state.sort === 'sev') shown.sort((a,b)=>hostRank(b) - hostRank(a));
  else if(state.sort === 'seen') shown.sort((a,b)=>(Date.parse(b.observed_at) || 0) - (Date.parse(a.observed_at) || 0));
  if(view === 'scans') shown.sort((a,b)=>!!a.waiting - !!b.waiting);
  document.querySelectorAll(`#tc-${view} [data-action=sort]`).forEach(b=>{ b.ariaPressed = String(b.dataset.id === state.sort); });
  syncRows(view + '-rows', shown.map(h=>({key: h.ip, action: 'select-host', className: 'tr r' + (view === 'hosts' ? ' seen' : ''), on: h.ip === selIp, html: hostRowHtml(h, view === 'hosts')})));
  const none = document.getElementById(view + '-none');
  none.hidden = shown.length > 0 && !waitingMore;
  setHtml(view + '-none', shown.length || !list.length
    ? esc(waitingMore ? window.i18n.t('host.more_waiting', {count: waitingMore}) : '')
    : `${esc(window.i18n.t('host.no_match'))} <button type="button" class="q cy" data-action="clear-filter">${esc(window.i18n.t('host.clear_filter'))}</button>`);
}
// A host is always open beside the table when there is one with results: the first with CVEs, else the first with ports,
// else the first website.
function keepHostSelected(list){
  if(list.some(h=>h.ip === selIp)) return;
  const sorted = [...list].sort(addressOrder);
  selIp = (sorted.find(h=>h.vulns?.length) || sorted.find(h=>h.ports?.length) || sorted.find(hasNoPortScan))?.ip || null;
  hostPicked = false;
  if(dockOnly) renderDock();
}
function renderScanHosts(job){
  const list = scanRows(job), progress = job.progress || {};
  if(activeTab === 'scans') keepHostSelected(list);
  // A finished host is in the list a moment before the count of finished targets includes it.
  const pending = list.filter(h=>h.waiting || isBusy(h)).length;
  const listed = pending + Math.max(progress.targets_completed || 0, list.length - pending);
  const more = job.status === 'running' && job.waiting?.length ? Math.max(0, (progress.targets_total || 0) - listed) : 0;
  renderHostTable('scans', list, more);
}
function renderHosts(){
  const list = Object.values(hosts);
  document.getElementById('hosts-empty').hidden = list.length > 0;
  document.getElementById('hosts-body').hidden = !list.length;
  document.getElementById('hosts-export').hidden = !list.length;
  if(activeTab === 'hosts') keepHostSelected(list);
  renderHostTable('hosts', list, 0);
}
function renderHostViews(){
  const job = currentJob();
  if(job) renderScanHosts(job);
  renderHosts();
  renderSide();
}
function selectHost(ip){
  if(!findHost(ip)) return;
  selIp = ip;
  hostPicked = true;
  renderHostViews();
  if(dockOnly) renderDock();
  document.getElementById('right').scrollIntoView({block:'nearest'});  // below the list in a small window
}

// ── Render: host detail and exposure, beside the tables ───────────────────────
function renderSide(){
  const job = currentJob();
  const list = activeTab === 'hosts' ? Object.values(hosts) : job ? scanRows(job) : [];
  const h = list.find(row=>row.ip === selIp);
  document.getElementById('no-sel').style.display = h ? 'none' : '';
  document.getElementById('det-content').style.display = h ? 'block' : 'none';
  setLine('host-title', h ? h.ip : window.i18n.t('host.detail_title'));
  setHtml('host-actions', h ? hostActionsHtml(h) : '');
  if(h) renderDetail(h);
  renderExposure(list);
  const only = document.getElementById('dock-only');
  only.hidden = !h;
  only.ariaPressed = String(dockOnly);
  if(h){ setText('dock-only', window.i18n.t('term.only_host', {host: h.ip})); only.title = only.textContent; }
}
function hostActionsHtml(h){
  const button = (action, text, title) => `<button type="button" class="q" data-key="${action}" data-action="${action}" data-id="${esc(h.ip)}" title="${esc(title)}">${esc(text)}</button>`;
  return button('rescan-host', window.i18n.t('host.rescan'), window.i18n.t('host.rescan_hint'))
    + (h.scan_status === 'completed' ? button('print-host', 'PDF', window.i18n.t('scans.export_pdf')) + button('download-host', 'JSON', window.i18n.t('scans.export_json')) : '');
}
function nvdLink(cve){
  return /^CVE-\d{4}-\d{4,}$/.test(cve) ? `<a href="https://nvd.nist.gov/vuln/detail/${cve}" target="_blank" rel="noopener noreferrer">${esc(window.i18n.t('vuln.open_nvd'))}</a>` : '';
}
function serviceText(p){ return [p.product, p.version].filter(Boolean).join(' ') || p.service || window.i18n.t('host.unknown_service'); }
function cveHtml(h, v, last){
  const sev = sevClass(v.severity), categories = categoryText(v);
  return `<details class="cv" data-key="${esc(`${h.ip} ${v.port} ${v.protocol || 'tcp'} ${v.cve}`)}"><summary><span aria-hidden="true">${last ? '└─' : '├─'}</span><span>${esc(v.cve)}</span><span class="t-${sev}">${cvssText(v.cvss)} ${esc(sevLabel(sev))}</span></summary>
    <div class="ds"><div><p>${esc(v.description)}</p>${categories ? `<p class="mu">${esc(categories)}</p>` : ''} ${nvdLink(v.cve)}</div></div></details>`;
}
function serviceHtml(h, title, name, vulns, note){
  return `<section class="svc"><h3>${title}<span>${esc(name)}</span></h3>${vulns.map((v,i)=>cveHtml(h, v, i === vulns.length - 1)).join('')}${note ? `<p class="mu"><span class="tree" aria-hidden="true">└─</span> ${esc(note)}</p>` : ''}</section>`;
}
function hostCvesHtml(h){
  const ports = h.ports || [], vulns = [...(h.vulns || [])].sort((a,b)=>(b.cvss || 0) - (a.cvss || 0)), placed = new Set();
  const sections = ports.map(p=>{
    const own = vulns.filter(v=>portVulns({vulns: [v]}, p).length);
    own.forEach(v=>placed.add(v));
    const note = own.length ? '' : p.searched === false ? window.i18n.t('host.port_not_checked')
      : isHostDone(h) ? window.i18n.t('host.port_no_cves') : window.i18n.t('host.cves_not_checked');
    return serviceHtml(h, `<span class="cy">${esc(p.port)}/${esc(p.protocol || 'tcp')}</span>`, serviceText(p), own, note);
  });
  const rest = vulns.filter(v=>!placed.has(v));
  if(rest.length) sections.push(serviceHtml(h, '', window.i18n.t('host.other_cves'), rest, ''));
  return sections.join('');
}
function renderDetail(h){
  const ports = h.ports || [], vulns = h.vulns || [], web = window.webSecurity?.findingsFor(h.ip, activeTab === 'scans' ? h.scan_id : '') || [];
  const counts = {cves: vulns.length, ports: ports.length, web: web.length};
  // A website scan looks for no ports and no CVEs, so there is nothing to count for them.
  const labels = {...(hasNoPortScan(h) ? {} : {cves: 'scans.cves', ports: 'scans.ports'}), web: 'host.tab_web'};
  const shown = labels[hostTab] ? hostTab : 'web';
  const tabs = Object.keys(labels).map(key=>`<button type="button" class="q" data-key="${key}" data-action="host-tab" data-id="${key}" aria-pressed="${shown === key}">${esc(window.i18n.t(labels[key]))} ${counts[key]}</button>`).join('');
  let body = '';
  if(shown === 'web') body = web.length
    ? web.map(f=>`<button type="button" class="tr wrow" data-key="web ${esc(f.id)}" data-action="open-finding" data-id="${esc(f.scan_id)}/${esc(f.id)}"><span class="t-${esc(f.tone)}">${esc(f.label)}</span><span>${esc(f.title)}</span></button>`).join('')
    : `<p class="prose mu none">${esc(window.i18n.t(isBusy(h) ? 'host.scan_in_progress' : 'host.no_web_findings'))}</p>`;
  else if(isBusy(h) && !ports.length) body = `<p class="prose mu none">${esc(window.i18n.t('host.scan_in_progress'))}</p>`;
  else if(h.waiting) body = `<p class="prose mu none">${esc(window.i18n.t('host.waiting_hint'))}</p>`;
  else if(!ports.length && !vulns.length) body = !arePortsKnown(h) ? '' : `<p class="prose mu none">${esc(window.i18n.t('host.no_open_ports'))}</p>`;
  else if(shown === 'ports') body = `<div class="plist">${ports.map(p=>`<span class="cy">${esc(p.port)}/${esc(p.protocol || 'tcp')}</span><span class="mu">${esc(p.service || '')}</span><span>${esc([p.product, p.version].filter(Boolean).join(' '))}</span>`).join('')}</div>`;
  else body = hostCvesHtml(h);
  const facts = [[h.os, h.vendor].filter(Boolean).join(', ') || window.i18n.t('host.system_unknown'), h.mac ? 'MAC ' + h.mac : ''].filter(Boolean);
  const unfinished = !isHostDone(h) && !isBusy(h) && !h.waiting ? `<p class="or">${esc(window.i18n.t('host.vulns_unavailable', {status: hostScanLabel(h)}))}</p>` : '';
  setHtml('det-content', `<p class="mu">${facts.map(esc).join('<br>')}</p>${h.observed_at ? `<p class="mu" title="${esc(h.observed_at)}">${esc(window.i18n.t('host.observed_at', {time: window.i18n.dateTime(h.observed_at)}))}</p>` : ''}${unfinished}
    <div class="subtabs" role="group" aria-label="${esc(window.i18n.t('host.detail_heading'))}">${tabs}</div>${body}`);
}
function renderExposure(list){
  const vulns = list.flatMap(h=>h.vulns || []), ports = new Map();
  list.forEach(h=>(h.ports || []).forEach(p=>{
    const key = `${p.port}/${p.protocol || 'tcp'}`, row = ports.get(key) || {key, port: p.port, service: [p.service, (p.protocol || 'tcp') === 'tcp' ? '' : p.protocol].filter(Boolean).join(', '), kinds: [], checked: false};
    row.kinds.push(worstOf(portVulns(h, p)) || 'none');
    row.checked ||= p.searched !== false && isHostDone(h);
    ports.set(key, row);
  }));
  const filter = document.getElementById((activeTab === 'hosts' ? 'hosts' : 'scans') + '-filter').value.trim();
  const order = [...SEVERITIES, 'none'];
  const counts = sevCounts(vulns), peak = Math.max(...counts.map(([,n])=>n)), portPeak = Math.max(...[...ports.values()].map(row=>row.kinds.length));
  const totals = counts.map(([k,n])=>`<span class="mu">${esc(sevLabel(k))}</span>${sevBlocks(vulns.filter(v=>sevClass(v.severity) === k), 11, true, peak)}<span>${n}</span>`).join('');
  const rows = [...ports.values()].sort((a,b)=>b.kinds.length - a.kinds.length || a.port - b.port).map(row=>{
    row.kinds.sort((a,b)=>order.indexOf(a) - order.indexOf(b));
    const worst = row.kinds[0] === 'none' ? '' : row.kinds[0];
    const note = worst ? sevLabel(worst) : window.i18n.t(row.checked ? 'host.clean' : 'host.not_checked');
    return `<button type="button" class="tr pf" data-key="port ${esc(row.key)}" data-action="filter-port" data-id=":${esc(row.key)}" aria-pressed="${filter === ':' + row.key}"><span>${esc(row.port)}</span><span class="mu" title="${esc(row.service)}">${esc(row.service)}</span><span title="${esc(counted(row.kinds.length, 'host.count'))}">${blocks(row.kinds, 5, true, portPeak)}<span class="sr-only">${esc(counted(row.kinds.length, 'host.count'))}</span></span><span class="${worst ? 't-' + worst : 'mu'}" title="${esc(note)}">${esc(note)}</span></button>`;
  }).join('');
  setHtml('expo', `${totals ? `<div class="e">${totals}</div>` : `<p class="mu">${esc(window.i18n.t('expo.no_cves'))}</p>`}
    ${rows ? `<p class="sub">${esc(window.i18n.t('expo.ports'))}</p>${rows}` : ''}`);
}
// Clicking a port in the exposure list shows the hosts that have it open; clicking it again shows them all.
function setHostFilter(value){
  const view = activeTab === 'hosts' ? 'hosts' : 'scans', input = document.getElementById(view + '-filter');
  input.value = input.value.trim() === value ? '' : value;
  views[view].sev = 'all';
  renderHostViews();
}

// From a CVE to the row of its host on the Hosts tab, which the focus also brings into view.
function showHost(ip){
  switchTab('hosts');
  document.getElementById('hosts-filter').value = '';
  views.hosts.sev = 'all';
  selectHost(ip);
  document.querySelector('#hosts-rows [aria-pressed=true]')?.focus();
}
function clearHostFilter(){
  const view = activeTab === 'hosts' ? 'hosts' : 'scans', input = document.getElementById(view + '-filter');
  input.value = '';
  views[view].sev = 'all';
  renderHostViews();
  input.focus();
}

// ── Render: Vulnerabilities ───────────────────────────────────────────────────
let vulnRows = [];
// `hosts` has the latest scan of each host. A chosen scan is read from the server, with the hosts as it saw them, so its
// CVEs can still be read after a later scan of the same hosts looked at fewer ports.
let vulnScan = {id: '', hosts: []};
async function loadVulnScan(){
  const id = document.getElementById('vuln-scanid').value;
  if(!id) return;
  try{
    const rows = await fetchJson(`/api/scans/${encodeURIComponent(id)}/hosts`);
    if(document.getElementById('vuln-scanid').value !== id) return;
    vulnScan = {id, hosts: rows};
    renderVulnTable();
  }catch(e){ toast(window.i18n.t('toast.cannot_reach_server', {detail: e.message}), false); }
}
function pickVulnScan(){ renderVulnTable(); return loadVulnScan(); }
function allVulns(){
  const id = document.getElementById('vuln-scanid').value;
  const list = id && vulnScan.id === id ? vulnScan.hosts : Object.values(hosts).filter(h=>!id || h.scan_id === id);
  return list.flatMap(h=>(h.vulns || []).map(v=>({...v, hostBase: h.ip, scan_id: h.scan_id, host: h.ip + (v.port ? ':' + v.port : '')})));
}
function renderVulnTable(){
  const scanSelect = document.getElementById('vuln-scanid');
  const found = Object.values(scans).filter(j=>j.vuln_count).sort((a,b)=>new Date(b.started_at) - new Date(a.started_at));
  const sHtml = `<option value="">${esc(window.i18n.t('vuln.all_scans'))}</option>`
    + found.map(j=>`<option value="${esc(j.id)}">${esc(j.target)} #${esc(shortId(j.id))}</option>`).join('');
  if(scanSelect.innerHTML !== sHtml){
    const chosen = scanSelect.value;
    scanSelect.innerHTML = sHtml;
    scanSelect.value = found.some(j=>j.id === chosen) ? chosen : '';
  }

  const all = allVulns();
  const hVal = document.getElementById('vuln-host').value;
  const hostSet = new Set(all.map(v=>v.hostBase));

  let hHtml = `<option value="">${esc(window.i18n.t('vuln.all_hosts'))}</option>`;
  Array.from(hostSet).sort().forEach(ip => hHtml += `<option value="${esc(ip)}">${esc(ip)}</option>`);
  if(document.getElementById('vuln-host').innerHTML !== hHtml) {
    document.getElementById('vuln-host').innerHTML = hHtml;
    document.getElementById('vuln-host').value = hostSet.has(hVal) ? hVal : '';
  }

  const fSearch = document.getElementById('vuln-search').value.toLowerCase();
  const fHost = document.getElementById('vuln-host').value;
  const fSev = document.getElementById('vuln-sev').value;

  const base = all.filter(v => (!fHost || v.hostBase === fHost) && (!fSev || sevClass(v.severity) === fSev) && (!fSearch || `${v.cve} ${v.keyword} ${v.description} ${v.host}`.toLowerCase().includes(fSearch)));
  renderCategoryBar(base);
  const filtered = vulnCategoryFilter ? base.filter(v => vulnCategories(v).includes(vulnCategoryFilter)) : base;
  vulnTally = {shown: filtered.length, total: base.length};

  filtered.sort((a,b)=>(b.cvss||0)-(a.cvss||0));
  const keys = new Map();
  all.forEach(v=>{
    const key = `${v.host} ${v.protocol || 'tcp'} ${v.cve}`, n = keys.get(key) || 0;
    keys.set(key, n + 1);
    v.key = n ? `${key} ${n}` : key;
  });
  vulnRows = all;
  document.getElementById('vuln-export').hidden = !all.length;
  const open = filtered.find(v=>v.key === selVuln) || filtered[0];
  setText('vuln-count', all.length ? window.i18n.t('vuln.count', {shown: filtered.length, total: all.length}) : '');
  syncRows('vtb', filtered.map(v=>({key: v.key, action: 'pick-vuln', className: 'tr r v', on: v === open, html: vulnRowHtml(v)})));
  document.getElementById('vuln-none').hidden = filtered.length > 0;
  setHtml('vuln-none', all.length ? `${esc(window.i18n.t('vuln.no_matches'))} <button type="button" class="q cy" data-action="clear-vuln-filter">${esc(window.i18n.t('host.clear_filter'))}</button>` : esc(window.i18n.t('vuln.empty')));
  renderVulnDetail(open);
}
function vulnRowHtml(v){
  const sev = sevClass(v.severity), categories = categoryText(v);
  return `<span class="sc" title="${esc(sevLabel(sev))}"><span class="bl" aria-hidden="true"><i class="k-${sev}"></i></span><b class="t-${sev}">${cvssText(v.cvss)}</b><span class="sr-only">${esc(sevLabel(sev))}</span></span><span title="${esc(v.cve)}">${esc(v.cve)}</span><span class="at" title="${esc(v.host)}"><span>${esc(v.hostBase)}</span>${v.port ? `<span class="mu">:${esc(v.port)}</span>` : ''}</span><span class="sy mu" title="${esc(v.keyword || '')}">${esc(v.keyword || '')}</span><span class="ca mu" title="${esc(categories)}">${esc(categories)}</span>`;
}
const MAX_SAME_CVE = 12;
function renderVulnDetail(v){
  setText('vuln-title', v ? v.cve : window.i18n.t('vuln.detail'));
  if(!v){ setHtml('vuln-detail', `<p class="empty-state mu">${esc(window.i18n.t('vuln.select'))}</p>`); return; }
  const sev = sevClass(v.severity);
  const found = vulnRows.filter(row=>row.cve === v.cve);
  const more = vulnRows.filter(row=>row.host === v.host && (row.protocol || 'tcp') === (v.protocol || 'tcp') && row.cve !== v.cve).sort((a,b)=>(b.cvss || 0) - (a.cvss || 0));
  setHtml('vuln-detail', `<div class="score"><b class="t-${sev}">${cvssText(v.cvss)}</b><span><span class="t-${sev}">${esc(sevLabel(sev))}</span><span class="mu">${esc(categoryText(v))}</span></span></div>
    <p class="prose">${esc(v.description)}</p>
    ${nvdLink(v.cve)}
    <h3>${esc(window.i18n.t('vuln.found_on'))}</h3>
    <div>${found.slice(0, MAX_SAME_CVE).map(row=>`<p><button type="button" class="q lead" data-key="on ${esc(row.host)}" data-action="show-host" data-id="${esc(row.hostBase)}" title="${esc(window.i18n.t('vuln.show_host'))}">${esc(row.hostBase)}</button> <span class="cy">${row.port ? `${esc(row.port)}/${esc(row.protocol || 'tcp')}` : ''}</span> <span class="mu">${esc(row.keyword || '')}</span></p>`).join('')}${found.length > MAX_SAME_CVE ? `<p class="mu">${esc(window.i18n.t('vuln.more_hosts', {count: found.length - MAX_SAME_CVE}))}</p>` : ''}</div>
    ${more.length ? `<h3>${esc(window.i18n.t('vuln.same_service'))}</h3><div>${more.slice(0, 50).map(row=>`<button type="button" class="tr pair-row" data-key="also ${esc(row.key)}" data-action="pick-vuln" data-id="${esc(row.key)}"><span>${esc(row.cve)}</span><span class="t-${sevClass(row.severity)}">${cvssText(row.cvss)} ${esc(sevLabel(sevClass(row.severity)))}</span></button>`).join('')}</div>` : ''}`);
}
function pickVuln(key){
  selVuln = key;
  renderVulnTable();
  document.getElementById('p-vuln').scrollIntoView({block:'nearest'});  // below the list in a small window
}
function clearVulnFilter(){
  ['vuln-search', 'vuln-sev', 'vuln-host', 'vuln-scanid'].forEach(id=>{ document.getElementById(id).value = ''; });
  vulnCategoryFilter = '';
  renderVulnTable();
  document.getElementById('vuln-search').focus();
}

// ── Badges ────────────────────────────────────────────────────────────────────
function updateBadges(){
  const jobs=Object.values(scans), allH=Object.values(hosts), allV=allH.flatMap(h=>h.vulns||[]);
  const set=(id,n)=>{ const b=document.getElementById(id); b.textContent=n; b.classList.toggle('show',n>0); };
  set('badge-scans',jobs.length); set('badge-hosts',allH.length); set('badge-vulns',allV.length);
  showHints();  // a list that got its first rows can be filtered from now on
}

// ── Terminal, and the output pane of the current scan ─────────────────────────
const MAX_TERM_LINES = 2000, MAX_DOCK_LINES = 400;
const logLines = [];
const logHost = new Map();  // the host each scan is on, so the output pane can show the lines of one host
function atLogEnd(el){ return el.scrollHeight-el.scrollTop-el.clientHeight<40; }
function scrollLogsToEnd(ids){ ids.forEach(id=>{ const el=document.getElementById(id); el.scrollTop=el.scrollHeight; }); }
function termShows(line){
  const scan=document.getElementById('term-filter').value, text=document.getElementById('term-search').value.trim().toLowerCase();
  return (!scan||!line.scanId||line.scanId===scan)&&(!text||line.msg.toLowerCase().includes(text));
}
function dockLines(lines){
  const id=currentJob()?.id;
  return lines.filter(line=>id&&line.scanId===id&&(!dockOnly||!selIp||line.host===selIp)).slice(-MAX_DOCK_LINES);
}
function lineTone(line){
  const cve=/^\s*└─ .*\[([A-Z]+)\] CVSS/.exec(line.msg);
  return cve?' t-'+sevClass(cve[1]):'';
}
// All lines of a call go in at once: reading the scroll position after each of thousands of lines would freeze the page.
function appendLines(id,lines,most,withScan){
  const el=document.getElementById(id);
  const atEnd=atLogEnd(el);
  el.append(...lines.map(line=>logRow(line,withScan)));
  while(el.children.length>most) el.firstElementChild.remove();
  // A reader who scrolled up to read an earlier line keeps their place; only a reader at the end follows.
  if(atEnd) el.scrollTop=el.scrollHeight;
}
function logRow(line,withScan){
  const row=document.createElement('div');
  row.className='ll '+line.level; row.dataset.scanId=line.scanId;
  if(withScan&&!termShows(line)) row.style.display='none';
  row.innerHTML=`${withScan?`<span class="ll-sid">${esc(line.sid)}</span>`:''}<span class="ll-ts">${esc(line.time)}</span><span class="ll-msg${lineTone(line)}">${esc(line.msg)}</span>`;
  return row;
}
// The server stamps a line with the UTC time of day; every other time on the page is in the time zone of its reader.
function localTime(utc){
  const at=new Date();
  at.setUTCHours(...utc.split(':'));
  return at.toTimeString().slice(0,8);
}
function logLine(scanId,msg,level='info',ts=null,host=null){
  const line={scanId:scanId||'', sid:scanId?`#${shortId(scanId)}`:window.i18n.t('term.system'), msg:String(msg), level,
    time:ts?localTime(ts):new Date().toTimeString().slice(0,8)};
  if(host) logHost.set(line.scanId,host);
  line.host=logHost.get(line.scanId)||'';
  return line;
}
function addLogLines(lines){
  const kept=lines.slice(-MAX_TERM_LINES);
  logLines.push(...kept);
  logLines.splice(0,logLines.length-MAX_TERM_LINES);
  appendLines('term',kept,MAX_TERM_LINES,true);
  appendLines('dock',dockLines(kept),MAX_DOCK_LINES,false);
}
function addLog(scanId,msg,level,ts,host){ addLogLines([logLine(scanId,msg,level,ts,host)]); }
function renderDock(){
  document.getElementById('dock').innerHTML='';
  following.dock=true;
  appendLines('dock',dockLines(logLines),MAX_DOCK_LINES,false);
}
const termFilterIds=new Set();
function addTermFilterOption(scanId,target){
  if(termFilterIds.has(scanId)) return;
  termFilterIds.add(scanId);
  const sel=document.getElementById('term-filter');
  const opt=document.createElement('option'); opt.value=scanId; opt.textContent=`${target} #${shortId(scanId)}`;
  sel.appendChild(opt);
}
function filterTerm(){
  const rows=document.getElementById('term').children;
  logLines.forEach((line,i)=>{ rows[i].style.display=termShows(line)?'':'none'; });
}
document.getElementById('term-filter').addEventListener('change',filterTerm);
document.getElementById('term-search').addEventListener('input',filterTerm);

// ── Settings: NIST key ────────────────────────────────────────────────────────
let offlineServer = false;
let savingOfflineMode = false;
let sourceBeforeOffline = 'auto';
let databaseStatusRequest = 0;
let savingDatabaseAutoUpdate = false;
// The Settings badge shows when an app update is available or applied, or when the local database needs an update.
const settingsBadge = {app: false, database: false};
function renderSettingsBadge(){
  document.getElementById('badge-settings').classList.toggle('show', settingsBadge.app || settingsBadge.database);
  document.getElementById('nav-dot-updates').classList.toggle('show', settingsBadge.app);
  document.getElementById('nav-dot-data').classList.toggle('show', settingsBadge.database);
}
function openSettings(id){
  switchTab('settings');
  document.querySelectorAll('.s-section').forEach(section=>{ section.hidden = section.dataset.section !== id; });
  document.querySelectorAll('#settings-nav [data-id]').forEach(button=>{
    const on = button.dataset.id === id;
    button.setAttribute('aria-pressed', String(on));
    if(on) setText('settings-title', (button.querySelector('[data-i18n]') || button).textContent.trim());
  });
  keepFocus('p-settings');
}
// The age of the local CVE data, always in view: a stale database is the usual reason a scan finds little.
function renderDataAge(status){
  const button = document.getElementById('bar-data');
  const [tone, text] = status.offline_only ? ['or', window.i18n.t('bar.offline')]
    : status.update?.running ? ['cy', window.i18n.t('bar.data_updating')]
    : !status.ready ? ['mu', window.i18n.t('bar.data_none')]
    : [status.fresh ? 'gr' : 'or', window.i18n.t('bar.data_age', {time: timeAgo(status.updated_at)})];
  button.className = 'q ' + tone;
  setText('bar-data', text);
}
async function loadDatabaseStatus(){
  const request = ++databaseStatusRequest;
  const status = await fetchJson('/api/vulnerability-database');
  if(request !== databaseStatusRequest) return;
  const wasOffline = offlineServer;
  offlineServer = !!status.offline_only;
  const source = document.getElementById('f-vuln-source');
  if(offlineServer && !wasOffline) sourceBeforeOffline = source.value || 'auto';
  if(!offlineServer && wasOffline) source.value = sourceBeforeOffline;
  source.disabled = offlineServer;
  const toggle = document.getElementById('s-offline-mode');
  if(!savingOfflineMode) toggle.checked = offlineServer;
  toggle.disabled = savingOfflineMode || !!status.offline_locked;
  toggle.title = status.offline_locked ? window.i18n.t('settings.offline_locked_hint') : '';
  const update = status.update || {};
  let message = status.ready
    ? window.i18n.t('settings.db_status_ready', {count: status.count.toLocaleString(window.i18n.getLang()), time: window.i18n.dateTime(status.updated_at), size: (status.size_bytes / 1048576).toFixed(1)})
    : (status.error || window.i18n.t('settings.db_status_no_local'));
  if(update.running) message += update.total ? window.i18n.t('settings.db_status_update_progress', {message: update.message, current: update.current, total: update.total}) : ' ' + window.i18n.t('settings.db_update_starting');
  if(update.error) message += ' ' + window.i18n.tErrorCode(update.error_code, update.error);
  // A database from before the CPE product index (update_reason "missing_cpe_index") stays usable.
  if(status.ready && status.update_recommended && !update.running) message += window.i18n.t('settings.db_update_recommended');
  // Auto scans search the local database only while it is fresh (updated within 7 days).
  if(status.ready && !status.fresh && !update.running) message += window.i18n.t('settings.db_stale');
  if(offlineServer) message += window.i18n.t('settings.db_status_server_offline');
  document.getElementById('database-status').textContent = message;
  const button = document.getElementById('database-update');
  button.disabled = !!update.running || offlineServer;
  button.textContent = update.running ? window.i18n.t('settings.updating') : status.ready ? window.i18n.t('settings.update_database') : window.i18n.t('settings.download_db');
  document.getElementById('database-export').hidden = !status.ready;
  if(!savingDatabaseAutoUpdate) document.getElementById('s-db-auto-update').checked = status.auto_update !== false;
  renderDataAge(status);
  settingsBadge.database = !!(status.ready && (status.update_recommended || !status.fresh));
  renderSettingsBadge();
  if(offlineServer){
    document.getElementById('f-vuln-source').value = 'offline';
  }
  window.webSecurity?.setOffline(offlineServer);
}
async function saveOfflineMode(){
  const toggle = document.getElementById('s-offline-mode');
  const enabled = toggle.checked;
  savingOfflineMode = true;
  toggle.disabled = true;
  try{
    const response = await fetch('/api/settings', {method:'PUT', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({offline_mode:enabled})});
    const result = await response.json();
    if(!response.ok) throw new Error(window.i18n.tErrorCode(result.code, result.error || window.i18n.t('toast.could_not_save_offline_mode')));
    toast(enabled ? window.i18n.t('toast.offline_mode_enabled') : window.i18n.t('toast.offline_mode_disabled'));
  }catch(error){
    toggle.checked = offlineServer;
    toast(error.message, false);
  }finally{
    savingOfflineMode = false;
    await loadDatabaseStatus().catch(()=>{ toggle.disabled = false; });
    toggle.focus();
    await loadUpdateStatus().catch(()=>{});
  }
}
async function saveDatabaseAutoUpdate(){
  const toggle = document.getElementById('s-db-auto-update');
  const enabled = toggle.checked;
  savingDatabaseAutoUpdate = true;
  toggle.disabled = true;
  try{
    const response = await fetch('/api/settings', {method:'PUT', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({vulnerability_db_auto_update:enabled})});
    const result = await response.json();
    if(!response.ok) throw new Error(window.i18n.tErrorCode(result.code, result.error || window.i18n.t('toast.could_not_save_db_auto_update')));
    toast(window.i18n.t(enabled ? 'toast.db_auto_update_on' : 'toast.db_auto_update_off'));
  }catch(error){
    toggle.checked = !enabled;
    toast(error.message, false);
  }finally{
    savingDatabaseAutoUpdate = false;
    toggle.disabled = false;
    await loadDatabaseStatus().catch(()=>{});
    toggle.focus();
  }
}
async function updateVulnerabilityDatabase(){
  const button = document.getElementById('database-update');
  button.disabled = true;
  try{
    const response = await fetch('/api/vulnerability-database/update', {method:'POST'});
    const result = await response.json();
    if(!response.ok) throw new Error(window.i18n.tErrorCode(result.code, result.error || window.i18n.t('toast.could_not_start_download')));
    toast(window.i18n.t('toast.database_download_started'));
  }catch(error){ toast(error.message, false); }
  await loadDatabaseStatus().catch(()=>{ button.disabled = false; });
}

// ── Settings: updates ─────────────────────────────────────────────────────────
// With automatic checks on, GitHub is asked when the page opens and then every 6 hours, never in offline mode. The
// server decides when a check is due (check_due, by its own clock), so other tabs, reloads and a browser clock that
// is wrong do not make it ask sooner. Applying is always the operator's click.
let updateState = null;
let updateBusy = false;
let savingUpdateAutoCheck = false;
// Disabling a control that has keyboard focus drops the focus, so the next key press goes nowhere. The update
// controls are disabled while their request runs; hand the focus back afterwards.
function focusedUpdateControl(){
  const id = document.activeElement && document.activeElement.id;
  return ['s-update-auto','update-check','update-apply'].includes(id) ? id : '';
}
function restoreFocus(id){
  const control = id ? document.getElementById(id) : null;
  if(control && !control.disabled) control.focus();
}
function renderUpdateStatus(state){
  updateState = state;
  const t = window.i18n.t;
  const offline = !!state.offline_only;
  const status = state.status;
  let message;
  if(state.running === 'check') message = t('settings.update_checking');
  else if(state.running === 'apply') message = t('settings.update_applying');
  // Until the restart this process still reports its old version, so a fresh check would offer the same update.
  else if(state.restart_required && state.result && state.result.changed) message = t('settings.update_applied_status', {previous: state.result.previous, new: state.result.new, ref: state.result.ref});
  else if(state.error_code) message = window.i18n.tErrorCode(state.error_code, state.error);
  else if(status) message = t(status.update_available ? 'settings.update_available' : 'settings.update_up_to_date', {current: status.current, latest: status.latest});
  else message = t('settings.update_not_checked');
  if(state.checked_at && !state.running) message += t('settings.update_checked_at', {time: window.i18n.dateTime(state.checked_at)});
  if(offline) message += t('settings.update_server_offline');
  // An installation the dashboard cannot update says how to: the server sends a fixed command or page, never text from GitHub.
  const manual = {binary: 'settings.update_manual_binary', docker: 'settings.update_manual_docker'}[state.install_method] || 'settings.update_manual';
  if(!state.can_apply) message += state.update_command ? t(manual, {command: state.update_command}) : t('settings.update_not_checkout');
  document.getElementById('update-status').textContent = message;
  const available = !!(status && status.update_available);
  const channel = document.getElementById('s-update-channel');
  if(!updateBusy) channel.value = state.channel;
  channel.disabled = updateBusy || offline || !!state.running;
  document.getElementById('s-update-channel-commit').disabled = !state.checkout;
  document.getElementById('update-check').disabled = updateBusy || offline || !!state.running;
  document.getElementById('update-apply').disabled = updateBusy || offline || !!state.running || !state.can_apply || !!state.restart_required || !available;
  document.getElementById('update-restart').hidden = !state.restart_required;
  document.getElementById('update-dependencies').hidden = !(state.restart_required && state.result && state.result.dependencies_changed);
  const autoCheck = document.getElementById('s-update-auto');
  if(!savingUpdateAutoCheck) autoCheck.checked = state.auto_check !== false;
  autoCheck.disabled = savingUpdateAutoCheck;
  // The URL comes from GitHub's response: only a github.com page becomes a link.
  const link = document.getElementById('update-link');
  const url = available && typeof status.url === 'string' && status.url.startsWith('https://github.com/') ? status.url : '';
  link.hidden = !url;
  if(url) link.href = url;
  settingsBadge.app = available || !!state.restart_required;
  renderSettingsBadge();
}
async function loadUpdateStatus(){
  const state = await fetchJson('/api/update');
  renderUpdateStatus(state);
  return state;
}
async function checkForUpdates(manual){
  const focused = focusedUpdateControl();
  updateBusy = true;
  document.getElementById('update-check').disabled = true;
  document.getElementById('update-apply').disabled = true;
  try{
    // Only the operator's choice is remembered; a periodic check uses the saved channel, and says it is automatic
    // so that the server refuses it when automatic checks are turned off.
    const body = manual ? {channel: document.getElementById('s-update-channel').value} : {automatic: true};
    const response = await fetch('/api/update/check', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
    const result = await response.json();
    if(!response.ok) throw new Error(window.i18n.tErrorCode(result.code, result.error || window.i18n.t('toast.could_not_check_updates')));
    if(manual && result.error_code) toast(window.i18n.tErrorCode(result.error_code, result.error), false);
  }catch(error){
    if(manual) toast(error.message, false);
  }finally{
    updateBusy = false;
    await loadUpdateStatus().catch(()=>{ if(updateState) renderUpdateStatus(updateState); else document.getElementById('update-check').disabled = false; });
    restoreFocus(focused);
  }
}
async function maybeCheckForUpdates(){
  const state = await loadUpdateStatus();
  if(!state.check_due || state.offline_only || state.running || state.restart_required) return;
  await checkForUpdates(false);
}
async function applyUpdate(){
  const status = updateState && updateState.status;
  if(!status || !status.update_available) return;
  if(!confirm(window.i18n.t('settings.update_apply_confirm', {latest: status.latest}))) return;
  const focused = focusedUpdateControl();
  updateBusy = true;
  document.getElementById('update-check').disabled = true;
  document.getElementById('update-apply').disabled = true;
  try{
    // Apply the channel whose result the operator saw, not whatever the selector shows now.
    const response = await fetch('/api/update/apply', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({channel: status.mode})});
    const result = await response.json();
    if(!response.ok) throw new Error(window.i18n.tErrorCode(result.code, result.error || window.i18n.t('toast.could_not_apply_update')));
    toast(window.i18n.t(result.result.changed ? 'toast.update_applied' : 'toast.update_already_current'));
  }catch(error){
    toast(error.message, false);
  }finally{
    updateBusy = false;
    await loadUpdateStatus().catch(()=>{ if(updateState) renderUpdateStatus(updateState); else document.getElementById('update-check').disabled = false; });
    restoreFocus(focused);
  }
}
async function saveUpdateAutoCheck(){
  const toggle = document.getElementById('s-update-auto');
  const enabled = toggle.checked;
  const focused = focusedUpdateControl();
  savingUpdateAutoCheck = true;
  toggle.disabled = true;
  try{
    const response = await fetch('/api/settings', {method:'PUT', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({update_auto_check:enabled})});
    const result = await response.json();
    if(!response.ok) throw new Error(window.i18n.tErrorCode(result.code, result.error || window.i18n.t('toast.could_not_save_update_auto_check')));
    toast(window.i18n.t(enabled ? 'toast.update_auto_check_on' : 'toast.update_auto_check_off'));
  }catch(error){
    toggle.checked = !enabled;
    toast(error.message, false);
  }finally{
    savingUpdateAutoCheck = false;
    toggle.disabled = false;
    await loadUpdateStatus().catch(()=>{});
    restoreFocus(focused);
  }
}
// Settings forms are only saved after the stored values were read into them: saving a form that is
// blank because loading failed would replace the stored webhook URL, SMTP password and NVD key.
let settingsLoaded=false;
function setSettingsLoaded(loaded){
  settingsLoaded=loaded;
  document.getElementById('s-nist-save').disabled=!loaded;
  document.getElementById('s-email-save').disabled=!loaded;
  toggleWebhookSection();
}
function settingsNotLoaded(){
  if(settingsLoaded) return false;
  toast(window.i18n.t('toast.settings_not_loaded'),false);
  return true;
}
// Sends a settings, profile or schedule change. An unreachable server is toasted here and gives null.
async function sendRequest(url, options){
  try{ return await fetch(url,options); }
  catch(e){ toast(window.i18n.t('toast.cannot_reach_server',{detail:e.message}),false); return null; }
}
// The message for a refused request; an answer that is not JSON (a proxy's error page) is reported by its status.
async function requestFailure(r){
  const d=await r.json().catch(()=>null);
  return d ? window.i18n.tErrorCode(d.code, d.error||window.i18n.t('toast.failed_generic')) : window.i18n.t('toast.request_failed',{status:r.status});
}
async function saveNistKey(){
  if(settingsNotLoaded()) return;
  const key=document.getElementById('s-nist-key').value.trim();
  const r=await sendRequest('/api/settings',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({nist_api_key:key})});
  if(!r) return;
  toast(r.ok?window.i18n.t('toast.nist_key_saved'):window.i18n.t('toast.failed_to_save'),r.ok);
}

// ── Settings: Email ───────────────────────────────────────────────────────────
function toggleEmailSection(){
  const on=document.getElementById('s-email-enabled').checked;
  document.getElementById('email-section').style.display=on?'flex':'none';
}
async function saveEmailSettings(){
  if(settingsNotLoaded()) return;
  const body={email:{
    enabled:   document.getElementById('s-email-enabled').checked,
    smtp_host: document.getElementById('s-smtp-host').value,
    smtp_port: parseInt(document.getElementById('s-smtp-port').value)||587,
    username:  document.getElementById('s-smtp-user').value,
    password:  document.getElementById('s-smtp-pass').value,
    from_addr: document.getElementById('s-email-from').value,
    to_addr:   document.getElementById('s-email-to').value,
    on_complete:   document.getElementById('s-email-oncomplete').checked,
    on_error:      document.getElementById('s-email-onerror').checked,
    on_vuln_found: document.getElementById('s-email-onvuln').checked,
  }};
  const r=await sendRequest('/api/settings',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r) return;
  toast(r.ok?window.i18n.t('toast.email_settings_saved'):window.i18n.t('toast.failed_to_save'),r.ok);
}
async function testEmail(){
  const r=await sendRequest('/api/settings/test_email',{method:'POST'});
  if(!r) return;
  toast(r.ok?window.i18n.t('toast.test_email_sent'):await requestFailure(r),r.ok);
}

// ── Settings: Webhook ─────────────────────────────────────────────────────────
let webhookPersisting=false, persistedWebhookEnabled=false, webhookRevision=0;
function toggleWebhookSection(){
  const on=document.getElementById('s-webhook-enabled').checked;
  document.getElementById('webhook-section').style.display=on?'flex':'none';
  document.getElementById('s-webhook-save').disabled=webhookPersisting||!settingsLoaded;
  document.getElementById('s-webhook-test').disabled=!on||webhookPersisting;
}
async function persistWebhookSettings(update,message){
  if(webhookPersisting) return;
  webhookPersisting=true;
  webhookRevision++;
  const checkbox=document.getElementById('s-webhook-enabled'), focused=document.activeElement;
  checkbox.disabled=true;
  toggleWebhookSection();
  try{
    const r=await fetch('/api/settings',{method:'PUT',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({webhook:update})});
    if(!r.ok){
      const data=await r.json().catch(()=>({}));
      throw new Error(window.i18n.tErrorCode(data.code, data.error||window.i18n.t('toast.failed_generic')));
    }
    persistedWebhookEnabled=update.enabled;
    checkbox.checked=update.enabled;
    toast(message);
  }catch(error){
    checkbox.checked=persistedWebhookEnabled;
    toast(window.i18n.t('toast.webhook_not_saved',{detail:error.message}),false);
  }finally{
    webhookPersisting=false;
    checkbox.disabled=false;
    toggleWebhookSection();
    if(document.activeElement===document.body) focused?.focus();
  }
}
async function changeWebhookEnabled(){
  const enabled=document.getElementById('s-webhook-enabled').checked;
  await persistWebhookSettings({enabled},enabled?window.i18n.t('toast.webhook_enabled'):window.i18n.t('toast.webhook_disabled'));
}
async function saveWebhookSettings(){
  if(settingsNotLoaded()) return;
  const update={
    enabled:     document.getElementById('s-webhook-enabled').checked,
    url:         document.getElementById('s-webhook-url').value,
    format:      document.getElementById('s-wh-format').value,
    secret:      document.getElementById('s-wh-secret').value,
    on_complete:   document.getElementById('s-wh-oncomplete').checked,
    on_error:      document.getElementById('s-wh-onerror').checked,
    on_vuln_found: document.getElementById('s-wh-onvuln').checked,
  };
  await persistWebhookSettings(update,window.i18n.t('toast.webhook_settings_saved'));
}
async function testWebhook(){
  const r=await sendRequest('/api/settings/test_webhook',{method:'POST'});
  if(!r) return;
  if(!r.ok){ toast(await requestFailure(r),false); return; }
  const d=await r.json().catch(()=>({}));
  toast(window.i18n.t('toast.webhook_ping_sent',{status:d.status_code}));
}

// ── Profiles ──────────────────────────────────────────────────────────────────
async function loadProfilesFromServer(){
  const list=await fetchJson('/api/profiles');
  profiles={}; list.forEach(p=>{ profiles[p.id]=p; });
  renderProfiles(); refreshProfileSelects();
}
function renderProfiles(){
  const el=document.getElementById('profiles-list');
  const list=Object.values(profiles);
  if(!list.length){el.innerHTML=`<p class="mu">${esc(window.i18n.t('settings.profiles_empty'))}</p>`;return;}
  el.innerHTML=list.map(p=>`
    <div class="item">
      <div>${esc(p.name)}<div class="mu">${esc(window.i18n.t('profile.meta',{mode:window.i18n.t('scan.mode_'+(p.config?.mode||'normal')),speed:p.config?.speed??3,description:p.description||window.i18n.t('profile.no_description')}))}${hasLegacyOptions(p.config||{})?esc(window.i18n.t('profile.legacy_note')):''}</div></div>
      <button type="button" class="btn btn-sm" data-action="edit-profile" data-id="${esc(p.id)}" aria-label="${esc(window.i18n.t('settings.edit')+' '+p.name)}">${esc(window.i18n.t('settings.edit'))}</button>
      <button type="button" class="btn btn-sm btn-danger" data-action="delete-profile" data-id="${esc(p.id)}" aria-label="${esc(window.i18n.t('settings.delete')+' '+p.name)}">${esc(window.i18n.t('settings.delete'))}</button>
    </div>`).join('');
}
function showProfileForm(){
  clearFieldErrors('pf');
  document.getElementById('profile-form').style.display='flex';
  document.getElementById('pf-id').value='';
  document.getElementById('profile-form-title').textContent=window.i18n.t('settings.new_profile');
  document.getElementById('pf-name').value='';
  document.getElementById('pf-desc').value='';
  document.getElementById('pf-mode').value='normal';
  document.getElementById('pf-speed').value='3';
  document.getElementById('pf-scantype').value='';
  document.getElementById('pf-timeout').value='240';
  document.getElementById('pf-scantech').value='-sS';
  document.getElementById('pf-ports').value='';
  document.getElementById('pf-vint').value='';
  document.getElementById('pf-os').checked=false;
  document.getElementById('pf-skipd').checked=false;
  document.getElementById('pf-vulns').checked=true;
  document.getElementById('pf-vuln-source').value='auto';
  window.webSecurity?.setControls('pf', {});
  markAutoTimeout('pf');
  updateProfilePreview();
  document.getElementById('pf-name').focus();
}
function hideProfileForm(){ document.getElementById('profile-form').style.display='none'; keepFocus('new-profile'); }
function editProfile(pid){
  const p=profiles[pid]; if(!p) return;
  clearFieldErrors('pf');
  document.getElementById('profile-form').style.display='flex';
  document.getElementById('profile-form-title').textContent=window.i18n.t('settings.edit_profile');
  document.getElementById('pf-id').value=pid;
  document.getElementById('pf-name').value=p.name;
  document.getElementById('pf-desc').value=p.description||'';
  fillProfileForm(p.config||{});
  document.getElementById('pf-name').focus();
}
function fillProfileForm(c){
  document.getElementById('pf-mode').value=c.mode||'normal';
  document.getElementById('pf-speed').value=String(c.speed??3);
  document.getElementById('pf-scantype').value=c.scan_type||'';
  document.getElementById('pf-timeout').value=String(c.host_timeout||240);
  document.getElementById('pf-scantech').value=c.scan_technique||'-sS';
  document.getElementById('pf-ports').value=c.ports||'';
  document.getElementById('pf-vint').value=c.version_intensity!=null?String(c.version_intensity):'';
  document.getElementById('pf-os').checked=!!c.os_detection;
  document.getElementById('pf-skipd').checked=!!c.skip_discovery;
  document.getElementById('pf-vulns').checked=c.scan_vulns!==false;
  document.getElementById('pf-vuln-source').value=c.vulnerability_source||'auto';
  window.webSecurity?.setControls('pf', c);
  markAutoTimeout('pf');
  updateProfilePreview();
  if(hasLegacyOptions(c)) toast(window.i18n.t('profile.legacy_saving'), false);
}
async function saveProfile(){
  const pid=document.getElementById('pf-id').value;
  const name=document.getElementById('pf-name').value.trim();
  clearFieldErrors('pf');
  if(!name){ showFieldError('pf-name',window.i18n.t('toast.profile_name_required')); return; }
  const webError = window.webSecurity?.validateControls('pf');
  if(webError){ showFieldError(webError.field, webError.message); return; }
  const portsProblem = portsError(formPorts('pf'));
  if(portsProblem){ showFieldError('pf-ports', portsProblem); return; }
  const body={
    name, description:document.getElementById('pf-desc').value,
    mode:    document.getElementById('pf-mode').value,
    speed:   parseInt(document.getElementById('pf-speed').value),
    scan_type:      document.getElementById('pf-scantype').value||null,
    scan_technique: document.getElementById('pf-scantech').value,
    ports:          formPorts('pf'),
    version_intensity: document.getElementById('pf-vint').value?parseInt(document.getElementById('pf-vint').value):null,
    os_detection:   document.getElementById('pf-os').checked,
    host_timeout:parseInt(document.getElementById('pf-timeout').value)||240,
    skip_discovery: document.getElementById('pf-skipd').checked,
    scan_vulns:     document.getElementById('pf-vulns').checked,
    vulnerability_source: document.getElementById('pf-vuln-source').value,
    ...(window.webSecurity?.readControls('pf') || {}),
  };
  const url=pid?`/api/profiles/${pid}`:'/api/profiles';
  const method=pid?'PUT':'POST';
  const r=await sendRequest(url,{method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r) return;
  if(r.ok){ hideProfileForm(); await loadProfilesFromServer(); if(pid) await loadSchedulesFromServer(); toast(window.i18n.t('toast.profile_saved')); }
  else toast(await requestFailure(r),false);
}
async function deleteProfile(pid){
  if(!confirm(window.i18n.t('toast.delete_profile_confirm'))) return;
  const r=await sendRequest(`/api/profiles/${pid}`,{method:'DELETE'});
  if(!r) return;
  if(r.ok){ await loadProfilesFromServer(); await loadSchedulesFromServer(); keepFocus('new-profile'); toast(window.i18n.t('toast.profile_deleted')); }
  else toast(await requestFailure(r),false);
}

// ── Schedules ─────────────────────────────────────────────────────────────────
async function loadSchedulesFromServer(){
  const list=await fetchJson('/api/schedules');
  schedules={}; list.forEach(s=>{ schedules[s.id]=s; });
  renderSchedules();
}
function renderSchedules(){
  const el=document.getElementById('schedules-list');
  const list=Object.values(schedules);
  document.getElementById('schedule-dock-empty').hidden=list.length>0;
  setHtml('schedule-dock',list.map(s=>`<label class="ck"><input type="checkbox" data-key="${esc(s.id)}" data-action="toggle-schedule" data-id="${esc(s.id)}"${s.enabled?' checked':''}><span>${esc(s.name)}<span class="mu">${esc(scheduleWhen(s))}</span></span></label>`).join(''));
  if(!list.length){el.innerHTML=`<p class="mu">${esc(window.i18n.t('settings.schedules_empty'))}</p>`;return;}
  el.innerHTML=list.map(s=>{
    const last=timeAgo(s.last_run), first=firstRun(s);
    return `
    <div class="item">
      <div>${esc(s.name)}${s.enabled?'':` <span class="or">${esc(window.i18n.t('schedule.off'))}</span>`}<div class="mu">${esc(s.target)}, ${esc(scheduleWhen(s))}${last?esc(window.i18n.t('schedule.last_run',{time:last})):first?esc(window.i18n.t('schedule.first_run',{time:first})):''}</div></div>
      <button type="button" class="btn btn-sm" data-action="edit-schedule" data-id="${esc(s.id)}" aria-label="${esc(window.i18n.t('settings.edit')+' '+s.name)}">${esc(window.i18n.t('settings.edit'))}</button>
      <button type="button" class="btn btn-sm btn-danger" data-action="delete-schedule" data-id="${esc(s.id)}" aria-label="${esc(window.i18n.t('settings.delete')+' '+s.name)}">${esc(window.i18n.t('settings.delete'))}</button>
    </div>`}).join('');
}
// The first interval counts from when the schedule was saved or switched on.
function firstRun(s){
  const minutes=s.interval_value*{minutes:1,hours:60,days:1440}[s.interval_unit], since=Math.max(Date.parse(s.created_at)||0,Date.parse(s.armed_at)||0);
  return s.enabled&&s.type==='interval'&&since?window.i18n.dateTime(since+minutes*60000):'';
}
function scheduleWhen(s){
  const dayKeys=['settings.monday','settings.tuesday','settings.wednesday','settings.thursday','settings.friday','settings.saturday','settings.sunday'];
  if(s.type==='interval') return window.i18n.t('schedule.every',{value:s.interval_value,unit:window.i18n.t('settings.'+s.interval_unit)});
  if(s.type==='daily') return window.i18n.t('schedule.daily_at',{time:s.time_utc,zone:s.timezone||'UTC'});
  return s.type==='weekly'?window.i18n.t('schedule.weekly_at',{day:window.i18n.t(dayKeys[s.weekday||0]),time:s.time_utc,zone:s.timezone||'UTC'}):'';
}
async function toggleSchedule(sid,input){
  const enabled=input.checked;
  input.disabled=true;
  const r=await sendRequest(`/api/schedules/${encodeURIComponent(sid)}`,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({enabled})});
  input.disabled=false;
  if(r?.ok) toast(window.i18n.t(enabled?'toast.schedule_on':'toast.schedule_off',{name:schedules[sid]?.name||''}));
  else{ input.checked=!enabled; if(r) toast(await requestFailure(r),false); }
  await loadSchedulesFromServer().catch(()=>{});
  // The list was rebuilt, so the checkbox that was clicked is no longer on the page.
  [...document.querySelectorAll('[data-action=toggle-schedule]')].find(box=>box.dataset.id===sid)?.focus();
}
function updateScheduleTypeUI(){
  const t=document.getElementById('sf-type').value;
  document.getElementById('sf-interval-wrap').style.display = t==='interval'?'':'none';
  document.getElementById('sf-time-wrap').style.display     = t!=='interval'?'':'none';
  document.getElementById('sf-timezone-wrap').style.display = t!=='interval'?'':'none';
  document.getElementById('sf-weekday-wrap').style.display  = t==='weekly'?'':'none';
}
// The names to choose from: the zone of this browser first, since the operator most likely wants that one.
function fillTimeZones(){
  const list=document.getElementById('sf-timezones');
  if(list.innerHTML) return;
  const names=[Intl.DateTimeFormat().resolvedOptions().timeZone,'UTC',...(Intl.supportedValuesOf?.('timeZone')||[])];
  list.innerHTML=[...new Set(names)].filter(Boolean).map(name=>`<option value="${esc(name)}"></option>`).join('');
}
function showScheduleForm(){
  clearFieldErrors('sf');
  document.getElementById('schedule-form').style.display='flex';
  document.getElementById('sf-id').value='';
  document.getElementById('schedule-form-title').textContent=window.i18n.t('settings.new_schedule');
  document.getElementById('sf-name').value='';
  document.getElementById('sf-target').value='';
  document.getElementById('sf-profile').value='';
  document.getElementById('sf-enabled').checked=true;
  document.getElementById('sf-type').value='interval';
  document.getElementById('sf-interval-value').value='24';
  document.getElementById('sf-interval-unit').value='hours';
  document.getElementById('sf-time').value='02:00';
  document.getElementById('sf-timezone').value='UTC';
  document.getElementById('sf-weekday').value='0';
  fillTimeZones();
  updateScheduleTypeUI();
  document.getElementById('sf-name').focus();
}
function hideScheduleForm(){ document.getElementById('schedule-form').style.display='none'; keepFocus('new-schedule'); }
function editSchedule(sid){
  const s=schedules[sid]; if(!s) return;
  clearFieldErrors('sf');
  document.getElementById('schedule-form').style.display='flex';
  document.getElementById('schedule-form-title').textContent=window.i18n.t('settings.edit_schedule');
  document.getElementById('sf-id').value=sid;
  document.getElementById('sf-name').value=s.name;
  document.getElementById('sf-target').value=s.target;
  document.getElementById('sf-profile').value=s.profile_id||'';
  document.getElementById('sf-enabled').checked=s.enabled!==false;
  document.getElementById('sf-type').value=s.type||'interval';
  document.getElementById('sf-interval-value').value=s.interval_value||24;
  document.getElementById('sf-interval-unit').value=s.interval_unit||'hours';
  document.getElementById('sf-time').value=s.time_utc||'00:00';
  document.getElementById('sf-timezone').value=s.timezone||'UTC';
  document.getElementById('sf-weekday').value=String(s.weekday||0);
  fillTimeZones();
  updateScheduleTypeUI();
  document.getElementById('sf-name').focus();
}
async function saveSchedule(){
  const sid=document.getElementById('sf-id').value;
  const target=document.getElementById('sf-target').value.trim();
  clearFieldErrors('sf');
  if(!target){ showFieldError('sf-target',window.i18n.t('toast.schedule_target_required')); return; }
  if(!document.getElementById('sf-profile').value){ showFieldError('sf-profile',window.i18n.t('toast.schedule_profile_required')); return; }
  const body={
    name:            document.getElementById('sf-name').value,
    target,
    profile_id:      document.getElementById('sf-profile').value||null,
    enabled:         document.getElementById('sf-enabled').checked,
    type:            document.getElementById('sf-type').value,
    interval_value:  parseInt(document.getElementById('sf-interval-value').value)||24,
    interval_unit:   document.getElementById('sf-interval-unit').value,
    time_utc:        document.getElementById('sf-time').value,
    timezone:        document.getElementById('sf-timezone').value.trim()||'UTC',
    weekday:         parseInt(document.getElementById('sf-weekday').value)||0,
  };
  const url=sid?`/api/schedules/${sid}`:'/api/schedules';
  const method=sid?'PUT':'POST';
  const r=await sendRequest(url,{method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  if(!r) return;
  if(r.ok){ hideScheduleForm(); await loadSchedulesFromServer(); toast(window.i18n.t('toast.schedule_saved')); }
  else toast(await requestFailure(r),false);
}
async function deleteSchedule(sid){
  if(!confirm(window.i18n.t('toast.delete_schedule_confirm'))) return;
  const r=await sendRequest(`/api/schedules/${sid}`,{method:'DELETE'});
  if(!r) return;
  if(r.ok){ await loadSchedulesFromServer(); keepFocus('new-schedule'); toast(window.i18n.t('toast.schedule_deleted')); }
  else toast(await requestFailure(r),false);
}

// ── Load settings into form ───────────────────────────────────────────────────
async function loadSettingsIntoForm(){
  const revision=webhookRevision;
  const d=await fetchJson('/api/settings');
  document.getElementById('s-nist-key').value=d.nist_api_key||'';
  const em=d.email||{};
  document.getElementById('s-email-enabled').checked=!!em.enabled;
  document.getElementById('s-smtp-host').value=em.smtp_host||'';
  document.getElementById('s-smtp-port').value=em.smtp_port||587;
  document.getElementById('s-smtp-user').value=em.username||'';
  document.getElementById('s-smtp-pass').value=em.password||'';
  document.getElementById('s-email-from').value=em.from_addr||'';
  document.getElementById('s-email-to').value=em.to_addr||'';
  document.getElementById('s-email-oncomplete').checked=em.on_complete!==false;
  document.getElementById('s-email-onerror').checked=em.on_error!==false;
  document.getElementById('s-email-onvuln').checked=em.on_vuln_found!==false;
  toggleEmailSection();
  const wh=d.webhook||{};
  if(revision===webhookRevision&&!webhookPersisting){
    persistedWebhookEnabled=!!wh.enabled;
    document.getElementById('s-webhook-enabled').checked=persistedWebhookEnabled;
    document.getElementById('s-webhook-url').value=wh.url||'';
    document.getElementById('s-wh-format').value=wh.format||'json';
    document.getElementById('s-wh-secret').value=wh.secret||'';
    document.getElementById('s-wh-oncomplete').checked=wh.on_complete!==false;
    document.getElementById('s-wh-onerror').checked=wh.on_error!==false;
    document.getElementById('s-wh-onvuln').checked=wh.on_vuln_found!==false;
  }
  document.getElementById('settings-unavailable').hidden=true;
  setSettingsLoaded(true);
}

// ── Init ──────────────────────────────────────────────────────────────────────
document.addEventListener('click', (e) => {
  const t = e.target.closest('[data-action]');
  if(!t || t.ariaDisabled === 'true') return;
  const id = t.dataset.id;
  switch(t.dataset.action){
    case 'stop-scan':       stopScan(id); break;
    case 'resume-scan':     window.webSecurity?.resume(id); break;
    case 'select-scan':     selectScan(id); break;
    case 'select-host':     selectHost(id); break;
    case 'show-host':       showHost(id); break;
    case 'rescan-host':     rescanHost(id); break;
    case 'host-tab':        hostTab = id; renderSide(); break;
    case 'filter-hosts':    views[activeTab].sev = id; renderHostViews(); break;
    case 'filter-port':     setHostFilter(id); break;
    case 'clear-filter':    clearHostFilter(); break;
    case 'sort':            views[activeTab].sort = id; renderHostViews(); break;
    case 'dock-only':       dockOnly = !dockOnly; renderSide(); renderDock(); break;
    case 'pick-vuln':       pickVuln(id); break;
    case 'clear-vuln-filter': clearVulnFilter(); break;
    case 'open-finding':    switchTab('web'); window.webSecurity?.open(id); keepFocus('p-finding'); break;
    case 'open-settings':   openSettings(id); break;
    case 'toggle-schedule': toggleSchedule(id, t); break;
    case 'options':         toggleZoom(document.getElementById('p-new')); document.getElementById('f-target').focus(); break;
    case 'save-as-profile': saveScanFormAsProfile(); break;
    case 'zoom':            toggleZoom(t.closest('.p')); break;
    case 'help':            toggleHelp(); break;
    case 'print-scan':      printScan(id); break;
    case 'download-host':   downloadHostJson(id); break;
    case 'print-host':      printHost(id); break;
    case 'edit-profile':    editProfile(id); break;
    case 'delete-profile':  deleteProfile(id); break;
    case 'edit-schedule':   editSchedule(id); break;
    case 'delete-schedule': deleteSchedule(id); break;
  }
});

// Every section loads on its own, so one failed request cannot leave the others empty. A failed settings
// request keeps the settings forms unsaveable (see setSettingsLoaded) instead of blank and saveable.
async function initDashboard(){
  let failed=false;
  const attempt=task=>task.catch(()=>{ failed=true; });
  let scansR=[], hostsR=[], logR=[], verR={version:''};
  setSettingsLoaded(false);
  await Promise.all([
    attempt(fetchJson('/api/scans').then(r=>{ scansR=r; })),
    attempt(fetchJson('/api/hosts').then(r=>{ hostsR=r; })),
    attempt(fetchJson('/api/log').then(r=>{ logR=r; })),
    fetchJson('/api/version').then(r=>{ verR=r; }, ()=>{}),
    attempt(loadSettingsIntoForm().catch(e=>{ document.getElementById('settings-unavailable').hidden=false; throw e; })),
    attempt(loadDatabaseStatus()),
    attempt(loadProfilesFromServer()),
    attempt(loadSchedulesFromServer()),
  ]);
  if(verR.version) document.getElementById('app-version').textContent = 'v' + verR.version;
  scansR.forEach(s=>{ scans[s.id]=s; addTermFilterOption(s.id,s.target); });
  hosts = latestHostObservations(hostsR);
  addLogLines(logR.filter(e=>!e.level?.startsWith('__')).map(e=>logLine(e.scan_id,e.msg,e.level,e.ts,e.host)));
  if(logR.length) lastLogId = logR[logR.length-1].id;
  setShortcuts(shortcutsOn());
  updateNmapPreview();
  renderScans(); renderHosts(); renderVulnTable(); updateBadges(); renderSide();
  loadScanHosts();
  announceScans(scansR);
  if(failed) addLog(null,window.i18n.t('log.data_load_failed'),'error');
}

// A render that throws on an unexpected field must not leave the page without its event stream and polling.
async function startDashboard(){
  try{ await initDashboard(); }
  catch(_){ addLog(null,window.i18n.t('log.data_load_failed'),'error'); }
  connectSSE();
  schedulePoll();
  setInterval(()=>loadDatabaseStatus().catch(()=>{}), 5000);
  // Reads the status every minute (offline mode, a restart); GitHub is still asked only every 6 hours.
  maybeCheckForUpdates().catch(()=>{});
  setInterval(()=>maybeCheckForUpdates().catch(()=>{}), 60 * 1000);
}

// After a language change the page opens where it was changed, once i18n.js has translated the buttons that name the section.
document.addEventListener('DOMContentLoaded', ()=>{
  if(!window.i18n.takeLanguageChanged()) return;
  openSettings('language');
  document.getElementById('s-language').focus();
});

(async()=>{
  await startDashboard();
})();
