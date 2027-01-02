# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Run dashboard behavior with mocked HTTP/DOM, without a browser or server."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.unit.test_i18n_dictionary import _dictionary

APP_JS = Path(__file__).resolve().parents[2] / "autopwn_suite" / "web_ui_static" / "app.js"
I18N_JS = Path(__file__).resolve().parents[2] / "autopwn_suite" / "web_ui_static" / "i18n.js"
NODE = shutil.which("node")
pytestmark = [pytest.mark.unit, pytest.mark.skipif(not NODE, reason="Node.js is unavailable")]


def run_js(script):
    harness = r"""
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const nodes = new Map();
const listeners = {};  // what the script registered with document.addEventListener, by event type
function node() {  // children, parentNode, appendChild, insertBefore, nextSibling and remove behave like the DOM's
  const attributes = new Map(), handlers = new Map();
  return {value:'', checked:false, hidden:false, innerHTML:'', textContent:'', style:{}, dataset:{}, children:[], parentNode:null,
    classList:{add(){}, remove(){}, toggle(){}}, querySelectorAll(){return []},
    getAttribute(name){return attributes.get(name) ?? null}, setAttribute(name, value){attributes.set(name, String(value))},
    removeAttribute(name){attributes.delete(name)}, after(next){this.next = next},
    addEventListener(type, handler){handlers.set(type, handler)}, emit(type){handlers.get(type)?.()},
    removeEventListener(type, handler){if (handlers.get(type) === handler) handlers.delete(type)},
    appendChild(child){return this.insertBefore(child, null)},append(...children){children.forEach(child=>this.appendChild(child))},
    insertBefore(child, reference){
      if (child.parentNode) child.remove();
      const at = reference ? this.children.indexOf(reference) : -1;
      if (at < 0) this.children.push(child); else this.children.splice(at, 0, child);
      child.parentNode = this;
      return child;
    },
    get nextSibling(){ const siblings = this.parentNode && this.parentNode.children; return siblings ? siblings[siblings.indexOf(this) + 1] || null : null; },
    click(){}, closest(){return null}, scrollIntoView(){}, focus(){document.activeElement = this},
    remove(){ if (this.parentNode) { this.parentNode.children.splice(this.parentNode.children.indexOf(this), 1); this.parentNode = null; } }};
}
const document = {getElementById(id){if(!nodes.has(id))nodes.set(id,node());return nodes.get(id)},
  createElement(){return node()}, querySelectorAll(){return []}, querySelector(){return node()},
  addEventListener(type, handler){(listeners[type] ||= []).push(handler)}, body:node(), documentElement:{lang:''}};
const storage = () => ({store:new Map(),
  getItem(key){return this.store.has(key) ? this.store.get(key) : null;},
  setItem(key, value){this.store.set(key, String(value));},
  removeItem(key){this.store.delete(key);}});
const localStorage = storage(), sessionStorage = storage();
const navigator = {language:'en-US'};
const context = vm.createContext({assert, nodes, listeners, document, localStorage, sessionStorage, navigator,
  window:{location:{origin:'http://localhost'}, addEventListener(){}},
  setTimeout(){}, clearTimeout(){}, Blob, URL, console});
context.window.localStorage = localStorage;
context.window.navigator = navigator;
context.window.document = document;
const i18nSource = fs.readFileSync(process.argv[1], 'utf8');
vm.runInContext(i18nSource, context);
const source = fs.readFileSync(process.argv[2], 'utf8');
vm.runInContext(source.slice(0, source.lastIndexOf('\n(async()=>{')), context);
let finished = false;
process.on('exit', () => { if (!finished && !process.exitCode) { console.error('The test script never finished.'); process.exitCode = 1; } });
(async()=>{
  await vm.runInContext('(async()=>{' + process.argv[3] + '})()', context);
  finished = true;
})().catch(error=>{console.error(error);process.exitCode=1});
"""
    result = subprocess.run([NODE, "-e", harness, str(I18N_JS), str(APP_JS), script], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_profile_metadata_is_text_even_for_saved_markup_and_legacy_config():
    run_js(r"""
const payload='<img src=x onerror="alert(1)"><script>alert(2)</script>';
profiles={one:{id:'one',name:'Office & lab',description:payload,
  config:{mode:payload,speed:payload}}};
renderProfiles();
const html=nodes.get('profiles-list').innerHTML;
assert.doesNotMatch(html,/<img|<script/);
assert.equal((html.match(/&lt;img/g)||[]).length,3);
assert.match(html,/Office &amp; lab/);
profiles={two:{id:'two',name:'Normal',description:'Quotes " and <text>',config:{mode:'normal',speed:3}}};
renderProfiles();
assert.match(nodes.get('profiles-list').innerHTML,/Quotes &quot; and &lt;text&gt;/);
assert.match(nodes.get('profiles-list').innerHTML,/Normal, speed 3, Quotes/);
""")


def test_database_controls_show_status_without_starting_a_download():
    run_js("""
const calls=[];
fetch=async url=>{calls.push(url);return {ok:true,json:async()=>({ready:true,count:123,
  size_bytes:1048576,updated_at:'2026-10-09T08:00:00Z',offline_only:true,offline_locked:true,update:{running:false}})}};
await loadDatabaseStatus();
assert.equal(calls.length,1);
assert.equal(calls[0],'/api/vulnerability-database');
assert.equal(nodes.get('database-update').disabled,true);
assert.equal(nodes.get('database-export').hidden,false);
assert.equal(nodes.get('f-vuln-source').value,'offline');
assert.equal(nodes.get('f-vuln-source').disabled,true);
assert.equal(nodes.get('s-offline-mode').checked,true);
assert.equal(nodes.get('s-offline-mode').disabled,true);
assert.match(nodes.get('database-status').textContent,/123 CVEs/);
""")


def test_webhook_toggle_persists_false_without_erasing_url_or_sending_a_ping():
    run_js("""
const stored={webhook:{enabled:true,url:'https://example.invalid/hook',on_complete:true,on_error:false,on_vuln_found:true}};
const calls=[];
fetch=async(url,opts)=>{
  calls.push([url,opts]);
  if(opts){Object.assign(stored.webhook,JSON.parse(opts.body).webhook);return {ok:true,json:async()=>({ok:true})};}
  return {ok:true,json:async()=>JSON.parse(JSON.stringify(stored))};
};
await loadSettingsIntoForm();
document.getElementById('s-webhook-enabled').checked=false;
await changeWebhookEnabled();
assert.equal(stored.webhook.enabled,false);
assert.equal(stored.webhook.url,'https://example.invalid/hook');
assert.equal(stored.webhook.on_error,false);
assert.equal(nodes.get('webhook-section').style.display,'none');
assert.equal(nodes.get('s-webhook-save').disabled,false);
assert.equal(nodes.get('s-webhook-test').disabled,true);
await loadSettingsIntoForm();
assert.equal(nodes.get('s-webhook-enabled').checked,false);
assert.deepEqual(JSON.parse(calls[1][1].body),{webhook:{enabled:false}});
assert.equal(calls.every(([url])=>url==='/api/settings'),true);
""")


def test_webhook_toggle_reverts_and_reports_failed_persistence():
    run_js("""
fetch=async(url,opts)=>opts ? {ok:false,json:async()=>({error:'Storage unavailable'})}
  : {ok:true,json:async()=>({webhook:{enabled:true,url:'https://example.invalid/hook'}})};
await loadSettingsIntoForm();
document.getElementById('s-webhook-enabled').checked=false;
await changeWebhookEnabled();
assert.equal(nodes.get('s-webhook-enabled').checked,true);
assert.equal(nodes.get('s-webhook-enabled').disabled,false);
assert.equal(nodes.get('s-webhook-test').disabled,false);
assert.match(nodes.get('toast-el').textContent,/not saved.*Storage unavailable/);
""")


def test_stale_settings_read_cannot_undo_successful_webhook_toggle():
    run_js("""
let finishRead;
fetch=async(url,opts)=>opts ? {ok:true,json:async()=>({ok:true})}
  : {ok:true,json:async()=>({webhook:{enabled:true,url:'https://example.invalid/hook'}})};
await loadSettingsIntoForm();
fetch=async(url,opts)=>opts ? {ok:true,json:async()=>({ok:true})}
  : {ok:true,json:()=>new Promise(resolve=>{finishRead=resolve})};
const stale=loadSettingsIntoForm();
await Promise.resolve();await Promise.resolve();
document.getElementById('s-webhook-enabled').checked=false;
await changeWebhookEnabled();
finishRead({webhook:{enabled:true}});
await stale;
assert.equal(nodes.get('s-webhook-enabled').checked,false);
""")


def test_dashboard_toggle_saves_global_setting_and_restores_online_controls():
    run_js("""
let enabled=false;
const calls=[];
document.getElementById('f-vuln-source').value='online';
fetch=async (url,opts)=>{
  calls.push([url,opts]);
  if(opts){enabled=JSON.parse(opts.body).offline_mode;return {ok:true,json:async()=>({ok:true})}}
  return {ok:true,json:async()=>({ready:true,count:2,size_bytes:1024,updated_at:'2026-10-10T00:00:00Z',
    offline_only:enabled,offline_locked:false,update:{running:false}})};
};
document.getElementById('s-offline-mode').checked=true;
await saveOfflineMode();
assert.equal(enabled,true);
assert.equal(calls[0][0],'/api/settings');
assert.equal(calls[0][1].method,'PUT');
assert.equal(nodes.get('database-update').disabled,true);
assert.equal(nodes.get('f-vuln-source').value,'offline');
assert.equal(nodes.get('s-offline-mode').disabled,false);
document.getElementById('s-offline-mode').checked=false;
await saveOfflineMode();
assert.equal(nodes.get('database-update').disabled,false);
assert.equal(nodes.get('f-vuln-source').disabled,false);
assert.equal(nodes.get('f-vuln-source').value,'online');
assert.equal(nodes.get('s-offline-mode').checked,false);
assert.equal(calls.filter(([url])=>url!=='/api/update').length,4);  // the update section is re-read too
""")


def test_dashboard_toggle_reverts_after_active_scan_rejection():
    run_js("""
fetch=async (url,opts)=>opts
  ? {ok:false,json:async()=>({error:'Stop active online scans first'})}
  : {ok:true,json:async()=>({ready:false,offline_only:false,offline_locked:false,update:{}})};
document.getElementById('s-offline-mode').checked=true;
await saveOfflineMode();
assert.equal(nodes.get('s-offline-mode').checked,false);
assert.equal(nodes.get('s-offline-mode').disabled,false);
assert.equal(nodes.get('f-vuln-source').disabled,false);
""")


def test_database_status_responses_cannot_revert_a_newer_offline_setting():
    run_js("""
const pending=[];
fetch=()=>new Promise(resolve=>pending.push(resolve));
document.getElementById('f-vuln-source').value='online';
const old=loadDatabaseStatus();
const current=loadDatabaseStatus();
const status=enabled=>({ready:false,offline_only:enabled,offline_locked:false,update:{}});
pending[1]({ok:true,json:async()=>status(true)});
await current;
pending[0]({ok:true,json:async()=>status(false)});
await old;
assert.equal(nodes.get('s-offline-mode').checked,true);
assert.equal(nodes.get('f-vuln-source').disabled,true);
assert.equal(nodes.get('database-update').disabled,true);
""")


def test_scan_form_sends_selected_offline_source():
    run_js("""
document.getElementById('f-target').value='192.168.1.10';
document.getElementById('f-vuln-source').value='offline';
addLog=()=>{};
let sent;
fetch=async (url,opts)=>{sent=JSON.parse(opts.body);return {ok:false,json:async()=>({error:'missing database'})}};
await startScan();
assert.equal(sent.vulnerability_source,'offline');
assert.equal(sent.target,'192.168.1.10');
""")


@pytest.mark.parametrize("target,outcome,message,requests", [
    ("bad;target", {"body": {"error": "Invalid target"}}, "Invalid target", 1),
    ("192.0.2.1", {"body": {}}, "Failed to start scan.", 1),
    ("192.0.2.1", {"unreachable": "offline"}, "Cannot reach server: offline", 1),
])
def test_scan_start_failures_are_toasted_as_well_as_logged(target, outcome, message, requests):
    run_js(f"const target={json.dumps(target)}, outcome={json.dumps(outcome)}, message={json.dumps(message)}, "
           f"expectedRequests={requests};" + """
document.getElementById('f-target').value=target;
let requests=0;
fetch=async()=>{requests++;
  if(outcome.unreachable) throw new Error(outcome.unreachable);
  return {ok:false,status:400,json:async()=>outcome.body};};
await startScan();
assert.equal(requests,expectedRequests);
assert.equal(document.getElementById('toast-el').textContent,message);
assert.equal(document.getElementById('toast-el').className,'toast err');
assert.equal(nodes.get('term').children.length,1);
assert.ok(nodes.get('term').children[0].innerHTML.includes(message));
""")


@pytest.mark.parametrize("status,ok", [(500, False), (502, False), (200, True)])
def test_scan_start_with_a_non_json_response_reports_the_status_not_an_unreachable_server(status, ok):
    run_js(f"const status={status}, ok={json.dumps(ok)};" + """
document.getElementById('f-target').value='192.0.2.1';
fetch=async()=>({ok,status,json:async()=>{throw new SyntaxError("Unexpected token '<', \\"<html>\\" is not valid JSON")}});
await startScan();
const message=`Failed to start scan (HTTP ${status}).`;
assert.equal(document.getElementById('toast-el').textContent,message);
assert.equal(document.getElementById('toast-el').className,'toast err');
assert.ok(nodes.get('term').children[0].innerHTML.includes(message));
assert.equal(nodes.get('f-target').value,'192.0.2.1');
""")


def test_double_click_on_start_scan_sends_one_request_and_the_button_recovers():
    run_js("""
document.getElementById('f-target').value='192.0.2.1';
let requests=0, answer;
fetch=url=>{if(url==='/api/scan/start'){requests++;return new Promise(resolve=>{answer=resolve})}return Promise.resolve({ok:true,json:async()=>[]})};
const button=document.getElementById('start-scan');
const first=startScan();
const second=startScan();
assert.equal(requests,1);
assert.equal(button.disabled,true);
answer({ok:true,json:async()=>({scan_id:'0123456789abcdef'})});
await Promise.all([first,second]);
assert.equal(requests,1);
assert.equal(button.disabled,false);
// A rejected or unreachable start leaves the form usable for the next attempt.
document.getElementById('f-target').value='192.0.2.2';
fetch=async()=>{requests++;return {ok:false,status:400,json:async()=>({error:'Invalid target'})}};
await startScan();
fetch=async()=>{requests++;throw new Error('offline')};
await startScan();
assert.equal(requests,3);
assert.equal(button.disabled,false);
""")


def test_start_scan_returns_keyboard_focus_to_its_button_unless_focus_moved_on():
    run_js("""
const button=document.getElementById('start-scan');
let disabled=false;
// A browser drops focus to <body> when the focused button becomes disabled.
Object.defineProperty(button,'disabled',{get(){return disabled},set(value){disabled=value;if(value&&document.activeElement===button)document.activeElement=document.body}});
button.focus=()=>{document.activeElement=button};
fetch=async()=>({ok:true,json:async()=>({scan_id:'0123456789abcdef'})});
document.getElementById('f-target').value='192.0.2.1';
document.activeElement=button;
await startScan();
assert.equal(document.activeElement,button);
const other=document.getElementById('f-timeout');
document.getElementById('f-target').value='192.0.2.2';
document.activeElement=other;
await startScan();
assert.equal(document.activeElement,other);
""")


def test_accepted_scan_start_shows_no_error_toast():
    run_js("""
document.getElementById('f-target').value='192.0.2.1';
fetch=async()=>({ok:true,json:async()=>({ok:true,scan_id:'0123456789abcdef'})});
await startScan();
assert.equal(document.getElementById('toast-el').textContent,'');
assert.equal(nodes.get('f-target').value,'');
""")


@pytest.mark.parametrize("status,body,message", [
    (404, {"error": "Scan not found"}, "Scan not found"),
    (400, {"ok": False, "message": "Scan is not running"}, "Scan is not running"),
    (500, {}, "Failed to stop scan."),
])
def test_failed_stop_is_toasted_and_logged(status, body, message):
    run_js(f"const status={status}, body={json.dumps(body)}, message={json.dumps(message)};" + """
const calls=[];
fetch=async(url,opts)=>{calls.push([url,JSON.parse(opts.body)]);return {ok:false,status,json:async()=>body}};
await stopScan('0123456789abcdef');
assert.deepEqual(calls,[['/api/scan/stop',{scan_id:'0123456789abcdef'}]]);
assert.equal(document.getElementById('toast-el').textContent,message);
assert.equal(document.getElementById('toast-el').className,'toast err');
assert.ok(nodes.get('term').children[0].innerHTML.includes(message));
""")


def test_stop_reports_unreachable_server_and_success_stays_quiet():
    run_js("""
fetch=async()=>{throw new Error('offline')};
await stopScan('0123456789abcdef');
assert.equal(document.getElementById('toast-el').textContent,'Cannot reach server: offline');
document.getElementById('toast-el').textContent='';
fetch=async()=>({ok:true,json:async()=>({ok:true})});
await stopScan('0123456789abcdef');
assert.equal(document.getElementById('toast-el').textContent,'');
""")


def test_terminal_keeps_only_the_newest_lines():
    run_js("""
const term=document.getElementById('term');
Object.defineProperty(term,'firstElementChild',{get(){return this.children[0]}});
const createElement=document.createElement;
document.createElement=()=>{const line=createElement();line.remove=()=>{term.children.splice(term.children.indexOf(line),1)};return line};
for(let i=0;i<MAX_TERM_LINES+25;i++) addLog(null,'line '+i);
assert.equal(term.children.length,MAX_TERM_LINES);
assert.match(term.children[0].innerHTML,/line 25</);
assert.match(term.children[MAX_TERM_LINES-1].innerHTML,new RegExp('line '+(MAX_TERM_LINES+24)+'<'));
""")


def test_missing_profile_name_is_reported_without_saving():
    run_js("""
const shown=[];
toast=(...args)=>{shown.push(args)};
let requests=0;
fetch=async()=>{requests++;return {ok:true,json:async()=>({})}};
document.getElementById('pf-name').value='   ';
await saveProfile();
assert.equal(document.getElementById('pf-name').next.textContent,'Profile name is required');
assert.deepEqual(shown,[]);
assert.equal(requests,0);
""")


@pytest.mark.parametrize("action,form,values,refused,message", [
    ("startScan", "f", {"f-target": "  "}, "f-target", "Please enter a target."),
    ("startScan", "f", {"f-target": "bad;target"}, "f-target", "Invalid target."),
    ("startScan", "f", {"f-target": "192.0.2.1", "f-ports": "90-10"}, "f-ports", "Ports must be port numbers"),
    ("startScan", "f", {"f-target": "192.0.2.1", "f-web-limit-timeout": "0"}, "f-web-limit-timeout", "Timeout must be"),
    ("saveScanFormAsProfile", "f", {"f-ports": "90-10"}, "f-ports", "Ports must be port numbers"),
    ("saveProfile", "pf", {"pf-name": ""}, "pf-name", "Profile name is required"),
    ("saveProfile", "pf", {"pf-name": "LAN", "pf-ports": "90-10"}, "pf-ports", "Ports must be port numbers"),
    ("saveProfile", "pf", {"pf-name": "LAN", "pf-web-limit-timeout": "0"}, "pf-web-limit-timeout", "Timeout must be"),
    ("saveSchedule", "sf", {"sf-target": ""}, "sf-target", "Target is required."),
    ("saveSchedule", "sf", {"sf-target": "192.0.2.1", "sf-profile": ""}, "sf-profile", "Please select a profile"),
])
def test_a_refused_value_is_reported_at_its_field_until_it_changes(action, form, values, refused, message):
    run_js(f"const action={action}, values={json.dumps(values)}, refused={json.dumps(refused)}, message={json.dumps(message)};"
           f"const limit={json.dumps(form + '-web-limit-timeout')};" + """
const shown=[];
toast=(...args)=>{shown.push(args)};
fetch=async()=>({ok:false,status:400,json:async()=>({code:'invalid_target',error:'Invalid target'})});
window.webSecurity={readControls:()=>({}),
  validateControls:()=>limit in values ? {field:limit,message:'Timeout must be 1–30.'} : null};
for (const [id,value] of Object.entries(values)) document.getElementById(id).value=value;
const field=document.getElementById(refused);
field.setAttribute('aria-describedby','a-hint');  // what described the field before stays
for (let attempt=0; attempt<2; attempt++) {
  document.activeElement=null;
  const before=field.next;
  await action();
  assert.notEqual(field.next,before);             // a new alert, so the second time is announced too
  assert.ok(field.next.textContent.startsWith(message),field.next.textContent);
  assert.equal(field.next.getAttribute('role'),'alert');
  assert.equal(field.next.id,refused+'-error');
  assert.equal(field.getAttribute('aria-invalid'),'true');
  assert.equal(field.getAttribute('aria-describedby'),'a-hint '+refused+'-error');
  assert.equal(document.activeElement,field);
}
assert.deepEqual(shown,[]);
let removed=0;
field.next.remove=()=>{removed++};
field.emit('input');
assert.equal(removed,1);
assert.equal(field.getAttribute('aria-invalid'),null);
assert.equal(field.getAttribute('aria-describedby'),'a-hint');
""")


def test_a_field_error_opens_all_options_and_goes_with_the_values_it_was_about():
    run_js("""
const shown=[], enlarged=[];
toast=(...args)=>{shown.push(args)};
zoomPane=pane=>{enlarged.push(pane)};
const ports=document.getElementById('f-ports'), pane=document.getElementById('p-new');
let websiteScan=false;
ports.getClientRects=()=>[];  // the short form does not show the ports
ports.closest=selector=>selector==='.p' ? pane : selector==='[hidden]' && websiteScan ? {} : null;
document.getElementById('f-target').value='192.0.2.1';
ports.value='90-10';
await startScan();
assert.deepEqual(enlarged,[pane]);
assert.equal(ports.getAttribute('aria-invalid'),'true');
fillScanForm({ports:'22'});
assert.equal(ports.getAttribute('aria-invalid'),null);
// A website scan hides the Nmap fields, enlarged or not, so there is no field to point to.
websiteScan=true;
ports.value='90-10';
await startScan();
assert.equal(ports.getAttribute('aria-invalid'),null);
assert.equal(enlarged.length,1);
assert.equal(shown.length,1);
assert.match(shown[0][0],/Ports must be port numbers/);
// The operator opened another tab before the server answered.
websiteScan=false;
ports.value='';
const target=document.getElementById('f-target');
target.closest=selector=>selector==='.p' ? pane : null;
fetch=async()=>{ pane.getClientRects=()=>[]; return {ok:false,status:400,json:async()=>({code:'invalid_target',error:'Invalid target'})}; };
await startScan();
assert.equal(target.getAttribute('aria-invalid'),null);
assert.match(shown[1][0],/Invalid target/);
""")


def test_selecting_a_host_brings_its_detail_into_view():
    run_js("""
const revealed=[];
document.getElementById('right').scrollIntoView=options=>revealed.push(options.block);
activeTab='hosts';
hosts={'192.0.2.1':{ip:'192.0.2.1',os:'Linux 5.4',ports:[],vulns:[],scan_status:'completed'}};
selectHost('192.0.2.1');
assert.equal(selIp,'192.0.2.1');
assert.equal(nodes.get('host-title').textContent,'192.0.2.1');
assert.match(nodes.get('det-content').innerHTML,/Linux 5\\.4/);
assert.deepEqual(revealed,['nearest']);  // "nearest" leaves a page alone that already shows it
selectHost('192.0.2.99');          // a host that is gone changes nothing
assert.equal(selIp,'192.0.2.1');
assert.equal(revealed.length,1);
""")


@pytest.mark.parametrize("scrolled,follows", [(790, True), (800, True), (100, False), (759, False)])
def test_terminal_follows_new_lines_only_while_the_reader_is_at_the_end(scrolled, follows):
    run_js(f"const scrolled={scrolled}, follows={json.dumps(follows)};" + """
const term=document.getElementById('term');
term.scrollHeight=1000; term.clientHeight=200; term.scrollTop=scrolled;
addLog(null,'new line');
assert.equal(term.scrollTop,follows?1000:scrolled);
assert.equal(term.children.length,1);
""")


def test_terminal_filter_lists_every_scan_the_dashboard_sees_once():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
const filter=document.getElementById('term-filter');
const listed=()=>filter.children.map(option=>option.value).join(',');
let jobs=[{id:'aaaaaaaa-1',target:'192.0.2.1',started_at:'2026-10-19T00:00:00Z'}];
fetch=async url=>({ok:true,json:async()=>url==='/api/scans'?jobs:[]});
// A scan started from this page is listed at once; the next poll must not list it again.
addTermFilterOption('aaaaaaaa-1','192.0.2.1');
await poll();
assert.equal(listed(),'aaaaaaaa-1');
// A scan that the dashboard started itself (a schedule) or another tab started appears with the next poll.
jobs=[...jobs,{id:'bbbbbbbb-2',target:'192.0.2.0/24',started_at:'2026-10-19T01:00:00Z'}];
await poll();
assert.equal(listed(),'aaaaaaaa-1,bbbbbbbb-2');
assert.equal(filter.children[1].textContent,'192.0.2.0/24 #bbbbbbbb');
jobs=[...jobs];
await poll();
assert.equal(listed(),'aaaaaaaa-1,bbbbbbbb-2');
""")


def test_the_ports_check_accepts_what_the_server_accepts_and_names_the_rule_otherwise():
    run_js("""
for (const ok of ['', '80', '22,80,443', '1-1000', '22,80,1-1000', '1-65535', '65535', '80-80'])
  assert.equal(portsError(ok),'',ok);
const bad=['0','65536','100000','1-65536','80-22','-','80-','-80',',80','80,','80,,443','22, 80','22 80','T:80','U:53','http',
  '80;id','--script=banner','-oN x','080','80.5','+80','80/tcp','*','9'.repeat(40),Array(800).fill('80').join(',')];
for (const value of bad) assert.match(portsError(value),/Ports must be port numbers from 1 to 65535/,value);
""")


def test_the_browser_ports_check_agrees_with_the_server_on_random_and_edge_values():
    import random

    from autopwn_suite.web_ui import _checked_ports

    rng = random.Random(20261019)
    alphabet = "0123456789012345678901234567890123456789-,- ,:TU;pxo"
    corpus = ["", "80", "0", "65535", "65536", "1-65535", "1-65536", "80-22", "80-80", "22,80", "22, 80", "-", "80-", "-80",
              "0080", "99999", "100000", "1,2,3", ",", "1-2-3", "1--2", "T:80", "9" * 40, ",".join(["80"] * 50)]
    corpus += ["".join(rng.choice(alphabet) for _ in range(rng.randint(0, 14))) for _ in range(700)]
    expected = []
    for value in corpus:
        try:
            _checked_ports(value.strip())
            expected.append(True)
        except ValueError:
            expected.append(False)
    assert any(expected) and not all(expected)
    run_js(f"const corpus={json.dumps(corpus)}, expected={json.dumps(expected)};" + """
const actual=corpus.map(value=>portsError(value.trim())==='');
const different=corpus.filter((value,i)=>actual[i]!==expected[i]);
assert.deepEqual(different,[]);
""")


@pytest.mark.parametrize("ports", ["22, 80", "0", "65536", "80-22", "T:80", "--script=banner", "80 -oN x"])
def test_scan_and_profile_forms_report_a_ports_value_the_server_would_refuse_without_sending_it(ports):
    run_js(f"const ports={json.dumps(ports)};" + """
const shown=[];
toast=(...args)=>{shown.push(args)};
let requests=0;
fetch=async()=>{requests++;return {ok:true,json:async()=>({scan_id:'0123456789abcdef'})}};
document.getElementById('f-target').value='192.0.2.1';
document.getElementById('f-ports').value=ports;
await startScan();
document.getElementById('pf-name').value='Profile';
document.getElementById('pf-ports').value=ports;
await saveProfile();
assert.equal(requests,0);
assert.deepEqual(shown,[]);
for (const id of ['f-ports','pf-ports']) assert.match(document.getElementById(id).next.textContent,/Ports must be port numbers from 1 to 65535/);
assert.equal(nodes.get('f-target').value,'192.0.2.1');   // the form keeps what was typed
""")


def test_a_website_only_scan_neither_checks_nor_sends_the_hidden_ports_value():
    run_js("""
let webOnly=true;
window.webSecurity={readControls:()=>({scan_web:true,scan_ports:!webOnly}),validateControls:()=>null,setControls:()=>{}};
const bodies=[];
fetch=async(url,opts)=>{if(opts?.body)bodies.push(JSON.parse(opts.body));return {ok:true,json:async()=>({scan_id:'0123456789abcdef'})}};
loadProfilesFromServer=async()=>{};
document.getElementById('f-target').value='https://shop.test/';
document.getElementById('f-ports').value='90-10';
await startScan();
document.getElementById('pf-name').value='Website';
document.getElementById('pf-ports').value='90-10';
await saveProfile();
assert.deepEqual(bodies.map(body=>[body.scan_ports,body.ports]),[[false,''],[false,'']]);
let filled;
fillProfileForm=config=>{filled=config};
saveScanFormAsProfile();
assert.equal(filled.ports,'');
assert.equal(nodes.get('f-ports').value,'90-10');   // still there when the scope is the network again
webOnly=false;
document.getElementById('f-target').value='shop.test';
await startScan();
document.getElementById('pf-name').value='Network';   // saving emptied the profile form
document.getElementById('pf-ports').value='90-10';
await saveProfile();
assert.equal(bodies.length,2);
for (const id of ['f-ports','pf-ports']) assert.match(document.getElementById(id).next.textContent,/Ports must be port numbers from 1 to 65535/);
""")


def test_scan_form_sends_the_structured_nmap_controls_and_no_free_text_options():
    run_js("""
document.getElementById('f-target').value='192.0.2.1';
document.getElementById('f-mode').value='evade';
document.getElementById('f-speed').value='4';
document.getElementById('f-scantech').value='-sU';
document.getElementById('f-ports').value='  22,80,1-1000 ';
document.getElementById('f-vint').value='4';
document.getElementById('f-os').checked=true;
document.getElementById('f-timeout').value='90';
let posted;
fetch=async(url,opts)=>{if(url==='/api/scan/start')posted=JSON.parse(opts.body);return {ok:true,json:async()=>({scan_id:'0123456789abcdef'})}};
await startScan();
assert.equal(posted.target,'192.0.2.1');
assert.equal(posted.scan_technique,'-sU');
assert.equal(posted.ports,'22,80,1-1000');
assert.equal(posted.version_intensity,4);
assert.equal(posted.os_detection,true);
assert.equal(posted.host_timeout,90);
assert.equal('nmap_flags' in posted,false);
// An empty intensity is sent as null, and zero stays zero.
document.getElementById('f-target').value='192.0.2.2';
document.getElementById('f-vint').value='';
document.getElementById('f-os').checked=false;
await startScan();
assert.equal(posted.version_intensity,null);
assert.equal(posted.os_detection,false);
document.getElementById('f-target').value='192.0.2.3';
document.getElementById('f-vint').value='0';
await startScan();
assert.equal(posted.version_intensity,0);
""")


def test_profile_form_sends_the_structured_nmap_controls_and_no_free_text_options():
    run_js("""
toast=()=>{};
loadProfilesFromServer=async()=>{};
let posted;
fetch=async(url,opts)=>{posted=JSON.parse(opts.body);return {ok:true,json:async()=>({})}};
document.getElementById('pf-name').value='Quick UDP';
document.getElementById('pf-scantech').value='-sU';
document.getElementById('pf-ports').value='53,161';
document.getElementById('pf-vint').value='0';
document.getElementById('pf-os').checked=true;
await saveProfile();
assert.equal(posted.name,'Quick UDP');
assert.equal(posted.scan_technique,'-sU');
assert.equal(posted.ports,'53,161');
assert.equal(posted.version_intensity,0);
assert.equal(posted.os_detection,true);
assert.equal('nmap_flags' in posted,false);
""")


def test_no_form_reads_or_writes_a_free_text_nmap_options_field():
    run_js("""
toast=()=>{};
loadProfilesFromServer=loadSchedulesFromServer=async()=>{};
fetch=async()=>({ok:true,json:async()=>({scan_id:'0123456789abcdef'})});
profiles={p:{id:'p',name:'P',config:{scan_technique:'-sT',ports:'22',nmap_flags:'--script banner'}}};
document.getElementById('f-profile').value='p';
document.getElementById('f-target').value='192.0.2.1';
document.getElementById('pf-name').value='P';
showProfileForm(); editProfile('p'); loadProfile(); updateNmapPreview(); updateProfilePreview();
await startScan(); await saveProfile();
for (const id of ['f-nmap','f-nmap-custom','pf-nmap']) assert.equal(nodes.has(id),false,id);
// The previews show only what the structured controls build.
assert.doesNotMatch(nodes.get('f-nmap-preview').value,/script|banner/);
assert.doesNotMatch(nodes.get('pf-nmap-preview').value,/script|banner/);
assert.match(nodes.get('f-nmap-preview').value,/-sT/);
""")


def test_the_os_detection_preview_follows_the_checkbox_and_never_repeats_the_flag():
    # #157: the preview always carried -O, so it showed OS fingerprinting for an unticked box, and the old dedup
    # removed the checkbox's own flag instead.
    run_js(r"""
document.getElementById('f-target').value='192.0.2.1';
document.getElementById('f-ports').value='22,80';
document.getElementById('f-scantech').value='-sT';
const os=document.getElementById('f-os');
for (const checked of [false, true, false]) {
  os.checked=checked;
  updateNmapPreview();
  const preview=nodes.get('f-nmap-preview').value;
  assert.equal((preview.match(/(^|\s)-O(\s|$)/g)||[]).length, checked?1:0, preview);
  assert.doesNotMatch(preview,/-O -O/);
  // The flag sits between -Pn and -T, where the scanner puts its own.
  assert.match(preview, checked ? /-Pn -O -T / : /-Pn -T /);
  assert.match(preview,/-p 22,80$/);
}
// The profile form's preview follows its own checkbox the same way.
document.getElementById('pf-scantech').value='-sT';
document.getElementById('pf-speed').value='3';
const pfos=document.getElementById('pf-os');
for (const checked of [true, false]) {
  pfos.checked=checked;
  updateProfilePreview();
  const preview=nodes.get('pf-nmap-preview').value;
  assert.equal((preview.match(/(^|\s)-O(\s|$)/g)||[]).length, checked?1:0, preview);
  assert.match(preview, checked ? /-Pn -O -T / : /-Pn -T /);
}
""")


def test_a_scan_card_shows_the_os_flag_only_when_the_job_enabled_it():
    run_js(r"""
const base={target:'192.0.2.1',status:'completed',started_at:'2026-10-19T00:00:00Z',host_count:0,port_count:0,vuln_count:0};
scans={on:{...base,id:'on',config:{mode:'normal',speed:3,scan_technique:'-sT',os_detection:true}},
       off:{...base,id:'off',config:{mode:'normal',speed:3,scan_technique:'-sT',os_detection:false}}};
const shownFor=id=>{selectScan(id);return nodes.get('scan-more').innerHTML};
const on=shownFor('on'), off=shownFor('off');
assert.match(on,/-Pn -O -T 3/);
assert.doesNotMatch(off,/-O/);
""")


def test_a_profile_saved_with_nmap_options_shows_a_notice_and_never_applies_or_resends_them():
    run_js("""
const shown=[];
toast=(...args)=>{shown.push(args)};
loadProfilesFromServer=loadSchedulesFromServer=async()=>{};
const legacy={id:'old',name:'Old',description:'',config:{mode:'normal',speed:3,scan_technique:'-sT',ports:'22,80',
  nmap_flags:'-sV --script http-put --script-args http-put.file=/etc/passwd'}};
profiles={old:legacy,clean:{id:'clean',name:'Clean',config:{nmap_flags:'   '}}};
document.getElementById('f-profile').value='old';
loadProfile();
assert.equal(nodes.get('f-ports').value,'22,80');
assert.equal(nodes.get('f-scantech').value,'-sT');
assert.doesNotMatch(nodes.get('f-nmap-preview').value,/script|passwd/);
assert.deepEqual(shown.map(a=>a[1]),[false]);
assert.match(shown[0][0],/Nmap options from an earlier release/);
assert.match(shown[0][0],/not applied/);
shown.length=0;
editProfile('old');
assert.equal(nodes.get('pf-ports').value,'22,80');
assert.match(shown[0][0],/Saving it removes them and turns off the scheduled scans that use it/);
assert.doesNotMatch(nodes.get('pf-nmap-preview').value,/script|passwd/);
// Saving sends the structured fields and nothing of the old options.
let posted;
fetch=async(url,opts)=>{posted=JSON.parse(opts.body);return {ok:true,json:async()=>({})}};
document.getElementById('pf-id').value='old';
document.getElementById('pf-name').value='Old';
await saveProfile();
assert.equal(/http-put|passwd|--script/.test(JSON.stringify(posted)),false);
assert.equal('nmap_flags' in posted,false);
// A profile with a blank value, or none, raises no notice.
shown.length=0;
document.getElementById('f-profile').value='clean';
loadProfile(); editProfile('clean');
assert.equal(shown.length,0);
// The profile list says which profiles still carry them.
renderProfiles();
const html=nodes.get('profiles-list').innerHTML;
assert.equal((html.match(/Nmap options no longer accepted/g)||[]).length,1);
""")


def test_scan_cards_show_the_command_built_from_the_structured_job_settings():
    run_js("""
scans={a:{id:'a',target:'192.0.2.1',status:'completed',started_at:'2026-10-19T00:00:00Z',host_count:0,port_count:0,vuln_count:0,
  config:{mode:'normal',speed:4,host_timeout:90,scan_technique:'-sU',ports:'53,161',version_intensity:3,os_detection:true,
    nmap_flags:'-sU -p 53,161 --version-intensity 3 -O'}},
  b:{id:'b',target:'192.0.2.2',status:'completed',started_at:'2026-10-18T00:00:00Z',host_count:0,port_count:0,vuln_count:0,
    config:{mode:'normal',speed:3,scan_technique:'',version_intensity:0,nmap_flags:'--script banner'}}};
const shownFor=id=>{selectScan(id);return nodes.get('scan-more').innerHTML};
const first=shownFor('a'), second=shownFor('b');
assert.match(first,/nmap 192.0.2.1 -sU -sV --host-timeout 90s -Pn -O -T 4 -p 53,161 --version-intensity 3/);
assert.equal((first.match(/-sU/g)||[]).length,1);
assert.match(second,/nmap 192.0.2.2 -sS -sV .* --version-intensity 0/);
assert.doesNotMatch(second,/script|banner/);   // free text in an old job's settings is never shown as a command
""")


def test_profile_source_is_loaded_and_new_profile_resets_it():
    run_js("""
profiles={airgap:{id:'airgap',name:'Airgap',config:{vulnerability_source:'offline'}}};
editProfile('airgap');
assert.equal(nodes.get('pf-vuln-source').value,'offline');
document.getElementById('f-profile').value='airgap';
loadProfile();
assert.equal(nodes.get('f-vuln-source').value,'offline');
showProfileForm();
assert.equal(nodes.get('pf-vuln-source').value,'auto');
assert.equal(nodes.get('pf-timeout').value,'240');
""")


def test_poll_replaces_old_findings_with_latest_observation():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
const jobs=[{id:'old',started_at:'2026-01-01T00:00:00Z'}, {id:'new',started_at:'2026-01-02T00:00:00Z'}];
const rows=[{ip:'10.0.0.1',scan_id:'new',ports:[],vulns:[]},
  {ip:'10.0.0.1',scan_id:'old',ports:[{port:80}],vulns:[{cve:'CVE-2020-0001',port:80}]}];
fetch=async url=>({ok:true,json:async()=>url==='/api/scans'?jobs:rows});
await poll();
assert.equal(hosts['10.0.0.1'].scan_id,'new');
assert.equal(hosts['10.0.0.1'].ports.length,0);
assert.equal(hosts['10.0.0.1'].vulns.length,0);
""")


def test_poll_does_not_overlap_slow_requests():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
const pending=[];
fetch=()=>new Promise(resolve=>pending.push(resolve));
const first=poll();
await poll();
assert.equal(pending.length,2);
pending.forEach(resolve=>resolve({ok:true,json:async()=>[]}));
await first;
assert.equal(pollBusy,false);
""")


def test_failed_poll_preserves_results_and_can_retry():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
hosts={'10.0.0.1':{ip:'10.0.0.1',ports:[{port:443}]}};
fetch=async()=>({ok:false,status:503,json:async()=>({error:'Unavailable'})});
await poll();
assert.equal(hosts['10.0.0.1'].ports[0].port,443);
assert.equal(pollBusy,false);
fetch=async()=>({ok:true,json:async()=>[]});
await poll();
assert.equal(Object.keys(hosts).length,0);
""")


def test_polling_is_quick_only_while_a_scan_is_active():
    run_js("""
assert.equal(pollDelay(),10000);
scans={a:{status:'completed'},b:{status:'error'}};
assert.equal(pollDelay(),10000);
scans={a:{status:'completed'},b:{status:'stopping'}};
assert.equal(pollDelay(),1500);
scans={b:{status:'running'}};
assert.equal(pollDelay(),1500);
""")


def test_hidden_tab_skips_its_polls_and_polls_at_once_when_shown_again():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
const timers=[];
setTimeout=(callback,delay)=>{timers.push([callback,delay]);return timers.length};
let requests=0;
fetch=async()=>{requests++;return {ok:true,json:async()=>[]}};
document.hidden=true;
schedulePoll();
assert.equal(timers.at(-1)[1],10000);
await timers.at(-1)[0]();
assert.equal(requests,0);
assert.equal(timers.length,2);                 // it keeps scheduling while hidden
document.hidden=false;
await timers.at(-1)[0]();
assert.equal(requests,2);                      // /api/scans and /api/hosts
assert.equal(timers.length,3);
requests=0;
listeners.visibilitychange.forEach(handler=>handler());
assert.equal(requests,2);
document.hidden=true; requests=0;
listeners.visibilitychange.forEach(handler=>handler());
assert.equal(requests,0);
""")


def test_a_poll_that_finds_a_running_scan_replaces_the_pending_idle_timer():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
const timers=[], cleared=[];
setTimeout=(callback,delay)=>{timers.push([callback,delay]);return timers.length};
clearTimeout=id=>cleared.push(id);
let answer=[];
fetch=async url=>({ok:true,json:async()=>url==='/api/scans'?answer:[]});
schedulePoll();
assert.equal(timers.at(-1)[1],10000);
answer=[{id:'a',target:'192.0.2.1',status:'running'}];
await poll();
assert.equal(timers.at(-1)[1],1500);           // not another 10 s wait after the scan started
assert.ok(cleared.includes(1));                // and the pending idle timer is gone, so only one timer is armed
answer=[{id:'a',target:'192.0.2.1',status:'completed'}];
await poll();
assert.equal(timers.at(-1)[1],10000);          // back to the slow pace once nothing is running
""")


def test_a_started_or_scheduled_scan_shows_up_without_waiting_for_the_idle_poll():
    run_js(EVENT_SOURCE_SCRIPT + """
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
const requested=[];
fetch=async url=>{requested.push(url);return {ok:true,json:async()=>url==='/api/scan/start'?{scan_id:'0123456789abcdef'}:[]}};
document.getElementById('f-target').value='192.0.2.1';
await startScan();
assert.ok(requested.includes('/api/scans'),requested.join());
while(pollBusy) await Promise.resolve();
requested.length=0;
connectSSE();
eventSource.onmessage(message(1,'[*] Zamanlanmış tarama başladı: Nightly → 192.0.2.0/24','info',{event:'schedule_fired'}));  // in any language
assert.ok(requested.includes('/api/scans'),requested.join());
assert.ok(requested.includes('/api/schedules'));
""")


def test_a_schedule_the_scheduler_disabled_is_reloaded_without_waiting_for_a_page_reload():
    run_js(EVENT_SOURCE_SCRIPT + """
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
const requested=[];
fetch=async url=>{requested.push(url);return {ok:true,json:async()=>[]}};
connectSSE();
eventSource.onmessage(message(1,'[!] Zamanlanmış tarama devre dışı bırakıldı (Nightly)','error',{event:'schedule_disabled'}));  // in any language
assert.ok(requested.includes('/api/schedules'),requested.join());
assert.ok(!requested.includes('/api/scans'),requested.join());  // only the list of schedules changed
requested.length=0;
eventSource.onmessage(message(2,'[!] Scheduled scan skipped (Nightly): the previous run is still active.','error'));
assert.equal(requested.length,0);
""")


def test_disappearing_host_clears_selected_details():
    run_js("""
renderScans=renderVulnTable=updateBadges=()=>{};
activeTab='hosts'; selIp='10.0.0.1'; hosts={};
fetch=async()=>({ok:true,json:async()=>[]});
await poll();
assert.equal(selIp,null);
assert.equal(nodes.get('det-content').style.display,'none');
""")


def test_active_scans_sort_before_completed_and_preserve_speed_zero():
    run_js("""
scans={old:{id:'old',target:'running target',status:'running',started_at:'2026-01-01',config:{speed:0}},
  newer:{id:'newer',target:'completed target',status:'completed',started_at:'2026-01-02'}};
renderScans();
const rows=nodes.get('scan-list').children;
assert.match(rows[0].innerHTML,/running target/);
assert.match(rows[1].innerHTML,/completed target/);
assert.equal(nodes.get('scan-title').textContent,'running target');   // shown until another scan is picked
assert.match(nodes.get('scan-more').innerHTML,/-T 0/);
""")


SCAN_LIST_SCRIPT = r"""
const list=document.getElementById('scan-list'), empty=document.getElementById('scans-empty'), actions=document.getElementById('scan-actions');
const job=(id,status,started,extra={})=>({id,target:'target '+id,status,started_at:started,host_count:0,port_count:0,vuln_count:0,...extra});
const rowOf=id=>list.children.find(row=>row.innerHTML.includes('target '+id));
"""


def test_progress_updates_keep_the_scan_row_and_its_buttons_in_place():
    run_js(SCAN_LIST_SCRIPT + r"""
scans={a:job('a','running','2026-10-19T00:00:00Z',{progress:{revision:1,percent:10}})};
renderScans();
const row=rowOf('a');
assert.match(actions.innerHTML,/data-action="stop-scan" data-id="a"/);
assert.match(nodes.get('scan-top').innerHTML,/10%/);
actions.innerHTML='the Stop button the operator is pressing';   // stands in for the live button node
scans.a.progress={revision:2,percent:55};
renderScans();
assert.equal(rowOf('a'),row);
assert.equal(actions.innerHTML,'the Stop button the operator is pressing');   // not replaced by the update
assert.match(nodes.get('scan-top').innerHTML,/55%/);
// The buttons are rewritten only when the set of buttons changes.
scans.a.status='completed'; scans.a.finished_at='2026-10-19T00:10:00Z';
renderScans();
assert.equal(rowOf('a'),row);
assert.doesNotMatch(actions.innerHTML,/stop-scan/);
assert.match(actions.innerHTML,/data-action="print-scan" data-id="a"/);
assert.match(actions.innerHTML,/href="\/api\/scans\/a\/download"/);
assert.match(row.innerHTML,/\[\+\]/);
""")


def test_scan_rows_are_reordered_and_removed_without_rebuilding_the_others():
    run_js(SCAN_LIST_SCRIPT + r"""
scans={a:job('a','running','2026-10-19T00:00:00Z'),b:job('b','completed','2026-10-19T01:00:00Z')};
renderScans();
const [first,second]=list.children;
assert.equal(first,rowOf('a')); assert.equal(second,rowOf('b'));
assert.equal(empty.hidden,true);
const a=rowOf('a'), b=rowOf('b');
// a finishes: both are completed now, newest first, so b comes before a and neither is rebuilt.
scans.a.status='completed';
renderScans();
assert.deepEqual([...list.children],[b,a]);
assert.equal(rowOf('a'),a); assert.equal(rowOf('b'),b);
// A new running scan goes to the top; a removed scan's row leaves the page.
scans.c=job('c','running','2026-10-19T02:00:00Z');
delete scans.b;
renderScans();
assert.deepEqual([...list.children],[rowOf('c'),a]);
assert.equal(b.parentNode,null);
scans={};
renderScans();
assert.deepEqual([...list.children],[]);
assert.equal(empty.hidden,false);
""")


def test_scan_bar_uses_backend_percentage_and_lookup_count():
    run_js(r"""
const markup=scanProgressMarkup({status:'running',progress:{phase:'vulnerabilities',
  detail:'Querying OpenSSH',percent:25,completed:2,total:8,host:'192.0.2.1',targets_total:4,targets_completed:1}});
assert.match(markup,/width:25%/);
assert.match(markup,/aria-valuenow="25"/);
assert.match(markup,/CVE lookups 2\/8/);
assert.match(markup,/1 of 4 hosts done/);
assert.doesNotMatch(markup,/indeterminate/);
""")


def test_stopped_and_failed_bars_do_not_become_completed():
    run_js("""
for(const status of ['stopped','error','partial']){
  const markup=scanProgressMarkup({status,progress:{phase:status,percent:37.5}});
  assert.match(markup,/width:37.5%/);
  assert.doesNotMatch(markup,/sc-bar-fill completed/);
  assert.doesNotMatch(markup,/indeterminate/);
}
const completed=scanProgressMarkup({status:'completed',progress:{phase:'completed',percent:100}});
assert.match(completed,/width:100%/);
assert.match(completed,/sc-bar-fill completed/);
""")


def test_unknown_nmap_percentage_is_indeterminate_and_details_are_escaped():
    run_js("""
const markup=scanProgressMarkup({status:'running',progress:{phase:'port_scan',percent:null,
  detail:'<script>bad</script>',host:'192.0.2.1',targets_total:1,targets_completed:0}});
assert.match(markup,/indeterminate/);
assert.match(markup,/Working…/);
assert.doesNotMatch(markup,/aria-valuenow=/);
assert.doesNotMatch(markup,/<script>/);
assert.match(markup,/&lt;script&gt;/);
""")


def test_live_progress_updates_ignore_older_events():
    run_js("""
EventSource=function(){globalThis.eventSource=this};
let rendered=0;
renderScans=()=>{rendered++};
scans={live:{id:'live',status:'running',progress:{revision:4,percent:40}}};
connectSSE();
eventSource.onmessage({data:JSON.stringify({level:'__scan_progress__',scan_id:'live',status:'running',
  finished_at:'',progress:{revision:5,phase:'port_scan',percent:50}})});
eventSource.onmessage({data:JSON.stringify({level:'__scan_progress__',scan_id:'live',status:'running',
  finished_at:'',progress:{revision:3,phase:'port_scan',percent:20}})});
assert.equal(scans.live.progress.percent,50);
assert.equal(rendered,1);
""")


def test_slow_poll_cannot_overwrite_newer_live_completion():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
EventSource=function(){globalThis.eventSource=this};
const pending=[];
fetch=()=>new Promise(resolve=>pending.push(resolve));
scans={live:{id:'live',status:'running',progress:{revision:4,percent:40}}};
connectSSE();
const polling=poll();
eventSource.onmessage({data:JSON.stringify({level:'__scan_progress__',scan_id:'live',status:'completed',
  finished_at:'2026-10-10T00:00:00Z',progress:{revision:5,phase:'completed',percent:100}})});
pending[0]({ok:true,json:async()=>[{id:'live',status:'running',progress:{revision:4,percent:40}}]});
pending[1]({ok:true,json:async()=>[]});
await polling;
assert.equal(scans.live.progress.percent,100);
assert.equal(scans.live.status,'completed');
assert.equal(scans.live.finished_at,'2026-10-10T00:00:00Z');
""")


def test_profile_load_and_edit_preserve_zero_values():
    run_js("""
profiles={zero:{id:'zero',config:{speed:0,version_intensity:0}}};
document.getElementById('f-profile').value='zero';
loadProfile();
assert.equal(nodes.get('f-speed').value,'0');
assert.equal(nodes.get('f-vint').value,'0');
editProfile('zero');
assert.equal(nodes.get('pf-speed').value,'0');
assert.equal(nodes.get('pf-vint').value,'0');
""")


def test_the_timeout_follows_a_slow_speed_and_the_hint_names_it_in_both_forms():
    run_js("""
for (const [form, update] of [['f', updateNmapPreview], ['pf', updateProfilePreview]]) {
  const field=document.getElementById(form + '-timeout'), hint=document.getElementById(form + '-timeout-hint-text');
  const choose=(id, value)=>{ document.getElementById(form + id).value=value; adjustTimeout(form); update(); };
  // Two probes for each of Nmap's 1000 default ports: 300 s, 15 s and 0.4 s apart at speeds 0, 1 and 2.
  for (const [speed, timeout, text] of [['0', '600000', /300 s .* 600000 s \\(6 d 22 h 40 min\\) .* select fewer ports/], ['1', '30000', /15 s .* 30000 s \\(8 h 20 min\\)/],
      ['2', '800', /0\\.4 s .* 800 s \\(14 min\\)/], ['3', '240'], ['5', '240'], ['1', '30000', /now 30000 s/]]) {
    choose('-speed', speed);
    assert.equal(field.value, timeout, form + ' speed ' + speed);
    assert.equal(hint.hidden, !text);
    if (text) assert.match(hint.textContent, text);
  }
  // Fewer ports need less time, and none more than the default; a value being typed counts as no selection.
  choose('-ports', '22,80,8000-8097');
  assert.equal(field.value, '3000');
  choose('-ports', '22');
  assert.deepEqual([field.value, hint.hidden], ['240', true]);
  choose('-ports', '22-');
  assert.equal(field.value, '30000');
  choose('-ports', '');
  // A value the user typed stays; the hint says so when it is too short.
  field.value='500'; update();
  assert.match(hint.textContent, /timeout of 500 s can end .* allow 30000 s/);
  choose('-speed', '0');
  assert.equal(field.value, '500');
  assert.match(hint.textContent, /allow 600000 s/);
  field.value='700000'; update();
  assert.equal(hint.hidden, true);
  // Few ports need less than the default: only a value below their own time is too short.
  choose('-speed', '1'); choose('-ports', '22,80,443');
  field.value='30'; update();
  assert.match(hint.textContent, /timeout of 30 s can end .* allow 90 s \\(2 min\\)/);
  field.value='90'; update();
  assert.equal(hint.hidden, true);
  // Every port at speed 0 would take longer than the largest timeout that Nmap takes on Windows.
  field.value='240'; choose('-speed', '3'); choose('-speed', '0'); choose('-ports', '1-65535');
  assert.equal(field.value, '2147483');
  choose('-ports', '');
  field.value=''; update();   // cleared to type another one: not filled in again under the cursor
  assert.equal(field.value, '');
}
""")


def test_a_saved_timeout_is_never_replaced_when_a_profile_is_loaded_or_edited():
    run_js("""
profiles={short:{id:'short',config:{speed:1,host_timeout:240}},long:{id:'long',config:{speed:1,host_timeout:30000}}};
for (const [form, open] of [['f', id=>{ document.getElementById('f-profile').value=id; loadProfile(); }], ['pf', editProfile]]) {
  const field=document.getElementById(form + '-timeout'), hint=document.getElementById(form + '-timeout-hint-text');
  open('short');
  assert.equal(field.value, '240');
  assert.match(hint.textContent, /timeout of 240 s can end/);
  open('long');
  assert.match(hint.textContent, /now 30000 s/);
  document.getElementById(form + '-speed').value='3'; adjustTimeout(form);
  assert.equal(field.value, '240');
}
editProfile('long');
showProfileForm();
assert.equal(nodes.get('pf-timeout').value, '240');
assert.equal(nodes.get('pf-timeout-hint-text').hidden, true);
""")


def test_a_new_schedule_does_not_start_with_the_values_of_the_last_edited_one():
    run_js(r"""
const fields=['sf-id','sf-name','sf-target','sf-profile','sf-type','sf-interval-value','sf-interval-unit','sf-time','sf-timezone','sf-weekday'];
const shown=()=>fields.map(id=>document.getElementById(id).value).join();
schedules={s1:{name:'Weekly DMZ',target:'10.0.0.0/24',profile_id:'p1',enabled:false,type:'weekly',
  interval_value:3,interval_unit:'days',time_utc:'13:30',timezone:'Europe/Istanbul',weekday:4}};
editSchedule('s1');
assert.equal(shown(),'s1,Weekly DMZ,10.0.0.0/24,p1,weekly,3,days,13:30,Europe/Istanbul,4');
hideScheduleForm();
showScheduleForm();
assert.equal(shown(),',,,,interval,24,hours,02:00,UTC,0');
assert.equal(nodes.get('sf-enabled').checked,true);
assert.equal(nodes.get('sf-weekday-wrap').style.display,'none');
assert.equal(nodes.get('sf-timezone-wrap').style.display,'none');
assert.match(nodes.get('sf-timezones').innerHTML, /<option value="UTC">/);
assert.match(nodes.get('sf-timezones').innerHTML, /<option value="Europe\/Istanbul">/);
""")


def test_scan_pdf_fetches_its_snapshot_and_opens_before_download():
    run_js("""
scans={old:{id:'old',target:'old scan',status:'completed',host_count:1}};
hosts={'10.0.0.2':{ip:'10.0.0.2',scan_id:'new'}};
const events=[]; let printed='';
window.open=()=>{events.push('open');return {document:{write(html){printed=html},close(){}},close(){}}};
fetch=async url=>{events.push('download'); assert.equal(url,'/api/scans/old/download');
  return {ok:true,json:async()=>({hosts:[{ip:'10.0.0.1',ports:[]}]})};};
await printScan('old');
assert.equal(events.join(','),'open,download');
assert.match(printed,/Host: 10.0.0.1/);
assert.doesNotMatch(printed,/Host: 10.0.0.2/);
""")


@pytest.mark.parametrize("lang, words", [
    ("tr", ["Tarama Raporu", "Host Raporu", "Güvenlik Açıkları Raporu", "Keşfedilen Hostlar Raporu", "Hedef", "Tarama kimliği", "Durum", "Başlangıç", "Bitiş",
            "tamamlandı", "Açık Portlar (1)", "Servis", "Ürün", "Sürüm", "Güvenlik Açıkları (1)", "Açıklama", "kritik", "Web Bulguları (1)", "Kanıt", "Doğrulama",
            "Çalıştırılmadı", "Web Kapsamı", "kısmi, 20 istek", "Uygulanan filtreler", "Arama: Yok", "Toplam host", "Dışa aktarma tarihi"]),
    ("en", ["Scan Report", "Host Report", "Vulnerabilities Report", "Discovered Hosts Report", "Target", "Scan ID", "completed", "Open Ports (1)", "Service",
            "Vulnerabilities (1)", "critical", "Web Findings (1)", "Not run", "partial, 20 requests", "Search: None", "Total Hosts", "Export Date"]),
])
def test_every_printed_report_is_in_the_language_of_the_dashboard(lang, words):
    # #189: the PDF exports of a Turkish dashboard had English titles, headings and table headers.
    english, turkish = _dictionary()
    own, foreign = (turkish, english) if lang == "tr" else (english, turkish)
    foreign_labels = [text for key, text in foreign.items() if key.startswith("report.") and "{" not in text and text not in own.values()]
    run_js(f"const lang={json.dumps(lang)},words={json.dumps(words)},foreign={json.dumps(foreign_labels)};" + r"""
window.i18n.setLang(lang);
window.webSecurity={severityText:value=>value,confidenceText:value=>value,verificationText:value=>value};
const host={ip:'192.0.2.1',scan_id:'s',os:'Linux',ports:[{port:80,service:'http',product:'nginx',version:'1.0'}],vulns:[{cve:'CVE-2020-0001',severity:'critical',cvss:9.8,description:'d',port:80}]};
hosts={'192.0.2.1':host};
scans={s:{id:'s',target:'192.0.2.1',status:'completed',host_count:1,started_at:'2026-10-19T00:00:00Z',finished_at:'2026-10-19T00:05:00Z',config:{vulnerability_source_used:'offline'}}};
const pages=[];
window.open=()=>({document:{write(html){pages.push(html)},close(){}},print(){},close(){}});
fetch=async()=>({ok:true,json:async()=>({hosts:[host],web_findings:[{type:'XSS',severity:'medium',confidence:'candidate',url:'http://example.test/',evidence:'e'}],
  web_coverage:[{endpoint:'http://example.test/',status:'partial',requests:20}]})});
await printScan('s'); printHost('192.0.2.1'); printAllVulns(); printAllHosts();
assert.equal(pages.length,4);
for(const page of pages) assert.ok(page.startsWith(`<!DOCTYPE html><html lang="${lang}">`)&&page.endsWith('</body></html>'));
const text=pages.map(page=>page.replace(/<style>[^]*?<\/style>/g,'').replace(/<[^>]+>/g,'\n')).join('\n');
assert.deepEqual(words.filter(word=>!text.includes(word)),[]);
const lines=new Set(text.split('\n').map(line=>line.trim().replace(/:$/,'')));
assert.deepEqual(foreign.filter(word=>lines.has(word)),[]);
assert.doesNotMatch(text,/2026-10-19T|undefined|report\.|scan_status\./);   // dates are written out, and every label has a text
""")


def test_blocked_popup_is_reported_without_throwing():
    run_js("""
scans={id:{id:'id'}};
window.open=()=>null;
let warning=''; toast=message=>{warning=message};
fetch=()=>{throw new Error('Download should not start')};
await printScan('id');
assert.match(warning,/Allow popups/);
""")


def test_profile_deletion_refreshes_disabled_schedules():
    run_js("""
confirm=()=>true;
const refreshed=[];
loadProfilesFromServer=async()=>refreshed.push('profiles');
loadSchedulesFromServer=async()=>refreshed.push('schedules');
toast=()=>{};
fetch=async()=>({ok:true});
await deleteProfile('removed');
assert.equal(refreshed.join(','),'profiles,schedules');
""")


def test_profile_edit_refreshes_the_schedules_it_disabled():
    run_js("""
const refreshed=[];
loadProfilesFromServer=async()=>refreshed.push('profiles');
loadSchedulesFromServer=async()=>refreshed.push('schedules');
toast=()=>{};
document.getElementById('pf-name').value='Web only';
fetch=async()=>({ok:true});
document.getElementById('pf-id').value='saved';
await saveProfile();  // the server turns off the schedules an edited profile no longer fits
assert.equal(refreshed.join(','),'profiles,schedules');
refreshed.length=0;
document.getElementById('pf-id').value='';
await saveProfile();  // a new profile has no schedules yet
assert.equal(refreshed.join(','),'profiles');
refreshed.length=0;
document.getElementById('pf-id').value='saved';
fetch=async()=>({ok:false,json:async()=>({error:'Invalid scan configuration'})});
await saveProfile();
assert.equal(refreshed.length,0);
""")


def test_host_json_preserves_tcp_udp_separation():
    run_js("""
hosts={ip:{ip:'ip',ports:[{port:53,protocol:'tcp'},{port:53,protocol:'udp'}],
  vulns:[{cve:'TCP',port:53,protocol:'tcp'},{cve:'UDP',port:53,protocol:'udp'}]}};
let blob;
URL={createObjectURL(value){blob=value;return 'blob:test'},revokeObjectURL(){}};
downloadHostJson('ip');
const data=JSON.parse(await blob.text());
assert.equal(data.ports[0].protocol,'tcp');
assert.equal(data.ports[0].vulnerabilities[0].cve,'TCP');
assert.equal(data.ports[1].vulnerabilities[0].cve,'UDP');
assert.equal(data.ports[0].vulnerabilities.length,1);
""")


@pytest.mark.parametrize("status", ["error", "stopped", "partial", "not_observed"])
def test_incomplete_hosts_are_not_rendered_as_clean(status):
    run_js(f"const status={json.dumps(status)};" + r"""
const host=ports=>({ip:'ip',scan_status:status,ports,vulns:[]});
const shown=ports=>{hosts={ip:host(ports)};renderHosts();renderDetail(hosts.ip);renderExposure([hosts.ip]);
  return nodes.get('hosts-rows').children[0].innerHTML+nodes.get('det-content').innerHTML+nodes.get('expo').innerHTML.replace(/No CVEs found so far/,'')};
const port={port:22,protocol:'tcp',service:'ssh',searched:true};
assert.doesNotMatch(shown([port]),/no CVEs|\[\+\]/i);
assert.match(nodes.get('hosts-rows').children[0].innerHTML,/\[!\]/);
assert.doesNotMatch(shown([]),/no open ports/i);           // the scan did not get far enough to say that
assert.equal(HOST_FILTERS.clean(hosts.ip),false);
""")


HOSTILE_SEVERITY_SCRIPT = r"""
// A copied or poisoned vulnerability mirror controls these two fields.
const severity='high"><img src=x onerror=alert(1)>', cvss='9.8"><svg onload=alert(2)>';
const hostile={cve:'CVE-2020-0001',severity,cvss,description:'d',port:80,keyword:'k'};
const odd=[{cve:'CVE-2020-0002',severity:null,cvss:0,description:'d'},{cve:'CVE-2020-0003',severity:'Critical',cvss:9.8,description:'d'}];
const markup=/<img src=x|<svg onload/;  // the injected tags, not the page's own logo and icons
function reportHtml(){let html='';window.open=()=>({document:{write(value){html=value},close(){}},close(){}});return ()=>html}
"""


def test_detail_panel_and_vulnerability_table_never_render_severity_or_cvss_as_markup():
    run_js(HOSTILE_SEVERITY_SCRIPT + r"""
const host={ip:'192.0.2.1',scan_id:'s',ports:[],vulns:[hostile,...odd],scan_status:'completed'};
renderDetail(host);
const detail=nodes.get('det-content').innerHTML;
assert.doesNotMatch(detail,markup);
assert.match(detail,/<span>CVE-2020-0001<\/span><span class="t-unknown">9.8&quot;&gt;&lt;svg onload=alert\(2\)&gt; unknown<\/span>/);
assert.match(detail,/<span>CVE-2020-0003<\/span><span class="t-critical">9.8 critical<\/span>/);
hosts={ip:host};
renderVulnTable();
const cell=cve=>nodes.get('vtb').children.find(row=>row.innerHTML.includes(cve)).innerHTML;
assert.doesNotMatch(nodes.get('vtb').children.map(row=>row.innerHTML).join('')+nodes.get('vuln-detail').innerHTML,markup);
assert.match(cell('CVE-2020-0001'),/<b class="t-unknown">9.8&quot;&gt;&lt;svg onload=alert\(2\)&gt;<\/b><span class="sr-only">unknown<\/span>/);
assert.match(cell('CVE-2020-0002'),/<b class="t-unknown">—<\/b><span class="sr-only">unknown<\/span>/);
assert.match(cell('CVE-2020-0003'),/<b class="t-critical">9.8<\/b><span class="sr-only">critical<\/span>/);
renderHosts(); activeTab='hosts'; renderSide();
assert.doesNotMatch(nodes.get('hosts-rows').children[0].innerHTML+nodes.get('expo').innerHTML,markup);
""")


def test_severity_filters_match_the_displayed_normalised_severity():
    run_js(HOSTILE_SEVERITY_SCRIPT + r"""
hosts={ip:{ip:'192.0.2.1',scan_id:'s',ports:[],vulns:[hostile,...odd]}};
document.getElementById('vuln-sev').value='unknown';
const table=()=>nodes.get('vtb').children.map(row=>row.innerHTML).join('');
renderVulnTable();
assert.equal(nodes.get('vtb').children.length,2);
assert.doesNotMatch(table(),/CVE-2020-0003/);
document.getElementById('vuln-sev').value='critical';
renderVulnTable();
assert.match(table(),/CVE-2020-0003/);
assert.doesNotMatch(table(),/CVE-2020-0001|CVE-2020-0002/);
hosts={ip:{ip:'192.0.2.1',scan_status:'completed',ports:[],vulns:[odd[1]]}};
renderHosts();
assert.match(nodes.get('hosts-rows').children[0].innerHTML,/<span class="t-critical" title="1 critical">1 critical<\/span>/);
""")


@pytest.mark.parametrize("report", ["printHost('192.0.2.1')", "printAllVulns()", "printAllHosts()"])
def test_exported_reports_never_render_severity_or_cvss_as_markup(report):
    run_js(HOSTILE_SEVERITY_SCRIPT + f"const report={json.dumps(report)};" + r"""
hosts={'192.0.2.1':{ip:'192.0.2.1',scan_id:'s',ports:[],vulns:[hostile,...odd]}};
const html=reportHtml();
eval(report);
assert.doesNotMatch(html(),markup);
assert.match(html(),/<td class="sev-unknown">unknown<\/td>/);
assert.match(html(),/<td class="sev-critical">critical<\/td>/);
assert.match(html(),/9.8&quot;&gt;&lt;svg onload=alert\(2\)&gt;/);
""")


def test_scan_report_never_renders_severity_or_cvss_as_markup():
    run_js(HOSTILE_SEVERITY_SCRIPT + r"""
scans={s:{id:'s',target:'192.0.2.1',status:'completed',host_count:1,started_at:'2026-10-19T00:00:00Z'}};
const html=reportHtml();
fetch=async()=>({ok:true,json:async()=>({hosts:[{ip:'192.0.2.1',ports:[],vulns:[hostile,...odd]}]})});
await printScan('s');
assert.doesNotMatch(html(),markup);
assert.match(html(),/<td class="sev-unknown">unknown<\/td>/);
assert.match(html(),/<td class="sev-critical">critical<\/td>/);
""")


STARTUP_SCRIPT = r"""
// A dashboard whose startup requests answer from `routes`; a route set to a status code answers with it.
const stored={nist_api_key:'nvd-key',email:{enabled:true,smtp_host:'smtp.example.test',password:'••••••••'},
  webhook:{enabled:true,url:'https://example.invalid/hook'}};
const routes={'/api/scans':[{id:'0123456789abcdef',target:'192.0.2.1',status:'completed',started_at:'2026-10-19T00:00:00Z'}],
  '/api/hosts':[{ip:'192.0.2.1',scan_id:'0123456789abcdef',ports:[],vulns:[]}],'/api/log':[],'/api/version':{version:'2.7.0'},
  '/api/settings':stored,'/api/vulnerability-database':{ready:false,update:{}},
  '/api/profiles':[{id:'p1',name:'Quick',config:{}}],'/api/schedules':[]};
const puts=[];
fetch=async(url,opts)=>{
  if(opts&&opts.method==='PUT'){puts.push([url,JSON.parse(opts.body)]);return {ok:true,json:async()=>({ok:true})}}
  const answer=routes[url];
  if(typeof answer==='number') return {ok:false,status:answer,json:async()=>({error:'Unavailable'})};
  return {ok:true,status:200,json:async()=>JSON.parse(JSON.stringify(answer))};
};
"""


def test_failed_settings_request_leaves_saves_disabled_instead_of_blank_forms_that_erase_stored_values():
    run_js(STARTUP_SCRIPT + r"""
routes['/api/settings']=500;
await initDashboard();
for(const id of ['s-nist-save','s-email-save','s-webhook-save']) assert.equal(nodes.get(id).disabled,true,id);
assert.equal(nodes.get('settings-unavailable').hidden,false);
await saveWebhookSettings(); await saveEmailSettings(); await saveNistKey();
assert.deepEqual(puts,[]);
// The rest of the page still loaded, and says what did not.
assert.equal(Object.keys(scans).length,1);
assert.equal(Object.keys(profiles).length,1);
assert.equal(nodes.get('app-version').textContent,'v2.7.0');
assert.ok(nodes.get('term').children.some(line=>line.innerHTML.includes('Some dashboard data could not be loaded. Refresh to retry.')));
""")


def test_successful_settings_load_enables_saves_and_fills_the_forms():
    run_js(STARTUP_SCRIPT + r"""
await initDashboard();
for(const id of ['s-nist-save','s-email-save','s-webhook-save']) assert.equal(nodes.get(id).disabled,false,id);
assert.equal(nodes.get('settings-unavailable').hidden,true);
assert.equal(nodes.get('s-webhook-url').value,'https://example.invalid/hook');
assert.equal(nodes.get('s-nist-key').value,'nvd-key');
await saveWebhookSettings();
assert.deepEqual(puts.map(([url,body])=>[url,body.webhook.url]),[['/api/settings','https://example.invalid/hook']]);
assert.equal(document.getElementById('term').children.length,0);
""")


@pytest.mark.parametrize("route", ["/api/scans", "/api/hosts", "/api/log", "/api/vulnerability-database", "/api/profiles", "/api/schedules"])
def test_one_failed_startup_request_does_not_stop_settings_or_the_other_sections_loading(route):
    run_js(f"const failing={json.dumps(route)};" + STARTUP_SCRIPT + r"""
routes[failing]=503;
await initDashboard();
assert.equal(nodes.get('s-webhook-url').value,'https://example.invalid/hook');
assert.equal(nodes.get('s-webhook-save').disabled,false);
assert.equal(nodes.get('s-nist-save').disabled,false);
assert.equal(nodes.get('settings-unavailable').hidden,true);
assert.equal(Object.keys(profiles).length,failing==='/api/profiles'?0:1);
assert.equal(Object.keys(scans).length,failing==='/api/scans'?0:1);
assert.equal(Object.keys(hosts).length,failing==='/api/hosts'?0:1);
assert.ok(nodes.get('term').children.some(line=>line.innerHTML.includes('Refresh to retry.')));
""")


def test_a_render_failure_at_startup_does_not_stop_the_event_stream_or_polling():
    run_js("""
const started=[];
initDashboard=async()=>{throw new TypeError('a host without a field')};
connectSSE=()=>started.push('stream');
schedulePoll=()=>started.push('poll');
setInterval=(handler,ms)=>started.push(ms===5000?'database status':'update interval');
maybeCheckForUpdates=async()=>started.push('update check');
await startDashboard();
assert.deepEqual(started,['stream','poll','database status','update check','update interval']);
assert.ok(nodes.get('term').children.some(line=>line.innerHTML.includes('Refresh to retry.')));
""")


EVENT_SOURCE_SCRIPT = r"""
const urls=[];
EventSource=function(url){urls.push(url);this.readyState=0;this.close=()=>{this.readyState=2};globalThis.eventSource=this};
EventSource.CLOSED=2;
const terminal=()=>document.getElementById('term').children.map(line=>line.innerHTML);
const message=(id,text,level='info',fields={})=>({data:JSON.stringify({id,scan_id:'',level,msg:text,ts:'00:00:00',...fields})});
"""


def test_stream_resumes_after_the_newest_entry_of_the_history_the_page_loaded():
    run_js(STARTUP_SCRIPT + EVENT_SOURCE_SCRIPT + r"""
routes['/api/log']=[{id:101,scan_id:'',level:'info',msg:'first',ts:'00:00:01'},
  {id:102,scan_id:'',level:'__scan_done__',msg:'',ts:''}];
await initDashboard();
assert.equal(terminal().length,1);          // the internal event is not a terminal line
connectSSE();
assert.deepEqual(urls,['/api/events?after=102&lang=en']);
// A line logged between the history request and the stream opening arrives once, through the stream.
eventSource.onmessage(message(103,'logged in the gap'));
assert.equal(terminal().length,2);
assert.match(terminal()[1],/logged in the gap/);
// The page re-opening the stream itself (after an HTTP error) resumes after the last line it showed.
connectSSE();
assert.equal(urls.at(-1),'/api/events?after=103&lang=en');
// Progress events have no id and do not move the position.
eventSource.onmessage({data:JSON.stringify({level:'__scan_progress__',scan_id:'x',status:'running',progress:{revision:1}})});
connectSSE();
assert.equal(urls.at(-1),'/api/events?after=103&lang=en');
""")


def test_stream_replays_everything_retained_when_the_history_could_not_be_loaded():
    run_js(STARTUP_SCRIPT + EVENT_SOURCE_SCRIPT + r"""
routes['/api/log']=500;
await initDashboard();
connectSSE();
assert.deepEqual(urls,['/api/events?after=0&lang=en']);
eventSource.onmessage(message(7,'replayed from the server'));
assert.match(terminal().at(-1),/replayed from the server/);
""")


def test_stream_that_the_browser_gave_up_on_is_reopened_with_a_growing_pause():
    run_js(EVENT_SOURCE_SCRIPT + r"""
const timers=[];
setTimeout=(callback,delay)=>{timers.push([callback,delay]);return timers.length};
connectSSE();
const first=eventSource;
first.readyState=0; first.onerror();                      // the browser is retrying by itself
assert.equal(timers.length,0);
first.readyState=2; first.onerror();                      // an HTTP error closed it for good
assert.deepEqual(timers.map(([,delay])=>delay),[1000]);
timers[0][0]();
assert.equal(urls.length,2);
assert.notEqual(eventSource,first);
eventSource.readyState=2; eventSource.onerror();
assert.equal(timers.at(-1)[1],2000);
for(let i=0;i<8;i++){ timers.at(-1)[0](); eventSource.readyState=2; eventSource.onerror(); }
assert.equal(timers.at(-1)[1],30000);                      // never longer than that
timers.at(-1)[0]();
eventSource.onopen();                                      // a working connection resets the pause
eventSource.readyState=2; eventSource.onerror();
assert.equal(timers.at(-1)[1],1000);
// An error from a connection that was already replaced is ignored.
const replaced=eventSource; connectSSE(); const before=timers.length;
replaced.readyState=2; replaced.onerror();
assert.equal(timers.length,before);
""")


def test_settings_error_response_is_rejected_without_touching_the_forms():
    run_js(STARTUP_SCRIPT + r"""
document.getElementById('s-webhook-url').value='typed by the operator';
routes['/api/settings']=500;
await assert.rejects(loadSettingsIntoForm());
assert.equal(nodes.get('s-webhook-url').value,'typed by the operator');
""")


def test_vulnerability_tab_counts_categories_and_filters_by_one():
    run_js(r"""
const sel=id=>document.getElementById(id);
const row=(cve,severity,cvss,categories)=>({cve,severity,cvss,description:'Some flaw',keyword:'kw',port:80,categories});
hosts={'192.0.2.1':{ip:'192.0.2.1',scan_id:'s1',vulns:[
  row('CVE-1','critical',9.8,['rce','memory_corruption']),
  row('CVE-2','high',7.5,['dos']),
  row('CVE-3','medium',5,['dos','info_disclosure']),
  row('CVE-4','low',3,undefined),                      // saved before categories existed: only under All
  row('CVE-5','high',8,['<img src=x>','nope','xss'])]}};  // anything but the fixed words is ignored
const bar=sel('vuln-cats'), table=sel('vtb');
const chips=()=>[...bar.innerHTML.matchAll(/data-cat="([^"]*)" aria-pressed="(\w+)"><span><span>([^<]*)<\/span> <span class="mu">(\d+)</g)]
  .map(m=>`${m[1]}|${m[2]==='true'?'*':''}${m[3]} (${m[4]})`).join(';');
const shown=()=>table.children.map(row=>row.innerHTML.match(/CVE-\d/)[0]).join(',');
renderVulnTable();
assert.equal(!!sel('p-vcats').hidden,false);
assert.equal(chips(),'|*All (5);rce|Remote code execution (1);xss|Cross-site scripting (1);info_disclosure|Information disclosure (1);'
  +'dos|Denial of service (2);memory_corruption|Memory corruption (1)');
assert.doesNotMatch(bar.innerHTML+table.children.map(row=>row.innerHTML).join('')+sel('vuln-detail').innerHTML,/<img|nope/);
assert.equal(shown(),'CVE-1,CVE-5,CVE-2,CVE-3,CVE-4');

const focused=[];
document.activeElement={dataset:{key:'dos'},closest(){return this}};
bar.contains=()=>true;
bar.querySelectorAll=selector=>selector==='[data-key]'?[{dataset:{key:'all'}},{dataset:{key:'dos'},focus(){focused.push('dos')}}]:[];
const click=cat=>pickVulnCategory({target:{closest:()=>({dataset:{cat}})}});
click('dos');                                           // one category at a time
assert.equal(shown(),'CVE-2,CVE-3');
assert.equal(sel('vuln-cat-status').textContent,'Denial of service: showing 2 of 5 vulnerabilities');   // announced politely
assert.match(chips(),/dos\|\*Denial of service \(2\)/);
assert.deepEqual(focused,['dos']);   // the clicked chip keeps the keyboard focus
assert.match(table.children[0].innerHTML,/>Denial of service<\/span>/);

sel('vuln-sev').value='high';                            // the counts follow the other filters
renderVulnTable();
assert.equal(chips(),'|All (2);xss|Cross-site scripting (1);dos|*Denial of service (1)');
assert.equal(shown(),'CVE-2');
sel('vuln-sev').value='critical';                        // a category without rows ends its filter
renderVulnTable();
assert.equal(chips(),'|*All (1);rce|Remote code execution (1);memory_corruption|Memory corruption (1)');
assert.equal(shown(),'CVE-1');
sel('vuln-sev').value='';
click('xss'); click('xss');                              // the same chip again clears it
assert.equal(shown(),'CVE-1,CVE-5,CVE-2,CVE-3,CVE-4');
assert.equal(sel('vuln-cat-status').textContent,'Showing all 5 vulnerabilities');
click('rce'); click('');                                 // and so does All
assert.equal(shown().split(',').length,5);

click('dos');
let report='';
window.open=()=>({document:{write(html){report=html},close(){}},print(){}});
printAllVulns();
assert.match(report,/<th>Category<\/th>/);
assert.match(report,/Category: Denial of service/);
assert.match(report,/Vulnerability categories:<\/strong> Information disclosure: 1 &nbsp;\|&nbsp; Denial of service: 2/);
assert.equal((report.match(/<td style="white-space:nowrap;">CVE-/g)||[]).length,2);

hosts={};
renderVulnTable();
assert.equal(sel('p-vcats').hidden,true);
assert.equal(bar.innerHTML,'');
""")


UPDATE_STATE = r"""
const updateState=(extra={})=>({running:null,checked_at:null,status:null,error:null,error_code:null,result:null,
  restart_required:false,channel:'release',repo:'x/y',version:'2.8.0',checkout:true,offline_only:false,
  offline_locked:false,install_method:'checkout',can_apply:true,update_command:'autopwn-suite --apply-update',...extra});
const notCheckout={checkout:false,install_method:'other',can_apply:false,update_command:null};
const available={mode:'release',repo:'x/y',current:'2.8.0',latest:'v2.9.0',
  url:'https://github.com/x/y/releases/tag/v2.9.0',update_available:true};
const badge=new Set();
document.getElementById('badge-settings').classList={toggle(name,on){ if(on) badge.add(name); else badge.delete(name); }};
"""


def test_an_available_update_enables_apply_and_shows_the_badge_and_link():
    run_js(UPDATE_STATE + r"""
renderUpdateStatus(updateState({status:available,checked_at:'2026-10-22T08:00:00Z'}));
assert.equal(nodes.get('update-apply').disabled,false);
assert.equal(nodes.get('update-link').hidden,false);
assert.equal(nodes.get('update-link').href,available.url);
assert.match(nodes.get('update-status').textContent,/Update available: 2\.8\.0 → v2\.9\.0/);
assert.ok(badge.has('show'));
renderUpdateStatus(updateState({status:{...available,update_available:false}}));
assert.equal(nodes.get('update-apply').disabled,true);
assert.equal(nodes.get('update-link').hidden,true);
assert.ok(!badge.has('show'));
""")


def test_a_database_without_the_cpe_index_asks_for_an_update_and_shows_the_settings_badge():
    run_js(UPDATE_STATE + r"""
let db={ready:true,count:123,size_bytes:1048576,updated_at:'2026-10-09T08:00:00Z',offline_only:false,fresh:true,
  offline_locked:false,update:{running:false},update_recommended:true,update_reason:'missing_cpe_index'};
fetch=async()=>({ok:true,json:async()=>db});
await loadDatabaseStatus();
assert.match(nodes.get('database-status').textContent,/123 CVEs.*without the CPE product index.*Update the database/);
assert.equal(nodes.get('database-update').disabled,false);
assert.ok(badge.has('show'));
// An app update keeps the badge after the database is updated, and the badge goes once neither needs one.
renderUpdateStatus(updateState({status:available}));
db={...db,update_recommended:false,update_reason:null};
await loadDatabaseStatus();
assert.doesNotMatch(nodes.get('database-status').textContent,/CPE product index/);
assert.ok(badge.has('show'));
renderUpdateStatus(updateState({status:{...available,update_available:false}}));
assert.ok(!badge.has('show'));
db={...db,update_recommended:true,update:{running:true,message:'Indexing',current:1,total:2}};
await loadDatabaseStatus();
assert.doesNotMatch(nodes.get('database-status').textContent,/CPE product index/);
// A database more than 7 days old, which auto scans do not search, also asks for an update.
db={...db,fresh:false,update_recommended:false,update:{running:false}};
await loadDatabaseStatus();
assert.match(nodes.get('database-status').textContent,/Older than 7 days, so auto scans search NVD/);
assert.ok(badge.has('show'));
""")


def test_update_text_and_links_from_github_stay_text_and_on_github():
    run_js(UPDATE_STATE + r"""
const hostile={...available,latest:'<img src=x onerror=alert(1)>',url:'javascript:alert(1)'};
renderUpdateStatus(updateState({status:hostile}));
assert.match(nodes.get('update-status').textContent,/<img src=x/);
assert.equal(nodes.get('update-status').innerHTML,'');
assert.equal(nodes.get('update-link').hidden,true);
renderUpdateStatus(updateState({status:{...available,url:'https://github.com.evil.test/x'}}));
assert.equal(nodes.get('update-link').hidden,true);
""")


def test_apply_is_unavailable_offline_without_a_checkout_and_while_a_restart_is_pending():
    run_js(UPDATE_STATE + r"""
for(const extra of [{offline_only:true},notCheckout,{restart_required:true},{running:'check'}]){
  renderUpdateStatus(updateState({status:available,...extra}));
  assert.equal(nodes.get('update-apply').disabled,true,JSON.stringify(extra));
}
renderUpdateStatus(updateState(notCheckout));
assert.equal(nodes.get('s-update-channel-commit').disabled,true);
assert.match(nodes.get('update-status').textContent,/not a git checkout/);
renderUpdateStatus(updateState({restart_required:true}));
assert.equal(nodes.get('update-restart').hidden,false);
assert.ok(badge.has('show'));
// The process still reports its old version until the restart, so the line shows what was applied, not the offer.
renderUpdateStatus(updateState({status:available,restart_required:true,
  result:{mode:'release',repo:'x/y',previous:'aaaaaaaaaaaa',new:'bbbbbbbbbbbb',ref:'v2.9.0',changed:true}}));
assert.match(nodes.get('update-status').textContent,/^Updated aaaaaaaaaaaa → bbbbbbbbbbbb \(v2\.9\.0\)\./);
assert.doesNotMatch(nodes.get('update-status').textContent,/Update available/);
""")


def test_the_dashboard_checks_github_only_when_the_last_check_is_old_and_never_offline():
    run_js(UPDATE_STATE + r"""
let state, posts;
fetch=async (url,opts)=>{
  if(opts){ posts.push([url,JSON.parse(opts.body)]); return {ok:true,json:async()=>state}; }
  return {ok:true,json:async()=>state};
};
// The server says when a check is due (its own clock); the page never compares the browser's clock with checked_at.
const cases=[
  [{check_due:true},1],
  [{check_due:false,checked_at:new Date(Date.now()-7*3600*1000).toISOString()},0],
  [{check_due:true,checked_at:new Date(Date.now()+3600*1000).toISOString()},1],
  [{check_due:true,offline_only:true},0],
  [{check_due:true,restart_required:true},0],
  [{check_due:true,running:'apply'},0],
  [{check_due:false,auto_check:false},0],
];
for(const [extra,expected] of cases){
  posts=[]; state=updateState(extra);
  await maybeCheckForUpdates();
  assert.equal(posts.length,expected,JSON.stringify(extra));
  if(expected) assert.deepEqual(posts[0],['/api/update/check',{automatic:true}]);
}
""")


def test_a_manual_check_sends_the_selected_channel_and_reports_a_failed_check():
    run_js(UPDATE_STATE + r"""
const posts=[];
fetch=async (url,opts)=>{
  if(opts) posts.push(JSON.parse(opts.body));
  return {ok:true,json:async()=>updateState({error:'Could not reach GitHub.',error_code:'update_unreachable',checked_at:'2026-10-22T08:00:00Z'})};
};
document.getElementById('s-update-channel').value='commit';
await checkForUpdates(true);
assert.deepEqual(posts,[{channel:'commit'}]);
assert.equal(nodes.get('toast-el').textContent,'Could not reach GitHub. Check the connection and try again.');
assert.match(nodes.get('update-status').textContent,/Could not reach GitHub/);
assert.equal(nodes.get('update-check').disabled,false);
""")


def test_apply_asks_first_and_applies_the_channel_that_was_checked():
    run_js(UPDATE_STATE + r"""
const posts=[];
let after=updateState({status:available});
fetch=async (url,opts)=>{
  if(opts){ posts.push([url,JSON.parse(opts.body)]);
    after=updateState({restart_required:true,result:{changed:true}});
    return {ok:true,json:async()=>({...after})}; }
  return {ok:true,json:async()=>after};
};
renderUpdateStatus(updateState({status:available}));
confirm=()=>false;
await applyUpdate();
assert.equal(posts.length,0);
confirm=()=>true;
document.getElementById('s-update-channel').value='commit';
await applyUpdate();
assert.deepEqual(posts,[['/api/update/apply',{channel:'release'}]]);
assert.equal(nodes.get('toast-el').textContent,'Update applied. Restart the dashboard, then reload this page.');
assert.equal(nodes.get('update-restart').hidden,false);
assert.equal(nodes.get('update-apply').disabled,true);
""")


def test_a_refused_apply_is_toasted_with_the_translated_reason():
    run_js(UPDATE_STATE + r"""
fetch=async (url,opts)=>opts
  ? {ok:false,json:async()=>({error:'Stop or finish active scans before applying an update.',code:'update_blocked_scans'})}
  : {ok:true,json:async()=>updateState({status:available})};
renderUpdateStatus(updateState({status:available}));
confirm=()=>true;
await applyUpdate();
assert.equal(nodes.get('toast-el').textContent,'Stop or finish active scans before applying an update.');
assert.equal(nodes.get('update-apply').disabled,false);
""")


def test_the_auto_check_toggle_shows_the_setting_and_saves_it():
    run_js(UPDATE_STATE + r"""
const puts=[];
let auto=true;
fetch=async (url,opts)=>{
  if(opts){ puts.push([url,opts.method,JSON.parse(opts.body)]); auto=JSON.parse(opts.body).update_auto_check;
    return {ok:true,json:async()=>({ok:true})}; }
  return {ok:true,json:async()=>updateState({auto_check:auto})};
};
renderUpdateStatus(updateState({auto_check:false}));
assert.equal(nodes.get('s-update-auto').checked,false);
document.getElementById('s-update-auto').checked=true;
await saveUpdateAutoCheck();
assert.deepEqual(puts,[['/api/settings','PUT',{update_auto_check:true}]]);
assert.equal(nodes.get('toast-el').textContent,'Automatic update checks turned on.');
assert.equal(nodes.get('s-update-auto').checked,true);
assert.equal(nodes.get('s-update-auto').disabled,false);
""")


def test_a_failed_auto_check_save_restores_the_toggle():
    run_js(UPDATE_STATE + r"""
fetch=async (url,opts)=>opts
  ? {ok:false,json:async()=>({error:'update_auto_check must be a boolean',code:'invalid_update_auto_check_type'})}
  : {ok:true,json:async()=>updateState({auto_check:true})};
document.getElementById('s-update-auto').checked=false;
await saveUpdateAutoCheck();
assert.equal(nodes.get('s-update-auto').checked,true);
assert.equal(nodes.get('toast-el').textContent,'The automatic update check setting must be on or off.');
""")


def test_the_dependency_notice_shows_only_for_an_applied_update_that_changed_them():
    run_js(UPDATE_STATE + r"""
const result={mode:'release',repo:'x/y',previous:'a',new:'b',ref:'v2.9.0',changed:true,dependencies_changed:true};
renderUpdateStatus(updateState({restart_required:true,result}));
assert.equal(nodes.get('update-dependencies').hidden,false);
renderUpdateStatus(updateState({restart_required:true,result:{...result,dependencies_changed:false}}));
assert.equal(nodes.get('update-dependencies').hidden,true);
renderUpdateStatus(updateState({restart_required:false,result}));
assert.equal(nodes.get('update-dependencies').hidden,true);
""")


def test_a_scan_held_for_the_restart_is_reported_with_the_translated_reason():
    run_js(r"""
fetch=async ()=>({ok:false,status:409,json:async()=>({error:'Restart the dashboard to finish the update first.',code:'update_restart_required'})});
document.getElementById('f-target').value='192.0.2.10';
await startScan();
assert.equal(nodes.get('toast-el').textContent,'Restart the dashboard to finish the update first.');
""")


def test_update_buttons_recover_when_the_status_reload_after_an_action_fails():
    run_js(UPDATE_STATE + r"""
let posted=false;
fetch=async (url,opts)=>{
  if(opts){ posted=true; return {ok:true,json:async()=>updateState({status:available})}; }
  if(posted) return {ok:false,status:502,json:async()=>({})};
  return {ok:true,json:async()=>updateState({status:available})};
};
renderUpdateStatus(updateState({status:available}));
await checkForUpdates(true);
assert.equal(nodes.get('update-check').disabled,false);
assert.equal(nodes.get('update-apply').disabled,false);
confirm=()=>true;
await applyUpdate();
assert.equal(nodes.get('update-check').disabled,false);
""")


def test_switching_offline_mode_refreshes_the_update_section_at_once():
    run_js(UPDATE_STATE + r"""
let offline=false;
const reads=[];
fetch=async (url,opts)=>{
  if(opts){ offline=JSON.parse(opts.body).offline_mode; return {ok:true,json:async()=>({ok:true})}; }
  reads.push(url);
  if(url==='/api/update') return {ok:true,json:async()=>updateState({status:available,offline_only:offline})};
  return {ok:true,json:async()=>({ready:false,offline_only:offline,offline_locked:false,update:{}})};
};
renderUpdateStatus(updateState({status:available}));
document.getElementById('s-offline-mode').checked=true;
await saveOfflineMode();
assert.ok(reads.includes('/api/update'));
assert.equal(nodes.get('update-apply').disabled,true);
assert.match(nodes.get('update-status').textContent,/Offline mode is on/);
""")


def test_update_controls_get_keyboard_focus_back_after_their_request():
    run_js(UPDATE_STATE + r"""
// A control that is disabled while its request runs loses keyboard focus; the page hands it back.
fetch=async (url,opts)=>{
  if(opts) return {ok:true,json:async()=>({ok:true,result:{changed:true}})};
  return {ok:true,json:async()=>updateState({status:available})};
};
renderUpdateStatus(updateState({status:available}));
confirm=()=>true;
for(const [id,run] of [['s-update-auto',()=>saveUpdateAutoCheck()],['update-check',()=>checkForUpdates(true)]]){
  const control=document.getElementById(id);
  control.id=id;  // the harness's nodes carry no id of their own
  let focusedAgain=0;
  control.focus=()=>{ focusedAgain++; };
  document.activeElement=control;
  await run();
  assert.equal(focusedAgain,1,id);
}
// Focus that was somewhere else is not taken.
const other=document.getElementById('f-target');
let stolen=0;
document.getElementById('update-check').focus=()=>{ stolen++; };
other.id='f-target';
document.activeElement=other;
await checkForUpdates(true);
assert.equal(stolen,0);
""")


def test_each_installation_gets_apply_or_the_command_that_updates_it():
    run_js(UPDATE_STATE + r"""
const pkg={checkout:false,install_method:'pipx',can_apply:true,update_command:'pipx upgrade autopwn-suite'};
renderUpdateStatus(updateState({status:available,...pkg}));
assert.equal(nodes.get('update-apply').disabled,false);  // pipx, uv or pip that this account may change
assert.equal(nodes.get('s-update-channel-commit').disabled,true);  // the commit channel needs a checkout
const cases=[
  [{...pkg,can_apply:false},/stop the dashboard, then run: pipx upgrade autopwn-suite/],
  [{checkout:false,install_method:'pip',can_apply:false,update_command:'sudo autopwn-suite --apply-update'},/then run: sudo autopwn-suite --apply-update/],
  [{checkout:false,install_method:'docker',can_apply:false,update_command:'docker compose pull && docker compose up -d'},/on the host, run: docker compose pull && docker compose up -d/],
  [{checkout:false,install_method:'binary',can_apply:false,update_command:'https://github.com/x/y/releases/latest'},/download the new one from https:\/\/github\.com\/x\/y\/releases\/latest/],
];
for(const [extra,text] of cases){
  renderUpdateStatus(updateState({status:available,...extra}));
  assert.equal(nodes.get('update-apply').disabled,true,JSON.stringify(extra));
  assert.match(nodes.get('update-status').textContent,text);
}
""")


SETTINGS_ACTIONS = {
    "saveNistKey()": "Failed to save.",
    "saveEmailSettings()": "Failed to save.",
    "testEmail()": "Request failed (502).",
    "testWebhook()": "Request failed (502).",
    "saveProfile()": "Request failed (502).",
    "saveSchedule()": "Request failed (502).",
    "deleteProfile('p1')": "Request failed (502).",
    "deleteSchedule('s1')": "Request failed (502).",
}


@pytest.mark.parametrize("action", SETTINGS_ACTIONS)
@pytest.mark.parametrize("failure", ["unreachable", "html"])
def test_settings_profile_and_schedule_actions_toast_a_failed_request(action, failure):
    expected = "Cannot reach server: Failed to fetch" if failure == "unreachable" else SETTINGS_ACTIONS[action]
    run_js(f"const failure={json.dumps(failure)}, expected={json.dumps(expected)};" + """
setSettingsLoaded(true);
confirm=()=>true;
document.getElementById('pf-name').value='Office';
document.getElementById('sf-target').value='192.0.2.1';
document.getElementById('sf-profile').value='p1';
fetch=async()=>{
  if(failure==='unreachable') throw new TypeError('Failed to fetch');
  return {ok:false,status:502,json:async()=>{throw new SyntaxError("Unexpected token '<', \\"<html>\\" is not valid JSON")}};
};
await """ + action + """;
assert.equal(nodes.get('toast-el').textContent,expected);
assert.equal(nodes.get('toast-el').className,'toast err');
""")


@pytest.mark.parametrize("action", ["deleteProfile('p1')", "deleteSchedule('s1')"])
def test_a_refused_delete_shows_the_server_error(action):
    run_js("""
confirm=()=>true;
let reloads=0;
fetch=async(url,opts)=>{
  if(!opts){reloads++;return {ok:true,json:async()=>[]};}
  return {ok:false,status:403,json:async()=>({error:'Forbidden by policy'})};
};
await """ + action + """;
assert.equal(nodes.get('toast-el').textContent,'Forbidden by policy');
assert.equal(nodes.get('toast-el').className,'toast err');
assert.equal(reloads,0);
""")


def test_an_unchanged_poll_still_refreshes_how_long_ago_a_scan_finished():
    run_js("""
renderHosts=renderVulnTable=updateBadges=()=>{};
const finished=Date.parse('2026-10-19T01:00:00Z');
let now=finished+60000;
Date.now=()=>now;
const job={id:'aaaaaaaa-1',target:'192.0.2.1',status:'completed',started_at:'2026-10-19T00:00:00Z',finished_at:'2026-10-19T01:00:00Z',config:{}};
fetch=async url=>({ok:true,json:async()=>url==='/api/scans'?[job]:[]});
await poll();
const time=nodes.get('scan-time'), actions=nodes.get('scan-actions');
assert.equal(time.textContent,'Finished 1m ago');
assert.match(nodes.get('scan-list').children[0].innerHTML,/done 1m ago/);
actions.innerHTML='untouched';
now=finished+2*3600000;
await poll();
assert.equal(time.textContent,'Finished 2h ago');
assert.match(nodes.get('scan-list').children[0].innerHTML,/done 2h ago/);
// The rest of the scan did not change, so its buttons keep the focus.
assert.equal(actions.innerHTML,'untouched');
""")


def test_a_poll_asked_for_while_one_is_running_runs_after_it():
    run_js("""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
let jobs=[], release, requests=0;
const held=new Promise(resolve=>{release=resolve});
fetch=async url=>{
  if(url!=='/api/scans') return {ok:true,json:async()=>[]};
  const answer=jobs;                       // what the server knew when the request arrived
  if(++requests===1) await held;
  return {ok:true,json:async()=>answer};
};
const first=poll();
jobs=[{id:'a',target:'192.0.2.1',status:'running'}];
pollNow(); pollNow();                      // asked for twice while the first one waits
release(); await first;
while(pollBusy) await Promise.resolve();
assert.equal(scans.a.status,'running');
assert.equal(requests,2);                  // one extra poll, not one for each request
""")


def test_the_newest_scan_is_shown_first_unless_one_is_running():
    """A partial scan from yesterday must not take the place of the scan that just finished."""
    run_js(r"""
const job=(id,status,started)=>({id,target:'target '+id,status,started_at:started,finished_at:started,config:{}});
scans={old:job('old','partial','2026-10-18T00:00:00Z'),new:job('new','completed','2026-10-19T00:00:00Z')};
renderScans();
assert.equal(nodes.get('scan-title').textContent,'target new');
scans.live=job('live','running','2026-10-17T00:00:00Z');
renderScans();
assert.equal(nodes.get('scan-title').textContent,'target live');
selectScan('old');                                       // a picked scan stays, whatever starts or ends
assert.equal(nodes.get('scan-title').textContent,'target old');
delete scans.live;
renderScans();
assert.equal(nodes.get('scan-title').textContent,'target old');
""")


def test_a_running_scan_lists_its_waiting_hosts_after_the_ones_with_results():
    run_js(r"""
const done={ip:'192.0.2.9',scan_id:'s',scan_status:'completed',ports:[{port:22,protocol:'tcp',searched:true}],vulns:[]};
scans={s:{id:'s',target:'192.0.2.0/24',status:'running',started_at:'2026-10-19T00:00:00Z',config:{},host_count:1,
  waiting:['192.0.2.3','192.0.2.2'],progress:{phase:'port_scan',percent:40,host:'192.0.2.1',targets_total:4,targets_completed:1}}};
hosts={'192.0.2.9':done};
renderScans();
const rows=nodes.get('scans-rows').children, text=i=>rows[i].innerHTML;
assert.equal(rows.map(row=>row.dataset.id).join(),'192.0.2.1,192.0.2.9,192.0.2.2,192.0.2.3');
assert.match(text(0),/\[\*\]/); assert.match(text(1),/\[\+\]/); assert.match(text(2),/\[ \]/);
assert.match(text(1),/no CVEs/);
assert.doesNotMatch(text(0)+text(2)+text(3),/no CVEs/);
const more=()=>nodes.get('scans-none').textContent+nodes.get('scans-none').innerHTML;
assert.equal(more(),'');
scans.s.progress.targets_completed=0; renderScans();   // the finished host is listed before the count includes it
assert.equal(more(),'');
scans.s.progress.targets_total=9; renderScans();
assert.match(more(),/and 5 more waiting/);
""")


def test_a_service_that_was_not_searched_for_is_not_called_clean():
    run_js(r"""
const host=searched=>({ip:'192.0.2.1',scan_status:'completed',lookup_status:'completed',vulns:[],
  ports:[{port:3306,protocol:'tcp',service:'mysql',searched}]});
activeTab='hosts';
const shown=searched=>{hosts={'192.0.2.1':host(searched)};renderHosts();renderSide();
  return nodes.get('hosts-rows').children[0].innerHTML+nodes.get('det-content').innerHTML+nodes.get('expo').innerHTML};
assert.doesNotMatch(shown(false).replace(/No CVEs found so far/,''),/no CVEs/i);
assert.match(shown(false),/not checked/);
assert.match(shown(true),/no CVEs/);
""")


def test_scanned_text_never_becomes_markup_in_the_panes():
    """Targets, host names, banners and CVE text come from the network or from a job someone else started."""
    run_js(r"""
const evil='<img src=x onerror=alert(1)>"\'>', markup=/<img|"'>/;
const port={port:80,protocol:'tcp',service:evil,product:evil,version:evil,searched:true};
const host={ip:evil,scan_id:evil,os:evil,vendor:evil,mac:evil,scan_status:'completed',ports:[port],
  vulns:[{cve:evil,port:80,protocol:'tcp',severity:evil,cvss:evil,description:evil,keyword:evil,categories:[evil]}]};
scans={[evil]:{id:evil,target:evil,status:evil,error:evil,started_at:'2026-10-19T00:00:00Z',config:{mode:evil,speed:evil,ports:evil,vulnerability_source:evil},
  host_count:evil,port_count:evil,vuln_count:evil,progress:{phase:evil,detail:evil,host:evil,percent:evil,targets_total:evil}}};
hosts={[evil]:host,other:{...host,ip:'192.0.2.7'}}; selIp=evil;       // the same CVE on two hosts
window.webSecurity={findingsFor:()=>[{id:evil,scan_id:evil,title:evil,label:evil,tone:evil}]};
addLog(evil,evil,evil,'2026-10-19T00:00:00Z');
schedules={x:{id:evil,name:evil,target:evil,enabled:true,type:'interval',interval_value:evil,interval_unit:evil}};
profiles={x:{id:evil,name:evil,description:evil,config:{}}};
for(const tab of ['scans','hosts']){
  activeTab=tab;
  for(hostTab of ['cves','ports','web']){ renderScans(); renderHosts(); renderSide(); check(tab+' '+hostTab); }
}
renderVulnTable(); renderSchedules(); renderProfiles(); renderBar(sortedJobs());
check('the other panes');
function check(where){
  for(const [id,el] of nodes){
    const under=node=>[node.innerHTML,...node.children.flatMap(under)];
    const html=under(el).join('\n');
    assert.doesNotMatch(html,markup,where+': '+id);
  }
}
""")


def test_keyboard_shortcuts_act_on_the_panes_and_stay_out_of_text_fields():
    run_js(r"""
const done=[];
const pane=id=>({id,dataset:{},hidden:false,classes:new Set(),classList:{contains(name){return pane.active===id&&name==='act'},toggle(){},add(){},remove(){}},
  querySelector:selector=>selector==='[data-filter]'?null:{setAttribute(){},textContent:''},contains:()=>true,focus(){done.push('focus '+id)},scrollIntoView(){}});
const panes=['p-new','p-scan'].map(pane);
document.querySelectorAll=selector=>selector.includes('.tc.active .p')?panes:[];
document.querySelector=()=>null;                         // no dialog is open
getComputedStyle=()=>({getPropertyValue:()=>''});
const press=(key,{field=false,target=null,...event}={})=>{
  const pressed={key,target:target||{matches:()=>field},preventDefault(){done.push('handled '+key)},...event};
  listeners.keydown.forEach(handler=>handler(pressed));
};
press('2'); assert.deepEqual(done.splice(0),['handled 2','focus p-scan']);
press('3'); press('x'); assert.deepEqual(done.splice(0),[]);
press('2',{field:true}); press('2',{ctrlKey:true}); assert.deepEqual(done.splice(0),[]);
setShortcuts(false);                                     // single-key shortcuts can be switched off
press('2'); assert.deepEqual(done.splice(0),[]);
setShortcuts(true);
press('N'); assert.deepEqual(done.splice(0),['handled N']);        // Caps Lock
let started=0; startScan=()=>{started+=1};
let saved=[]; saveProfile=()=>saved.push('profile'); saveSchedule=()=>saved.push('schedule');
const box=(form,extra={})=>({id:'',tagName:'INPUT',matches:()=>true,closest:selector=>selector==='#'+form?{}:null,...extra});
press('Enter',{target:box('scan-form',{id:'f-target'})});
assert.equal(started,1);
press('Enter',{target:box('profile-form')}); press('Enter',{target:box('schedule-form')});
assert.deepEqual(saved.splice(0),['profile','schedule']);
press('Enter',{target:box('profile-form'),repeat:true});           // a key held down saves once
press('Enter',{target:box('profile-form',{tagName:'BUTTON'})});    // Enter on a button presses that button
press('Enter',{target:box('settings')});
assert.deepEqual([started,saved],[1,[]]);
""")


def test_the_status_bar_names_only_the_keys_that_work_here():
    run_js(r"""
const parts={}, pane={hidden:false,classList:{contains:name=>name==='act'},querySelector:selector=>parts[selector]||null};
document.querySelectorAll=selector=>selector.includes('.tc.active .p')?[pane]:[];
getComputedStyle=()=>({getPropertyValue:()=>''});
const offered=()=>['hint-filter','hint-zoom'].filter(id=>!nodes.get(id).hidden).join(' ');
showHints(); assert.equal(offered(),'');                          // the list of settings sections has neither
let empty=true; parts['[data-filter]']={closest:()=>empty?{}:null};
showHints(); assert.equal(offered(),'');                          // a list without rows hides its filter
empty=false; parts['.zm']={};
updateBadges(); assert.equal(offered(),'hint-filter hint-zoom');  // the first rows came in
setShortcuts(false); assert.equal(offered(),'');
""")


def test_severity_blocks_shrink_in_proportion_to_the_longest_row():
    run_js(r"""
const count=html=>(html.match(/<i /g)||[]).length;
assert.equal(count(blocks(Array(3).fill('high'),11,true,3)),3);
assert.equal(count(blocks(Array(120).fill('high'),11,true,120)),11);
assert.equal(count(blocks(Array(40).fill('high'),11,true,120)),4);
assert.equal(count(blocks(['high'],11,true,120)),1);      // never nothing for something
""")


def test_every_inline_handler_calls_functions_that_the_page_has():
    page = (I18N_JS.parent / "index.html").read_text(encoding="utf-8")
    handlers = sorted(set(re.findall(r'\son[a-z]+="([^"]*)"', page)))
    assert len(handlers) > 15
    run_js(f"const handlers={json.dumps(handlers)};" + r"""
for(const code of handlers){
  new Function('event',code);                                // a stray character makes this throw
  for(const [,name] of code.matchAll(/(?<![.\w])([A-Za-z_]\w*)\(/g)) assert.equal(eval('typeof '+name),'function',code);
}
""")


def test_a_settings_section_opens_alone_on_its_tab():
    run_js(r"""
const classes=()=>{const on=new Set();return {on,toggle:(name,yes)=>yes?on.add(name):on.delete(name),add(){},remove(){},contains:()=>false}};
const button=(data,text='')=>({dataset:data,textContent:text,attributes:{},classList:classes(),querySelector:()=>null,
  setAttribute(name,value){this.attributes[name]=value},removeAttribute(name){delete this.attributes[name]}});
const tabs=['scans','settings'].map(tab=>button({tab}));
const panels=['scans','settings'].map(tab=>({id:'tc-'+tab,classList:classes()}));
const sections=['account','data'].map(section=>({dataset:{section},hidden:false}));
const nav=[button({id:'account'},'Dashboard account'),button({id:'data'},'CVE data')];
document.querySelectorAll=selector=>({'.tab[data-tab]':tabs,'.tc':panels,'.s-section':sections,'#settings-nav [data-id]':nav}[selector]||[]);
openSettings('data');
assert.deepEqual(panels.map(p=>p.classList.on.has('active')),[false,true]);
assert.deepEqual(tabs.map(tab=>tab.attributes['aria-current']),[undefined,'page']);
assert.deepEqual(sections.map(s=>s.hidden),[true,false]);
assert.deepEqual(nav.map(b=>b.attributes['aria-pressed']),['false','true']);
assert.equal(nodes.get('settings-title').textContent,'CVE data');
switchTab('scans');
assert.deepEqual(tabs.map(tab=>tab.attributes['aria-current']),['page',undefined]);
""")


def test_a_scan_shows_the_hosts_as_it_saw_them_and_drops_a_late_answer():
    """/api/hosts holds only the latest observation of an address, which can be that of another scan."""
    run_js(r"""
const scan=(id,started)=>({id,target:id,status:'completed',started_at:started,config:{}});
const seen=(scan_id,os)=>[{ip:'192.0.2.1',scan_id,os,scan_status:'completed',ports:[],vulns:[]}];
scans={old:scan('old','2026-10-18T00:00:00Z'),new:scan('new','2026-10-19T00:00:00Z')};
hosts={'192.0.2.1':seen('new','new system')[0]};
const waiting={};
fetch=url=>new Promise(resolve=>{waiting[url]=answer=>resolve({ok:!!answer,json:async()=>answer})});
const flush=async()=>{for(let i=0;i<8;i++) await Promise.resolve()};
const row=()=>nodes.get('scans-rows').children[0]?.innerHTML||'';
selectScan('new'); selectScan('old');
waiting['/api/scans/old/hosts'](seen('old','old system')); await flush();
assert.match(row(),/old system/);
waiting['/api/scans/new/hosts'](seen('new','late answer')); await flush();
assert.match(row(),/old system/);                             // the reader has moved on to the other scan
// A failed request is made again with the next poll, although nothing else has changed.
selectScan('new'); waiting['/api/scans/new/hosts'](null); await flush();
assert.equal(scanHostsFailed,true);
fetch=async url=>({ok:true,json:async()=>url==='/api/scans'?Object.values(scans):url==='/api/hosts'?Object.values(hosts):seen('new','second try')});
await poll(); await flush();
await poll(); await flush();
assert.match(row(),/second try/);
""")


def test_the_host_table_filters_by_port_and_severity_and_sorts():
    run_js(r"""
const vuln=(severity,port)=>({cve:'CVE-2024-0001',severity,cvss:5,port,protocol:'tcp',description:''});
const host=(ip,ports,vulns=[],protocol='tcp')=>({ip,scan_status:'completed',lookup_status:'completed',vulns,
  ports:ports.map(port=>({port,protocol,service:'svc',searched:true}))});
hosts=Object.fromEntries([host('192.0.2.10',[22,2222],[vuln('high',22)]),host('192.0.2.9',[80],[vuln('critical',80)]),
  host('192.0.2.2',[2222]),host('192.0.2.3',[22],[],'udp')].map(h=>[h.ip,h]));
activeTab='hosts';
const listed=()=>{renderHosts();return nodes.get('hosts-rows').children.map(row=>row.dataset.id.split('.')[3]).join()};
const type=text=>{document.getElementById('hosts-filter').value=text;return listed()};
assert.equal(listed(),'2,3,9,10');                            // by number, not as text
views.hosts.sort='sev'; assert.equal(listed(),'9,10,2,3'); views.hosts.sort='ip';
assert.equal(type(':22'),'3,10');                            // not 2222
assert.equal(type(':22/tcp'),'10');
assert.equal(type('cve-2024'),'9,10');
type(''); views.hosts.sev='critical'; assert.equal(listed(),'9');
views.hosts.sev='clean'; assert.equal(listed(),'2,3');
type(':80');                                                 // nothing is left: say so and offer the way back
assert.match(nodes.get('hosts-none').innerHTML,/data-action="clear-filter"/);
clearHostFilter(); assert.equal(listed(),'2,3,9,10');
""")


def test_rescan_fills_the_form_with_the_settings_of_the_scan_and_sends_nothing():
    run_js(r"""
fetch=()=>{throw new Error('a request was sent')};
const shown=[]; toast=message=>shown.push(message);
scans={net:{id:'net',target:'192.0.2.0/24',status:'completed',config:{mode:'evade',speed:1,ports:'22'}},
  web:{id:'web',target:'https://app.example.test/shop',status:'completed',config:{scan_ports:false,scan_web:true}}};
hosts={'192.0.2.4':{ip:'192.0.2.4',scan_id:'net',ports:[],vulns:[]},'app.example.test':{ip:'app.example.test',scan_id:'web',ports:[],vulns:[]}};
activeTab='hosts';
const field=id=>document.getElementById(id).value;
rescanHost('192.0.2.4');
assert.deepEqual([field('f-target'),field('f-mode'),field('f-speed'),field('f-ports')],['192.0.2.4','evade','1','22']);
assert.equal(document.activeElement,document.getElementById('start-scan'));
activeTab='hosts';
rescanHost('app.example.test');
assert.equal(field('f-target'),'https://app.example.test/shop');
// A host found by its name keeps it, or web checks would open whatever site its address serves by default.
scans.net.target='www.example.test'; activeTab='hosts';
rescanHost('192.0.2.4');
assert.equal(field('f-target'),'www.example.test');
// The server hides the values of a query, so the operator has to fill them in before the scan makes sense.
scans.web.target='https://app.example.test/?q=[REDACTED]'; activeTab='hosts';
rescanHost('app.example.test');
assert.equal(document.activeElement,document.getElementById('f-target'));
assert.equal(shown.length,4);
""")


def test_the_schedule_checkbox_saves_and_goes_back_when_that_fails():
    run_js(r"""
let ok=true, sent=[]; toast=()=>{};
fetch=async(url,options={})=>{ if(options.method==='PUT') sent.push([url,options.body]);
  return {ok:options.method==='PUT'?ok:true,status:500,json:async()=>options.method==='PUT'?{}:[]} };
const box={checked:false};
await toggleSchedule('s 1',box);
assert.deepEqual(sent,[['/api/schedules/s%201','{"enabled":false}']]);
assert.deepEqual([box.checked,box.disabled],[false,false]);
ok=false; box.checked=true;
await toggleSchedule('s 1',box);
assert.equal(box.checked,false);
""")


def test_the_end_of_a_scan_is_announced_once_and_again_for_a_repeated_scan():
    run_js(r"""
const heard=[], region=document.getElementById('scan-announce');
let text=''; Object.defineProperty(region,'textContent',{get:()=>text,set(value){text=value;heard.push(value)}});
const job=(status,id='a')=>({id,target:'192.0.2.1',status,host_count:1,vuln_count:3});
announceScans([job('running')]); announceScans([job('stopping')]);
assert.deepEqual(heard,[]);
announceScans([job('completed')]); announceScans([job('completed')]);
assert.equal(heard.length,1);
assert.match(heard[0],/192\.0\.2\.1.*1 host, 3 CVEs/);
announceScans([job('completed','old')]);                      // finished before this page was opened
assert.equal(heard.length,1);
announceScans([job('running','b')]); announceScans([job('completed','b')]);
assert.equal(heard.length,2);
assert.notEqual(heard[1],heard[0]);                          // equal text would not be read out again
""")


def test_a_long_log_is_added_in_one_go():
    """One layout for each line froze the page for half a minute with a full log."""
    run_js(r"""
scans={s:{id:'s',target:'t',status:'completed',started_at:'2026-10-19T00:00:00Z',config:{}}};
const term=document.getElementById('term'), append=term.append;
let appends=0; term.append=function(...rows){appends+=1;append.apply(this,rows)};
Object.defineProperty(term,'firstElementChild',{get(){return this.children[0]}});
addLogLines(Array.from({length:MAX_TERM_LINES+500},(_,i)=>logLine('s','line '+i,'info','2026-10-19T00:00:00Z')));
assert.equal(appends,1);
assert.equal(term.children.length,MAX_TERM_LINES);
assert.equal(logLines.length,MAX_TERM_LINES);
assert.equal(logLines.at(-1).msg,'line '+(MAX_TERM_LINES+499));
""")


def test_stop_keeps_its_place_and_its_focus_until_the_scan_ends():
    run_js(r"""
let requests=0; fetch=async()=>{requests++;return {ok:true,json:async()=>({})}};
const job={id:'a',target:'192.0.2.0/30',status:'running',started_at:'2026-10-19T00:00:00Z',config:{},progress:{phase:'port_scan',percent:40,targets_total:4,targets_completed:1}};
scans={a:job};
renderScans();
assert.doesNotMatch(nodes.get('scan-actions').innerHTML,/data-action="stop-scan"[^>]*disabled/);
job.status='stopping';
renderScans();
assert.match(nodes.get('scan-actions').innerHTML,/data-action="stop-scan"[^>]* aria-disabled="true"/);
await stopScan('a');
assert.equal(requests,0);                                    // it is already on its way
assert.match(nodes.get('scan-top').innerHTML,/40%/);
// The button leaves with the end of the scan. The keyboard goes on from the pane it was in.
const actions=nodes.get('scan-actions'), pane=document.createElement('section'), stop={closest:()=>stop,dataset:{key:'stop-scan'}};
actions.contains=el=>el===stop; actions.closest=()=>pane;
document.activeElement=stop;
job.status='stopped'; job.finished_at='2026-10-19T00:10:00Z';
renderScans();
assert.equal(document.activeElement,pane);
assert.doesNotMatch(nodes.get('scan-top').innerHTML,/40%/);   // that was the stage of one host, not of the scan
""")


def test_a_late_click_on_stop_never_lands_on_a_download():
    """The buttons stand at the right end, so what follows Stop has to be there from the start."""
    run_js(r"""
const job={id:'a',target:'192.0.2.1',status:'running',started_at:'2026-10-19T00:00:00Z',config:{}}, buttons=()=>nodes.get('scan-actions').innerHTML;
const keys=()=>[...buttons().matchAll(/data-key="([^"]+)"/g)].map(m=>m[1]).join(' ');
scans={a:job};
renderScans();
assert.equal(keys(),'stop-scan print-scan json');
assert.match(buttons(),/data-key="print-scan"[^>]* aria-disabled="true"/);
assert.match(buttons(),/data-key="json" role="link" aria-disabled="true"/);
assert.doesNotMatch(buttons(),/href/);
let printed=0; printScan=()=>{printed+=1};
const press=ariaDisabled=>listeners.click.forEach(handler=>handler({target:{closest:selector=>selector==='[data-action]'?{ariaDisabled,dataset:{action:'print-scan',id:'a'}}:null}}));
press('true'); assert.equal(printed,0);
press(null); assert.equal(printed,1);
job.status='stopped'; job.can_resume=true; renderScans();
assert.equal(keys(),'resume-scan print-scan json');
assert.match(buttons(),/href="\/api\/scans\/a\/download" download/);
assert.doesNotMatch(buttons(),/disabled/);
job.can_resume=false; renderScans();
assert.equal(keys(),'print-scan json');
""")


def test_a_host_filter_ends_with_the_scan_it_was_set_for():
    run_js(r"""
const job=(id,at)=>({id,target:id,status:'completed',started_at:at,config:{}});
scans={a:job('a','2026-10-19T02:00:00Z'),b:job('b','2026-10-19T01:00:00Z')};
renderScans();
document.getElementById('scans-filter').value=':3306/tcp'; views.scans.sev='high';
renderScans();
assert.equal(nodes.get('scans-filter').value,':3306/tcp');         // an update of the same scan keeps it
selectScan('b');
assert.equal(nodes.get('scans-filter').value,'');
assert.equal(views.scans.sev,'all');
""")


def test_a_website_scan_opens_its_host_on_the_web_findings():
    run_js(r"""
const finding={id:'f',scan_id:'s',title:'CORS policy',label:'high',tone:'high'};
window.webSecurity={findingsFor:()=>[finding]};
scans={s:{id:'s',target:'https://shop.example.test/',status:'completed',started_at:'2026-10-19T00:00:00Z',config:{scan_ports:false,scan_web:true}}};
const site={ip:'shop.example.test',scan_id:'s',ports:[],vulns:[],scan_status:'completed'};
keepHostSelected([site]);
assert.equal(selIp,'shop.example.test');
renderDetail(site);
const detail=nodes.get('det-content').innerHTML;
assert.deepEqual([...detail.matchAll(/data-action="host-tab" data-id="(\w+)" aria-pressed="(\w+)"/g)].map(m=>m.slice(1).join(' ')),['web true']);
assert.match(detail,/CORS policy/);
""")


def test_the_web_tab_of_a_host_never_shows_its_cves():
    run_js(r"""
window.webSecurity={findingsFor:()=>[]};
const host={ip:'192.0.2.1',scan_id:'s',ports:[{port:80,protocol:'tcp',service:'http',product:'nginx',version:'1.18.0'}],
  vulns:[{cve:'CVE-2021-23017',severity:'high',cvss:7.7,description:'d',port:80}]};
hostTab='web';
for(const [status,text] of [['scanning','host.scan_in_progress'],['completed','host.no_web_findings']]){
  scans={s:{id:'s',target:'192.0.2.1',status:'running',started_at:'2026-10-19T00:00:00Z',config:{scan_web:true}}};
  renderDetail({...host,scan_status:status});
  const detail=nodes.get('det-content').innerHTML;
  assert.ok(detail.includes(window.i18n.t(text)),status);
  assert.doesNotMatch(detail,/CVE-2021-23017/);
}
""")


def test_a_chosen_scan_shows_what_it_found_after_a_later_scan_of_the_same_host():
    """/api/hosts has the latest scan of each host, so a later scan with fewer ports hid the CVEs of the earlier one."""
    run_js(r"""
const cve=(name,port)=>({cve:name,severity:'high',cvss:8,description:'d',port,keyword:'k'});
const job=(id,at,count)=>({id,target:'192.0.2.1',status:'completed',started_at:at,config:{},vuln_count:count});
scans={wide:job('wide','2026-10-19T00:00:00Z',2),narrow:job('narrow','2026-10-19T01:00:00Z',1),none:job('none','2026-10-19T02:00:00Z',0)};
hosts={a:{ip:'192.0.2.1',scan_id:'narrow',ports:[],vulns:[cve('CVE-2020-0001',80)]}};
const asked=[], wide=[{ip:'192.0.2.1',scan_id:'wide',ports:[],vulns:[cve('CVE-2020-0001',80),cve('CVE-2020-0002',8080)]}];
fetch=async url=>{asked.push(url);return {ok:true,json:async()=>wide}};
const list=()=>nodes.get('vtb').children.map(row=>row.innerHTML.match(/CVE-[\d-]+/)[0]).join(' ');
renderVulnTable();
const choices=[...nodes.get('vuln-scanid').innerHTML.matchAll(/<option value="([^"]*)">([^<]*)/g)].map(m=>m.slice(1));
assert.deepEqual(choices,[['','Latest per host'],['narrow','192.0.2.1 #narrow'],['wide','192.0.2.1 #wide']]);
assert.equal(list(),'CVE-2020-0001');
nodes.get('vuln-scanid').value='wide'; await pickVulnScan();
assert.deepEqual(asked,['/api/scans/wide/hosts']);
assert.equal(list(),'CVE-2020-0001 CVE-2020-0002');
pickVuln(vulnRows.find(row=>row.cve==='CVE-2020-0002').key);
assert.equal(nodes.get('vuln-title').textContent,'CVE-2020-0002');   // only the earlier scan found it
assert.match(nodes.get('vuln-detail').innerHTML,/data-key="on 192\.0\.2\.1:8080"/);
let report=''; window.open=()=>({document:{write(html){report=html},close(){}},print(){}});
printAllVulns();
assert.match(report,/CVE-2020-0002/);
nodes.get('vuln-scanid').value=''; await pickVulnScan();
assert.equal(asked.length,1);
assert.equal(list(),'CVE-2020-0001');
delete scans.wide; nodes.get('vuln-scanid').value='wide';           // a scan that is gone cannot stay chosen
renderVulnTable();
assert.equal(nodes.get('vuln-scanid').value,'');
""")


def test_output_times_are_in_the_readers_time_zone():
    run_js(r"""
Date.prototype.toTimeString=function(){return new Date(this.getTime()+9*3600e3).toISOString().slice(11,19)+' GMT+0900'};
assert.equal(logLine('s','line','info','17:11:44').time,'02:11:44');
""")


def test_a_url_target_brings_up_the_choice_of_a_website_scan():
    run_js(r"""
let url; nodes.get('scan-form')||document.getElementById('scan-form');
nodes.get('scan-form').classList.toggle=(name,on)=>{if(name==='url')url=on};
for(const [target,expected] of [['https://shop.example.test/',true],['HTTP://shop.example.test',true],['shop.example.test',false],['192.0.2.0/24',false],['',false]]){
  document.getElementById('f-target').value=target; updateNmapPreview();
  assert.equal(url,expected,target);
}
""")


def test_an_interval_schedule_that_never_ran_says_when_it_will():
    run_js(r"""
const s={id:'s',name:'Every day',target:'192.0.2.1',enabled:true,type:'interval',interval_value:24,interval_unit:'hours',created_at:'2026-10-19T08:00:00Z',last_run:''};
const row=change=>{schedules={s:{...s,...change}};renderSchedules();return nodes.get('schedules-list').innerHTML};
const first=at=>'first run '+window.i18n.dateTime(Date.parse(at));
assert.ok(row({}).includes(first('2026-10-20T08:00:00Z')));
assert.ok(row({armed_at:'2026-10-25T09:00:00Z'}).includes(first('2026-10-26T09:00:00Z')));
for(const change of [{enabled:false},{type:'daily',time_utc:'02:00'},{last_run:'2026-10-20T08:00:00Z'},{created_at:''}])
  assert.ok(!row(change).includes('first run'),JSON.stringify(change));
""")


def test_a_schedule_shows_the_time_zone_of_its_time():
    run_js(r"""
assert.equal(scheduleWhen({type:'daily',time_utc:'02:00'}),'daily at 02:00 (UTC)');
assert.equal(scheduleWhen({type:'weekly',weekday:0,time_utc:'02:00',timezone:'Europe/Istanbul'}),'Monday at 02:00 (Europe/Istanbul)');
""")


def test_a_form_without_a_technique_shows_the_one_the_scanner_uses():
    run_js(r"""
fillScanForm({}); assert.equal(nodes.get('f-scantech').value,'-sS');
fillProfileForm({}); assert.equal(nodes.get('pf-scantech').value,'-sS');
showProfileForm(); assert.equal(nodes.get('pf-scantech').value,'-sS');
""")


def test_dates_follow_the_chosen_language_and_keep_the_regional_form_of_the_browser():
    run_js(r"""
const day=new Date(2026,11,29,18,5), shown=lang=>{window.i18n.setLang(lang);return window.i18n.dateTime(day)};
assert.equal(shown('tr'),day.toLocaleString('tr'));          // the browser is set to English
assert.equal(shown('en'),day.toLocaleString());
assert.notEqual(shown('tr'),shown('en'));
""")


def test_the_page_opens_on_the_language_section_after_a_language_change_and_only_then():
    run_js(r"""
const ready=()=>listeners.DOMContentLoaded.forEach(handler=>handler());
const select=document.getElementById('s-language'), opened=[];
let change, reloads=0;
select.addEventListener=(type,handler)=>{ assert.equal(type,'change'); change=handler; };
document.querySelectorAll=selector=>selector==='[data-i18n-lang-select]'?[select]:[];
window.location.reload=()=>{ reloads++; };
openSettings=section=>opened.push([section,document.documentElement.lang]);
ready();
assert.deepEqual(opened,[]);                 // an ordinary load stays on the first tab
select.value='tr';
change();
assert.equal(reloads,1);
ready();                                     // what the reloaded page does
assert.deepEqual(opened,[['language','tr']]);
assert.equal(document.activeElement,select);
ready();
assert.equal(opened.length,1);               // a later reload is an ordinary one again
sessionStorage.getItem=()=>{ throw new Error('blocked'); };
ready();
assert.equal(opened.length,1);
""")


def test_the_output_of_one_host_is_found_in_every_language():
    run_js(EVENT_SOURCE_SCRIPT + r"""
renderScans=renderHosts=renderVulnTable=updateBadges=()=>{};
connectSSE();
const line=(id,msg,host)=>eventSource.onmessage(message(id,msg,'info',{scan_id:'scan',...(host?{host}:{})}));
line(1,'[*] 192.0.2.0/30 taraması başlatılıyor');
line(2,'[*] 192.0.2.1 taranıyor','192.0.2.1');
line(3,'    ├─ 22/tcp  ssh');
line(4,'[*] 192.0.2.2 taranıyor','192.0.2.2');
line(5,'    ├─ 80/tcp  http');
currentJob=()=>({id:'scan'});
dockOnly=true; selIp='192.0.2.1';
assert.deepEqual(dockLines(logLines).map(row=>row.msg),['[*] 192.0.2.1 taranıyor','    ├─ 22/tcp  ssh']);
""")


def test_a_log_left_scrolled_up_is_found_again_at_the_same_line():
    run_js(r"""
const term=document.getElementById('term'), dock=document.getElementById('dock');
const show=(el,on)=>{el.clientHeight=on?200:0};                // the browser gives a hidden element no height
term.scrollHeight=dock.scrollHeight=1000;
show(term,true); show(dock,false); term.scrollTop=100; dock.scrollTop=0;
switchTab('hosts'); assert.equal(term.scrollTop,100);
show(term,false);
switchTab('term'); show(term,true); assert.equal(term.scrollTop,100);
term.scrollTop=800;                                          // back at the end: it follows again
switchTab('hosts'); show(term,false); term.scrollTop=0; switchTab('term');
assert.equal(term.scrollTop,1000);
""")
