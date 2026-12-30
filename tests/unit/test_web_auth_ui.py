# SPDX-License-Identifier: Apache-2.0
# Copyright 2022-2026 Kaan Gültekin
"""Execute login/account browser logic and shared request protection in Node."""

import re
import shutil
import subprocess
from pathlib import Path

import pytest
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[2] / "autopwn_suite" / "web_ui_static"
NODE = shutil.which("node")
pytestmark = [pytest.mark.unit, pytest.mark.skipif(not NODE, reason="Node.js is unavailable")]


def run_js(file, test, setup=""):
    harness = r"""
const fs=require('node:fs'),vm=require('node:vm'),path=require('node:path'),assert=require('node:assert/strict');
const nodes=new Map(),handlers={},calls=[],redirects=[];
const document={getElementById(id){if(!nodes.has(id))nodes.set(id,{value:'',textContent:'',disabled:false,
  addEventListener(name,fn){handlers[id+':'+name]=fn}});return nodes.get(id)},
  querySelectorAll(){return []},addEventListener(){},documentElement:{lang:''}};
const localStorage={store:new Map(),getItem(key){return this.store.has(key)?this.store.get(key):null;},
  setItem(key,value){this.store.set(key,String(value));},removeItem(key){this.store.delete(key);}};
const navigator={language:'en-US'};
const html=fs.readFileSync(path.join(path.dirname(process.argv[1]),process.argv[1].endsWith('login.js')?'login.html':'index.html'),'utf8');
for(const match of html.matchAll(/\bid="([^"]+)"/g))document.getElementById(match[1]);
function reply(status,data){const response={status,ok:status>=200&&status<300,json:async()=>data};response.clone=()=>reply(status,data);return response;}
let responseHandler=async()=>reply(200,{username:'admin',csrf_token:'a'.repeat(43)});
const nativeFetch=async(input,options={})=>{calls.push([input,options]);return responseHandler(input,options)};
const context=vm.createContext({document,localStorage,navigator,URL,Headers,Request,console,assert,fetch:nativeFetch,nodes,handlers,calls,redirects,reply,
 location:{href:'http://localhost/',origin:'http://localhost',replace:path=>redirects.push(path)},
 setTimeout,clearTimeout});context.window=context;
context.setResponse=handler=>{responseHandler=handler};
context.flush=async()=>{for(let i=0;i<12;i++)await new Promise(resolve=>setImmediate(resolve))};
vm.runInContext(fs.readFileSync(process.argv[4],'utf8'),context);
vm.runInContext(process.argv[2],context);
vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),context);
(async()=>{await context.flush();await vm.runInContext('(async()=>{'+process.argv[3]+'})()',context)})()
 .catch(error=>{console.error(error);process.exitCode=1});
"""
    result = subprocess.run([NODE, "-e", harness, str(ROOT / file), setup, test, str(ROOT / "i18n.js")], text=True, capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr


def test_shared_fetch_gates_all_clients_preserves_headers_and_never_leaks_csrf_to_other_origins():
    run_js("auth.js", r"""
await dashboardAuth.ready;
await fetch('/api/settings',{method:'PUT',headers:{'Content-Type':'application/json'},body:'{}'});
assert.equal(calls.at(-1)[1].headers.get('X-CSRF-Token'),'a'.repeat(43));
assert.equal(calls.at(-1)[1].headers.get('Content-Type'),'application/json');
await fetch(new Request('http://localhost/api/profiles/one',{method:'DELETE',headers:{'X-Test':'keep'}}));
assert.equal(calls.at(-1)[1].headers.get('X-CSRF-Token'),'a'.repeat(43));
assert.equal(calls.at(-1)[1].headers.get('X-Test'),'keep');
await fetch('/api/scans');assert.equal(calls.at(-1)[1].headers.has('X-CSRF-Token'),false);
await fetch('https://external.invalid/');assert.equal(calls.at(-1)[1].headers,undefined);
assert.equal(nodes.get('account-username').value,'admin');
""")


def test_account_change_renews_csrf_clears_passwords_and_updates_username_as_text():
    run_js("auth.js", r"""
await dashboardAuth.ready;
nodes.get('account-username').value='new-admin';nodes.get('account-current-password').value='old-secret';
nodes.get('account-password').value=nodes.get('account-confirm-password').value='new-strong-test-password';
setResponse(async()=>reply(200,{username:'new-admin',csrf_token:'b'.repeat(43)}));
await handlers['account-form:submit']({preventDefault(){}});
const body=JSON.parse(calls.at(-1)[1].body);
assert.equal(body.current_password,'old-secret');assert.equal(body.new_password,'new-strong-test-password');
assert.equal(nodes.get('account-current-password').value,'');assert.equal(nodes.get('account-password').value,'');
assert.equal(nodes.get('account-confirm-password').value,'');assert.equal(nodes.get('auth-username').textContent,'new-admin');
await fetch('/api/scan/stop',{method:'POST'});assert.equal(calls.at(-1)[1].headers.get('X-CSRF-Token'),'b'.repeat(43));
assert.match(nodes.get('account-message').textContent,/updated/);assert.equal(redirects.length,0);
""")


def test_account_errors_remain_visible_and_logout_uses_csrf():
    run_js("auth.js", r"""
await dashboardAuth.ready;
nodes.get('account-password').value='one';nodes.get('account-confirm-password').value='two';
const before=calls.length;await handlers['account-form:submit']({preventDefault(){}});
assert.equal(calls.length,before);assert.match(nodes.get('account-message').textContent,/do not match/);
nodes.get('account-password').value=nodes.get('account-confirm-password').value='';
setResponse(async()=>reply(403,{error:'Current password is incorrect.'}));
await handlers['account-form:submit']({preventDefault(){}});
assert.match(nodes.get('account-message').textContent,/incorrect/);assert.equal(redirects.length,0);
setResponse(async()=>reply(200,{ok:true}));await handlers['auth-logout:click']();
assert.equal(calls.at(-1)[0],'/api/auth/logout');assert.equal(calls.at(-1)[1].headers.get('X-CSRF-Token'),'a'.repeat(43));
assert.equal(redirects.join(','),'/login');
""")


def test_concurrent_requests_retry_after_non_json_bootstrap_failure():
    run_js("auth.js", r"""
await assert.rejects(dashboardAuth.ready,{message:i18n.t('auth.account_unavailable')});
assert.equal(nodes.get('account-message').textContent,i18n.t('auth.account_unavailable'));
setResponse(async()=>reply(200,{username:'admin',csrf_token:'new-token'}));
await Promise.all([fetch('/api/scans'),fetch('/api/settings',{method:'PUT'})]);
await dashboardAuth.ready;
assert.deepEqual(Array.from(calls,call=>call[0]),['/api/auth/session','/api/auth/session','/api/scans','/api/settings']);
assert.equal(calls.at(-1)[1].headers.get('X-CSRF-Token'),'new-token');
assert.equal(nodes.get('account-username').value,'admin');
assert.equal(nodes.get('auth-username').textContent,'admin');
assert.equal(nodes.get('account-message').textContent,'');
""", "setResponse(async()=>({status:502,ok:false,json:async()=>JSON.parse('<html>')}));")


def test_session_retry_preserves_account_edits_and_validation_message():
    run_js("auth.js", r"""
await assert.rejects(dashboardAuth.ready);
nodes.get('account-username').value='new-admin';
handlers['account-username:input']();
nodes.get('account-password').value='one';
nodes.get('account-confirm-password').value='two';
await handlers['account-form:submit']({preventDefault(){}});
setResponse(async()=>reply(200,{username:'admin',csrf_token:'new-token'}));
await fetch('/api/scans');
assert.equal(nodes.get('auth-username').textContent,'admin');
assert.equal(nodes.get('account-username').value,'new-admin');
assert.equal(nodes.get('account-password').value,'one');
assert.equal(nodes.get('account-confirm-password').value,'two');
assert.equal(nodes.get('account-message').textContent,i18n.t('auth.passwords_mismatch'));
""", "setResponse(async()=>reply(502,{}));")


def test_stale_csrf_token_refreshes_session_and_retries_mutation_once():
    run_js("auth.js", r"""
await dashboardAuth.ready;
let stopPosts = 0;
setResponse(async(input, options) => {
  if(input === '/api/auth/session') return reply(200,{username:'admin',csrf_token:'b'.repeat(43)});
  if(input === '/api/scan/stop' && options.method === 'POST') {
    stopPosts += 1;
    return stopPosts === 1
      ? reply(403,{code:'csrf_invalid',error:'stale token'})
      : reply(200,{ok:true});
  }
  return reply(404,{error:'unexpected request'});
});
const response = await fetch('/api/scan/stop',{method:'POST'});
assert.equal(response.status,200);
assert.equal(stopPosts,2);
const stopCalls = calls.filter(call => call[0] === '/api/scan/stop');
assert.equal(stopCalls[0][1].headers.get('X-CSRF-Token'),'a'.repeat(43));
assert.equal(stopCalls[1][1].headers.get('X-CSRF-Token'),'b'.repeat(43));
assert.equal(calls.filter(call => call[0] === '/api/auth/session').length,2);
""")


def test_stale_account_update_refreshes_pristine_username_but_does_not_replay_body():
    run_js("auth.js", r"""
await dashboardAuth.ready;
let accountPuts = 0;
setResponse(async(input, options) => {
  if(input === '/api/auth/session') {
    return reply(200,{username:'renamed',csrf_token:'c'.repeat(43)});
  }
  if(input === '/api/auth/account' && options.method === 'PUT') {
    accountPuts += 1;
    assert.equal(JSON.parse(options.body).username,'admin');
    return reply(403,{code:'csrf_invalid',error:'stale token'});
  }
  return reply(404,{error:'unexpected request'});
});
nodes.get('account-current-password').value='old-secret';
nodes.get('account-password').value='new-strong-test-password';
nodes.get('account-confirm-password').value='new-strong-test-password';
await handlers['account-form:submit']({preventDefault(){}});
assert.equal(accountPuts,1);
const accountCalls = calls.filter(call => call[0] === '/api/auth/account');
assert.equal(accountCalls.length,1);
assert.equal(accountCalls[0][1].headers.get('X-CSRF-Token'),'a'.repeat(43));
assert.equal(nodes.get('account-username').value,'renamed');
assert.equal(nodes.get('auth-username').textContent,'renamed');
assert.equal(nodes.get('account-current-password').value,'old-secret');
assert.equal(nodes.get('account-password').value,'new-strong-test-password');
assert.equal(nodes.get('account-confirm-password').value,'new-strong-test-password');
assert.equal(nodes.get('account-message').textContent,i18n.t('err.csrf_invalid'));
assert.equal(calls.filter(call => call[0] === '/api/auth/session').length,2);
""")


def test_stale_account_update_refreshes_username_after_an_earlier_saved_edit():
    run_js("auth.js", r"""
await dashboardAuth.ready;
nodes.get('account-username').value='first';
handlers['account-username:input']();
setResponse(async() => reply(200,{username:'first',csrf_token:'b'.repeat(43)}));
await handlers['account-form:submit']({preventDefault(){}});
setResponse(async input => input === '/api/auth/session'
  ? reply(200,{username:'renamed',csrf_token:'c'.repeat(43)})
  : reply(403,{code:'csrf_invalid',error:'stale token'}));
await handlers['account-form:submit']({preventDefault(){}});
assert.equal(nodes.get('account-username').value,'renamed');
nodes.get('account-username').value='unsaved';
handlers['account-username:input']();
await handlers['account-form:submit']({preventDefault(){}});
assert.equal(nodes.get('account-username').value,'unsaved');
""")


def test_second_csrf_rejection_is_returned_without_another_retry():
    run_js("auth.js", r"""
await dashboardAuth.ready;
let stopPosts = 0;
setResponse(async(input, options) => {
  if(input === '/api/auth/session') {
    return reply(200,{username:'admin',csrf_token:'b'.repeat(43)});
  }
  if(input === '/api/scan/stop' && options.method === 'POST') {
    stopPosts += 1;
    return reply(403,{code:'csrf_invalid',error:'still stale'});
  }
  return reply(404,{error:'unexpected request'});
});
const response = await fetch('/api/scan/stop',{method:'POST'});
assert.equal(response.status,403);
assert.equal(stopPosts,2);
assert.equal(calls.filter(call => call[0] === '/api/auth/session').length,2);
""")


def test_concurrent_stale_requests_share_one_session_refresh():
    run_js("auth.js", r"""
await dashboardAuth.ready;
let sessionRequests = 0;
let stopPosts = 0;
let resolveRefresh;
const refreshGate = new Promise(resolve => { resolveRefresh = resolve; });
setResponse(async(input, options) => {
  if(input === '/api/auth/session') {
    sessionRequests += 1;
    return refreshGate.then(() => reply(200,{username:'admin',csrf_token:'b'.repeat(43)}));
  }
  if(input === '/api/scan/stop' && options.method === 'POST') {
    stopPosts += 1;
    return options.headers.get('X-CSRF-Token') === 'a'.repeat(43)
      ? reply(403,{code:'csrf_invalid'})
      : reply(200,{ok:true});
  }
  return reply(404,{error:'unexpected request'});
});
const pending = Promise.all([
  fetch('/api/scan/stop',{method:'POST'}),
  fetch('/api/scan/stop',{method:'POST'})
]);
await new Promise(resolve => setTimeout(resolve,20));
assert.equal(sessionRequests,1);
resolveRefresh();
const responses = await pending;
assert.deepEqual(responses.map(response => response.status),[200,200]);
assert.equal(stopPosts,4);
""")


def test_failed_logout_shows_localized_csrf_error_without_redirect():
    run_js("auth.js", r"""
await dashboardAuth.ready;
window.toastMessages = [];
window.toast = (message, ok) => window.toastMessages.push([message, ok]);
let logoutPosts = 0;
setResponse(async(input, options) => {
  if(input === '/api/auth/session') {
    return reply(200,{username:'admin',csrf_token:'b'.repeat(43)});
  }
  if(input === '/api/auth/logout' && options.method === 'POST') {
    logoutPosts += 1;
    return reply(403,{code:'csrf_invalid'});
  }
  return reply(404,{error:'unexpected request'});
});
await handlers['auth-logout:click']();
assert.equal(logoutPosts,2);
assert.deepEqual(window.toastMessages,[[i18n.t('err.csrf_invalid'),false]]);
assert.equal(redirects.length,0);
""")


def test_failed_logout_shows_server_error_without_redirect():
    run_js("auth.js", r"""
await dashboardAuth.ready;
window.toastMessages = [];
window.toast = (message, ok) => window.toastMessages.push([message, ok]);
setResponse(async input => input === '/api/auth/logout'
  ? reply(500,{error:'logout unavailable'})
  : reply(404,{error:'unexpected request'}));
await handlers['auth-logout:click']();
assert.deepEqual(window.toastMessages,[['logout unavailable',false]]);
assert.equal(redirects.length,0);
""")


def test_expired_bootstrap_redirects_and_prevents_dashboard_requests():
    run_js("auth.js", r"""
await assert.rejects(dashboardAuth.ready,/Sign in/);
await assert.rejects(fetch('/api/settings'),/Sign in/);
assert.equal(calls.length,1);assert.equal(redirects.join(','),'/login');
""", "setResponse(async()=>reply(401,{error:'Authentication required.'}));")


def test_login_success_uses_challenge_and_keeps_password_out_of_navigation():
    run_js("login.js", r"""
assert.equal(nodes.get('login-submit').disabled,false);
document.getElementById('login-username').value='admin';document.getElementById('login-password').value='test-secret';
setResponse(async()=>reply(200,{username:'admin'}));
await handlers['login-form:submit']({preventDefault(){}});
assert.equal(calls.at(-1)[0],'/api/auth/login');assert.equal(calls.at(-1)[1].headers['X-CSRF-Token'],'a'.repeat(43));
assert.equal(JSON.parse(calls.at(-1)[1].body).password,'test-secret');
assert.equal(nodes.get('login-password').value,'');assert.equal(redirects.join(','),'/');
""")


def test_login_failure_is_text_and_expired_challenge_is_refreshed():
    run_js("login.js", r"""
document.getElementById('login-username').value='admin';document.getElementById('login-password').value='incorrect';
setResponse(async()=>reply(401,{error:'<img src=x> Incorrect password'}));
await handlers['login-form:submit']({preventDefault(){}});
assert.equal(nodes.get('login-message').textContent,'<img src=x> Incorrect password');assert.equal(redirects.length,0);
setResponse(async(input,options)=>options.method==='POST'?reply(403,{error:'Refresh required'}):reply(200,{csrf_token:'c'.repeat(43)}));
await handlers['login-form:submit']({preventDefault(){}});
assert.equal(calls.at(-1)[1].method,undefined);assert.equal(nodes.get('login-submit').disabled,false);
setResponse(async()=>reply(200,{}));await handlers['login-form:submit']({preventDefault(){}});
assert.equal(calls.at(-1)[1].headers['X-CSRF-Token'],'c'.repeat(43));
""")


def test_a_sign_in_error_is_shown_in_the_chosen_language_and_follows_a_change_of_it():
    # #189: the sign-in page showed the server's English text whatever language was chosen.
    run_js("login.js", r"""
const choose=lang=>{nodes.get('login-lang').value=lang;handlers['login-lang:change']()}, shown=()=>nodes.get('login-message').textContent;
choose('tr');
setResponse(async()=>reply(401,{error:'Incorrect username or password.',code:'login_incorrect'}));
await handlers['login-form:submit']({preventDefault(){}});
assert.equal(shown(),'Kullanıcı adı veya şifre yanlış.');
choose('en');assert.equal(shown(),'Incorrect username or password.');
setResponse(async()=>reply(500,{}));await handlers['login-form:submit']({preventDefault(){}});
assert.equal(shown(),'Could not sign in.');
""")


def test_an_account_error_is_shown_in_the_language_of_the_dashboard():
    run_js("auth.js", r"""
await dashboardAuth.ready;
window.i18n.setLang('tr');
setResponse(async()=>reply(403,{error:'Current password is incorrect or the account changed.',code:'current_password_incorrect'}));
await handlers['account-form:submit']({preventDefault(){}});
assert.equal(nodes.get('account-message').textContent,'Mevcut şifre yanlış veya hesap değişti.');
""")


def test_auth_script_loads_before_both_dashboard_clients_and_forms_have_password_autocomplete():
    page = BeautifulSoup((ROOT / "index.html").read_text(encoding="utf-8"), "html.parser")
    scripts = [item["src"] for item in page.find_all("script", src=True)]
    assert scripts.index("/auth.js") < scripts.index("/app.js")
    assert scripts.index("/auth.js") < scripts.index("/web_security.js")
    assert page.select_one("#account-current-password")["autocomplete"] == "current-password"
    assert page.select_one("#account-password")["autocomplete"] == "new-password"
    login = BeautifulSoup((ROOT / "login.html").read_text(encoding="utf-8"), "html.parser")
    assert login.select_one("#login-password")["type"] == "password"
    assert login.select_one("#login-password")["autocomplete"] == "current-password"


def _string_table(source, start, end):
    block = source[source.index(start):source.index(end, source.index(start))]
    return dict(re.findall(r"'([\w.]+)':\s*'((?:[^'\\]|\\.)*)'", block))


def test_the_sign_in_table_matches_the_dashboard_dictionary():
    login = (ROOT / "login.js").read_text(encoding="utf-8")
    dictionary = (ROOT / "i18n.js").read_text(encoding="utf-8")
    page = BeautifulSoup((ROOT / "login.html").read_text(encoding="utf-8"), "html.parser")
    assert not [item for item in page.find_all("script", src=True) if item["src"] == "/i18n.js"]
    shown = {element["data-i18n"] for element in page.find_all(attrs={"data-i18n": True})}
    for lang, (login_start, login_end, dict_start, dict_end) in {
        "en": ("    en: {", "    },\n    tr: {", "    en: {", "\n    },\n    tr: {"),
        "tr": ("    tr: {", "    },\n  };", "    tr: {", "\n    },\n  };"),
    }.items():
        table = _string_table(login, login_start, login_end)
        reference = _string_table(dictionary, dict_start, dict_end)
        assert shown <= set(table), sorted(shown - set(table))
        assert table and all(reference[key] == value for key, value in table.items()), (lang, {
            key: (value, reference.get(key)) for key, value in table.items() if reference.get(key) != value})


def test_sign_in_language_choice_is_remembered_and_applied():
    run_js("login.js", r"""
assert.equal(document.documentElement.lang,'en');
nodes.get('login-lang').value='tr';handlers['login-lang:change']();
assert.equal(localStorage.getItem('apwn_lang'),'tr');assert.equal(document.documentElement.lang,'tr');
nodes.get('login-lang').value='<script>';handlers['login-lang:change']();
assert.equal(localStorage.getItem('apwn_lang'),'en');assert.equal(document.documentElement.lang,'en');
""")
