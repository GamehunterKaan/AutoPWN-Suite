// SPDX-License-Identifier: Apache-2.0
// Copyright 2022-2026 Kaan Gültekin
'use strict';
(() => {
  const nativeFetch = window.fetch.bind(window);
  let csrf = '';
  function expired() { window.location.replace('/login'); }
  const usernameInput = document.getElementById('account-username');
  const message = document.getElementById('account-message');
  let usernameEdited = false;
  let showingSessionError = false;
  usernameInput.addEventListener('input', () => { usernameEdited = true; });
  function displayAccount(username, updateInput = true) {
    if(updateInput) usernameInput.value = username;
    document.getElementById('auth-username').textContent = username;
  }
  let session;
  let refreshRequest = null;
  let unauthorized = false;
  async function loadSession() {
    const response = await nativeFetch('/api/auth/session', {credentials:'same-origin', cache:'no-store'});
    if(response.status === 401) { unauthorized = true; expired(); throw new Error(window.i18n.t('auth.sign_in_to_continue')); }
    const result = await response.json().catch(() => null);
    if(!response.ok || !result) throw new Error(window.i18n.tErrorCode(result?.code, result?.error || window.i18n.t('auth.account_unavailable')));
    csrf = result.csrf_token;
    displayAccount(result.username, !usernameEdited);
    if(showingSessionError) {
      message.textContent = '';
      showingSessionError = false;
    }
  }
  function reportSessionError(error) {
    if(!unauthorized) session = undefined;
    if(!message.textContent || showingSessionError) {
      message.textContent = error.message;
      showingSessionError = true;
    }
  }
  function ensureSession() {
    if(!session) {
      session = loadSession();
      session.catch(reportSessionError);
    }
    return session;
  }
  function refreshSession() {
    if(!refreshRequest) {
      refreshRequest = loadSession()
        .catch(error => {
          reportSessionError(error);
          throw error;
        })
        .finally(() => { refreshRequest = null; });
      session = refreshRequest;
    }
    return refreshRequest;
  }
  const initial = ensureSession();
  // All dashboard fetch calls, including web-security controls, share this gate.
  window.fetch = async (input, options = {}) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url, window.location.href);
    if(url.origin !== window.location.origin) return nativeFetch(input, options);

    const send = async (csrfRecoveryAttempt) => {
      await ensureSession();
      const headers = new Headers(options.headers || (typeof Request !== 'undefined' && input instanceof Request ? input.headers : undefined));
      const method = (options.method || input.method || 'GET').toUpperCase();
      headers.set('X-App-Language', window.i18n.getLang());
      if(!['GET','HEAD','OPTIONS'].includes(method)) headers.set('X-CSRF-Token', csrf);
      const requestInput = typeof Request !== 'undefined' && input instanceof Request ? input.clone() : input;
      let response = await nativeFetch(requestInput, {...options, headers, credentials:'same-origin'});
      if(response.status === 401) expired();

      if(response.status === 403 && !csrfRecoveryAttempt && !['GET','HEAD','OPTIONS'].includes(method)) {
        let code = '';
        try {
          code = (await response.clone().json()).code || '';
        } catch {}
        if(code === 'csrf_invalid') {
          await refreshSession();
          const isAccountUpdate = url.pathname === '/api/auth/account' && method === 'PUT';
          // Account bodies can contain a username from another tab. Refresh the form state, but let
          // the user resubmit it instead of replaying a stale body automatically.
          if(!isAccountUpdate) response = await send(true);
        }
      }
      return response;
    };

    return send(false);
  };
  document.getElementById('auth-logout').addEventListener('click', async () => {
    try {
      const response = await fetch('/api/auth/logout', {method:'POST'});
      if(response.ok || response.status === 401) {
        expired();
        return;
      }
      let errorMessage = window.i18n.t('auth.logout_failed');
      try {
        const result = await response.json();
        if(result) {
          errorMessage = window.i18n.tErrorCode(
            result.code,
            result.error || window.i18n.t('auth.logout_failed')
          );
        }
      } catch {}
      throw new Error(errorMessage);
    } catch(error) { window.toast?.(error.message, false); }
  });
  document.getElementById('account-form').addEventListener('submit', async event => {
    event.preventDefault();
    showingSessionError = false;
    const button = document.getElementById('account-save');
    const current = document.getElementById('account-current-password');
    const password = document.getElementById('account-password');
    const confirm = document.getElementById('account-confirm-password');
    message.textContent = '';
    if(password.value !== confirm.value) { message.textContent = window.i18n.t('auth.passwords_mismatch'); return; }
    button.disabled = true;
    try {
      const response = await fetch('/api/auth/account', {method:'PUT', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({username:document.getElementById('account-username').value,
          current_password:current.value, new_password:password.value})});
      const result = await response.json();
      if(!response.ok) {
        throw new Error(window.i18n.tErrorCode(
          result.code,
          result.error || window.i18n.t('auth.account_update_failed')
        ));
      }
      csrf = result.csrf_token;
      displayAccount(result.username);
      usernameEdited = false;
      current.value = ''; password.value = ''; confirm.value = '';
      message.textContent = window.i18n.t('auth.account_updated');
    } catch(error) { message.textContent = error.message; }
    finally { button.disabled = false; }
  });
  window.dashboardAuth = {get ready() { return session || initial; }};
})();
