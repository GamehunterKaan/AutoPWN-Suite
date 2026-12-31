// SPDX-License-Identifier: Apache-2.0
// Copyright 2022-2026 Kaan Gültekin
'use strict';
(() => {
  // The sign-in page is public, so it carries its own small table instead of the dashboard dictionary (i18n.js,
  // which stays behind sign-in). The keys and texts match that dictionary; a test checks it.
  const STORAGE_KEY = 'apwn_lang';
  const TEXT = {
    en: {
      'login.heading': 'sign in',
      'login.password_label': 'Password',
      'login.submit': 'Sign in',
      'login.hint': 'First launch? Your account details are shown in the server terminal.',
      'login.title': 'Sign in · AutoPWN Suite',
      'login.unavailable': 'Sign-in is unavailable.',
      'login.failed': 'Could not sign in.',
      'err.https_required': 'HTTPS is required for remote dashboard access. Use HTTPS or connect through localhost.',
      'err.cross_origin': 'Cross-origin requests are not allowed.',
      'err.host_not_allowed': 'This host name is not allowed. Add it to AUTOPWN_WEB_ALLOWED_HOSTS on the server, or use localhost or the IP address.',
      'err.account_unavailable': 'Dashboard account is unavailable. Run --web-reset-account on the server.',
      'err.login_expired': 'Sign-in expired. Refresh the page and retry.',
      'err.login_json_required': 'Sign-in requires JSON.',
      'err.login_fields_required': 'Enter your username and password.',
      'err.login_incorrect': 'Incorrect username or password.',
      'err.too_many_attempts': 'Too many attempts. Try again in a minute.',
      'settings.username': 'Username',
      'settings.language': 'Language',
      'lang.english': 'English',
      'lang.turkish': 'Türkçe',
    },
    tr: {
      'login.heading': 'giriş yap',
      'login.password_label': 'Şifre',
      'login.submit': 'Giriş yap',
      'login.hint': 'İlk kez mi başlatıyorsunuz? Hesap bilgileriniz sunucu terminalinde gösterilir.',
      'login.title': 'Giriş yap · AutoPWN Suite',
      'login.unavailable': 'Giriş şu anda yapılamıyor.',
      'login.failed': 'Giriş yapılamadı.',
      'err.https_required': 'Panele uzaktan erişmek için HTTPS gerekir. HTTPS kullanın veya localhost üzerinden bağlanın.',
      'err.cross_origin': 'Başka bir siteden gelen isteklere izin verilmez.',
      'err.host_not_allowed': 'Bu ana bilgisayar adına izin verilmiyor. Sunucuda AUTOPWN_WEB_ALLOWED_HOSTS ayarına ekleyin ya da localhost veya IP adresini kullanın.',
      'err.account_unavailable': 'Panel hesabı kullanılamıyor. Sunucuda --web-reset-account komutunu çalıştırın.',
      'err.login_expired': 'Girişin süresi doldu. Sayfayı yenileyip tekrar deneyin.',
      'err.login_json_required': 'Giriş isteği JSON olmalıdır.',
      'err.login_fields_required': 'Kullanıcı adınızı ve şifrenizi girin.',
      'err.login_incorrect': 'Kullanıcı adı veya şifre yanlış.',
      'err.too_many_attempts': 'Çok fazla deneme yapıldı. Bir dakika sonra tekrar deneyin.',
      'settings.username': 'Kullanıcı adı',
      'settings.language': 'Dil',
      'lang.english': 'English',
      'lang.turkish': 'Türkçe',
    },
  };
  function detectLang() {
    try {
      const stored = localStorage.getItem(STORAGE_KEY);
      if (stored === 'en' || stored === 'tr') return stored;
    } catch (_) { /* localStorage may be unavailable */ }
    return (navigator.language || '').toLowerCase().startsWith('tr') ? 'tr' : 'en';
  }
  let lang = detectLang();
  let problem = null;  // the error on the page, kept so that a change of language translates it too
  function showProblem(error) {
    problem = error;
    message.textContent = error ? TEXT[lang]['err.' + error.code] || error.message : '';
  }
  // The server words its errors in English and sends a code with them.
  const refusal = (result, fallback) => Object.assign(new Error(result.error || TEXT[lang][fallback]), {code: result.code});
  function applyLang() {
    document.documentElement.lang = lang;
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const text = TEXT[lang][el.getAttribute('data-i18n')];
      if (text) el.textContent = text;
    });
    showProblem(problem);
  }
  const langSelect = document.getElementById('login-lang');
  const message = document.getElementById('login-message');
  langSelect.value = lang;
  applyLang();
  langSelect.addEventListener('change', () => {
    lang = langSelect.value === 'tr' ? 'tr' : 'en';
    try { localStorage.setItem(STORAGE_KEY, lang); } catch (_) { /* localStorage may be unavailable */ }
    applyLang();
  });
  const form = document.getElementById('login-form');
  const button = document.getElementById('login-submit');
  let csrf = '';
  async function prepare() {
    button.disabled = true;
    csrf = '';
    try {
      const response = await fetch('/api/auth/login', {credentials:'same-origin', cache:'no-store'});
      const result = await response.json();
      if(!response.ok) throw refusal(result, 'login.unavailable');
      csrf = result.csrf_token;
      button.disabled = false;
    } catch(error) {
      showProblem(error);
    }
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    if(button.disabled) return;
    const pressed = document.activeElement === button;  // disabling the button drops the focus
    button.disabled = true;
    showProblem(null);
    try {
      const response = await fetch('/api/auth/login', {
        method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},
        body:JSON.stringify({username:document.getElementById('login-username').value,
          password:document.getElementById('login-password').value})
      });
      const result = await response.json();
      if(!response.ok) {
        if(response.status === 403) await prepare();
        throw refusal(result, 'login.failed');
      }
      document.getElementById('login-password').value = '';
      window.location.replace('/');
    } catch(error) {
      showProblem(error);
      button.disabled = !csrf;
      if(pressed) button.focus();
    }
  });
  prepare();
})();
