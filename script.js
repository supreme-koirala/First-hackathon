'use strict';

const APP = Object.freeze({
  STORAGE_KEY: 'calculater.config.v1',
  ACTIVITY_KEY: 'calculater.activity.v1',
  TIMER_KEY: 'calculater.checkin.v1',
  MIN_CODE_LENGTH: 6,
  MAX_CODE_LENGTH: 12,
  MAX_CONTACTS: 10,
  MAX_DIGITS_PER_NUMBER: 15,
  MAX_EXPRESSION_LENGTH: 60,
  PBKDF2_ITERATIONS: 100000,
  GPS_TIMEOUT_MS: 10000,
  MAX_ACTIVITY_ENTRIES: 20,
  SAMPLE_MESSAGE: 'I need emergency assistance. Please contact me and check my location.',
});

const EMERGENCY_SERVICES = Object.freeze([
  { key: 'police',        label: 'Police',           defaultNumber: '100'  },
  { key: 'ambulance',     label: 'Ambulance',        defaultNumber: '102'  },
  { key: 'womenHelpline', label: "Women's Helpline", defaultNumber: '1145' },
  { key: 'childHelpline', label: 'Child Helpline',   defaultNumber: '1098' },
]);

const NOTIFICATION_SETTINGS = {
  backendUrl: null,
  requestTimeoutMs: 8000,
};

const state = {
  config: null,
  view: 'calculator',
  calc: { expr: '', justEvaluated: false, error: false, overrideText: '', locked: false },
  emergencyBusy: false,
  lastPrepared: null,
  pendingPayload: null,
  timer: { status: 'idle', endsAt: 0, durationMs: 0, autoAlert: true, autoAlertRan: false },
};

const timerHandles = { expiry: null, tick: null };
let rowCounter = 0;

const $  = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

function uid() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  Object.keys(props).forEach((key) => {
    if (key === 'class') node.className = props[key];
    else if (key === 'text') node.textContent = props[key];
    else node.setAttribute(key, props[key]);
  });
  [].concat(children).forEach((child) => { if (child) node.appendChild(child); });
  return node;
}

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function normalizePhone(raw) {
  let s = String(raw || '').trim().replace(/[\s\-().]/g, '');
  if (s.startsWith('00')) s = '+' + s.slice(2);
  return s;
}
const isValidInternationalPhone = (n) => /^\+[1-9]\d{6,14}$/.test(n);
const isValidServiceNumber = (n) => /^\+?\d{3,15}$/.test(n);

const alertTimers = {};
function showAlert(selector, type, message, autoHideMs = 0) {
  const node = $(selector);
  if (!node) return;
  clearTimeout(alertTimers[selector]);
  node.className = 'alert alert-' + type;
  node.textContent = message;
  if (autoHideMs) alertTimers[selector] = setTimeout(() => hideAlert(selector), autoHideMs);
}
function hideAlert(selector) {
  const node = $(selector);
  if (!node) return;
  clearTimeout(alertTimers[selector]);
  node.className = 'alert d-none';
  node.textContent = '';
}

const Store = {
  read(key) {
    try {
      const raw = window.localStorage.getItem(key);
      return raw ? JSON.parse(raw) : null;
    } catch (_) { return null; }
  },
  write(key, value) {
    try { window.localStorage.setItem(key, JSON.stringify(value)); return true; }
    catch (_) { return false; }
  },
  remove(key) {
    try { window.localStorage.removeItem(key); } catch (_) {  }
  },
  loadConfig()   { return this.read(APP.STORAGE_KEY); },
  saveConfig(c)  { return this.write(APP.STORAGE_KEY, c); },
  loadActivity() { const a = this.read(APP.ACTIVITY_KEY); return Array.isArray(a) ? a : []; },
  saveActivity(a){ return this.write(APP.ACTIVITY_KEY, a); },
  loadTimer()    { return this.read(APP.TIMER_KEY); },
  saveTimer(t)   { return this.write(APP.TIMER_KEY, t); },
  clearTimer()   { this.remove(APP.TIMER_KEY); },
};

const ActivityLog = {
  add(entry) {
    const list = Store.loadActivity();
    list.unshift(entry);
    Store.saveActivity(list.slice(0, APP.MAX_ACTIVITY_ENTRIES));
  },
  list()  { return Store.loadActivity(); },
  clear() { Store.remove(APP.ACTIVITY_KEY); },
};

function isConfigComplete(cfg) {
  return !!(cfg && cfg.setupComplete === true
    && Array.isArray(cfg.contacts) && cfg.contacts.length > 0
    && cfg.services && typeof cfg.emergencyMessage === 'string'
    && cfg.security && cfg.security.salt
    && typeof cfg.security.emergencyHash === 'string'
    && typeof cfg.security.configHash === 'string');
}

const CodeVault = {
  canUseSubtle() {
    return !!(window.crypto && window.crypto.subtle && window.isSecureContext !== false);
  },
  defaultKind() { return this.canUseSubtle() ? 'p' : 'f'; },
  kindOf(stored) { return String(stored).indexOf('p:') === 0 ? 'p' : 'f'; },
  newSalt() {
    const bytes = new Uint8Array(16);
    window.crypto.getRandomValues(bytes);
    return toHex(bytes);
  },

  async hash(code, saltHex, kind) {
    if (kind === 'p') {
      if (!this.canUseSubtle()) return null;
      const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: fromHex(saltHex), iterations: APP.PBKDF2_ITERATIONS, hash: 'SHA-256' }, key, 256);
      return 'p:' + toHex(new Uint8Array(bits));
    }
    return 'f:' + fallbackHash(saltHex + ':' + code);
  },

  same(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  },
};

function fallbackHash(text) {
  let h1 = 0xdeadbeef, h2 = 0x41c6ce57;
  for (let round = 0; round < 2000; round += 1) {
    for (let i = 0; i < text.length; i += 1) {
      const ch = text.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 2654435761);
      h2 = Math.imul(h2 ^ ch, 1597334677);
    }
    h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
    h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  }
  return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
}

async function identifyCode(entered) {
  const sec = state.config && state.config.security;
  if (!sec) return { emergency: false, config: false };
  const cache = {};
  const digest = async (kind) => {
    if (!(kind in cache)) cache[kind] = await CodeVault.hash(entered, sec.salt, kind);
    return cache[kind];
  };
  const eDigest = await digest(CodeVault.kindOf(sec.emergencyHash));
  const cDigest = await digest(CodeVault.kindOf(sec.configHash));
  return {
    emergency: CodeVault.same(eDigest, sec.emergencyHash),
    config: CodeVault.same(cDigest, sec.configHash),
  };
}

const checkEmergencyCode     = (match) => match.emergency === true;
const checkConfigurationCode = (match) => match.config === true && match.emergency !== true;

function isWeakCode(code) {
  if (/^(\d)\1+$/.test(code)) return true;
  const d = Array.from(code, Number);
  const ascending  = d.every((v, i) => i === 0 || v === (d[i - 1] + 1) % 10);
  const descending = d.every((v, i) => i === 0 || v === (d[i - 1] + 9) % 10);
  return ascending || descending;
}

function validateCodeFormat(code) {
  if (!/^\d+$/.test(code)) return 'Use numbers only.';
  if (code.length < APP.MIN_CODE_LENGTH) return 'Use at least ' + APP.MIN_CODE_LENGTH + ' digits.';
  if (code.length > APP.MAX_CODE_LENGTH) return 'Use at most ' + APP.MAX_CODE_LENGTH + ' digits.';
  if (isWeakCode(code)) return 'Too easy to guess. Avoid repeated or sequential digits.';
  return '';
}

function tokenize(expr) {
  const tokens = [];
  let i = 0;
  while (i < expr.length) {
    const ch = expr[i];
    if (/[0-9.]/.test(ch)) {
      let j = i;
      while (j < expr.length && /[0-9.]/.test(expr[j])) j += 1;
      const text = expr.slice(i, j);
      if (text === '.' || (text.match(/\./g) || []).length > 1) throw new Error('syntax');
      tokens.push({ type: 'num', value: parseFloat(text) });
      i = j;
    } else if ('+-*/'.indexOf(ch) !== -1) {
      tokens.push({ type: 'op', value: ch });
      i += 1;
    } else if (ch === '%') {
      tokens.push({ type: 'pct' });
      i += 1;
    } else {
      throw new Error('syntax');
    }
  }
  return tokens;
}

function evaluateExpression(expr) {
  const tokens = tokenize(expr);
  let pos = 0;
  const peek = () => tokens[pos];
  const next = () => tokens[pos++];
  const isOp = (tok, ops) => tok && tok.type === 'op' && ops.indexOf(tok.value) !== -1;

  function parseUnary() {
    if (isOp(peek(), '+-')) {
      const sign = next().value;
      const inner = parseUnary();
      return { value: sign === '-' ? -inner.value : inner.value, pct: inner.pct };
    }
    const tok = next();
    if (!tok || tok.type !== 'num') throw new Error('syntax');
    let value = tok.value;
    let pct = false;
    while (peek() && peek().type === 'pct') { next(); value /= 100; pct = true; }
    return { value, pct };
  }

  function parseTerm() {
    let left = parseUnary();
    while (isOp(peek(), '*/')) {
      const op = next().value;
      const right = parseUnary();
      if (op === '/') {
        if (right.value === 0) throw new Error('div0');
        left = { value: left.value / right.value, pct: false };
      } else {
        left = { value: left.value * right.value, pct: false };
      }
    }
    return left;
  }

  function parseExpr() {
    let left = parseTerm();
    while (isOp(peek(), '+-')) {
      const op = next().value;
      const right = parseTerm();
      const operand = right.pct ? left.value * right.value : right.value;
      left = { value: op === '+' ? left.value + operand : left.value - operand, pct: false };
    }
    return left.value;
  }

  const result = parseExpr();
  if (pos < tokens.length) throw new Error('syntax');
  if (!Number.isFinite(result)) throw new Error('range');
  return result;
}

function formatExpressionForDisplay(expr) {
  return expr
    .replace(/\d+\.?\d*/g, (m) => {
      const parts = m.split('.');
      const whole = parts[0].replace(/\B(?=(\d{3})+(?!\d))/g, ',');
      return parts.length > 1 ? whole + '.' + parts[1] : whole;
    })
    .replace(/\*/g, '×').replace(/\//g, '÷').replace(/-/g, '−');
}

function renderCalculator() {
  const c = state.calc;
  const out = $('#calcOutput');
  if (!out) return;
  if (c.error) out.textContent = 'Error';
  else if (c.overrideText) out.textContent = c.overrideText;
  else out.textContent = c.expr === '' ? '0' : formatExpressionForDisplay(c.expr);
  fitDisplay();
}

function fitDisplay() {
  const out = $('#calcOutput');
  const box = $('#calcDisplay');
  if (!out || !box || !box.clientWidth) return;
  out.style.fontSize = '';
  let size = parseFloat(window.getComputedStyle(out).fontSize);
  const maxWidth = box.clientWidth - 16;
  while (out.offsetWidth > maxWidth && size > 22) {
    size -= 2;
    out.style.fontSize = size + 'px';
  }
}

function resetCalculator() {
  state.calc = { expr: '', justEvaluated: false, error: false, overrideText: '', locked: false };
}

function handleCalculatorInput(key) {
  const c = state.calc;
  if (c.locked) return;

  if (key === 'C') {
    resetCalculator();
  } else if (key === 'BACK') {
    if (c.error || c.overrideText) resetCalculator();
    else { c.justEvaluated = false; c.expr = c.expr.slice(0, -1); }
  } else if (key === '=') {
    handleEquals();
    return;
  } else if (/^[0-9]$/.test(key)) {
    inputDigit(key);
  } else if (key === '.') {
    inputDecimal();
  } else if ('+-*/'.indexOf(key) !== -1) {
    inputOperator(key);
  } else if (key === '%') {
    inputPercent();
  }
  renderCalculator();
}

function beginFreshIfNeeded() {
  const c = state.calc;
  if (c.error || c.justEvaluated) {
    c.expr = ''; c.error = false; c.overrideText = ''; c.justEvaluated = false;
  }
}

function inputDigit(digit) {
  beginFreshIfNeeded();
  const c = state.calc;
  if (c.expr.length >= APP.MAX_EXPRESSION_LENGTH) return;
  const current = c.expr.match(/[0-9.]*$/)[0];
  if (current.replace('.', '').length >= APP.MAX_DIGITS_PER_NUMBER) return;
  if (current === '0') {
    if (digit === '0') return;
    c.expr = c.expr.slice(0, -1) + digit;
  } else {
    c.expr += digit;
  }
}

function inputDecimal() {
  beginFreshIfNeeded();
  const c = state.calc;
  if (c.expr.length >= APP.MAX_EXPRESSION_LENGTH) return;
  const current = c.expr.match(/[0-9.]*$/)[0];
  if (current.indexOf('.') !== -1) return;
  c.expr += current === '' ? '0.' : '.';
}

function inputOperator(op) {
  const c = state.calc;
  if (c.error || c.overrideText) { c.error = false; c.overrideText = ''; c.expr = ''; }
  c.justEvaluated = false;
  if (c.expr === '') { if (op === '-') c.expr = '-'; return; }
  if (c.expr === '-') return;
  if (c.expr.length >= APP.MAX_EXPRESSION_LENGTH) return;
  if (/[+\-*/]$/.test(c.expr)) c.expr = c.expr.slice(0, -1) + op;
  else c.expr += op;
}

function inputPercent() {
  const c = state.calc;
  if (c.error || c.overrideText) return;
  c.justEvaluated = false;
  if (/[0-9%]$/.test(c.expr) && c.expr.length < APP.MAX_EXPRESSION_LENGTH) c.expr += '%';
}

async function handleEquals() {
  const c = state.calc;
  const raw = c.expr;

  if (state.config && /^\d+$/.test(raw)
      && raw.length >= APP.MIN_CODE_LENGTH && raw.length <= APP.MAX_CODE_LENGTH) {
    c.locked = true;
    let match = { emergency: false, config: false };
    try { match = await identifyCode(raw); } catch (_) {  }
    c.locked = false;

    if (checkEmergencyCode(match)) {
      resetCalculator();
      renderCalculator();
      activateEmergencyWorkflow('code');
      return;
    }
    if (checkConfigurationCode(match)) {
      resetCalculator();
      renderCalculator();
      openConfigurationMode();
      return;
    }
  }

  let expr = raw.replace(/[+\-*/]+$/, '');
  if (expr === '' || expr === '-') return;
  try {
    const value = Number(evaluateExpression(expr).toPrecision(12));
    const text = String(value === 0 ? 0 : value);
    if (/e/i.test(text)) { c.expr = ''; c.overrideText = text.replace('e+', 'e'); }
    else { c.expr = text; c.overrideText = ''; }
    c.error = false;
    c.justEvaluated = true;
  } catch (_) {
    c.expr = ''; c.overrideText = ''; c.error = true; c.justEvaluated = true;
  }
  renderCalculator();
}

function bindCalculatorEvents() {
  $('#calcKeys').addEventListener('click', (event) => {
    const key = event.target.closest('[data-key]');
    if (key) handleCalculatorInput(key.dataset.key);
  });

  document.addEventListener('keydown', (event) => {
    if (state.view !== 'calculator' || event.ctrlKey || event.metaKey || event.altKey) return;
    let key = null;
    if (/^[0-9]$/.test(event.key)) key = event.key;
    else if (event.key === '.' || event.key === ',') key = '.';
    else if ('+-*/'.indexOf(event.key) !== -1) key = event.key;
    else if (event.key === 'x' || event.key === 'X') key = '*';
    else if (event.key === '%') key = '%';
    else if (event.key === 'Enter' || event.key === '=') key = '=';
    else if (event.key === 'Backspace') key = 'BACK';
    else if (event.key === 'Escape' || event.key === 'Delete') key = 'C';
    if (key) { event.preventDefault(); handleCalculatorInput(key); }
  });

  window.addEventListener('resize', fitDisplay);
}

function getCurrentLocation() {
  return new Promise((resolve) => {
    if (!('geolocation' in navigator)) { resolve({ status: 'unsupported' }); return; }
    if (window.isSecureContext === false) { resolve({ status: 'insecure_context' }); return; }

    let settled = false;
    const finish = (result) => { if (!settled) { settled = true; clearTimeout(guard); resolve(result); } };

    const guard = setTimeout(() => finish({ status: 'timeout' }), APP.GPS_TIMEOUT_MS + 2000);

    navigator.geolocation.getCurrentPosition(
      (pos) => finish({
        status: 'ok',
        latitude: pos.coords.latitude,
        longitude: pos.coords.longitude,
        accuracy: pos.coords.accuracy,
      }),
      (err) => finish({
        status: err.code === 1 ? 'denied' : err.code === 2 ? 'unavailable' : err.code === 3 ? 'timeout' : 'error',
      }),
      { enableHighAccuracy: true, timeout: APP.GPS_TIMEOUT_MS, maximumAge: 5000 }
    );
  });
}

function buildLocationLink(location) {
  if (!location || location.status !== 'ok') return null;
  return 'https://maps.google.com/?q=' + location.latitude.toFixed(6) + ',' + location.longitude.toFixed(6);
}

function prepareEmergencyNotification(cfg, location, trigger) {
  const link = buildLocationLink(location);
  const fullMessage = link
    ? cfg.emergencyMessage + '\nMy location: ' + link
    : cfg.emergencyMessage + '\n(My location could not be determined.)';
  return {
    id: uid(),
    createdAt: new Date().toISOString(),
    trigger,
    message: cfg.emergencyMessage,
    fullMessage,
    locationLink: link,
    gpsStatus: location.status,
    location: link ? { latitude: location.latitude, longitude: location.longitude, accuracy: location.accuracy } : null,
    contacts: cfg.contacts.map((c) => ({ name: c.name, phone: c.phone })),
    channels: ['sms', 'whatsapp'],
  };
}

async function activateEmergencyWorkflow(trigger) {
  if (state.emergencyBusy || !state.config) return null;
  state.emergencyBusy = true;
  const entry = { at: new Date().toISOString(), trigger: trigger || 'code', gps: 'unknown', delivery: 'error' };
  try {
    const location = await getCurrentLocation();
    entry.gps = location.status;
    const payload = prepareEmergencyNotification(state.config, location, entry.trigger);
    state.lastPrepared = payload;
    const result = await NotificationService.send(payload);
    entry.delivery = result.status;
    if (result.status === 'offline' || result.status === 'network_error') state.pendingPayload = payload;
  } catch (_) {
    entry.delivery = 'error';
  } finally {
    ActivityLog.add(entry);
    state.emergencyBusy = false;
    if (state.view === 'config') { renderActivityLog(); renderManualSend(); }
  }
  return entry;
}

async function retryPendingNotification() {
  if (!state.pendingPayload || state.emergencyBusy) return;
  const payload = state.pendingPayload;
  state.pendingPayload = null;
  const result = await NotificationService.send(payload);
  ActivityLog.add({ at: new Date().toISOString(), trigger: 'retry', gps: payload.gpsStatus, delivery: result.status });
  if (result.status === 'offline' || result.status === 'network_error') state.pendingPayload = payload;
  if (state.view === 'config') renderActivityLog();
}

const NotificationService = {
  isConfigured() {
    return typeof NOTIFICATION_SETTINGS.backendUrl === 'string' && NOTIFICATION_SETTINGS.backendUrl.trim() !== '';
  },

  async send(payload) {
    if (!this.isConfigured()) return { status: 'not_configured' };
    if (navigator.onLine === false) return { status: 'offline' };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), NOTIFICATION_SETTINGS.requestTimeoutMs);
    try {
      const response = await fetch(NOTIFICATION_SETTINGS.backendUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        credentials: 'include',
        signal: controller.signal,
      });
      return { status: response.ok ? 'accepted' : 'rejected' };
    } catch (_) {
      return { status: 'network_error' };
    } finally {
      clearTimeout(timer);
    }
  },

  buildSmsLink(phone, body)      { return 'sms:' + phone + '?&body=' + encodeURIComponent(body); },
  buildWhatsAppLink(phone, body) { return 'https://wa.me/' + phone.replace(/\D/g, '') + '?text=' + encodeURIComponent(body); },
};

const GPS_TEXT = {
  ok: 'Location obtained', denied: 'Permission denied', unavailable: 'Location unavailable',
  timeout: 'Timed out', unsupported: 'Not supported by this browser', insecure_context: 'Needs HTTPS or localhost',
  error: 'Error', unknown: 'Unknown',
};
const DELIVERY_TEXT = {
  not_configured: 'NOT sent: no backend is connected (prototype)',
  offline: 'NOT sent: device was offline',
  network_error: 'NOT sent: network error',
  rejected: 'Backend rejected the request',
  accepted: 'Request accepted by backend (delivery not confirmed here)',
  error: 'Error before sending',
};
const TRIGGER_TEXT = {
  code: 'Emergency code', timer: 'Check-in timer expired', 'timer-manual': 'Manual (timer screen)', retry: 'Automatic retry',
};

function assignIds(root, prefix) {
  $$('[data-id]', root).forEach((node) => { node.id = prefix + '-' + node.dataset.id; });
  $$('[data-for]', root).forEach((label) => { label.htmlFor = prefix + '-' + label.dataset.for; });
}

function mountSection(target, name, mode, cfg) {
  const node = $('#tpl-section-' + name).content.firstElementChild.cloneNode(true);
  assignIds(node, mode + '-' + name);
  target.appendChild(node);

  if (name === 'contacts') {
    const list = cfg.contacts && cfg.contacts.length ? cfg.contacts : [{}];
    list.forEach((contact) => addContactRow(node, mode, contact));
  }
  if (name === 'services') {
    $$('[data-service]', node).forEach((input) => {
      const service = EMERGENCY_SERVICES.find((s) => s.key === input.dataset.service);
      const saved = cfg.services && cfg.services[service.key];
      input.value = saved || service.defaultNumber;
      updateServiceLink(input);
    });
  }
  if (name === 'message') {
    $('[data-field="message"]', node).value = cfg.emergencyMessage || '';
  }
  if (name === 'codes') {
    $('[data-role="codes-hint"]', node).textContent = mode === 'setup'
      ? 'Create two different numeric codes and confirm each one. They are never shown after setup.'
      : 'Leave all four boxes empty to keep your current codes. To change a code, fill in that code and its confirmation.';
  }
  return node;
}

function addContactRow(section, mode, contact) {
  const list = $('[data-role="contact-list"]', section);
  if (list.children.length >= APP.MAX_CONTACTS) return null;
  const row = $('#tpl-contact-row').content.firstElementChild.cloneNode(true);
  row.dataset.contactId = (contact && contact.id) || '';
  rowCounter += 1;
  assignIds(row, mode + '-contact-' + rowCounter);
  $('[data-field="contact-name"]', row).value = (contact && contact.name) || '';
  $('[data-field="contact-phone"]', row).value = (contact && contact.phone) || '';
  $('[data-field="contact-rel"]', row).value = (contact && contact.relationship) || '';
  list.appendChild(row);
  refreshContactRows(section);
  return row;
}

function refreshContactRows(section) {
  const rows = $$('[data-role="contact-row"]', section);
  rows.forEach((row, i) => {
    $('[data-role="contact-number"]', row).textContent = 'Contact ' + (i + 1);
    $('[data-action="remove-contact"]', row).disabled = rows.length <= 1;
  });
  $('[data-action="add-contact"]', section).disabled = rows.length >= APP.MAX_CONTACTS;
}

function updateServiceLink(input) {
  const link = $('[data-role="call-link"]', input.parentElement);
  if (!link) return;
  const number = normalizePhone(input.value);
  if (isValidServiceNumber(number)) {
    link.setAttribute('href', 'tel:' + number);
    link.classList.remove('disabled');
    link.removeAttribute('aria-disabled');
  } else {
    link.removeAttribute('href');
    link.classList.add('disabled');
    link.setAttribute('aria-disabled', 'true');
  }
}

function setFieldError(input, message) {
  input.classList.add('is-invalid');
  input.setAttribute('aria-invalid', 'true');
  const feedback = $('.invalid-feedback', input.parentElement);
  if (feedback) feedback.textContent = message;
}
function clearFieldError(input) {
  input.classList.remove('is-invalid');
  input.removeAttribute('aria-invalid');
}
function clearAllErrors(scope) {
  $$('.is-invalid', scope).forEach(clearFieldError);
  $$('[data-role="section-error"]', scope).forEach((node) => { node.textContent = ''; node.classList.add('d-none'); });
}

function bindSettingsForm(formId, mode) {
  const form = $('#' + formId);

  form.addEventListener('click', (event) => {
    const button = event.target.closest('[data-action]');
    if (!button) return;
    const section = button.closest('[data-section]');
    const action = button.dataset.action;

    if (action === 'add-contact') {
      const row = addContactRow(section, mode, {});
      if (row) $('[data-field="contact-name"]', row).focus();
    } else if (action === 'remove-contact') {
      button.closest('[data-role="contact-row"]').remove();
      refreshContactRows(section);
    } else if (action === 'use-sample-message') {
      const area = $('[data-field="message"]', section);
      area.value = APP.SAMPLE_MESSAGE;
      clearFieldError(area);
    }
  });

  form.addEventListener('input', (event) => {
    if (event.target.classList && event.target.classList.contains('is-invalid')) clearFieldError(event.target);
    if (event.target.matches && event.target.matches('[data-service]')) updateServiceLink(event.target);
  });

  form.addEventListener('change', (event) => {
    if (event.target.matches && event.target.matches('[data-action="toggle-codes"]')) {
      const section = event.target.closest('[data-section]');
      $$('[data-code-input]', section).forEach((input) => { input.type = event.target.checked ? 'text' : 'password'; });
    }
  });
}

async function validateConfiguration(scope, mode) {
  clearAllErrors(scope);
  let firstInvalid = null;
  const fail = (input, message) => { setFieldError(input, message); if (!firstInvalid) firstInvalid = input; };

  const contacts = [];
  const seenPhones = new Set();
  const rows = $$('[data-role="contact-row"]', scope);
  rows.forEach((row) => {
    const nameInput  = $('[data-field="contact-name"]', row);
    const phoneInput = $('[data-field="contact-phone"]', row);
    const relInput   = $('[data-field="contact-rel"]', row);
    const name = nameInput.value.trim();
    const phone = normalizePhone(phoneInput.value);

    if (name.length < 2) fail(nameInput, 'Enter a name (at least 2 characters).');
    if (!phoneInput.value.trim()) fail(phoneInput, 'Phone number is required.');
    else if (!isValidInternationalPhone(phone)) fail(phoneInput, 'Use international format with country code, e.g. +977 9800000000.');
    else if (seenPhones.has(phone)) fail(phoneInput, 'This number is already in your list.');
    else seenPhones.add(phone);

    contacts.push({ id: row.dataset.contactId || uid(), name, phone, relationship: relInput.value.trim() });
  });
  if (rows.length === 0) {
    const errorNode = $('[data-role="section-error"]', scope);
    if (errorNode) { errorNode.textContent = 'Add at least one trusted contact.'; errorNode.classList.remove('d-none'); }
    firstInvalid = firstInvalid || $('[data-action="add-contact"]', scope);
  }

  const services = {};
  $$('[data-service]', scope).forEach((input) => {
    const number = normalizePhone(input.value);
    if (!input.value.trim()) fail(input, 'A number is required.');
    else if (!isValidServiceNumber(number)) fail(input, 'Enter digits only (a leading + is allowed).');
    services[input.dataset.service] = number;
  });

  const messageInput = $('[data-field="message"]', scope);
  const emergencyMessage = messageInput.value.trim();
  if (emergencyMessage.length < 5) fail(messageInput, 'Enter an emergency message (at least 5 characters).');

  const required = mode === 'setup';
  const readPair = (codeField, confirmField, label) => {
    const codeInput = $('[data-field="' + codeField + '"]', scope);
    const confirmInput = $('[data-field="' + confirmField + '"]', scope);
    const code = codeInput.value.trim();
    const confirm = confirmInput.value.trim();
    if (!code && !confirm) {
      if (required) fail(codeInput, 'Enter the ' + label + '.');
      return { value: null, input: codeInput, confirmInput };
    }
    if (!code) { fail(codeInput, 'Enter the code first.'); return { value: null, input: codeInput, confirmInput }; }
    const formatError = validateCodeFormat(code);
    if (formatError) { fail(codeInput, formatError); return { value: null, input: codeInput, confirmInput }; }
    if (code !== confirm) { fail(confirmInput, 'The codes do not match.'); return { value: null, input: codeInput, confirmInput }; }
    return { value: code, input: codeInput, confirmInput };
  };

  const emergencyPair = readPair('emergencyCode', 'emergencyCodeConfirm', 'Emergency Activation Code');
  const configPair    = readPair('configCode', 'configCodeConfirm', 'Configuration Code');
  const newCodes = { emergency: emergencyPair.value, config: configPair.value };

  if (newCodes.emergency && newCodes.config) {
    if (newCodes.emergency === newCodes.config) fail(configPair.input, 'Must be different from the Emergency Activation Code.');
  } else if (mode === 'config' && state.config) {
    const sec = state.config.security;
    if (newCodes.emergency && !newCodes.config) {
      const h = await CodeVault.hash(newCodes.emergency, sec.salt, CodeVault.kindOf(sec.configHash));
      if (CodeVault.same(h, sec.configHash)) fail(emergencyPair.input, 'Must be different from your Configuration Code.');
    }
    if (newCodes.config && !newCodes.emergency) {
      const h = await CodeVault.hash(newCodes.config, sec.salt, CodeVault.kindOf(sec.emergencyHash));
      if (CodeVault.same(h, sec.emergencyHash)) fail(configPair.input, 'Must be different from your Emergency Activation Code.');
    }
  }

  return {
    valid: firstInvalid === null,
    firstInvalid,
    values: { contacts, services, emergencyMessage, newCodes },
  };
}

function wipeCodeFields(scope) {
  $$('[data-code-input]', scope).forEach((input) => { input.value = ''; input.type = 'password'; });
}

async function saveInitialSetup(event) {
  event.preventDefault();
  const form = $('#setupForm');
  const button = $('#setupSubmit');
  hideAlert('#setupAlert');
  button.disabled = true;
  try {
    const { valid, values, firstInvalid } = await validateConfiguration(form, 'setup');
    if (!valid) {
      showAlert('#setupAlert', 'danger', 'Please fix the highlighted fields and try again.');
      if (firstInvalid && firstInvalid.focus) firstInvalid.focus();
      return;
    }
    const kind = CodeVault.defaultKind();
    const salt = CodeVault.newSalt();
    const config = {
      version: 1,
      setupComplete: true,
      contacts: values.contacts,
      services: values.services,
      emergencyMessage: values.emergencyMessage,
      security: {
        salt,
        emergencyHash: await CodeVault.hash(values.newCodes.emergency, salt, kind),
        configHash: await CodeVault.hash(values.newCodes.config, salt, kind),
      },
      updatedAt: new Date().toISOString(),
    };
    if (!Store.saveConfig(config)) {
      showAlert('#setupAlert', 'danger', 'Could not save: this browser is blocking local storage.');
      return;
    }
    state.config = config;
    wipeCodeFields(form);
    $('#setupSections').replaceChildren();
    resetCalculator();
    renderCalculator();
    showView('calculator');
  } finally {
    button.disabled = false;
  }
}

async function saveConfigurationChanges(event) {
  event.preventDefault();
  const form = $('#configForm');
  const button = $('#configSaveBtn');
  hideAlert('#configAlert');
  button.disabled = true;
  try {
    const { valid, values, firstInvalid } = await validateConfiguration(form, 'config');
    if (!valid) {
      showAlert('#configAlert', 'danger', 'Some information is invalid. Nothing was saved. Check the highlighted fields.');
      if (firstInvalid) {
        const pane = firstInvalid.closest('.tab-pane');
        if (pane && window.bootstrap) {
          const tab = $('[data-bs-target="#' + pane.id + '"]');
          if (tab) window.bootstrap.Tab.getOrCreateInstance(tab).show();
        }
        if (firstInvalid.focus) firstInvalid.focus();
      }
      return;
    }

    const old = state.config;
    const security = Object.assign({}, old.security);
    if (values.newCodes.emergency) {
      security.emergencyHash = await CodeVault.hash(values.newCodes.emergency, security.salt, CodeVault.kindOf(old.security.emergencyHash));
    }
    if (values.newCodes.config) {
      security.configHash = await CodeVault.hash(values.newCodes.config, security.salt, CodeVault.kindOf(old.security.configHash));
    }
    if (security.emergencyHash === null || security.configHash === null) {
      showAlert('#configAlert', 'danger', 'Codes cannot be changed in this browser context (use HTTPS or localhost). Nothing was saved.');
      return;
    }

    const updated = Object.assign({}, old, {
      contacts: values.contacts,
      services: values.services,
      emergencyMessage: values.emergencyMessage,
      security,
      updatedAt: new Date().toISOString(),
    });
    if (!Store.saveConfig(updated)) {
      showAlert('#configAlert', 'danger', 'Could not save: this browser is blocking local storage.');
      return;
    }
    state.config = updated;
    wipeCodeFields(form);
    renderHelplines();
    renderManualSend();
    showAlert('#configAlert', 'success', 'Changes saved.', 5000);
  } finally {
    button.disabled = false;
  }
}

function persistTimer() {
  const t = state.timer;
  if (t.status === 'running' || t.status === 'expired') {
    Store.saveTimer({ status: t.status, endsAt: t.endsAt, durationMs: t.durationMs, autoAlert: t.autoAlert, autoAlertRan: t.autoAlertRan });
  } else {
    Store.clearTimer();
  }
}

function clearTimerHandles() {
  clearTimeout(timerHandles.expiry);
  clearInterval(timerHandles.tick);
  timerHandles.expiry = null;
  timerHandles.tick = null;
}

function scheduleTimer() {
  clearTimerHandles();
  const remaining = Math.max(0, state.timer.endsAt - Date.now());
  timerHandles.expiry = setTimeout(handleTimerExpired, remaining);
  timerHandles.tick = setInterval(renderTimer, 1000);
}

function startCheckInTimer(minutes, autoAlert) {
  const durationMs = minutes * 60 * 1000;
  state.timer = { status: 'running', endsAt: Date.now() + durationMs, durationMs, autoAlert: !!autoAlert, autoAlertRan: false };
  persistTimer();
  scheduleTimer();
  renderTimer();
}

function stopCheckInTimer() {
  clearTimerHandles();
  state.timer = { status: 'safe', endsAt: 0, durationMs: 0, autoAlert: state.timer.autoAlert, autoAlertRan: false };
  persistTimer();
  renderTimer();
}

function handleTimerExpired() {
  const t = state.timer;
  if (t.status !== 'running') return;
  if (Date.now() < t.endsAt - 500) { scheduleTimer(); return; }
  clearTimerHandles();
  t.status = 'expired';
  if (t.autoAlert) {
    t.autoAlertRan = true;
    activateEmergencyWorkflow('timer');
  }
  persistTimer();
  renderTimer();
}

function syncTimer() {
  const t = state.timer;
  if (t.status === 'running' && t.endsAt <= Date.now()) handleTimerExpired();
}

function restoreTimer() {
  const saved = Store.loadTimer();
  if (!saved || (saved.status !== 'running' && saved.status !== 'expired')) return;
  state.timer = {
    status: saved.status,
    endsAt: Number(saved.endsAt) || 0,
    durationMs: Number(saved.durationMs) || 0,
    autoAlert: saved.autoAlert !== false,
    autoAlertRan: !!saved.autoAlertRan,
  };
  if (state.timer.status === 'running') {
    if (state.timer.endsAt <= Date.now()) handleTimerExpired();
    else scheduleTimer();
  }
}

function formatCountdown(ms) {
  const total = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
}

function renderTimer() {
  const t = state.timer;
  const stateName = t.status;
  $$('[data-show-in]').forEach((node) => {
    node.classList.toggle('d-none', node.dataset.showIn.split(' ').indexOf(stateName) === -1);
  });
  const readout = $('#timerReadout');
  if (readout && t.status === 'running') readout.textContent = formatCountdown(t.endsAt - Date.now());
  const note = $('#timerExpiredNote');
  if (note && t.status === 'expired') {
    note.textContent = t.autoAlertRan
      ? 'The emergency alert workflow was started automatically. Check "Alert activity" below to see what actually happened.'
      : 'Automatic alerting was turned off for this check-in. Use the button below to run the alert workflow.';
  }
}

function renderHelplines() {
  const list = $('#helplineList');
  if (!list || !state.config) return;
  list.replaceChildren();
  EMERGENCY_SERVICES.forEach((service) => {
    const number = state.config.services[service.key] || service.defaultNumber;
    const clean = normalizePhone(number);
    const valid = isValidServiceNumber(clean);
    list.appendChild(el('li', { class: 'list-group-item d-flex align-items-center justify-content-between gap-3 px-0' }, [
      el('div', {}, [
        el('div', { class: 'fw-semibold', text: service.label }),
        el('div', { class: 'text-body-secondary', text: number }),
      ]),
      el('a', {
        class: 'btn btn-success px-4' + (valid ? '' : ' disabled'),
        href: valid ? 'tel:' + clean : '#',
        'aria-label': 'Call ' + service.label + ' ' + number,
        text: 'Call',
      }),
    ]));
  });
}

function renderManualSend() {
  const list = $('#manualList');
  const note = $('#manualNote');
  if (!list || !state.config) return;
  list.replaceChildren();
  const prepared = state.lastPrepared;
  const text = prepared ? prepared.fullMessage : state.config.emergencyMessage;
  note.textContent = prepared
    ? 'Opens your own SMS or WhatsApp app with the message from the most recent alert (kept in memory only, cleared when the page reloads). You must tap Send yourself.'
    : 'No alert has run in this session, so this uses your saved message without a location. You must tap Send yourself.';

  state.config.contacts.forEach((contact) => {
    list.appendChild(el('div', { class: 'border rounded-3 p-2 d-flex flex-wrap align-items-center justify-content-between gap-2' }, [
      el('div', {}, [
        el('div', { class: 'fw-semibold', text: contact.name }),
        el('div', { class: 'small text-body-secondary', text: contact.phone }),
      ]),
      el('div', { class: 'btn-group btn-group-sm' }, [
        el('a', { class: 'btn btn-outline-primary', href: NotificationService.buildSmsLink(contact.phone, text), text: 'SMS' }),
        el('a', { class: 'btn btn-outline-success', href: NotificationService.buildWhatsAppLink(contact.phone, text), target: '_blank', rel: 'noopener noreferrer', text: 'WhatsApp' }),
        el('a', { class: 'btn btn-outline-secondary', href: 'tel:' + contact.phone, text: 'Call' }),
      ]),
    ]));
  });
}

function renderActivityLog() {
  const list = $('#activityList');
  if (!list) return;
  list.replaceChildren();
  const entries = ActivityLog.list();
  if (entries.length === 0) {
    list.appendChild(el('li', { class: 'list-group-item px-0 small text-body-secondary', text: 'No alerts have run yet.' }));
    return;
  }
  entries.forEach((entry) => {
    list.appendChild(el('li', { class: 'list-group-item px-0 small' }, [
      el('div', { class: 'fw-semibold', text: new Date(entry.at).toLocaleString() + ' · ' + (TRIGGER_TEXT[entry.trigger] || entry.trigger) }),
      el('div', { text: 'Location: ' + (GPS_TEXT[entry.gps] || entry.gps) }),
      el('div', { text: 'Delivery: ' + (DELIVERY_TEXT[entry.delivery] || entry.delivery) }),
    ]));
  });
}

async function refreshLocationStatus() {
  const out = $('#locationStatus');
  if (!out) return;
  let text = 'Location permission: unknown.';
  if (!('geolocation' in navigator)) text = 'This browser does not support location.';
  else if (window.isSecureContext === false) text = 'Location needs HTTPS or localhost.';
  else if (navigator.permissions && navigator.permissions.query) {
    try {
      const status = await navigator.permissions.query({ name: 'geolocation' });
      text = 'Location permission: ' + status.state + '.';
    } catch (_) {  }
  }
  if (state.view === 'config') out.textContent = text;
}

async function testLocationPermission() {
  const button = $('#locationTestBtn');
  const out = $('#locationStatus');
  button.disabled = true;
  out.textContent = 'Checking…';
  const result = await getCurrentLocation();
  out.textContent = 'Result: ' + (GPS_TEXT[result.status] || result.status) + '.';
  button.disabled = false;
}

function updateBackendNotice() {
  const notice = $('#backendNotice');
  if (!notice) return;
  if (NotificationService.isConfigured()) {
    notice.className = 'alert alert-info small';
    notice.textContent = 'A backend endpoint is configured. Alerts are posted to it, but this page cannot confirm that messages were actually delivered.';
  } else {
    notice.className = 'alert alert-warning small';
    notice.textContent = 'Prototype mode: no notification backend is connected, so the emergency code prepares an alert but does NOT send any SMS or WhatsApp message. See "Send manually" below, and call a helpline if you are in danger.';
  }
}

function showView(name) {
  state.view = name;
  ['setup', 'calculator', 'config'].forEach((viewName) => {
    const node = $('#view-' + viewName);
    const active = viewName === name;
    node.classList.toggle('d-none', !active);
    if (active) {
      node.classList.remove('view-enter');
      void node.offsetWidth;
      node.classList.add('view-enter');
    }
  });
  document.body.classList.toggle('is-calculator', name === 'calculator');
  document.title = name === 'setup' ? 'Set up' : 'Calculator';
  window.scrollTo(0, 0);
  if (name === 'calculator') { renderCalculator(); }
}

function checkFirstTimeSetup() {
  return !isConfigComplete(state.config);
}

function loadSavedSettings() {
  const stored = Store.loadConfig();
  state.config = isConfigComplete(stored) ? stored : null;
}

function openSetupMode() {
  const target = $('#setupSections');
  target.replaceChildren();
  const draft = { contacts: [{}], services: {}, emergencyMessage: '' };
  ['contacts', 'services', 'message', 'codes'].forEach((name) => mountSection(target, name, 'setup', draft));
  hideAlert('#setupAlert');
  showView('setup');
}

function openConfigurationMode() {
  if (!state.config) return;
  clearConfigurationUI();
  const cfg = state.config;
  mountSection($('#cfgPaneContacts'), 'contacts', 'config', cfg);
  mountSection($('#cfgPaneServices'), 'services', 'config', cfg);
  mountSection($('#cfgPaneMessage'),  'message',  'config', cfg);
  mountSection($('#cfgPaneCodes'),    'codes',    'config', cfg);
  if (window.bootstrap) {
    const first = $('[data-bs-target="#cfgPaneContacts"]');
    if (first) window.bootstrap.Tab.getOrCreateInstance(first).show();
  }
  showView('config');
  updateBackendNotice();
  renderHelplines();
  renderManualSend();
  renderActivityLog();
  renderTimer();
  refreshLocationStatus();
}

function clearConfigurationUI() {
  ['#cfgPaneContacts', '#cfgPaneServices', '#cfgPaneMessage', '#cfgPaneCodes',
   '#helplineList', '#manualList', '#activityList'].forEach((selector) => {
    const node = $(selector);
    if (node) node.replaceChildren();
  });
  const status = $('#locationStatus');
  if (status) status.textContent = '';
  hideAlert('#configAlert');
}

function returnToCalculator() {
  clearConfigurationUI();
  resetCalculator();
  showView('calculator');
}

function bindConfigEvents() {
  $('#quickExitBtn').addEventListener('click', returnToCalculator);
  $('#configForm').addEventListener('submit', saveConfigurationChanges);

  $('#timerStartBtn').addEventListener('click', () => {
    startCheckInTimer(Number($('#timerDuration').value), $('#timerAutoAlert').checked);
  });
  $('#timerSafeBtn').addEventListener('click', stopCheckInTimer);
  $('#timerDismissBtn').addEventListener('click', stopCheckInTimer);
  $('#timerSendAlertBtn').addEventListener('click', async () => {
    const button = $('#timerSendAlertBtn');
    button.disabled = true;
    showAlert('#configAlert', 'info', 'Running the alert workflow…');
    const entry = await activateEmergencyWorkflow('timer-manual');
    if (entry) showAlert('#configAlert', entry.delivery === 'accepted' ? 'info' : 'warning', DELIVERY_TEXT[entry.delivery] || 'Done.');
    else hideAlert('#configAlert');
    button.disabled = false;
  });

  $('#locationTestBtn').addEventListener('click', testLocationPermission);
  $('#activityClearBtn').addEventListener('click', () => {
    ActivityLog.clear();
    state.lastPrepared = null;
    renderActivityLog();
    renderManualSend();
  });
}

function initializeApp() {
  bindCalculatorEvents();
  bindSettingsForm('setupForm', 'setup');
  bindSettingsForm('configForm', 'config');
  $('#setupForm').addEventListener('submit', saveInitialSetup);
  bindConfigEvents();

  window.addEventListener('online', retryPendingNotification);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) syncTimer(); });

  loadSavedSettings();
  if (checkFirstTimeSetup()) openSetupMode();
  else showView('calculator');
  restoreTimer();
}

document.addEventListener('DOMContentLoaded', initializeApp);
