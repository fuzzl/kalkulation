// Kalkulation – Handy-App
// Diese Seite enthält keine Daten. Sie fragt das Skript in deiner Tabelle ab, und zwar nur verschlüsselt:
// Schlüssel = PBKDF2-SHA256 aus deinem Passwort; Inhalt = HMAC-SHA256 im Zählermodus; Echtheit = HMAC-SHA256 über Nonce und Inhalt.
// Ohne dein Passwort kann niemand Anfragen stellen oder Antworten lesen, auch nicht mit dem Link.
'use strict';

const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const SPEICHER = 'kalkulation.v1';

// ---------- Verbindungsdaten aus dem Link (#e=…&s=…&r=…) ----------
function verbindungLesen(hash) {
  const h = new URLSearchParams((hash === undefined ? location.hash : hash).replace(/^#/, ''));
  let v = null;
  try { v = JSON.parse(localStorage.getItem(SPEICHER + '.verbindung')); } catch (e) {}
  const e = h.get('e'), s = h.get('s'), r = Number(h.get('r'));
  if (e && s && /^[A-Za-z0-9_-]{20,200}$/.test(e) && /^[A-Za-z0-9_-]{16,64}$/.test(s) && r >= 1000 && r <= 1000000) {
    if (!v || v.e !== e || v.s !== s || v.r !== r) {
      v = { e, s, r };
      localStorage.setItem(SPEICHER + '.verbindung', JSON.stringify(v));
      localStorage.removeItem(SPEICHER + '.schluessel');
      localStorage.removeItem(SPEICHER + '.daten');
    }
  }
  return v;
}

// ---------- Hilfen für Bytes ----------
function b64(bytes) { let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)); return btoa(s); }
function unb64(text) { const s = atob(text.replace(/-/g, '+').replace(/_/g, '/').replace(/\s/g, '') + '==='.slice((text.length + 3) % 4)); const b = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i); return b; }
function verbinde(...teile) { const n = teile.reduce((a, t) => a + t.length, 0), out = new Uint8Array(n); let p = 0; for (const t of teile) { out.set(t, p); p += t.length; } return out; }

// ---------- Schlüssel ----------
async function hmacSchluessel(raw) { return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']); }
async function hmac(k, daten) { return new Uint8Array(await crypto.subtle.sign('HMAC', k, daten)); }

async function ausPasswort(passwort, v) {
  const basis = await crypto.subtle.importKey('raw', enc.encode(passwort), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(v.s), iterations: v.r }, basis, 256);
  return new Uint8Array(bits);
}
async function teilschluessel(raw) {
  const k = await hmacSchluessel(raw);
  return { enc: await hmacSchluessel(await hmac(k, enc.encode('enc'))), mac: await hmacSchluessel(await hmac(k, enc.encode('mac'))) };
}

// ---------- Verschlüsseln / Entschlüsseln ----------
async function strom(k, nonce, laenge) {
  const out = new Uint8Array(Math.ceil(laenge / 32) * 32);
  const jobs = [];
  for (let i = 0; i * 32 < laenge; i++) {
    const z = new Uint8Array([(i >>> 24) & 255, (i >>> 16) & 255, (i >>> 8) & 255, i & 255]);
    jobs.push(hmac(k, verbinde(nonce, z)).then(b => out.set(b, i * 32)));
  }
  await Promise.all(jobs);
  return out.subarray(0, laenge);
}
async function verschluesseln(s, obj) {
  const pt = enc.encode(JSON.stringify(obj)), nonce = crypto.getRandomValues(new Uint8Array(16));
  const ks = await strom(s.enc, nonce, pt.length), ct = new Uint8Array(pt.length);
  for (let i = 0; i < pt.length; i++) ct[i] = pt[i] ^ ks[i];
  const tag = await hmac(s.mac, verbinde(nonce, ct));
  return b64(verbinde(nonce, ct, tag));
}
async function entschluesseln(s, text) {
  const b = unb64(text.trim());
  if (b.length < 48) throw new Error('Antwort unvollständig.');
  const nonce = b.subarray(0, 16), ct = b.subarray(16, b.length - 32), tag = b.subarray(b.length - 32);
  if (!await crypto.subtle.verify('HMAC', s.mac, tag, verbinde(nonce, ct))) throw new Error('Antwort ist nicht echt.');
  const ks = await strom(s.enc, nonce, ct.length), pt = new Uint8Array(ct.length);
  for (let i = 0; i < ct.length; i++) pt[i] = ct[i] ^ ks[i];
  return JSON.parse(dec.decode(pt));
}

// ---------- Anfrage an die Tabelle ----------
class Gesperrt extends Error {}
let V = null, S = null;

async function anfrage(aktion, parameter) {
  const body = await verschluesseln(S, { a: aktion, p: parameter || {}, t: Date.now() });
  let antwort;
  try {
    antwort = await fetch('https://script.google.com/macros/s/' + V.e + '/exec', {
      method: 'POST', body, redirect: 'follow', cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
      headers: { 'Content-Type': 'text/plain;charset=utf-8' }
    });
  } catch (e) { throw new Error('Keine Verbindung. Angezeigt wird der letzte Stand.'); }
  const text = (await antwort.text()).trim();
  if (text === 'nein') throw new Gesperrt('Passwort passt nicht (oder wurde in der Tabelle geändert).');
  if (!antwort.ok || text.startsWith('<')) throw new Error('Die Tabelle antwortet gerade nicht. Später noch einmal versuchen.');
  const r = await entschluesseln(S, text);
  if (!r.ok) throw new Error(r.f || 'Unbekannter Fehler.');
  return r.d;
}

// ---------- Anzeige ----------
let D = null, toastZeit = 0;
function esc(s) { return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function zahl(x) { return x === '' || x === null || x === undefined ? '' : String(x).replace('.', ','); }
function toast(t) { const el = $('toast'); el.textContent = t; el.hidden = false; clearTimeout(toastZeit); toastZeit = setTimeout(() => { el.hidden = true; }, 3500); }
function ansicht(name) { for (const id of ['start', 'login', 'inhalt']) $(id).hidden = id !== name; }

function zeigen(d, alt) {
  D = d;
  ansicht('inhalt');
  $('kopf').textContent = d.monat + ' · Stand ' + d.stand;
  $('status').innerHTML = alt
    ? '<div class="status alt">Gespeicherter Stand – wird aktualisiert …</div>'
    : '<div class="status ' + (d.ok ? 'ok' : 'fehler') + '">' + (d.ok ? '✓ ' : '⚠ ') + esc(d.ergebnis || 'Noch kein Abgleich') + '</div>';
  $('hinweise').innerHTML = (d.hinweise || []).slice(0, 5).map(h => '<div class="hinw">' + esc(h) + '</div>').join('');
  $('netto').textContent = d.netto;
  $('brutto').textContent = 'Brutto ' + d.brutto + ' · Zuschläge ' + d.zuschlaege;
  $('konto').textContent = d.konto; $('pm').textContent = d.plusMinus; $('urlaub').textContent = d.urlaub;
  $('az').textContent = d.arbeitszeit; $('soll').textContent = 'Soll ' + d.soll; $('ueb').textContent = d.ueberstunden;
  const offen = [...document.querySelectorAll('.d.offen')].map(x => x.dataset.i);
  $('dienste').innerHTML = d.dienste.length ? d.dienste.map((x, i) => {
    const info = [x.plus !== '' ? 'Plus/Minus ' + zahl(x.plus) + ' Std.' : '', x.pause !== '' ? 'Pause ' + zahl(x.pause) + ' Std.' : '', x.ein && x.ein !== 'Nein' ? 'eingesprungen' : '', x.notiz].filter(Boolean).join(' · ');
    return '<div class="d' + (offen.includes(String(i)) ? ' offen' : '') + '" data-i="' + i + '"><div class="kopfzeile"><div class="t">' + esc(x.datum) + ' ' + esc(x.text) + '</div><div class="s">' + esc(info || 'Tippen, um Plusstunden einzutragen') + '</div></div>' +
      '<form data-i="' + i + '"><label>Plus- oder Minusstunden (z. B. 1,5 oder -2)</label><input inputmode="decimal" name="plus" value="' + esc(zahl(x.plus)) + '">' +
      '<label>Eingesprungen</label><select name="ein"><option value="">nein</option><option' + (x.ein === 'Werktag' ? ' selected' : '') + '>Werktag</option><option' + (x.ein === 'Wochenende/Feiertag' ? ' selected' : '') + '>Wochenende/Feiertag</option></select>' +
      '<label>Notiz</label><input name="notiz" value="' + esc(x.notiz) + '"><button type="submit">Speichern</button></form></div>';
  }).join('') : '<div class="d"><div class="s">Noch keine Dienste in diesem Monat.</div></div>';
  if (!$('ed').value) { const t = new Date(); $('ed').value = t.getFullYear() + '-' + String(t.getMonth() + 1).padStart(2, '0') + '-' + String(t.getDate()).padStart(2, '0'); }
}

function merken(d) { try { localStorage.setItem(SPEICHER + '.daten', JSON.stringify(d)); } catch (e) {} }

async function laden() {
  try {
    const d = await anfrage('daten');
    merken(d); zeigen(d, false);
  } catch (e) { behandeln(e); }
}

function behandeln(e) {
  if (e instanceof Gesperrt) { abmelden(); $('loginFehler').textContent = e.message; return; }
  if (D) { $('status').innerHTML = '<div class="status fehler">⚠ ' + esc(e.message) + '</div>'; }
  else { ansicht('login'); $('loginFehler').textContent = e.message; }
}

function abmelden() {
  localStorage.removeItem(SPEICHER + '.schluessel');
  localStorage.removeItem(SPEICHER + '.daten');
  S = null; D = null;
  $('pw').value = '';
  $('kopf').textContent = '\u00a0';
  ansicht('login');
}

// ---------- Ereignisse ----------
$('loginForm').addEventListener('submit', async ev => {
  ev.preventDefault();
  const b = $('loginBtn'); b.disabled = true; b.textContent = 'Wird geprüft …'; $('loginFehler').textContent = '';
  try {
    const raw = await ausPasswort($('pw').value, V);
    S = await teilschluessel(raw);
    const d = await anfrage('daten');
    localStorage.setItem(SPEICHER + '.schluessel', b64(raw));
    merken(d); zeigen(d, false);
    $('pw').value = '';
  } catch (e) {
    S = null;
    $('loginFehler').textContent = e instanceof Gesperrt ? 'Das Passwort stimmt nicht.' : e.message;
  } finally { b.disabled = false; b.textContent = 'Entsperren'; }
});

$('linkForm').addEventListener('submit', ev => {
  ev.preventDefault();
  const t = $('link').value.trim(), i = t.indexOf('#');
  V = i >= 0 ? verbindungLesen(t.slice(i)) : null;
  if (!V) { $('linkFehler').textContent = 'Das ist nicht der Link aus „Handy-App einrichten“.'; return; }
  $('linkFehler').textContent = '';
  ansicht('login');
});
$('dienste').addEventListener('click', ev => {
  const k = ev.target.closest('.kopfzeile');
  if (k) k.parentElement.classList.toggle('offen');
});
$('dienste').addEventListener('submit', async ev => {
  ev.preventDefault();
  const f = ev.target, x = D.dienste[Number(f.dataset.i)], b = f.querySelector('button');
  b.disabled = true; b.textContent = 'Wird gespeichert …';
  try {
    const d = await anfrage('speichern', { kennung: x.kennung, text: x.text, plus: f.plus.value, notiz: f.notiz.value, ein: f.ein.value });
    f.parentElement.classList.remove('offen');
    merken(d); zeigen(d, false); toast('Gespeichert');
  } catch (e) { b.disabled = false; b.textContent = 'Speichern'; behandeln(e); if (!(e instanceof Gesperrt)) toast(e.message); }
});
$('rechner').addEventListener('submit', async ev => {
  ev.preventDefault();
  $('erg').textContent = 'Wird gerechnet …';
  try {
    const z = await anfrage('rechnen', { datum: $('ed').value, von: $('ev').value, bis: $('eb').value, nummer: $('en').value });
    $('erg').innerHTML = '<table>' + z.filter(r => r[0] || r[1]).map(r => '<tr><td>' + esc(r[0]) + '</td><td>' + esc(r[1]) + '</td></tr>').join('') + '</table>';
  } catch (e) { $('erg').textContent = ''; behandeln(e); if (!(e instanceof Gesperrt)) toast(e.message); }
});
$('ab').addEventListener('click', async () => {
  const b = $('ab'); b.disabled = true; b.textContent = 'Gleiche ab …';
  try { const d = await anfrage('abgleich'); merken(d); zeigen(d, false); toast('Abgleich fertig'); }
  catch (e) { behandeln(e); if (!(e instanceof Gesperrt)) toast(e.message); }
  finally { b.disabled = false; b.textContent = 'Jetzt mit Kalender abgleichen'; }
});
$('abmelden').addEventListener('click', () => { if (confirm('Auf diesem Handy abmelden? Beim nächsten Öffnen fragt die App wieder nach dem Passwort.')) abmelden(); });
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && S && D) laden(); });

// ---------- Start ----------
(async function start() {
  if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  V = verbindungLesen();
  if (!V) { ansicht('start'); return; }
  const raw = localStorage.getItem(SPEICHER + '.schluessel');
  if (!raw) { ansicht('login'); return; }
  S = await teilschluessel(unb64(raw));
  try { const alt = JSON.parse(localStorage.getItem(SPEICHER + '.daten')); if (alt) zeigen(alt, true); } catch (e) {}
  if (!D) { ansicht('inhalt'); $('status').innerHTML = '<div class="status alt">Wird geladen …</div>'; }
  laden();
})();
