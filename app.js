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
const WT = ['So', 'Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa'];
function esc(s) { return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function zahl(x) { return x === '' || x === null || x === undefined ? '' : String(x).replace('.', ','); }
function zahlAus(s) { const m = String(s === undefined || s === null ? '' : s).replace(/\s/g, '').replace(/\.(?=\d{3}(\D|$))/g, '').replace(',', '.').replace('−', '-').match(/[+-]?\d+(\.\d+)?/); return m ? Number(m[0]) : NaN; }
function std(n) { return (Math.round(n * 100) / 100).toFixed(2).replace('.', ',') + ' Std.'; }
function toast(t) { const el = $('toast'); el.textContent = t; el.hidden = false; clearTimeout(toastZeit); toastZeit = setTimeout(() => { el.hidden = true; }, 3000); }
function ansicht(name) {
  for (const id of ['start', 'login', 'inhalt']) $(id).hidden = id !== name;
  const drin = name === 'inhalt';
  $('leiste').hidden = !drin; $('ab').hidden = !drin;
}
function seiteZeigen(name) {
  for (const s of ['uebersicht', 'dienste', 'rechner']) $('s-' + s).hidden = s !== name;
  document.querySelectorAll('#leiste button').forEach(b => b.classList.toggle('aktiv', b.dataset.seite === name));
  window.scrollTo(0, 0);
}
function wert(el, text) { const m = String(text).match(/^(.*?)\s*(Std\.|€)$/); el.innerHTML = m ? esc(m[1]) + '<small>' + esc(m[2]) + '</small>' : esc(text); }
function breite(el, anteil) { el.style.width = Math.max(0, Math.min(100, anteil * 100)) + '%'; }

// Text wie „Arbeit WG (30.11. 12:00 bis 01.12. 12:00)“ in Titel, Zeit und Datum zerlegen.
function dienstInfo(x, jahr) {
  const t = String(x.datum).match(/(\d\d)\.(\d\d)\./);
  const ende = t ? new Date(jahr, Number(t[2]) - 1, Number(t[1])) : null;
  const m = String(x.text).match(/^(.*?)\s*\((\d\d)\.(\d\d)\.\s*(\d\d:\d\d)\s*bis\s*(\d\d)\.(\d\d)\.\s*(\d\d:\d\d)\)\s*$/);
  let titel = String(x.text) || 'Dienst', zeit = '', beginn = ende;
  if (m) {
    titel = m[1] || 'Dienst';
    const monat = Number(m[3]), j = ende && monat > ende.getMonth() + 1 ? jahr - 1 : jahr;
    beginn = new Date(j, monat - 1, Number(m[2]));
    zeit = m[2] === m[5] && m[3] === m[6] ? m[4] + ' – ' + m[7] + ' Uhr' : m[4] + ' Uhr bis ' + WT[(beginn.getDay() + 1) % 7] + '. ' + m[7] + ' Uhr';
    if (!(m[2] === m[5] && m[3] === m[6]) && ende && (ende - beginn) / 864e5 > 1.5) zeit = m[4] + ' Uhr bis ' + m[5] + '.' + m[6] + '. ' + m[7] + ' Uhr';
  }
  const heute = new Date(); heute.setHours(0, 0, 0, 0);
  const lage = !ende ? '' : ende < heute ? 'vorbei' : (beginn <= heute && heute <= ende) ? 'heute' : '';
  return { titel, zeit, beginn, lage };
}

function chips(x) {
  const c = [];
  if (x.plus !== '' && x.plus !== undefined) { const n = Number(x.plus); c.push('<span class="chip ' + (n < 0 ? 'minus' : 'plus') + '">' + (n > 0 ? '+' : '') + esc(zahl(n)) + ' Std.</span>'); }
  if (x.ein && x.ein !== 'Nein') c.push('<span class="chip ein">Eingesprungen</span>');
  if (x.pause !== '' && x.pause !== undefined) c.push('<span class="chip">Pause ' + esc(zahl(x.pause)) + '</span>');
  if (x.notiz) c.push('<span class="chip">' + esc(x.notiz.length > 28 ? x.notiz.slice(0, 27) + '…' : x.notiz) + '</span>');
  return c.length ? '<div class="chips">' + c.join('') + '</div>' : '';
}

function dienstKarte(x, i, info, offen) {
  const w = (v, t) => '<label><input type="radio" name="ein" value="' + v + '"' + ((x.ein || '') === v || (!v && (!x.ein || x.ein === 'Nein')) ? ' checked' : '') + '>' + t + '</label>';
  return '<div class="d ' + info.lage + (offen ? ' offen' : '') + '" data-i="' + i + '">' +
    '<div class="kopfzeile"><div class="datum"><span>' + (info.beginn ? WT[info.beginn.getDay()] : '') + '</span><b>' + (info.beginn ? info.beginn.getDate() : '') + '</b></div>' +
    '<div class="info"><div class="t">' + esc(info.titel) + '</div>' + (info.zeit ? '<div class="z">' + esc(info.zeit) + '</div>' : '') + chips(x) + '</div>' +
    '<div class="pfeil"><svg><use href="#i-pfeil"/></svg></div></div>' +
    '<form data-i="' + i + '">' +
    '<label>Plus- oder Minusstunden</label><input inputmode="decimal" name="plus" placeholder="z. B. 1,5 oder -2" value="' + esc(zahl(x.plus)) + '">' +
    '<div class="schnell"><button type="button" data-plus="-1">−1</button><button type="button" data-plus="-0.5">−0,5</button><button type="button" data-plus="0.5">+0,5</button><button type="button" data-plus="1">+1</button></div>' +
    '<label>Eingesprungen</label><div class="wahl">' + w('', 'Nein') + w('Werktag', 'Werktag') + w('Wochenende/Feiertag', 'Wochenende') + '</div>' +
    '<label>Notiz</label><input name="notiz" value="' + esc(x.notiz) + '">' +
    '<button type="submit">Speichern</button></form></div>';
}

function zeigen(d, alt) {
  D = d;
  ansicht('inhalt');
  const monatsname = String(d.monat || '').split(' ')[0], jahr = Number((String(d.monat).match(/\d{4}/) || [new Date().getFullYear()])[0]);
  $('kopf').textContent = d.monat + ' · Stand ' + d.stand;
  $('status').innerHTML = alt
    ? '<div class="status alt">Letzter Stand, wird aktualisiert …</div>'
    : '<div class="status ' + (d.ok ? 'ok' : 'fehler') + '">' + esc(d.ergebnis || 'Noch kein Abgleich') + '</div>';

  $('held-l').textContent = 'Auszahlung ' + monatsname;
  $('netto').textContent = d.netto; $('brutto').textContent = d.brutto; $('zuschlaege').textContent = d.zuschlaege;

  wert($('konto'), d.konto);
  const pm = String(d.plusMinus || ''), pmn = zahlAus(pm);
  $('pm').textContent = pm; $('pm').className = 'pille' + (isNaN(pmn) ? '' : pmn < 0 ? ' minus' : ' plus');
  wert($('ueb'), d.ueberstunden);

  const az = zahlAus(d.arbeitszeit), soll = zahlAus(d.soll);
  wert($('az'), d.arbeitszeit); $('soll').textContent = 'Soll ' + d.soll;
  if (az >= 0 && soll > 0) {
    breite($('az-balken'), az / soll); $('az-balken').classList.toggle('ueber', az > soll);
    $('az-text').textContent = az >= soll ? std(az - soll) + ' über dem Soll' : 'noch ' + std(soll - az) + ' bis zum Soll';
  } else { breite($('az-balken'), 0); $('az-text').textContent = ''; }

  const u = String(d.urlaub || '').match(/(\d+)\s*genommen.*?Rest\s*(-?\d+)\s*von\s*(\d+)/);
  if (u) {
    const gen = Number(u[1]), rest = Number(u[2]), ges = Number(u[3]);
    $('urlaub').textContent = rest + (rest === 1 ? ' Tag übrig' : ' Tage übrig');
    $('urlaub-von').textContent = 'Anspruch ' + ges + ' Tage';
    breite($('urlaub-balken'), ges ? gen / ges : 0);
    $('urlaub-text').textContent = gen + ' genommen';
  } else { $('urlaub').textContent = d.urlaub; $('urlaub-von').textContent = ''; breite($('urlaub-balken'), 0); $('urlaub-text').textContent = ''; }

  // Dienste
  const offen = [...document.querySelectorAll('.d.offen')].map(x => x.dataset.i);
  const liste = (d.dienste || []).map((x, i) => ({ x, i, info: dienstInfo(x, jahr) }));
  const kommend = liste.filter(e => e.info.lage !== 'vorbei'), vorbei = liste.filter(e => e.info.lage === 'vorbei').reverse();
  $('dienste-titel').textContent = 'Dienste im ' + monatsname;
  $('dienste').innerHTML = !liste.length ? '<div class="k leer">Noch keine Dienste in diesem Monat.</div>' :
    (kommend.length ? '<div class="gruppe">Heute und demnächst</div>' + kommend.map(e => dienstKarte(e.x, e.i, e.info, offen.includes(String(e.i)))).join('') : '') +
    (vorbei.length ? '<div class="gruppe">Vorbei</div>' + vorbei.map(e => dienstKarte(e.x, e.i, e.info, offen.includes(String(e.i)))).join('') : '');

  const n = kommend[0];
  $('naechster').innerHTML = n ? '<div class="titel-klein">' + (n.info.lage === 'heute' ? 'Heute' : 'Nächster Dienst') + '</div>' +
    '<div class="k naechst" id="zuDiensten"><div class="datum"><span>' + (n.info.beginn ? WT[n.info.beginn.getDay()] : '') + '</span><b>' + (n.info.beginn ? n.info.beginn.getDate() : '') + '</b></div>' +
    '<div class="mitte-text"><div class="t"><b>' + esc(n.info.titel) + '</b></div><div class="u">' + esc(n.info.zeit || n.x.datum) + '</div></div><svg><use href="#i-pfeil"/></svg></div>' : '';

  const h = (d.hinweise || []).slice(0, 5);
  $('hinweise').innerHTML = h.length ? '<div class="titel-klein">Hinweise</div>' + h.map(x => '<div class="hinw">' + esc(x) + '</div>').join('') : '';

  if (!$('ed').value) { const t = new Date(); $('ed').value = t.getFullYear() + '-' + String(t.getMonth() + 1).padStart(2, '0') + '-' + String(t.getDate()).padStart(2, '0'); }
}

function ladeZeigen() {
  ansicht('inhalt');
  $('status').innerHTML = '<div class="status alt">Wird geladen …</div>';
  for (const id of ['netto', 'brutto', 'zuschlaege', 'konto', 'ueb', 'az', 'urlaub']) { $(id).textContent = '0000'; $(id).classList.add('skelett'); }
}
function skelettWeg() { document.querySelectorAll('.skelett').forEach(e => e.classList.remove('skelett')); }

function merken(d) { try { localStorage.setItem(SPEICHER + '.daten', JSON.stringify(d)); } catch (e) {} }

async function laden() {
  try {
    const d = await anfrage('daten');
    skelettWeg(); merken(d); zeigen(d, false);
  } catch (e) { behandeln(e); }
}

function behandeln(e) {
  if (e instanceof Gesperrt) { abmelden(); $('loginFehler').textContent = e.message; return; }
  if (D) { $('status').innerHTML = '<div class="status fehler">' + esc(e.message) + '</div>'; }
  else { skelettWeg(); ansicht('login'); $('loginFehler').textContent = e.message; }
}

function abmelden() {
  localStorage.removeItem(SPEICHER + '.schluessel');
  localStorage.removeItem(SPEICHER + '.daten');
  S = null; D = null;
  $('pw').value = '';
  $('kopf').textContent = '\u00a0';
  seiteZeigen('uebersicht');
  ansicht('login');
}

function ergebnisZeigen(z) {
  const rows = z.filter(r => r[0] || r[1]), haupt = rows.find(r => /^Mehr brutto/i.test(String(r[0])));
  $('erg').innerHTML = '<div class="ergebnis">' +
    (haupt ? '<div class="held"><div class="held-l">' + esc(haupt[0]) + '</div><div class="held-w">' + esc(haupt[1]) + '</div></div>' : '') +
    '<div class="liste">' + rows.filter(r => r !== haupt).map(r => r[1] === '' || r[1] === undefined
      ? '<div class="r leer2">' + esc(r[0]) + '</div>'
      : '<div class="r"><span>' + esc(r[0]) + '</span><b>' + esc(r[1]) + '</b></div>').join('') + '</div></div>';
  if (!haupt) $('erg').querySelector('.liste').style.borderRadius = 'var(--r)';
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
    merken(d); zeigen(d, false); seiteZeigen('uebersicht');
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

$('leiste').addEventListener('click', ev => { const b = ev.target.closest('button[data-seite]'); if (b) seiteZeigen(b.dataset.seite); });
$('naechster').addEventListener('click', ev => {
  if (!ev.target.closest('#zuDiensten')) return;
  seiteZeigen('dienste');
  const k = $('dienste').querySelector('.d:not(.vorbei)'); if (k) k.scrollIntoView({ block: 'center' });
});

$('dienste').addEventListener('click', ev => {
  const s = ev.target.closest('button[data-plus]');
  if (s) {
    const inp = s.form.plus, alt = zahlAus(inp.value), neu = Math.round(((isNaN(alt) ? 0 : alt) + Number(s.dataset.plus)) * 100) / 100;
    inp.value = neu === 0 ? '' : zahl(neu); return;
  }
  const k = ev.target.closest('.kopfzeile');
  if (k) k.parentElement.classList.toggle('offen');
});
$('dienste').addEventListener('submit', async ev => {
  ev.preventDefault();
  const f = ev.target, x = D.dienste[Number(f.dataset.i)], b = f.querySelector('button[type=submit]');
  b.disabled = true; b.textContent = 'Wird gespeichert …';
  try {
    const d = await anfrage('speichern', { kennung: x.kennung, text: x.text, plus: f.plus.value, notiz: f.notiz.value, ein: f.ein.value });
    f.parentElement.classList.remove('offen');
    merken(d); zeigen(d, false); toast('Gespeichert');
  } catch (e) { b.disabled = false; b.textContent = 'Speichern'; behandeln(e); if (!(e instanceof Gesperrt)) toast(e.message); }
});

$('rechner').addEventListener('submit', async ev => {
  ev.preventDefault();
  const b = $('rechnerBtn'); b.disabled = true;
  $('erg').innerHTML = '<div class="warten">Wird gerechnet …</div>';
  try { ergebnisZeigen(await anfrage('rechnen', { datum: $('ed').value, von: $('ev').value, bis: $('eb').value, nummer: $('en').value })); }
  catch (e) { $('erg').innerHTML = ''; behandeln(e); if (!(e instanceof Gesperrt)) toast(e.message); }
  finally { b.disabled = false; }
});

$('ab').addEventListener('click', async () => {
  const b = $('ab'); if (b.disabled) return;
  b.disabled = true; b.classList.add('dreht');
  try { const d = await anfrage('abgleich'); merken(d); zeigen(d, false); toast('Abgleich fertig'); }
  catch (e) { behandeln(e); if (!(e instanceof Gesperrt)) toast(e.message); }
  finally { b.disabled = false; b.classList.remove('dreht'); }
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
  if (!D) ladeZeigen();
  laden();
})();
