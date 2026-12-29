// Kalkulation – Handy-App
// Diese Seite enthält keine Daten. Sie fragt das Skript in deiner Tabelle ab, und zwar nur verschlüsselt:
// Schlüssel = PBKDF2-SHA256 aus deinem Passwort; Inhalt = HMAC-SHA256 im Zählermodus; Echtheit = HMAC-SHA256 über Nonce und Inhalt.
// Ohne dein Passwort kann niemand Anfragen stellen oder Antworten lesen, auch nicht mit dem Link.
'use strict';

const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const SPEICHER = 'kalkulation.v1';

// ---------- Verbindungsdaten aus dem Link (#e=…&s=…&r=…) ----------
// Ein altes App-Symbol bringt bei jedem Start seinen alten Link mit. Ersetzte Links merkt sich die App deshalb und übergeht sie,
// außer man fügt sie selbst ein (dann ist hash angegeben).
function linkTeile(hash) {
  const h = new URLSearchParams(hash.replace(/^#/, '')), e = h.get('e'), s = h.get('s'), r = Number(h.get('r'));
  return e && s && /^[A-Za-z0-9_-]{20,200}$/.test(e) && /^[A-Za-z0-9_-]{16,64}$/.test(s) && r >= 1000 && r <= 1000000 ? { e, s, r } : null;
}
function gemerkt(name) { try { return JSON.parse(localStorage.getItem(SPEICHER + name)); } catch (e) { return null; } }
function verbindungLesen(hash) {
  const v = gemerkt('.verbindung'), neu = linkTeile(hash === undefined ? location.hash : hash), alte = gemerkt('.alteLinks') || [];
  if (!neu) return hash === undefined ? v : null;
  if (v && v.e === neu.e && v.s === neu.s && v.r === neu.r) return v;
  if (v && hash === undefined && alte.includes(neu.s)) return v;
  if (v) localStorage.setItem(SPEICHER + '.alteLinks', JSON.stringify(alte.filter(s => s !== neu.s && s !== v.s).concat(v.s).slice(-20)));
  localStorage.setItem(SPEICHER + '.verbindung', JSON.stringify(neu));
  for (const x of ['.schluessel', '.daten', '.fin', '.spar']) localStorage.removeItem(SPEICHER + x);
  return neu;
}
// Neuer Link in einem schon offenen Fenster: Der Browser lädt dann nicht von selbst neu.
window.addEventListener('hashchange', () => { if (linkTeile(location.hash)) location.reload(); });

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
let toastAktion = null;
function toast(t, aktion) {
  const el = $('toast'), k = $('toast-knopf');
  $('toast-text').textContent = t; toastAktion = aktion || null; k.hidden = !aktion; el.hidden = false;
  clearTimeout(toastZeit); toastZeit = setTimeout(() => { el.hidden = true; toastAktion = null; }, aktion ? 7000 : 3000);
}
function ansicht(name) {
  for (const id of ['start', 'login', 'inhalt']) $(id).hidden = id !== name;
  const drin = name === 'inhalt';
  $('leiste').hidden = !drin; $('ab').hidden = !drin; $('plus').hidden = !drin;
}
const SEITEN = ['finanzen', 'erspartes', 'arbeit'];
function seiteZeigen(name) {
  for (const s of SEITEN) $('s-' + s).hidden = s !== name;
  if (name === 'finanzen') finOeffnen();
  if (name === 'erspartes') spOeffnen();
  document.querySelectorAll('#leiste button').forEach(b => b.classList.toggle('aktiv', b.dataset.seite === name));
  $('titel').textContent = { finanzen: 'Finanzen', erspartes: 'Erspartes', arbeit: 'Arbeit' }[name];
  punktMalen();
  window.scrollTo(0, 0);
}
// Kopfzeile bekommt beim Scrollen einen Glas-Hintergrund, wie bei iOS.
window.addEventListener('scroll', () => $('kopfbereich').classList.toggle('glas', window.scrollY > 4), { passive: true });
// Farbiger Punkt neben dem Stand: orange = wird aktualisiert, grün = aktuell, rot = Problem (Text steht dann darunter).
// Jede Seite hat ihren eigenen Zustand, angezeigt wird der offene Reiter.
const zustaende = {};
function punkt(seite, zustand, text) { zustaende[seite] = { zustand, text }; punktMalen(); }
function punktMalen() {
  const seite = SEITEN.find(s => !$('s-' + s).hidden), { zustand, text } = zustaende[seite] || { zustand: 'laedt' }, p = $('punkt');
  const kurz = { laedt: 'Wird aktualisiert', ok: 'Aktuell', fehler: 'Problem' }[zustand];
  p.className = 'punkt ' + zustand; p.title = text || kurz; p.setAttribute('aria-label', p.title);
  $('kopf').textContent = seite === 'arbeit' && D ? String(D.monat || '').split(' ')[0] + ' · Stand ' + D.stand : kurz;
}
function wert(el, text) { const m = String(text).match(/^(.*?)\s*(Std\.|€)$/); el.innerHTML = m ? esc(m[1]) + '<small>' + esc(m[2]) + '</small>' : esc(text); }
function breite(el, anteil) { el.style.width = Math.max(0, Math.min(100, anteil * 100)) + '%'; }

// Text wie „Arbeit WG (30.11. 12:00 bis 01.12. 12:00)“ in Titel, Zeit und Datum zerlegen.
function dienstInfo(x, jahr) {
  const t = String(x.datum).match(/(\d\d)\.(\d\d)\./);
  const ende = t ? new Date(jahr, Number(t[2]) - 1, Number(t[1])) : null;
  const m = String(x.text).match(/^(.*?)\s*\((\d\d)\.(\d\d)\.\s*(\d\d:\d\d)\s*bis\s*(\d\d)\.(\d\d)\.\s*(\d\d:\d\d)\)\s*$/);
  let titel = String(x.text) || 'Zusätzlicher Tag', zeit = '', beginn = ende;
  if (m) {
    titel = m[1] || 'Dienst';
    const monat = Number(m[3]), j = ende && monat > ende.getMonth() + 1 ? jahr - 1 : jahr;
    beginn = new Date(j, monat - 1, Number(m[2]));
    zeit = m[2] === m[5] && m[3] === m[6] ? m[4] + ' – ' + m[7] + ' Uhr' : m[4] + ' Uhr bis ' + WT[(beginn.getDay() + 1) % 7] + '. ' + m[7] + ' Uhr';
    if (!(m[2] === m[5] && m[3] === m[6]) && ende && (ende - beginn) / 864e5 > 1.5) zeit = m[4] + ' Uhr bis ' + m[5] + '.' + m[6] + '. ' + m[7] + ' Uhr';
  } else {
    // Dienst an einem Tag: „Arbeit Team (10:00 bis 14:00)“
    const k = String(x.text).match(/^(.*?)\s*\((\d\d:\d\d)\s*bis\s*(\d\d:\d\d)\)\s*$/);
    if (k) { titel = k[1] || 'Dienst'; zeit = k[2] + ' – ' + k[3] + ' Uhr'; }
  }
  const heute = new Date(); heute.setHours(0, 0, 0, 0);
  const lage = !ende ? '' : ende < heute ? 'vorbei' : (beginn <= heute && heute <= ende) ? 'heute' : '';
  return { titel, zeit, beginn, lage };
}

function chips(x) {
  const c = [];
  if (x.plus !== '' && x.plus !== undefined) { const n = Number(x.plus); c.push('<span class="chip ' + (n < 0 ? 'minus' : 'plus') + '">' + (n > 0 ? '+' : '') + esc(zahl(n)) + ' Std.</span>'); }
  if (x.ein && x.ein !== 'Nein') c.push('<span class="chip ein">Eingesprungen</span>');
  c.push('<span class="chip">Pause ' + esc(x.pause === '' || x.pause === undefined ? '0' : zahl(x.pause)) + '</span>');
  const r = rufLesen(x.notiz), n = r.notiz;
  if (r.da) c.push('<span class="chip">Rufbereitschaft</span>');
  if (n) c.push('<span class="chip">' + esc(n.length > 28 ? n.slice(0, 27) + '…' : n) + '</span>');
  return c.length ? '<div class="chips">' + c.join('') + '</div>' : '';
}

// ----- Rufbereitschaft (selten): steht als Text in der Notiz, in der App hinter einer kleinen Zeile zum Aufklappen -----
const RUF = /\s*[·;,]?\s*Rufbereitschaft\s+(\d{1,2}:\d\d)\s*(?:bis|–|-)\s*(\d{1,2}:\d\d)(?:\s*Uhr)?(?:,?\s*Einsatz\s+(\d{1,2}:\d\d)\s*(?:bis|–|-)\s*(\d{1,2}:\d\d)(?:\s*Uhr)?)?/i;
function rufLesen(notiz) {
  const t = String(notiz || ''), m = t.match(RUF), z = x => x ? x.padStart(5, '0') : '';
  return m ? { da: true, notiz: t.replace(RUF, '').trim(), von: z(m[1]), bis: z(m[2]), evon: z(m[3]), ebis: z(m[4]) } : { da: false, notiz: t, von: '', bis: '', evon: '', ebis: '' };
}
// Nur bei Diensten über Nacht, bei kurzen Terminen gibt es keine Rufbereitschaft.
function rufHtml(x) {
  if (!x.kennung || !/\(\d\d\.\d\d\. \d\d:\d\d bis \d\d\.\d\d\. \d\d:\d\d\)\s*$/.test(String(x.text))) return '';
  const r = rufLesen(x.notiz), paar = (a, b, v, w, l) => '<div class="ruf-zeit"><span>' + l + '</span><input type="time" name="' + a + '" aria-label="' + l + ' von" value="' + v + '"><span>bis</span><input type="time" name="' + b + '" aria-label="' + l + ' bis" value="' + w + '"></div>';
  return '<details class="ruf"' + (r.da ? ' open' : '') + '><summary>War Rufbereitschaft dabei?</summary>' + paar('rvon', 'rbis', r.von, r.bis, 'Rufbereitschaft') + paar('evon', 'ebis', r.evon, r.ebis, 'Davon Einsatz') +
    '<p>Einsatz mit Weg, nur wenn du losmusstest.</p></details>';
}
// Notiz und Rufbereitschaft aus dem Formular zusammensetzen. null = Angabe unvollständig.
function rufNotiz(f) {
  const n = f.notiz.value.trim();
  if (!f.rvon) return n;
  const a = f.rvon.value, b = f.rbis.value, c = f.evon.value, e = f.ebis.value;
  if (!a && !b && !c && !e) return n;
  if (!a || !b) { toast('Bitte bei der Rufbereitschaft von und bis eintragen.'); return null; }
  if (!c !== !e) { toast('Bitte beim Einsatz von und bis eintragen.'); return null; }
  return (n ? n + ' · ' : '') + 'Rufbereitschaft ' + a + ' bis ' + b + (c ? ', Einsatz ' + c + ' bis ' + e : '');
}

// ----- Dienste des Monats (Tippen auf „Arbeitszeit“) -----
function diensteListe(d) {
  const jahr = Number((String(d.monat).match(/\d{4}/) || [new Date().getFullYear()])[0]);
  const liste = (d.dienste || []).map((x, i) => ({ x, i, info: dienstInfo(x, jahr) }));
  return { kommend: liste.filter(e => e.info.lage !== 'vorbei'), vorbei: liste.filter(e => e.info.lage === 'vorbei').reverse(), danach: diensteDanach(d) };
}
// Dienste des nächsten Monats, nur zum Ansehen: Eintragen geht erst, wenn der Monat läuft. Ältere Skripte schicken sie nicht mit.
function diensteDanach(d) {
  const n = d.naechsterMonat, jahr = n && Number((String(n.monat).match(/\d{4}/) || [])[0]);
  return jahr ? (n.dienste || []).map(x => ({ x, i: -1, info: dienstInfo(x, jahr) })) : [];
}
function dienstZeile({ x, i, info }) {
  return '<div class="r dienst ' + info.lage + (i < 0 ? '">' : ' tipp" role="button" tabindex="0" data-dienst="' + i + '">') + '<div class="datum"><span>' + (info.beginn ? WT[info.beginn.getDay()] : '') + '</span><b>' + (info.beginn ? info.beginn.getDate() : '') + '</b></div>' +
    '<div class="mitte-text"><div>' + esc(info.titel) + '</div>' + (info.zeit ? '<div class="m">' + esc(info.zeit) + '</div>' : '') + chips(x) + '</div>' + (i < 0 ? '' : '<svg><use href="#i-pfeil"/></svg>') + '</div>';
}
let vorbeiOffen = false;   // bleibt beim Auffrischen und nach dem Bearbeiten so, wie man es aufgeklappt hat
let diensteOffen = false;
function diensteOeffnen() {
  if (!D) return;
  const { kommend, vorbei, danach } = diensteListe(D);
  const teil = (titel, l) => l.length ? '<div class="titel-klein">' + titel + '</div><div class="liste-k blatt-liste">' + l.map(dienstZeile).join('') + '</div>' : '';
  blattAuf('Dienste',
    (teil('Heute und demnächst', kommend) + (danach.length ? teil(esc(String(D.naechsterMonat.monat).split(' ')[0]), danach) : '') + (vorbei.length ? '<details class="frueher" id="dienste-vorbei"' + (vorbeiOffen ? ' open' : '') + '><summary>Vorbei (' + vorbei.length + ')</summary><div class="liste-k blatt-liste">' + vorbei.map(dienstZeile).join('') + '</div></details>' : '') || '<p class="st-text">Noch keine Dienste in diesem Monat.</p>') +
    '<button type="button" class="abbr" data-zu>Fertig</button>', null);
  const v = $('dienste-vorbei'); if (v) v.addEventListener('toggle', () => { vorbeiOffen = v.open; });
  diensteOffen = true;
}

function zeigen(d, alt) {
  D = d;
  ansicht('inhalt');
  const monatsname = String(d.monat || '').split(' ')[0];
  $('status').innerHTML = !alt && !d.ok ? '<div class="status fehler">' + esc(d.ergebnis || 'Noch kein Abgleich') + '</div>' : '';
  punkt('arbeit', alt ? 'laedt' : d.ok ? 'ok' : 'fehler', alt ? '' : d.ergebnis);
  // Punkt am Reiter, wenn dort etwas zu tun ist oder der Abgleich nicht klappt.
  const zuTun = (d.offen || []).length > 0 || !!d.abschluss || (!alt && !d.ok);
  $('arbeit-offen').hidden = !zuTun; $('leiste').querySelector('[data-seite=arbeit]').setAttribute('aria-label', zuTun ? 'Arbeit, etwas ist offen' : 'Arbeit');

  $('held-l').textContent = 'Auszahlung ' + monatsname;
  $('netto').textContent = d.netto; $('brutto').textContent = d.brutto; $('zuschlaege').textContent = d.zuschlaege;

  wert($('konto'), d.konto);
  const pm = String(d.plusMinus || ''), pmn = zahlAus(pm);
  $('pm').textContent = pm; $('pm').className = 'pille' + (isNaN(pmn) ? '' : pmn < 0 ? ' minus' : ' plus');
  wert($('ueb'), d.ueberstunden); $('ueb-karte').classList.toggle('tippbar', !!d.stunden);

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
    const geplant = (String(d.urlaub).match(/(\d+)\s*geplant/) || [])[1];
    $('urlaub-text').textContent = gen + ' genommen' + (geplant ? ' · ' + geplant + ' geplant' : '');
  } else { $('urlaub').textContent = d.urlaub; $('urlaub-von').textContent = ''; breite($('urlaub-balken'), 0); $('urlaub-text').textContent = ''; }
  $('urlaub-karte').classList.toggle('tippbar', !!d.urlaubsplan);

  const l = diensteListe(d), n = l.kommend[0] || l.danach[0];
  $('naechster').innerHTML = n ? '<div class="titel-klein">' + (n.info.lage === 'heute' ? 'Heute' : 'Nächster Dienst') + '</div>' +
    '<div class="k naechst" id="zuDiensten" role="button" tabindex="0"><div class="datum"><span>' + (n.info.beginn ? WT[n.info.beginn.getDay()] : '') + '</span><b>' + (n.info.beginn ? n.info.beginn.getDate() : '') + '</b></div>' +
    '<div class="mitte-text"><div class="t"><b>' + esc(n.info.titel) + '</b></div><div class="u">' + esc(n.info.zeit || n.x.datum) + '</div></div><svg><use href="#i-pfeil"/></svg></div>' : '';

  aufgabenZeigen(d);
  stundenAuffrischen();
  const h = (d.hinweise || []).slice(0, 5);
  // Hinweise zum Aufklappen, damit sie die Seite nicht dauerhaft füllen. Offen bleibt, was offen war.
  const warOffen = !!document.querySelector('#hinweise details[open]');
  $('hinweise').innerHTML = h.length ? '<details class="hinw-gruppe"' + (warOffen ? ' open' : '') + '><summary><span>Hinweise</span><span class="anzahl">' + h.length +
    '</span><svg><use href="#i-pfeil"/></svg></summary>' + h.map(x => '<div class="hinw">' + esc(x) + '</div>').join('') + '</details>' : '';

}

// ----- Aufgaben oben im Reiter „Arbeit“: Dienste prüfen, Monat abschließen -----
function aufgabenZeigen(d) {
  const o = d.offen || [], a = d.abschluss;
  let h = '';
  if (o.length) h += '<div class="titel-klein zeile-sb"><span>Dienst prüfen</span><span>' + o.length + (o.length === 1 ? ' offen' : ' offen') + '</span></div>' +
    '<div class="liste-k aufgabe">' + o.slice(0, 6).map((x, i) => '<div class="r"><div class="mitte-text"><div>' + esc(dienstTitel(x.text)) + '</div><div class="m">' + esc(x.datum) + '</div></div>' +
      '<div class="aufg-knoepfe"><button type="button" class="neben" data-bearbeiten="' + i + '">Ändern</button><button type="button" data-passt="' + i + '">Passt so</button></div></div>').join('') +
    (o.length > 1 ? '<button type="button" class="alle" data-allepasst>Alle ' + o.length + ' passen so</button>' : '') + '</div>';
  if (a) h += '<div class="titel-klein">Monat abschließen</div><div class="k abschluss"><div class="zeile-sb"><b>' + esc(a.monat) + '</b><span class="u">' +
    (a.abrechnung !== '' ? 'Abrechnung ' + euro(a.abrechnung) : 'Abrechnung da?') + '</span></div><div class="u">Netto berechnet ' + (a.netto === '' ? '–' : euro(a.netto)) +
    ' · Stundenkonto ' + esc(a.konto) + '</div><button type="button" data-abschliessen>Abschließen</button></div>';
  $('aufgaben').innerHTML = h;
}
function dienstTitel(text) { return String(text || '').replace(/\s*\(.*$/, '') || 'Dienst'; }
$('aufgaben').addEventListener('click', ev => {
  const o = (D && D.offen) || [], b = ev.target.closest('button');
  if (!b) return;
  const weg = kennungen => d => { d.offen = (d.offen || []).filter(x => !kennungen.includes(x.kennung)); };
  if (b.dataset.passt !== undefined) { const k = o[Number(b.dataset.passt)].kennung; sofort('dienst', 'bestaetigen', { kennungen: [k] }, 'Bestätigt', weg([k])); }
  else if (b.dataset.allepasst !== undefined) { const ks = o.map(x => x.kennung); sofort('dienst', 'bestaetigen', { kennungen: ks }, ks.length + ' Dienste bestätigt', weg(ks)); }
  else if (b.dataset.bearbeiten !== undefined) offenBearbeiten(o[Number(b.dataset.bearbeiten)]);
  else if (b.dataset.abschliessen !== undefined) abschlussOeffnen(D.abschluss);
});
function offenWeg(d, kennung) { if (kennung) d.offen = (d.offen || []).filter(x => x.kennung !== kennung); }
function offenBearbeiten(x) { dienstBearbeiten(x, ''); }
function dienstFinden(d, x) { return (d.dienste || []).find(z => x.kennung ? z.kennung === x.kennung : !z.kennung && z.text === x.text && (z.tag || '') === (x.tag || '')); }
// Plusstunden, Einspringen und Notiz zu einem Dienst. aus = 'stunden' oder 'dienste': Danach geht es dorthin zurück.
function dienstBearbeiten(x, aus) {
  const ein = x.ein && x.ein !== 'Nein' ? x.ein : '', hat = x.plus !== '' && x.plus !== undefined;
  const w = (v, t) => '<label><input type="radio" name="ein" value="' + v + '"' + (ein === v ? ' checked' : '') + '>' + t + '</label>';
  const senden = (plus, notiz, einNeu, text) => {
    sofort('dienst', 'speichern', { kennung: x.kennung, text: x.text, tag: x.tag || '', plus, notiz, ein: einNeu }, text, d => {
      offenWeg(d, x.kennung);
      const y = dienstFinden(d, x);
      if (!y) return;
      y.plus = plus === '' ? '' : zahlAus(plus); y.notiz = notiz; y.ein = einNeu;
      if (!x.kennung && plus === '' && !notiz && !einNeu && (y.pause === '' || y.pause === undefined)) d.dienste.splice(d.dienste.indexOf(y), 1);
      stundenRechnen(d);
    });
    if (aus) (aus === 'dienste' ? diensteOeffnen : stundenOeffnen)();
  };
  blattAuf((dienstTitel(x.text) || 'Zusätzlicher Tag') + ' · ' + x.datum,
    '<div class="hinweis-fest">' + (x.text ? esc(x.text) + ' · ' : '') + 'Pause ' + esc(x.pause === '' || x.pause === undefined ? '0' : zahl(x.pause)) + ' Std.' + '</div>' +
    '<label for="o-plus">Plus- oder Minusstunden</label><input id="o-plus" inputmode="decimal" name="plus" autocomplete="off" placeholder="z. B. 1,5 oder -2" value="' + esc(zahl(x.plus)) + '">' + SCHNELL +
    '<label>Eingesprungen</label><div class="wahl">' + w('', 'Nein') + w('Werktag', 'Werktag') + w('Wochenende/Feiertag', 'Wochenende') + '</div>' +
    '<label for="o-notiz">Notiz</label><input id="o-notiz" name="notiz" maxlength="200" autocomplete="off" value="' + esc(rufLesen(x.notiz).notiz) + '">' + rufHtml(x) +
    '<div class="knoepfe"><button type="button" class="abbr" ' + (aus ? 'data-' + aus + '>Zurück' : 'data-zu>Abbrechen') + '</button><button type="submit">Speichern</button></div>' +
    (aus && hat ? '<button type="button" class="loeschen" data-leeren>Stunden entfernen</button>' : ''),
    knopf => {
      const f = $('blatt-form'), plus = f.plus.value.trim();
      if (plus && isNaN(zahlAus(plus))) { toast('Bitte bei den Stunden eine Zahl eintragen.'); return; }
      if (plus && Math.abs(zahlAus(plus)) > 24) { toast('Bitte höchstens 24 Stunden eintragen.'); return; }
      const notiz = rufNotiz(f);
      if (notiz === null) return;
      senden(plus, notiz, f.ein.value, 'Gespeichert');
    });
  const l = $('blatt-form').querySelector('[data-leeren]');
  // Bei einem Dienst bleibt die Notiz stehen, ein zusätzlicher Tag verschwindet ganz.
  if (l) l.addEventListener('click', () => senden('', x.kennung ? x.notiz || '' : '', x.kennung ? ein : '', 'Stunden entfernt'));
}

// ----- Stunden-Übersicht (Tippen auf „Überstunden“) -----
const SCHNELL = '<div class="schnell"><button type="button" data-plus="-1">−1</button><button type="button" data-plus="-0.5">−0,5</button><button type="button" data-plus="0.5">+0,5</button><button type="button" data-plus="1">+1</button></div>';
function rund2(n) { return Math.round(n * 100) / 100; }
function stdVz(n) { const r = rund2(n); return (r > 0 ? '+' : r < 0 ? '−' : '') + std(Math.abs(r)); }
// Alles, was sich aus Ist, Soll, Übertrag und den eigenen Einträgen ergibt. Gleiche Rechnung wie im Gehaltsrechner.
function stundenWerte(d) {
  const s = d.stunden, liste = d.dienste || [], n = x => Number(x) || 0;
  const plus = rund2(liste.reduce((a, x) => a + n(x.plus), 0)), pausen = rund2(liste.reduce((a, x) => a + n(x.pause), 0));
  const ist = s.zettel !== '' ? s.zettel : n(s.kalender), ohne = rund2(s.vortrag + ist - s.soll);
  return { plus, pausen, ist, diff: rund2(ist - s.soll), ohne, konto: s.fest !== '' ? s.fest : rund2(ohne + plus + pausen) };
}
function stundenRechnen(d) {
  if (!d.stunden || (d.stunden.zettel === '' && d.stunden.kalender === '')) return;
  const w = stundenWerte(d), extra = w.plus + w.pausen, pm = rund2(w.diff + extra);
  d.ueberstunden = std(extra); d.arbeitszeit = std(w.ist + extra); d.konto = std(w.konto); d.plusMinus = (pm >= 0 ? '+' : '') + std(pm);
}
let stundenOffen = false;
function stundenOeffnen() {
  const d = D, s = d && d.stunden;
  if (!s) { toast('Bitte einmal oben rechts abgleichen.'); return; }
  const w = stundenWerte(d), name = String(d.monat).split(' ')[0], z = (l, v, k) => '<div class="r' + (k ? ' ' + k : '') + '"><span>' + esc(l) + '</span><b>' + esc(v) + '</b></div>';
  const liste = (d.dienste || []).map((x, i) => ({ x, i })).filter(e => e.x.plus !== '' && e.x.plus !== undefined).sort((a, b) => String(a.x.tag).localeCompare(String(b.x.tag)));
  blattAuf('Stunden im ' + name,
    '<div class="liste-k blatt-liste">' + z('Ist laut Kalender', s.kalender === '' ? '–' : std(s.kalender), s.zettel !== '' ? 'ungenutzt' : '') +
      '<label class="r feld" for="st-ist"><span>Ist laut Stundenzettel</span><input id="st-ist" name="ist" data-ruhig inputmode="decimal" autocomplete="off" placeholder="eintragen" value="' + esc(s.zettel === '' ? '' : s.zettel.toFixed(2).replace('.', ',')) + '"' + (s.zu ? ' readonly' : '') + '></label></div>' +
    '<p class="st-text">' + (s.zettel !== '' ? 'Es zählt der Stundenzettel. Feld leeren, dann zählt wieder der Kalender.' : 'Es zählt der Kalender. Trägst du die Stunden vom Zettel ein, zählen sie stattdessen.') + '</p>' +
    '<button type="submit" id="st-sichern" hidden>Speichern</button>' +
    '<div class="titel-klein zeile-sb"><span>Deine Einträge</span><span>' + esc(stdVz(w.plus)) + '</span></div>' +
    '<div class="liste-k blatt-liste">' + liste.map(e => '<div class="r tipp" role="button" tabindex="0" data-eintrag="' + e.i + '"><div class="mitte-text"><div>' + esc(e.x.datum + ' ' + (e.x.text ? dienstTitel(e.x.text) : 'Zusätzlicher Tag')) + '</div>' +
      (e.x.notiz ? '<div class="m">' + esc(e.x.notiz) + '</div>' : '') + '</div><b class="' + (Number(e.x.plus) < 0 ? 'minus' : 'plus') + '">' + esc(stdVz(Number(e.x.plus))) + '</b><svg><use href="#i-pfeil"/></svg></div>').join('') +
      (s.zu ? '' : '<div class="r tipp neu" role="button" tabindex="0" data-neu>+ Stunden eintragen</div>') + '</div>' +
    '<div class="titel-klein">Stundenkonto</div>' +
    '<div class="liste-k blatt-liste">' + (s.fest !== '' ? z('Laut Zettel fest eingetragen', std(s.fest), 'gesamt') :
      z('Übertrag Vormonat', std(s.vortrag)) + z('Ist minus Soll (' + std(s.soll) + ')', stdVz(w.diff)) + z('Ohne deine Einträge', std(w.ohne), 'gesamt') +
      z('Deine Einträge', stdVz(w.plus)) + z('Pausen', stdVz(w.pausen)) + z('Ende ' + name, std(w.konto), 'gesamt')) + '</div>' +
    '<button type="button" class="abbr" data-zu>Fertig</button>',
    zettelSpeichern);
  stundenOffen = true;
}
// Kommt eine neue Antwort von der Tabelle, frischt sich die offene Liste oder Übersicht auf, außer man tippt gerade.
function stundenAuffrischen() {
  if (diensteOffen && !$('blatt').hidden) { const y = $('blatt').scrollTop; diensteOeffnen(); $('blatt').scrollTop = y; return; }
  if (!stundenOffen || $('blatt').hidden) return;
  const f = $('st-ist'); if (!f || f.value !== f.defaultValue || document.activeElement === f) return;
  const y = $('blatt').scrollTop; stundenOeffnen(); $('blatt').scrollTop = y;
}
function zettelSpeichern() {
  const t = $('st-ist').value.trim(), n = zahlAus(t);
  if ($('st-ist').value === $('st-ist').defaultValue) { $('st-ist').blur(); return; }
  if (t && !(n > 0 && n <= 400)) { toast('Bitte die Ist-Stunden als Zahl eintragen, z. B. 144,80.'); return; }
  sofort('dienst', 'zettel', { ist: t === '' ? '' : String(n) }, t ? 'Stundenzettel gespeichert' : 'Es zählt wieder der Kalender', d => { d.stunden.zettel = t === '' ? '' : n; stundenRechnen(d); });
  stundenOeffnen();
}
// Erst den Dienst wählen, an dem die Stunden dazukommen, oder einen anderen Tag.
function stundenNeu() {
  const frei = (D.dienste || []).map((x, i) => ({ x, i })).filter(e => e.x.plus === '' || e.x.plus === undefined);
  blattAuf('Stunden eintragen',
    '<div class="liste-k blatt-liste">' + frei.map(e => '<div class="r tipp" role="button" tabindex="0" data-eintrag="' + e.i + '"><div class="mitte-text"><div>' + esc(e.x.datum + ' ' + dienstTitel(e.x.text)) + '</div></div><svg><use href="#i-pfeil"/></svg></div>').join('') +
    '<div class="r tipp neu" role="button" tabindex="0" data-anderer>Anderer Tag</div></div><button type="button" class="abbr" data-stunden>Zurück</button>', null);
}
function andererTag() {
  const h = new Date(), iso = t => h.getFullYear() + '-' + String(h.getMonth() + 1).padStart(2, '0') + '-' + String(t).padStart(2, '0');
  blattAuf('Anderer Tag',
    '<label for="x-tag">Datum</label><input id="x-tag" name="tag" type="date" required min="' + iso(1) + '" max="' + iso(new Date(h.getFullYear(), h.getMonth() + 1, 0).getDate()) + '" value="' + iso(h.getDate()) + '">' +
    '<label for="x-text">Bezeichnung</label><input id="x-text" name="text" data-ruhig maxlength="80" autocomplete="off" placeholder="z. B. Team">' +
    '<label for="x-plus">Plus- oder Minusstunden</label><input id="x-plus" name="plus" inputmode="decimal" autocomplete="off" placeholder="z. B. 1,5 oder -2">' + SCHNELL +
    '<label for="x-notiz">Notiz</label><input id="x-notiz" name="notiz" data-ruhig maxlength="200" autocomplete="off">' +
    '<div class="knoepfe"><button type="button" class="abbr" data-stunden>Zurück</button><button type="submit">Speichern</button></div>',
    () => {
      const f = $('blatt-form'), n = zahlAus(f.plus.value), tag = f.tag.value, text = f.text.value.trim() || 'Zusätzlicher Tag', notiz = f.notiz.value;
      if (!n || Math.abs(n) > 24) { toast('Bitte Stunden zwischen −24 und 24 eintragen.'); return; }
      const t = tag.split('-').map(Number), dt = new Date(t[0], t[1] - 1, t[2]);
      sofort('dienst', 'extra', { tag, text, plus: String(n), notiz }, 'Gespeichert', d => {
        d.dienste.push({ kennung: '', text, tag, datum: WT[dt.getDay()] + '. ' + tag.slice(8) + '.' + tag.slice(5, 7) + '.', plus: n, pause: '', notiz, ein: '' }); stundenRechnen(d);
      });
      stundenOeffnen();
    });
}
$('ueb-karte').addEventListener('click', stundenOeffnen);
$('az-karte').addEventListener('click', () => { vorbeiOffen = false; diensteOeffnen(); });
// Urlaub laut Kalender: je Zeitraum [von, bis, Urlaubstage].
function urlaubOeffnen() {
  if (!D) return;
  if (!D.urlaubsplan) { toast('Bitte einmal oben rechts abgleichen.'); return; }
  const heute = isoTag(new Date()), jahr = heute.slice(0, 4), tage = n => n + (n === 1 ? ' Tag' : ' Tage');
  const datum = (t, mitJahr) => { const [j, m, d] = t.split('-').map(Number); return WT[new Date(j, m - 1, d).getDay()] + '. ' + t.slice(8) + '.' + t.slice(5, 7) + '.' + (mitJahr ? j : ''); };
  const zeile = ([von, bis, n]) => '<div class="r"><div><div>' + esc(von === bis ? datum(von, true) : datum(von) + ' – ' + datum(bis, true)) + '</div>' +
    (bis >= heute ? '<div class="m">' + (von <= heute ? 'läuft gerade' : 'geplant') + '</div>' : '') + '</div><b>' + tage(n) + '</b></div>';
  const plan = D.urlaubsplan, vom = j => plan.filter(x => x[0].slice(0, 4) === j), jahre = [...new Set([jahr, ...plan.map(x => x[0].slice(0, 4))])].sort();
  const teil = j => '<div class="titel-klein zeile-sb"><span>' + j + '</span><span>' + tage(vom(j).reduce((a, x) => a + x[2], 0)) + '</span></div><div class="liste-k blatt-liste">' +
    (vom(j).map(zeile).join('') || '<div class="r"><div class="m">Noch kein Urlaub eingetragen.</div></div>') + '</div>';
  const frueher = jahre.filter(j => j < jahr).reverse();
  blattAuf('Urlaub',
    jahre.filter(j => j >= jahr).map(teil).join('') +
    (frueher.length ? '<details class="frueher"><summary>Frühere Jahre</summary>' + frueher.map(teil).join('') + '</details>' : '') +
    '<p class="st-text">Aus deinem Google Kalender. Gezählt werden nur Arbeitstage, keine Wochenenden und Feiertage.</p>' +
    '<button type="button" class="abbr" data-zu>Fertig</button>', null);
}
$('urlaub-karte').addEventListener('click', urlaubOeffnen);
$('blatt-form').addEventListener('click', ev => {
  const e = ev.target.closest('[data-eintrag],[data-neu],[data-anderer],[data-stunden],[data-dienst],[data-dienste]');
  if (!e) return;
  if (e.dataset.eintrag !== undefined) dienstBearbeiten(D.dienste[Number(e.dataset.eintrag)], 'stunden');
  else if (e.dataset.dienst !== undefined) dienstBearbeiten(D.dienste[Number(e.dataset.dienst)], 'dienste');
  else if (e.dataset.dienste !== undefined) diensteOeffnen();
  else if (e.dataset.neu !== undefined) stundenNeu();
  else if (e.dataset.anderer !== undefined) andererTag();
  else stundenOeffnen();
  $('blatt').scrollTop = 0;
});
// Zeilen und Karte lassen sich auch mit der Tastatur öffnen.
document.addEventListener('keydown', ev => { if ((ev.key === 'Enter' || ev.key === ' ') && ev.target.matches('[role=button]')) { ev.preventDefault(); ev.target.click(); } });
$('blatt-form').addEventListener('input', ev => { if (ev.target.id === 'st-ist') $('st-sichern').hidden = ev.target.value === ev.target.defaultValue; });

function abschlussOeffnen(a) {
  if (!a) return;
  const zeile = (l, w) => '<div class="r"><span>' + esc(l) + '</span><b>' + esc(w) + '</b></div>';
  blattAuf(a.monat + ' abschließen',
    '<div class="liste-k blatt-liste">' + zeile('Brutto berechnet', a.brutto) + zeile('Netto berechnet', a.netto === '' ? '–' : euro(a.netto)) +
      zeile('Arbeitszeit', a.arbeitszeit) + zeile('Plus/Minus', a.plusMinus) + zeile('Stundenkonto', a.konto) + '</div>' +
    '<label for="a-netto">Netto laut Gehaltsabrechnung</label><input id="a-netto" name="netto" inputmode="decimal" autocomplete="off" placeholder="z. B. 2.435,24" value="' + esc(a.abrechnung === '' ? '' : zahl(a.abrechnung.toFixed(2))) + '">' +
    '<div class="u abw" id="a-abw"></div>' +
    '<div class="hinweis-fest">Danach ändert der Kalender ' + esc(a.monat) + (a.vorher ? ' und die ' + a.vorher + (a.vorher === 1 ? ' Monat' : ' Monate') + ' davor' : '') +
      ' nicht mehr. Wieder öffnen kannst du ihn in der Tabelle (Einstellungen, „Abgeschlossen bis“).</div>' +
    '<div class="knoepfe"><button type="button" class="abbr" data-zu>Abbrechen</button><button type="submit">Abschließen</button></div>',
    () => {
      const v = $('blatt-form').netto.value.trim();
      if (v && !(zahlAus(v) > 0)) { toast('Bitte das Netto als Betrag eintragen, z. B. 2.435,24.'); return; }
      sofort('dienst', 'abschliessen', { monat: a.key, netto: v === '' ? '' : String(zahlAus(v)) }, a.monat + ' abgeschlossen', d => { d.abschluss = null; });
    });
  abweichung(a);
}
function abweichung(a) {
  const f = $('blatt-form'), el = $('a-abw');
  if (!f || !el || !f.netto) return;
  const n = zahlAus(f.netto.value);
  if (isNaN(n) || a.netto === '') { el.textContent = ''; el.className = 'u abw'; return; }
  const diff = Math.round((n - a.netto) * 100) / 100;
  el.textContent = Math.abs(diff) <= 5 ? '✓ passt zur Berechnung' + (diff ? ' (' + (diff > 0 ? '+' : '') + euro(diff) + ')' : '') : (diff > 0 ? '+' : '') + euro(diff) + ' gegenüber der Berechnung, bitte prüfen';
  el.className = 'u abw ' + (Math.abs(diff) <= 5 ? 'gut' : 'pruefen');
}
$('blatt-form').addEventListener('input', ev => { if (ev.target.name === 'netto' && D && D.abschluss) abweichung(D.abschluss); });
$('blatt-form').addEventListener('click', ev => {
  const s = ev.target.closest('button[data-plus]');
  if (!s) return;
  const inp = s.form.plus, alt = zahlAus(inp.value), neu = Math.round(((isNaN(alt) ? 0 : alt) + Number(s.dataset.plus)) * 100) / 100;
  inp.value = neu === 0 ? '' : zahl(neu);
});

function ladeZeigen() {
  ansicht('inhalt');
  $('status').innerHTML = ''; punkt('arbeit', 'laedt');
  for (const id of ['netto', 'brutto', 'zuschlaege', 'konto', 'ueb', 'az', 'urlaub']) { $(id).textContent = '0000'; $(id).classList.add('skelett'); }
}
function skelettWeg(seite) { document.querySelectorAll('#s-' + seite + ' .skelett').forEach(e => e.classList.remove('skelett')); }

function merken(d) { try { localStorage.setItem(SPEICHER + '.daten', JSON.stringify(d)); } catch (e) {} }

async function laden() {
  try {
    if (laufend.dienst) return;
    const d = await anfrage('daten');
    skelettWeg('arbeit'); merken(d); if (!laufend.dienst) zeigen(d, false);
  } catch (e) { behandeln(e); }
}

function behandeln(e) {
  if (e instanceof Gesperrt) { abmelden(); $('loginFehler').textContent = e.message; return; }
  if (D) { $('status').innerHTML = '<div class="status fehler">' + esc(e.message) + '</div>'; punkt('arbeit', 'fehler', e.message); }
  else { skelettWeg('arbeit'); ansicht('login'); $('loginFehler').textContent = e.message; }
}

function abmelden() {
  localStorage.removeItem(SPEICHER + '.schluessel');
  localStorage.removeItem(SPEICHER + '.daten');
  localStorage.removeItem(SPEICHER + '.fin');
  localStorage.removeItem(SPEICHER + '.spar');
  S = null; D = null; F = null; P = null;
  $('pw').value = '';
  $('kopf').textContent = '\u00a0'; $('titel').textContent = 'Kalkulation';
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
    merken(d); zeigen(d, false); seiteZeigen('finanzen');
    $('pw').value = '';
  } catch (e) {
    S = null;
    $('loginFehler').textContent = e instanceof Gesperrt ? 'Passwort und Link passen nicht zusammen. Prüfe das Passwort. Stimmt es, ist der Link auf diesem Handy veraltet.' : e.message;
  } finally { b.disabled = false; b.textContent = 'Entsperren'; }
});

$('linkForm').addEventListener('submit', ev => {
  ev.preventDefault();
  const t = $('link').value.trim(), i = t.indexOf('#');
  const v = i >= 0 ? verbindungLesen(t.slice(i)) : null;
  if (!v) { $('linkFehler').textContent = 'Das ist nicht der vollständige Link. Er enthält ein # und steht in der Tabelle unter „Einstellungen“ bei „Handy-Ansicht“.'; return; }
  V = v; $('link').value = ''; $('linkFehler').textContent = ''; $('loginFehler').textContent = '';
  ansicht('login');
});

$('neuerLink').addEventListener('click', () => { ansicht('start'); $('link').focus(); });
$('pw-zeigen').addEventListener('change', ev => { $('pw').type = ev.target.checked ? 'text' : 'password'; });
$('verbinden').addEventListener('click', async () => {
  if (!V) return;
  const url = location.origin + location.pathname + '#e=' + V.e + '&s=' + V.s + '&r=' + V.r;
  try {
    if (navigator.share) { await navigator.share({ title: 'Kalkulation', url }); return; }
  } catch (e) { if (e.name === 'AbortError') return; }
  try { await navigator.clipboard.writeText(url); toast('Link kopiert'); }
  catch (e) { toast('Der Link ließ sich nicht teilen.'); }
});
$('leiste').addEventListener('click', ev => { const b = ev.target.closest('button[data-seite]'); if (b) seiteZeigen(b.dataset.seite); });
$('naechster').addEventListener('click', ev => { if (ev.target.closest('#zuDiensten')) { vorbeiOffen = false; diensteOeffnen(); } });

$('ab').addEventListener('click', async () => {
  const b = $('ab'); if (b.disabled) return;
  b.disabled = true; b.classList.add('dreht');
  try { const d = await anfrage('abgleich'); merken(d); zeigen(d, false); toast('Abgleich fertig'); }
  catch (e) { behandeln(e); if (!(e instanceof Gesperrt)) toast(e.message); }
  finally { b.disabled = false; b.classList.remove('dreht'); offenesLaden(); }
});
$('abmelden').addEventListener('click', () => { if (confirm('Auf diesem Handy abmelden? Beim nächsten Öffnen fragt die App wieder nach dem Passwort.')) abmelden(); });
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'visible' && S && D) { laden(); offenesLaden(); } });
function offenesLaden() { if (!$('s-finanzen').hidden) finLaden(); if (!$('s-erspartes').hidden) spLaden(); }
$('toast-knopf').addEventListener('click', () => { const a = toastAktion; $('toast').hidden = true; toastAktion = null; if (a) a(); });


// ---------- Sofort speichern ----------
// Die Änderung erscheint sofort; die Tabelle braucht für Speichern und Neuberechnen einige Sekunden.
// Deren Antwort ersetzt danach die vorläufige Anzeige. Schlägt es fehl, kommt der alte Stand zurück.
const laufend = { fin: 0, spar: 0, dienst: 0 };
const BEREICHE = {
  fin: { holen: () => F, zeigen: f => finZeigen(f, false), merken: f => finMerken(f), laden: () => finLaden() },
  spar: { holen: () => P, zeigen: p => spZeigen(p, false), merken: p => spMerken(p), laden: () => spLaden() },
  dienst: { holen: () => D, zeigen: d => zeigen(d, false), merken: d => merken(d), laden: () => laden() }
};
function kopie(x) { return JSON.parse(JSON.stringify(x)); }
async function sofort(bereich, aktion, parameter, text, lokal, rueckParameter) {
  const b = BEREICHE[bereich], vorher = b.holen(), neu = kopie(vorher);
  try { lokal(neu); } catch (e) { toast(e.message); return; }
  blattZu(); b.zeigen(neu); laufend[bereich]++;
  toast('Wird gespeichert …');
  try {
    const d = await anfrage(aktion, parameter);
    laufend[bereich]--; b.merken(d);
    if (!laufend[bereich]) b.zeigen(d);
    finNachSparen(bereich);
    toast(text, d.rueckId ? () => zuruecknehmen(bereich, d.rueckId, rueckParameter) : null);
  } catch (e) {
    laufend[bereich]--;
    if (e instanceof Gesperrt) { behandeln(e); return; }
    if (!laufend[bereich]) { b.zeigen(vorher); b.laden(); }
    toast('Nicht gespeichert: ' + e.message);
  }
}
// Sparraten stehen auch in den Finanzen: Ist der Reiter beim Ende des Speicherns schon offen, wird er neu geladen.
async function finNachSparen(bereich) {
  if (bereich !== 'spar') return;
  while (finLaeuft) await new Promise(r => setTimeout(r, 200));
  if (!$('s-finanzen').hidden) finLaden();
}
async function zuruecknehmen(bereich, id, extra) {
  const b = BEREICHE[bereich];
  laufend[bereich]++; toast('Wird rückgängig gemacht …');
  try { const d = await anfrage('rueckgaengig', Object.assign({ id }, extra || {})); laufend[bereich]--; b.merken(d); if (!laufend[bereich]) b.zeigen(d); finNachSparen(bereich); toast('Rückgängig gemacht'); }
  catch (e) { laufend[bereich]--; if (e instanceof Gesperrt) behandeln(e); else toast(e.message); }
}
function spSofort(parameter, text, lokal) { sofort('spar', 'topf', parameter, text, lokal, { bereich: 'spar' }); }
function topfLoeschen(i) {
  const t = P && P.toepfe[i]; if (!t || t.fest) return;
  spSofort({ modus: 'loeschen', id: t.id }, '„' + t.name + '“ gelöscht', k => k.toepfe.splice(i, 1));
}

// ---------- Wischen nach links zum Löschen ----------
// Löschbare Zeilen stecken in einer Hülle; darunter liegt die rote Löschen-Fläche.
// Kurz wischen: Löschen-Taste bleibt offen. Weit wischen: wird sofort gelöscht (mit Rückgängig).
const WISCH_BREIT = 92;
let wischOffen = null, wischSperre = 0;
function wischHuelle(loeschbar, html, karte) {
  if (!loeschbar) return html;
  return '<div class="wisch' + (karte ? ' karte' : '') + '"><div class="wisch-rot"><button type="button" class="wisch-knopf" aria-label="Löschen"><svg><use href="#i-muell"/></svg><span>Löschen</span></button></div>' + html + '</div>';
}
function wischTeile(z) { return [z.querySelector('.wisch-vorn'), z.querySelector('.wisch-knopf')]; }
function wischSchliessen(z) {
  const [v, k] = wischTeile(z); v.style.transform = ''; k.style.width = ''; z.classList.remove('weit');
  if (wischOffen === z) wischOffen = null;
}
function wischWeg(z, loeschen) {
  const [v, k] = wischTeile(z);
  if (wischOffen === z) wischOffen = null;
  z.classList.add('weit'); v.style.transform = 'translateX(-100%)'; k.style.width = '100%';
  z.style.height = z.offsetHeight + 'px'; void z.offsetHeight;
  setTimeout(() => { z.classList.add('weg'); z.style.height = '0px'; }, 170);
  setTimeout(() => loeschen(z), 380);
}
function wischBereich(bereich, loeschen) {
  let z = null, x0 = 0, y0 = 0, start = 0, dx = 0, richtung = '';
  bereich.addEventListener('touchstart', ev => {
    const ziel = ev.target.closest('.wisch');
    if (wischOffen && wischOffen !== ziel) { wischSchliessen(wischOffen); wischSperre = Date.now(); }
    z = null;
    if (!ziel || ev.touches.length !== 1 || ev.target.closest('.wisch-knopf')) return;
    z = ziel; x0 = ev.touches[0].clientX; y0 = ev.touches[0].clientY; start = z === wischOffen ? -WISCH_BREIT : 0; dx = start; richtung = '';
  }, { passive: true });
  bereich.addEventListener('touchmove', ev => {
    if (!z) return;
    const mx = ev.touches[0].clientX - x0, my = ev.touches[0].clientY - y0;
    if (!richtung) {
      if (Math.abs(mx) < 8 && Math.abs(my) < 8) return;
      richtung = Math.abs(mx) > Math.abs(my) ? 'x' : 'y';
      if (richtung === 'y') { z = null; return; }
      z.classList.add('zieht');
    }
    ev.preventDefault();
    const [v, k] = wischTeile(z);
    dx = Math.min(0, start + mx);
    v.style.transform = 'translateX(' + dx + 'px)'; k.style.width = Math.max(WISCH_BREIT, -dx) + 'px';
    z.classList.toggle('weit', -dx > z.offsetWidth * 0.55);
  }, { passive: false });
  const ende = () => {
    if (!z) return;
    const ziel = z; z = null;
    if (richtung !== 'x') return;   // nur angetippt: ganz normal öffnen
    ziel.classList.remove('zieht'); wischSperre = Date.now();
    if (-dx > ziel.offsetWidth * 0.55) wischWeg(ziel, loeschen);
    else if (-dx > 40) { const [v, k] = wischTeile(ziel); v.style.transform = 'translateX(' + -WISCH_BREIT + 'px)'; k.style.width = WISCH_BREIT + 'px'; ziel.classList.remove('weit'); wischOffen = ziel; }
    else wischSchliessen(ziel);
  };
  bereich.addEventListener('touchend', ende);
  bereich.addEventListener('touchcancel', ende);
  bereich.addEventListener('click', ev => {
    const k = ev.target.closest('.wisch-knopf');
    if (k) { ev.stopPropagation(); wischWeg(k.closest('.wisch'), loeschen); return; }
    if (Date.now() - wischSperre < 400) { ev.stopPropagation(); return; }
    if (wischOffen) { ev.stopPropagation(); wischSchliessen(wischOffen); }
  }, true);
}

// ---------- Zwischen den Reitern wischen ----------
// Die Seite folgt dem Finger. Nach links auf einem Posten bleibt Löschen, und Leisten, die selbst seitlich scrollen, behalten ihre Geste.
(() => {
  const haupt = document.querySelector('main'), ruhig = matchMedia('(prefers-reduced-motion: reduce)');
  let el = null, i = 0, x0 = 0, y0 = 0, t0 = 0, dx = 0, zieht = false, posten = false, sperre = 0, laeuftBis = 0;
  const schieben = (e, x, dauer) => { e.style.transition = dauer ? 'transform ' + dauer + 'ms cubic-bezier(.2,.8,.2,1)' : 'none'; e.style.transform = x ? 'translateX(' + x + 'px)' : ''; };
  const fertig = e => { e.style.transition = e.style.transform = ''; };
  const rollt = z => { for (; z && z !== haupt; z = z.parentElement) if (z.scrollWidth > z.clientWidth + 1 && /auto|scroll/.test(getComputedStyle(z).overflowX)) return true; return false; };
  const ende = ev => {
    if (!el) return;
    const e = el, weit = innerWidth, ziel = SEITEN[i + (dx < 0 ? 1 : -1)]; el = null;
    if (!zieht) return;
    sperre = Date.now();
    const genug = ev.type === 'touchend' && ziel && !e.hidden && (Math.abs(dx) > weit * 0.28 || (Math.abs(dx) > 40 && Date.now() - t0 < 260));
    const zu = () => { haupt.classList.remove('wechselt'); laeuftBis = 0; };
    if (ruhig.matches || e.hidden) { fertig(e); zu(); if (genug) seiteZeigen(ziel); return; }
    laeuftBis = Date.now() + 700;   // läuft von selbst ab, damit nichts dauerhaft gesperrt bleibt
    if (!genug) { schieben(e, 0, 220); setTimeout(() => { fertig(e); zu(); }, 230); return; }
    const seite = dx < 0 ? 1 : -1;
    schieben(e, -seite * weit, 140);
    setTimeout(() => {
      const da = !e.hidden; fertig(e);
      if (!da) { zu(); return; }   // inzwischen unten einen Reiter angetippt
      const n = $('s-' + ziel); schieben(n, seite * weit * 0.6, 0); seiteZeigen(ziel); void n.offsetWidth; schieben(n, 0, 240);
      setTimeout(() => { fertig(n); zu(); }, 250);
    }, 140);
  };
  // Am ganzen Fenster, damit auch der leere Bereich unter kurzen Seiten reagiert.
  document.addEventListener('touchstart', ev => {
    ende({ type: 'touchcancel' });   // zweiter Finger: Seite wieder gerade rücken
    const t = ev.touches[0], z = ev.target;
    if (!haupt.contains(z) && z !== document.body && z !== document.documentElement) return;
    // Ein aufgewischter Posten geht zu, sobald man woanders hintippt. Wurde er inzwischen neu gezeichnet, zählt er nicht mehr.
    if (wischOffen && !wischOffen.contains(z)) { if (wischOffen.isConnected) { wischSchliessen(wischOffen); wischSperre = Date.now(); } else wischOffen = null; }
    if (Date.now() < laeuftBis || ev.touches.length !== 1 || $('inhalt').hidden || !$('blatt').hidden || wischOffen || t.clientX < 24 || t.clientX > innerWidth - 24) return;   // am Rand gehört die Geste dem iPhone
    if (z.closest('input, select, textarea, .wisch-knopf') || rollt(z)) return;
    i = SEITEN.findIndex(s => !$('s-' + s).hidden);
    if (i < 0) return;
    el = $('s-' + SEITEN[i]); posten = !!z.closest('.wisch'); x0 = t.clientX; y0 = t.clientY; t0 = Date.now(); dx = 0; zieht = false;
    // Direkt am Ziel, damit das Ende auch ankommt, wenn die Seite währenddessen neu gezeichnet wird.
    for (const n of ['touchend', 'touchcancel']) z.addEventListener(n, ende, { once: true });
    z.addEventListener('touchmove', bewegen, { passive: false });
  }, { capture: true, passive: true });
  document.addEventListener('touchmove', ev => bewegen(ev), { capture: true, passive: false });
  function bewegen(ev) {
    if (!el) return;
    const mx = ev.touches[0].clientX - x0, my = ev.touches[0].clientY - y0;
    if (!zieht) {
      if (Math.abs(mx) < 10 && Math.abs(my) < 10) return;
      if (ev.touches.length !== 1 || Math.abs(mx) < Math.abs(my) * 1.3 || (posten && mx < 0)) { el = null; return; }
      zieht = true; haupt.classList.add('wechselt');
    }
    ev.preventDefault();
    dx = mx;
    schieben(el, SEITEN[i + (dx < 0 ? 1 : -1)] ? dx : dx * 0.22, 0);   // am ersten und letzten Reiter nur ein Stück, wie ein Gummiband
  }
  haupt.addEventListener('click', ev => { if (Date.now() - sperre < 350) { ev.stopPropagation(); ev.preventDefault(); } }, true);
})();

// ---------- Finanzen ----------
let F = null, finFilter = '', finOffen = new Set(), finLaeuft = false;
const EUR = new Intl.NumberFormat('de-DE', { style: 'currency', currency: 'EUR' });
function euro(n) { return EUR.format(Number(n) || 0); }
function datumDE(t) { const m = String(t || '').match(/^(\d{4})-(\d\d)-(\d\d)$/); return m ? m[3] + '.' + m[2] + '.' + m[1] : ''; }
function finMerken(f) { try { localStorage.setItem(SPEICHER + '.fin', JSON.stringify(f)); } catch (e) {} }

function finOeffnen() {
  if (!F) { try { const alt = JSON.parse(localStorage.getItem(SPEICHER + '.fin')); if (alt) finZeigen(alt, true); } catch (e) {} }
  punkt('finanzen', 'laedt');
  finLaden();
}
async function finLaden() {
  if (finLaeuft || !S || laufend.fin) return;
  finLaeuft = true;
  try { const f = await anfrage('finanzen'); finMerken(f); if (!laufend.fin) finZeigen(f, false); }
  catch (e) { if (e instanceof Gesperrt) behandeln(e); else { $('fin-status').innerHTML = '<div class="status fehler">' + esc(e.message) + '</div>'; punkt('finanzen', 'fehler', e.message); if (!F) { document.querySelectorAll('#s-finanzen .skelett').forEach(x => { x.textContent = '–'; }); skelettWeg('finanzen'); } } }
  finally { finLaeuft = false; }
}

function restMonate(t) { const m = String(t).match(/^(\d{4})-(\d\d)/), h = new Date(); return m ? (Number(m[1]) - h.getFullYear()) * 12 + Number(m[2]) - 1 - h.getMonth() : NaN; }
function bald(k, p) { const r = p.extra && /Läuft/.test(k.extra) ? restMonate(p.extra) : NaN; return r >= 0 && r <= 3; }
function istGehalt(k, p) { return !!(F && F.finMonat && k.art === 'einkommen' && p.fest && p.name === F.finMonat.name); }
function postenMeta(k, p) {
  const t = [];
  if (abstand(p.rhythmus) > 1) t.push(p.rhythmus + ' ' + euro(p.betrag));
  if (p.extra && /Läuft/.test(k.extra)) { const r = restMonate(p.extra); t.push('bis ' + datumDE(p.extra) + (r < 0 ? ', beendet' : r === 0 ? ', endet diesen Monat' : ', noch ' + r + (r === 1 ? ' Monat' : ' Monate'))); }
  else if (p.extra) t.push(datumDE(p.extra));
  if (p.konto) t.push(p.konto);
  if (p.ab) t.push(p.ab);
  if (p.topf) t.push('aus Erspartes');
  else if (p.fest) t.push(istGehalt(k, p) ? 'Gehalt aus ' + monatName(monatPlus(F.finMonat.monat, -1)) : 'wird berechnet');
  return t.join(' · ');
}

function finZeigen(f, alt) {
  F = f;
  skelettWeg('finanzen');
  $('fin-status').innerHTML = ''; punkt('finanzen', alt ? 'laedt' : 'ok');
  ausgabenZeigen(f, alt);
  const dazu = einSumme(f);
  planZeigen(f);

  const konten = (f.konten || []).filter(k => f.kategorien.some(c => c.posten.some(p => p.konto === k)));
  if (finFilter && !konten.includes(finFilter)) finFilter = '';
  $('fin-filter').innerHTML = konten.length ? ['', ...konten].map(k => '<button type="button" data-konto="' + esc(k) + '" class="' + (k === finFilter ? 'an' : '') + '">' + esc(k || 'Alle') + '</button>').join('') : '';

  $('fin-kategorien').innerHTML = f.kategorien.map((k, ki) => {
    if (finFilter && k.art === 'einkommen') return '';
    const liste = k.posten.map((p, pi) => ({ p, pi })).filter(e => !finFilter || e.p.konto === finFilter);
    if (finFilter && !liste.length) return '';
    const ein = k.art === 'einkommen', anzahl = liste.length + (ein ? einListe(f).length : 0);
    const summe = finFilter ? liste.reduce((a, e) => a + (e.p.proMonat || 0), 0) : k.summe + (ein ? dazu : 0);
    const schnitt = !ein && liste.some(e => abstand(e.p.rhythmus) > 1);
    const anteil = k.art === 'einkommen' ? 0 : (f.ausgaben ? summe / f.ausgaben : 0);
    const offen = finOffen.has(k.name) || !!finFilter;
    const zeilen = liste.map(e => wischHuelle(!e.p.fest, '<div class="' + (e.p.fest ? '' : 'wisch-vorn ') + 'posten' + (e.p.fest ? ' fest' : '') + (bald(k, e.p) ? ' bald' : '') + '" data-k="' + ki + '" data-p="' + e.pi + '">' +
      '<div class="info"><div class="n">' + esc(e.p.name || '(ohne Namen)') + '</div>' + (postenMeta(k, e.p) ? '<div class="m">' + esc(postenMeta(k, e.p)) + '</div>' : '') + '</div>' +
      '<div class="b">' + euro(e.p.proMonat) + (abstand(e.p.rhythmus) > 1 ? '<small>im Monat</small>' : '') + '</div></div>')).join('') + (ein ? einZeilen(f) : '');
    return '<div class="kat' + (offen ? ' offen' : '') + (k.budget ? ' budget' : '') + '" data-k="' + ki + '">' +
      '<div class="kat-kopf"><div class="info"><div class="zeile-sb"><div class="t">' + esc(k.titel || k.name) + '</div><div class="betrag">' + euro(summe) + '</div></div>' +
      '<div class="u">' + anzahl + ' Posten' + (schnitt ? ' · Ø pro Monat' : anteil ? ' · ' + Math.round(anteil * 100) + ' % der Ausgaben' : '') + '</div>' +
      (anteil ? '<div class="balken"><i data-w="' + anteil.toFixed(4) + '"></i></div>' : '') + '</div>' +
      '<div class="pfeil"><svg><use href="#i-pfeil"/></svg></div></div>' +
      '<div class="kat-inhalt">' + (zeilen || '<div class="leer">Noch keine Posten.</div>') +
      '<div class="kat-fuss">' + (k.spar ? '<button type="button" data-spar>Unter „Erspartes“ bearbeiten</button>' : '<button type="button" data-neu="' + ki + '">+ Posten' + (ein ? '' : ' hinzufügen') + '</button>') +
      (ein && monatDa(f) && f.ausgabenMonat.einnahmen ? '<button type="button" data-einnahme>+ Einmalig</button>' : '') +
      (k.art === 'ausgabe' && !k.spar ? '<button type="button" class="klein" data-umbenennen="' + ki + '">Umbenennen</button>' : '') + '</div></div></div>';
  }).join('');
  $('fin-kategorien').querySelectorAll('i[data-w]').forEach(i => breite(i, Number(i.dataset.w)));
  if (finFilter && !alt) {
    const summe = f.kategorien.filter(k => k.art !== 'einkommen').reduce((a, k) => a + k.posten.filter(p => p.konto === finFilter).reduce((b, p) => b + (p.proMonat || 0), 0), 0);
    $('fin-status').innerHTML = '<div class="status ok">Von ' + esc(finFilter) + ' gehen im Schnitt ' + euro(summe) + ' pro Monat ab.</div>';
  }
  $('fin-neueKat').hidden = !!finFilter;

  kalenderZeigen(f);
}

// ----- Zahlungskalender: was in den nächsten 12 Monaten abgebucht wird -----
const RHYTHMUS_MONATE = { 'monatlich': 1, 'vierteljährlich': 3, 'halbjährlich': 6, 'jährlich': 12 };
const MONATE_KURZ = ['Jan', 'Feb', 'Mär', 'Apr', 'Mai', 'Jun', 'Jul', 'Aug', 'Sep', 'Okt', 'Nov', 'Dez'];
let kalMonat = 0, kalAlle = false;
function abstand(rhythmus) { return RHYTHMUS_MONATE[rhythmus] || 1; }
function monateIn(text) { return (String(text || '').match(/jan|feb|mär|apr|mai|jun|jul|aug|sep|okt|nov|dez/gi) || []).map(x => MONATE_KURZ.findIndex(m => m.toLowerCase() === x.toLowerCase())); }
// Betrag gilt je Abbuchung. Ältere Einträge: Jahresbetrag, und „Abgebucht“ nennt mehrere Termine im Jahr.
function zahlPlan(k, p) {
  let n = abstand(p.rhythmus), betrag = p.betrag || 0;
  const ab = String(p.ab || ''), monate = monateIn(ab), laeuft = /Läuft/.test(k.extra || '');
  if (n === 12) { const teile = /viertel/i.test(ab) || monate.length === 4 ? 4 : /halbj/i.test(ab) || monate.length === 2 ? 2 : 1; n /= teile; betrag /= teile; }
  return { n, betrag, monate, datum: laeuft ? '' : p.extra || '', bis: laeuft ? p.extra || '' : '', lage: (ab.match(/Anfang|Mitte|Ende/) || [''])[0] };
}
// null = Termin unbekannt, false = nicht in diesem Monat, sonst Tag im Monat (0 = Tag unbekannt).
function faelligAm(z, jahr, monat) {
  if (z.bis && (jahr - Number(z.bis.slice(0, 4))) * 12 + monat + 1 - Number(z.bis.slice(5, 7)) > 0) return false;
  if (z.datum) {
    const [j, m, t] = z.datum.split('-').map(Number), weg = (jahr - j) * 12 + monat + 1 - m;
    return z.n === 1 || (weg >= 0 && weg % z.n === 0) ? Math.min(t, new Date(jahr, monat + 1, 0).getDate()) : false;
  }
  if (z.n === 1) return 0;
  if (!z.monate.length) return null;
  return (z.monate.length >= 12 / z.n ? z.monate.includes(monat) : (monat - z.monate[0] + 12) % z.n === 0) ? 0 : false;
}
// Was in einem Monat (JJJJ-MM) wirklich abgebucht wird, ohne Budgets. Dieselbe Rechnung steht im Skript (monatAbgang).
function monatAbgang(f, monat) {
  const [j, m] = monat.split('-').map(Number), r = { summe: 0, ohne: 0 };
  f.kategorien.filter(k => k.art !== 'einkommen' && !k.budget).forEach(k => k.posten.filter(p => p.betrag > 0).forEach(p => {
    const z = zahlPlan(k, p), tag = faelligAm(z, j, m - 1);
    if (tag === null) r.ohne++; else if (tag !== false) r.summe += z.betrag;
  }));
  r.summe = Math.round(r.summe * 100) / 100;
  return r;
}
function planMonat(f) { return monatDa(f) ? f.ausgabenMonat.monat : isoTag(new Date()).slice(0, 7); }
// Balken und Werte auf den grünen Karten: wie viel vom Geld (ganz) der erste und der zweite Teil brauchen, was fehlt oder bleibt.
function heldPunkt(a) { return a ? '<i class="' + a + '"></i>' : ''; }
function heldBalken(ganz, eins, zwei) {
  const teil = (a, w) => w > 0.004 ? '<i class="' + a + '" data-g="' + w.toFixed(2) + '"></i>' : '', ende = ganz - eins - zwei;
  return '<span class="plan-balken" aria-hidden="true">' + teil('ab', Math.min(eins, ganz)) + teil('bu', Math.min(zwei, ganz - eins)) + teil('fehlt', -ende) + teil('rest', ende) + '</span>';
}
function heldWerte(l1, w1, l2, w2) {
  const wert = (a, l, w) => '<span class="plan-wert"><span>' + heldPunkt(a) + l + '</span><b>' + esc(euro(w)) + '</b></span>';
  return '<span class="plan-werte">' + wert('ab', l1, w1) + wert('bu', l2, w2) + '</span>';
}
function heldBreiten(el) { el.querySelectorAll('[data-g]').forEach(e => { e.style.flexGrow = e.dataset.g; }); }
// Der Monatsplan: Karte mit dem Ergebnis, die Rechnung dahinter erscheint beim Antippen.
let planOffen = false;
function planZeigen(f) {
  const am = planMonat(f), ab = monatAbgang(f, am), kat = f.kategorien.find(k => k.budget), soll = kat ? kat.summe || 0 : 0;
  const liste = einListe(f), rest = liste.filter(e => /^u/.test(e.id)), einmal = liste.filter(e => !/^u/.test(e.id)).reduce((s, e) => s + e.betrag, 0);
  const da = f.einkommen + einSumme(f) - ab.summe, r = monatDa(f) ? ausRechnen(f) : null, drueber = r ? Math.round((r.weg + r.offen - soll) * 100) / 100 : 0, ende = Math.round((da - soll - drueber) * 100) / 100;
  const ein = f.einkommen + einSumme(f), bud = soll + Math.max(0, drueber);
  const zeile = (l, w, art, farbe) => '<div class="r' + (art || '') + '"><span>' + heldPunkt(farbe) + esc(l) + '</span><b>' + esc(euro(w)) + '</b></div>';
  $('fin-held').innerHTML = '<button type="button" class="plan-kopf" aria-expanded="' + planOffen + '"><span class="plan-l">Übrig im Monat</span><span class="plan-zahl"><b>' + esc(euro(ende)) + '</b><span class="pfeil"><svg><use href="#i-pfeil"/></svg></span></span>' +
    '<span class="plan-ein">bei ' + esc(euro(ein)) + ' Einkommen</span>' +
    heldBalken(ein, ab.summe, bud) + (planOffen ? '' : heldWerte('Abbuchungen', ab.summe, 'Budgets', bud)) + '</button>' +
    (planOffen ? '<div class="plan-rechnung">' + zeile('Einkommen', f.einkommen) + rest.map(e => zeile(e.name, e.betrag)).join('') + (einmal ? zeile('Einmalige Einnahmen', einmal) : '') +
      zeile('Abbuchungen im ' + monatName(am), -ab.summe, '', 'ab') + zeile('Vor Budgets', da, ' gesamt') + zeile('Budgets', -soll, '', 'bu') + (drueber > 0 ? zeile('Über Budget ausgegeben', -drueber, '', 'bu') : '') + zeile('Übrig im Monat', ende, ' gesamt') +
      (ab.ohne ? '<p>' + ab.ohne + ' Posten ohne Termin, siehe Zahlungskalender</p>' : '') + '</div>' : '');
  heldBreiten($('fin-held'));
}
$('fin-held').addEventListener('click', e => { if (e.target.closest('.plan-kopf')) { planOffen = !planOffen; planZeigen(F); } });
let kalFuer = '';
function kalenderRechnen(f) {
  const jetzt = new Date(), ohne = [], monate = Array.from({ length: 12 }, (_, i) => { const d = new Date(jetzt.getFullYear(), jetzt.getMonth() + i, 1); return { jahr: d.getFullYear(), monat: d.getMonth(), summe: 0, liste: [] }; });
  f.kategorien.filter(k => k.art !== 'einkommen' && !k.budget).forEach(k => k.posten.filter(p => p.betrag > 0 && (!finFilter || p.konto === finFilter)).forEach(p => {
    const z = zahlPlan(k, p);
    if (faelligAm(z, jetzt.getFullYear(), jetzt.getMonth()) === null) { ohne.push({ name: p.name, betrag: z.betrag, rhythmus: p.rhythmus }); return; }
    monate.forEach(m => {
      const tag = faelligAm(z, m.jahr, m.monat); if (tag === false) return;
      m.summe += z.betrag;
      m.liste.push({ name: p.name, betrag: z.betrag, konto: p.konto, n: z.n, tag, lage: z.lage, sort: tag || { Anfang: 5, Mitte: 15, Ende: 25 }[z.lage] || 40 });
    });
  }));
  monate.forEach(m => m.liste.sort((a, b) => a.sort - b.sort || b.betrag - a.betrag));
  return { monate, ohne };
}
function kalenderZeigen(f) {
  const { monate, ohne } = kalenderRechnen(f), el = $('fin-kalender'), am = planMonat(f);
  if (kalFuer !== am) { kalFuer = am; kalMonat = Math.max(0, monate.findIndex(m => m.jahr === Number(am.slice(0, 4)) && m.monat === Number(am.slice(5, 7)) - 1)); }
  if (!monate.some(m => m.liste.length) && !ohne.length) { el.innerHTML = ''; return; }
  const alt = el.querySelector('.kal-monate'), links = alt ? alt.scrollLeft : 0;
  const m = monate[kalMonat], heute = new Date().getDate(), je = {}, summe = l => l.reduce((a, x) => a + x.betrag, 0);
  m.liste.forEach(x => { je[x.konto || 'ohne Konto'] = (je[x.konto || 'ohne Konto'] || 0) + x.betrag; });
  const zeile = x => '<div class="r' + (kalMonat === 0 && x.tag && x.tag < heute ? ' vorbei' : '') + '"><div><div>' + esc(x.name) + '</div><div class="m">' +
    esc([x.tag ? x.tag + '. ' + MONATE[m.monat] : x.lage || 'Tag offen', x.konto, { 3: 'alle 3 Monate', 6: 'alle 6 Monate', 12: 'einmal im Jahr' }[x.n]].filter(Boolean).join(' · ')) + '</div></div><b>' + euro(x.betrag) + '</b></div>';
  const selten = m.liste.filter(x => x.n > 1), oft = m.liste.filter(x => x.n === 1);
  const dann = monate.slice(kalMonat + 1).flatMap(m => m.liste.filter(x => x.n > 1).map(x => ({ m, x })))[0];
  el.innerHTML = '<div class="titel-klein">Zahlungskalender</div>' +
    '<div class="kal-monate">' + monate.map((x, i) => '<button type="button" data-monat="' + i + '" class="' + (i === kalMonat ? 'an' : '') + (x.liste.some(y => y.n > 1) ? ' extra' : '') + '"><span>' + MONATE_KURZ[x.monat] + (i === 0 || x.monat === 0 ? ' ' + x.jahr : '') + '</span><b>' + Math.round(x.summe).toLocaleString('de-DE') + ' €</b></button>').join('') + '</div>' +
    '<div class="liste-k"><div class="r kal-summe"><div><div>' + MONATE[m.monat] + ' ' + m.jahr + '</div><div class="m">' + Object.keys(je).sort((a, b) => je[b] - je[a]).map(n => esc(n) + ' ' + euro(je[n])).join(' · ') + '</div></div><b>' + euro(m.summe) + '</b></div>' +
    (selten.length ? selten.map(zeile).join('') : '<div class="r"><div class="m">' + (oft.length ? 'Nur die üblichen monatlichen Zahlungen.' : 'Keine Zahlungen.') + (dann ? ' Als Nächstes: ' + esc(dann.x.name) + ', ' + euro(dann.x.betrag) + ' im ' + MONATE[dann.m.monat] + '.' : '') + '</div></div>') +
    (oft.length ? '<button type="button" class="r kal-oft" data-oft aria-expanded="' + kalAlle + '"><span>Jeden Monat (' + oft.length + ') ' + (kalAlle ? '▴' : '▾') + '</span><b>' + euro(summe(oft)) + '</b></button>' + (kalAlle ? oft.map(zeile).join('') : '') : '') + '</div>' +
    (ohne.length ? '<div class="status">Ohne Termin und deshalb nicht im Kalender: ' + ohne.map(x => esc(x.name) + ' (' + esc(x.rhythmus) + ' ' + euro(x.betrag) + ')').join(', ') + '. Tippe den Posten oben an und wähle, wann abgebucht wird.</div>' : '');
  el.querySelector('.kal-monate').scrollLeft = links;
}

// ----- Ausgaben: schnell eintragen, Rest je Budget, noch frei bis Monatsende -----
const MONATE = ['Januar', 'Februar', 'März', 'April', 'Mai', 'Juni', 'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'];
const budOffen = new Set();
function isoTag(d) { return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }
function monatDa(f) { return !!(f && f.ausgabenMonat && (f.ausgabenMonat.ab || f.ausgabenMonat.monat === isoTag(new Date()).slice(0, 7))); }
function ausBereit() { return monatDa(F); }
function monatHier(tag) { const m = F.ausgabenMonat; return m.ab ? tag >= m.ab : tag.slice(0, 7) === m.monat; }
// Wer dieses Handy benutzt, bleibt nur auf dem Handy gespeichert, auch nach dem Abmelden.
function person() { return localStorage.getItem(SPEICHER + '.person') || ''; }
function personFragen(danach) {
  const p = F.ausgabenMonat.personen;
  if (!p.length) { if (danach) danach(); return; }
  blattAuf('Wer benutzt dieses Handy?', '<p class="text klein abstand">Neue Ausgaben werden dann gleich richtig zugeordnet. Ändern kannst du das unten in den Finanzen.</p>' +
    p.map(n => '<button type="button" class="wer" data-person="' + esc(n) + '">' + esc(n) + '</button>').join(''), null);
  $('blatt-form').querySelectorAll('[data-person]').forEach(b => b.addEventListener('click', () => {
    localStorage.setItem(SPEICHER + '.person', b.dataset.person); blattZu(); finZeigen(F, false); if (danach) danach();
  }));
}
// Noch frei = Einkommen plus einmalige Einnahmen minus Abbuchungen dieses Monats minus alles, was in diesem Monat ausgegeben wurde.
function ausRechnen(f) {
  const kat = f.kategorien.find(k => k.budget), je = {};
  f.ausgabenMonat.liste.forEach(a => { je[a.budget] = (je[a.budget] || 0) + a.betrag; });
  const budgets = (kat ? kat.posten : []).filter(p => p.name).map(p => ({ name: p.name, soll: p.proMonat || 0, weg: je[p.name] || 0 }));
  const weg = f.ausgabenMonat.liste.reduce((s, a) => s + a.betrag, 0), offen = budgets.reduce((s, b) => s + Math.max(0, b.soll - b.weg), 0);
  const frei = Math.round((f.einkommen - monatAbgang(f, planMonat(f)).summe + einSumme(f) - weg) * 100) / 100;
  return { budgets, weg, offen, frei, danach: frei - offen };
}
function ausgabenZeigen(f, alt) {
  const da = monatDa(f);
  $('fin-plan').hidden = !da;
  if (!da) { $('fin-monat').innerHTML = ''; $('fin-ausgaben').innerHTML = ''; $('fin-wer').innerHTML = ''; return; }
  const am = f.ausgabenMonat.monat, r = ausRechnen(f), liste = f.ausgabenMonat.liste, monat = monatName(am);
  $('fin-monat').innerHTML = '<div class="held" id="frei-held"><div class="held-kopf"><span class="plan-l">Noch frei im ' + monat + '</span>' + monatFeld(f) + '</div><span class="plan-zahl"><b>' + esc(euro(r.frei)) + '</b></span>' +
    '<span class="plan-ein">von ' + esc(euro(r.frei + r.weg)) + ' vor Budgets</span>' + heldBalken(r.frei + r.weg, r.weg, r.offen) + heldWerte('Ausgegeben', r.weg, 'Noch für Budgets', r.offen) + '</div>' +
    '<button type="button" data-ausgabe>+ Ausgabe eintragen</button>';
  heldBreiten($('fin-monat'));
  // Jedes Budget lässt sich aufklappen und zeigt seine Ausgaben. Was keinem Budget mehr gehört, steht am Ende.
  const namen = r.budgets.map(b => b.name), ohne = liste.filter(a => !namen.includes(a.budget)), kopf = (rechts, unten, balken, name) => '<div class="r" role="button" tabindex="0" data-auf><div class="info"><div class="zeile-sb"><span>' + esc(name) + '</span>' + rechts + '</div>' + balken + '<div class="m">' + esc(unten) + '</div></div><div class="pfeil"><svg><use href="#i-pfeil"/></svg></div></div>';
  const eintraege = l => l.map(x => /^u/.test(x.id) ? Object.assign({}, x, { id: '' }) : x).map(a => wischHuelle(!!a.id, '<div class="' + (a.id ? 'wisch-vorn ' : '') + 'posten' + (a.id ? '' : ' fest') + '" data-a="' + esc(a.id) + '"><div class="info"><div class="n">' + esc(a.tag.slice(8) + '.' + a.tag.slice(5, 7) + '. · ' + a.person) + '</div>' +
    (a.notiz ? '<div class="m">' + esc(a.notiz) + '</div>' : '') + '</div><div class="b">' + esc(euro(a.betrag)) + '</div></div>')).join('');
  const block = (name, oben, l, neu) => '<div class="bud' + (budOffen.has(name) ? ' offen' : '') + '" data-bud="' + esc(name) + '">' + oben + '<div class="kat-inhalt">' + eintraege(l) +
    (neu ? '<button type="button" class="dazu" data-budget="' + esc(name) + '"><span><svg><use href="#i-plus"/></svg></span>Ausgabe hinzufügen</button>' : '') + '</div></div>';
  $('fin-ausgaben').innerHTML = !r.budgets.length && !ohne.length ? '' : '<div class="titel-klein">Rest je Budget</div><div class="liste-k budgets">' + r.budgets.map(b => {
    const rest = Math.round((b.soll - b.weg) * 100) / 100;
    return block(b.name, kopf('<b' + (rest < 0 ? ' class="minus"' : '') + '>' + esc(rest < 0 ? euro(-rest) + ' drüber' : euro(rest)) + '</b>', euro(b.weg) + ' von ' + euro(b.soll) + ' ausgegeben',
      '<div class="balken' + (rest < 0 ? ' rot' : b.soll && b.weg / b.soll >= 0.8 ? ' gelb' : '') + '"><i data-w="' + (b.soll ? Math.min(1, b.weg / b.soll) : b.weg ? 1 : 0).toFixed(4) + '"></i></div>', b.name), liste.filter(a => a.budget === b.name), true);
  }).join('') + (ohne.length ? block('', kopf('<b>' + esc(euro(ohne.reduce((s, a) => s + a.betrag, 0))) + '</b>', 'ausgegeben', '', 'Ohne Budget'), ohne, false) : '') + '</div>';
  $('fin-wer').innerHTML = f.ausgabenMonat.personen.length ? '<button type="button" class="leise wer-hier" data-wer>' + (person() ? 'Dieses Handy benutzt ' + esc(person()) + ' · Ändern' : 'Wer benutzt dieses Handy?') + '</button>' : '';
  $('fin-ausgaben').querySelectorAll('i[data-w]').forEach(i => breite(i, Number(i.dataset.w)));
  if (!alt && !person() && !$('s-finanzen').hidden && $('blatt').hidden) personFragen();
}
// ----- Einmalige Einnahmen -----
// Stehen im Monatsplan unter „Einkommen“ und zählen nur im laufenden Monat.
function einListe(f) { return monatDa(f) && f.ausgabenMonat.einnahmen || []; }
function einSumme(f) { return einListe(f).reduce((s, e) => s + e.betrag, 0); }
function einZeilen(f) {
  return einListe(f).map(e => {
    const auf = /^e/.test(e.id);   // der Übertrag gehört zum Monatsstart und bleibt fest
    return wischHuelle(auf, '<div class="' + (auf ? 'wisch-vorn ' : '') + 'posten' + (auf ? '' : ' fest') + '" data-e="' + esc(auf ? e.id : '') + '"><div class="info"><div class="n">' + esc(e.name || 'Einnahme') + '</div><div class="m">' +
      esc((/^u/.test(e.id) ? ['beim Monatsstart eingetragen'] : ['einmalig', e.tag.slice(8) + '.' + e.tag.slice(5, 7) + '.', e.person, e.notiz]).filter(Boolean).join(' · ')) + '</div></div><div class="b' + (e.betrag < 0 ? ' minus' : '') + '">' + esc(euro(e.betrag)) + '</div></div>');
  }).join('');
}
function einnahmeBlatt(e) {
  const jetzt = new Date(), neu = !e, frueh = isoTag(new Date(jetzt.getFullYear(), jetzt.getMonth() - 1, 1));
  e = e || { tag: isoTag(jetzt), betrag: '', name: '', person: person(), notiz: '' };
  const p = F.ausgabenMonat.personen, personen = e.person && !p.includes(e.person) ? [...p, e.person] : p;
  blattAuf(neu ? 'Einmalige Einnahme' : 'Einnahme ändern',
    '<label for="e-betrag">Betrag in €</label><input id="e-betrag" name="betrag" class="gross" inputmode="decimal" autocomplete="off" placeholder="0,00" value="' + esc(neu ? '' : zahl(e.betrag.toFixed(2))) + '">' +
    '<label for="e-name">Wofür</label><input id="e-name" name="bezeichnung" data-ruhig maxlength="60" autocomplete="off" placeholder="z. B. Steuererstattung" value="' + esc(e.name) + '">' +
    (personen.length ? '<label>Bekommen von</label><div class="wahl vier">' + personen.map(n => '<label><input type="radio" name="person" value="' + esc(n) + '"' + (n === e.person ? ' checked' : '') + '>' + esc(n) + '</label>').join('') + '</div>'
      : '<label for="e-person">Bekommen von</label><input id="e-person" name="person" data-ruhig maxlength="40" autocomplete="off">') +
    '<label for="e-tag">Datum</label><input id="e-tag" name="tag" type="date" min="' + (e.tag < frueh ? e.tag : frueh) + '" max="' + isoTag(jetzt) + '" value="' + esc(e.tag) + '">' +
    '<div class="hinweis-fest">Zählt nur für ' + esc(monatName(F.ausgabenMonat.monat)) + '.</div>' +
    '<div class="knoepfe"><button type="button" class="abbr" data-zu>Abbrechen</button><button type="submit">Speichern</button></div>' +
    (neu ? '' : '<button type="button" class="loeschen" data-loeschen>Einnahme löschen</button>'),
    () => {
      const f = $('blatt-form'), n = Math.round(zahlAus(f.betrag.value) * 100) / 100, x = { betrag: n, name: f.bezeichnung.value.trim(), person: f.person.value.trim(), tag: f.tag.value, notiz: e.notiz };
      if (!(n > 0 && n <= 100000)) { toast('Bitte einen Betrag eintragen, z. B. 150,00.'); return; }
      if (!x.name) { toast('Bitte eintragen, wofür das Geld ist.'); return; }
      if (!x.person) { toast('Bitte auswählen, wer das Geld bekommen hat.'); return; }
      if (!x.tag) { toast('Bitte ein Datum wählen.'); return; }
      x.id = neu ? 'e' + [...crypto.getRandomValues(new Uint8Array(8))].map(b => b.toString(16).padStart(2, '0')).join('') : e.id;
      const hier = monatHier(x.tag);
      einSenden(Object.assign({ modus: neu ? 'neu' : 'aendern' }, x), euro(n) + ' Einnahme gespeichert' + (hier ? '' : ' (zählt zum Monat davor)'), l => {
        const rest = l.filter(y => y.id !== x.id); if (hier) rest.unshift(x);
        return rest.sort((a, b) => a.tag < b.tag ? 1 : a.tag > b.tag ? -1 : 0);
      });
    });
  const l = $('blatt-form').querySelector('[data-loeschen]');
  if (l) l.addEventListener('click', () => einLoeschen(e.id));
}
function einSenden(p, text, liste) { finSofort('einnahme', Object.assign(p, { betrag: String(p.betrag), wer: person() }), text, f => { f.ausgabenMonat.einnahmen = liste(f.ausgabenMonat.einnahmen || []); }); }
function einLoeschen(id) { einSenden({ modus: 'loeschen', id }, 'Einnahme gelöscht', l => l.filter(y => y.id !== id)); }

// ----- Nächsten Monat starten: Budgets wieder voll, gerechnet wird mit dem nächsten berechneten Einkommen -----
function monatName(m) { return MONATE[Number(m.slice(5, 7)) - 1]; }
function monatFeld(f) {
  const m = f.finMonat; if (!m || !(m.weiter || m.zurueck)) return '';
  return '<button type="button" class="monat-feld" data-monat-start>' + (m.weiter ? esc(monatName(m.weiter.monat)) + ' starten' : 'Monat ändern') + '<svg><use href="#i-pfeil"/></svg></button>';
}
function monatBlatt() {
  const m = F.finMonat, k = F.kategorien.find(x => x.art === 'einkommen'), q = k && k.posten.find(x => x.fest && x.name === m.name), d = m.weiter && q ? m.weiter.netto - (q.proMonat || 0) : 0;
  const zeile = (l, w) => '<div class="r"><span>' + esc(l) + '</span><b>' + esc(w) + '</b></div>';
  const zurueck = m.zurueck ? '<button type="button" class="leise wer-hier" data-zurueck>Zurück zu ' + esc(monatName(m.zurueck)) + '</button>' : '';
  const wechseln = (ziel, text, lokal) => finSofort('monat', { monat: ziel, wer: person() }, text, lokal);
  if (!m.weiter) blattAuf(monatName(m.monat), '<p class="text klein abstand">Der ' + esc(monatName(monatPlus(m.monat, 1))) + ' lässt sich ab dem 1. ' + esc(monatName(m.monat)) + ' starten.</p>' + zurueck, null);
  else {
    // Laut Tabelle müssten der Rest vom alten Monat und das neue Einkommen da sein. Was fehlt, sind unbestimmte Ausgaben.
    const neu = monatName(m.weiter.monat), alt = monatName(m.monat), einkommen = F.einkommen + d, laut = Math.round((ausRechnen(F).frei + einkommen) * 100) / 100, fest = monatAbgang(F, m.weiter.monat).summe;
    const lesen = () => { const n = zahlAus($('blatt-form').geld.value); return Math.abs(n) <= 1e6 ? Math.round(n * 100) / 100 : NaN; };
    const uebrig = n => { const x = Math.round((n - einkommen) * 100) / 100; return m.erster ? Math.max(0, x) : x; };
    const rechnen = () => {
      const n = lesen(), da = !isNaN(n), fehlt = da ? Math.round((laut - n) * 100) / 100 : 0, frei = (m.erster ? Math.max(n, einkommen) : n) - fest;
      $('geld-rechnung').innerHTML = (m.erster ? zeile('Einkommen ' + neu, euro(einkommen)) + zeile('Übertrag aus ' + alt, da ? euro(uebrig(n)) : '–') : zeile('Laut Tabelle', euro(laut)) + zeile(fehlt < 0 ? 'Mehr da als gedacht' : 'Unbestimmte Ausgaben ' + alt, da ? euro(Math.abs(fehlt)) : '–')) +
        '<div class="r gesamt"><span>Noch frei im ' + esc(neu) + '</span><b' + (da && frei < 0 ? ' class="minus"' : '') + '>' + esc(da ? euro(frei) : '–') + '</b></div>';
    };
    blattAuf(neu + ' starten',
      '<label for="m-geld">Wie viel Geld habt ihr jetzt?</label><div class="geld-feld"><input id="m-geld" name="geld" class="gross" inputmode="decimal" autocomplete="off" placeholder="' + esc(zahl(laut.toFixed(2))) + '"><button type="button" data-minus aria-label="Plus oder Minus">±</button></div>' +
      '<p class="text klein abstand">Mit dem neuen Gehalt, bevor die festen Kosten für ' + esc(neu) + ' abgehen. Danach beginnen alle Budgets wieder bei 0, auf beiden Handys.' + (m.erster ? ' Beim ersten Start zählt kein Minus.' : '') + '</p>' +
      '<div class="liste-k blatt-liste" id="geld-rechnung"></div>' +
      '<div class="knoepfe"><button type="button" class="abbr" data-zu>Abbrechen</button><button type="submit">Starten</button></div>' + zurueck,
      () => {
        const n = lesen(), uebertrag = uebrig(n);
        if (isNaN(n)) { toast('Bitte eintragen, wie viel Geld ihr habt.'); return; }
        finSofort('monat', { monat: m.weiter.monat, geld: String(n), wer: person() }, neu + ' gestartet', x => {
          const kk = x.kategorien.find(y => y.art === 'einkommen'), q = kk && kk.posten.find(y => y.fest && y.name === m.name), tag = isoTag(new Date());
          if (q) { finDelta(x, kk, d); q.betrag = q.proMonat = m.weiter.netto; }
          Object.assign(x.ausgabenMonat, { monat: m.weiter.monat, ab: tag, liste: [], einnahmen: uebertrag ? [{ id: 'u' + m.weiter.monat, tag, betrag: uebertrag, name: 'Übertrag aus ' + alt, person: person(), notiz: '' }] : [] });
          x.finMonat = { monat: m.weiter.monat, name: m.name, weiter: null, zurueck: '' };
        });
      });
    const feld = $('blatt-form').geld;
    feld.addEventListener('input', rechnen); rechnen();
    // Die Zifferntastatur auf dem iPhone hat kein Minus.
    $('blatt-form').querySelector('[data-minus]').addEventListener('click', () => { const w = feld.value.trim(); feld.value = /^[-−]/.test(w) ? w.slice(1) : '-' + w; feld.focus(); rechnen(); });
  }
  const z = $('blatt-form').querySelector('[data-zurueck]');
  if (z) z.addEventListener('click', () => wechseln(m.zurueck, 'Wieder im ' + monatName(m.zurueck), x => { x.finMonat.weiter = null; x.finMonat.zurueck = ''; }));
}
function monatPlus(m, n) { return isoTag(new Date(Number(m.slice(0, 4)), Number(m.slice(5, 7)) - 1 + n, 1)).slice(0, 7); }

// Vom Plus oben (auf jeder Seite), aus den Finanzen oder durch Tippen auf ein Budget.
async function ausgabeNeu(budget) {
  if (!ausBereit()) {
    toast('Budgets werden geladen …'); finOeffnen();
    for (let i = 0; i < 150 && S && !ausBereit() && (finLaeuft || !i); i++) await new Promise(r => setTimeout(r, 100));
    if (!S) return;
    if (!ausBereit()) { toast(F && !F.ausgabenMonat && !$('punkt').classList.contains('fehler') ? 'Dafür muss zuerst das Skript in der Tabelle aktualisiert werden.' : 'Keine Verbindung zur Tabelle. Bitte später noch einmal versuchen.'); return; }
    $('toast').hidden = true;
  }
  if (!person() && F.ausgabenMonat.personen.length) personFragen(() => ausgabeBlatt(null, budget)); else ausgabeBlatt(null, budget);
}
function ausgabeBlatt(a, budget) {
  const kat = F.kategorien.find(k => k.budget), jetzt = new Date(), neu = !a;
  a = a || { tag: isoTag(jetzt), betrag: '', budget: budget || '', person: person(), notiz: '' };
  const mit = (liste, w) => w && !liste.includes(w) ? [...liste, w] : liste;
  const wahl = (feld, liste, w) => '<div class="wahl vier waehlen">' + liste.map(n => '<label><input type="radio" name="' + feld + '" value="' + esc(n) + '"' + (n === w ? ' checked' : '') + '>' + esc(n) + '</label>').join('') + '</div>';
  const budgets = mit((kat ? kat.posten : []).map(p => p.name).filter(Boolean), a.budget), personen = mit(F.ausgabenMonat.personen, a.person);
  if (!budgets.length) { toast('Bitte zuerst unter „Budgets“ ein Budget anlegen.'); return; }
  const frueh = isoTag(new Date(jetzt.getFullYear(), jetzt.getMonth() - 1, 1));
  blattAuf(neu ? 'Neue Ausgabe' : 'Ausgabe ändern',
    '<label for="g-betrag">Betrag in €</label><input id="g-betrag" name="betrag" class="gross" inputmode="decimal" autocomplete="off" placeholder="0,00" value="' + esc(neu ? '' : zahl(a.betrag.toFixed(2))) + '">' +
    '<label>Budget</label>' + wahl('budget', budgets, a.budget) +
    (personen.length ? '<label>Bezahlt von</label>' + wahl('person', personen, a.person) : '<label for="g-person">Bezahlt von</label><input id="g-person" name="person" data-ruhig maxlength="40" autocomplete="off">') +
    '<label for="g-tag">Datum</label><input id="g-tag" name="tag" type="date" min="' + (a.tag < frueh ? a.tag : frueh) + '" max="' + isoTag(jetzt) + '" value="' + esc(a.tag) + '">' +
    '<label for="g-notiz">Notiz (optional)</label><input id="g-notiz" name="notiz" data-ruhig maxlength="100" autocomplete="off" value="' + esc(a.notiz) + '">' +
    '<div class="knoepfe"><button type="button" class="abbr" data-zu>Abbrechen</button><button type="submit">Speichern</button></div>' +
    (neu ? '' : '<button type="button" class="loeschen" data-loeschen>Ausgabe löschen</button>'),
    () => {
      const f = $('blatt-form'), n = Math.round(zahlAus(f.betrag.value) * 100) / 100, x = { betrag: n, budget: f.budget.value || '', person: f.person.value.trim(), tag: f.tag.value, notiz: f.notiz.value.trim() };
      if (!(n > 0 && n <= 100000)) { toast('Bitte einen Betrag eintragen, z. B. 12,50.'); return; }
      if (!x.budget) { toast('Bitte ein Budget auswählen.'); return; }
      if (!x.person) { toast('Bitte auswählen, wer bezahlt hat.'); return; }
      if (!x.tag) { toast('Bitte ein Datum wählen.'); return; }
      x.id = neu ? 'a' + [...crypto.getRandomValues(new Uint8Array(8))].map(b => b.toString(16).padStart(2, '0')).join('') : a.id;
      const hier = monatHier(x.tag);
      ausSenden(Object.assign({ modus: neu ? 'neu' : 'aendern' }, x), euro(n) + ' für ' + x.budget + ' gespeichert' + (hier ? '' : ' (zählt zum Monat davor)'), l => {
        const rest = l.filter(y => y.id !== x.id); if (hier) rest.unshift(x);
        return rest.sort((p, q) => p.tag < q.tag ? 1 : p.tag > q.tag ? -1 : 0);
      });
    });
  const l = $('blatt-form').querySelector('[data-loeschen]');
  if (l) l.addEventListener('click', () => ausLoeschen(a.id));
}
function ausSenden(p, text, liste) { finSofort('ausgabe', Object.assign(p, { betrag: String(p.betrag), wer: person() }), text, f => { f.ausgabenMonat.liste = liste(f.ausgabenMonat.liste); }); }
function ausLoeschen(id) { ausSenden({ modus: 'loeschen', id }, 'Ausgabe gelöscht', l => l.filter(y => y.id !== id)); }

// ----- Bearbeiten-Blatt -----
let blattSenden = null;
function blattAuf(titel, html, senden) {
  stundenOffen = diensteOffen = false;
  $('blatt-titel').textContent = titel; $('blatt-form').innerHTML = html; blattSenden = senden;
  $('blatt').hidden = false; $('blatt-hg').hidden = false;
  const erstes = $('blatt-form').querySelector('input:not([type=radio]):not([readonly]):not([data-ruhig])'); if (erstes && !erstes.value) setTimeout(() => erstes.focus(), 250);
}
function blattZu() { $('blatt').hidden = true; $('blatt-hg').hidden = true; blattSenden = null; stundenOffen = diensteOffen = false; }

function opt(liste, wert) { return (liste.includes(wert) || !wert ? liste : [...liste, wert]).map(v => '<option value="' + esc(v) + '"' + (v === wert ? ' selected' : '') + '>' + esc(v || '–') + '</option>').join(''); }
// Ohne Datumsfeld nennt „Abgebucht“ bei seltenen Zahlungen die Monate, sonst die Lage im Monat.
function abListe(k, rhythmus) {
  const n = abstand(rhythmus);
  if (n === 1 || (k.extra && !/Läuft/.test(k.extra))) return ['', 'Anfang', 'Mitte', 'Ende'];
  return ['', ...Array.from({ length: n }, (_, i) => MONATE_KURZ.filter((_, m) => m % n === i).join(', '))];
}
// Das Abbuchungsdatum braucht nur, was nicht jeden Monat kommt. „Läuft bis“ gilt immer.
function extraNoetig(k, rhythmus) { return /Läuft/.test(k.extra || '') || abstand(rhythmus) > 1; }
function abNeu(k, p) {
  const f = $('blatt-form'), rh = (f.querySelector('input[name=rhythmus]:checked') || {}).value;
  if ($('f-extra-box')) $('f-extra-box').hidden = !extraNoetig(k, rh);
  if (!f.ab) return;
  const liste = abListe(k, rh), wert = p && p.rhythmus === rh ? p.ab : liste.includes(f.ab.value) ? f.ab.value : '';
  f.ab.innerHTML = opt(liste, wert);
}
function postenForm(k, p) {
  const neu = !p; p = p || { name: '', betrag: '', rhythmus: 'monatlich', extra: '', konto: '', ab: '' };
  const rhythmen = F.rhythmen || ['monatlich', 'jährlich']; // ein älteres Skript kennt nur diese beiden
  const r = (v, t) => '<label><input type="radio" name="rhythmus" value="' + v + '"' + (p.rhythmus === v ? ' checked' : '') + '>' + t + '</label>';
  let h = '<label for="f-name">Name</label><input id="f-name" name="name" maxlength="60" autocomplete="off" value="' + esc(p.name) + '" required>';
  if (istGehalt(k, p)) h += '<div class="hinweis-fest">Gehalt aus ' + esc(monatName(monatPlus(F.finMonat.monat, -1))) + ', aus deinen Diensten berechnet: ' + euro(p.betrag) + '. Ändern kannst du hier nur den Namen.</div>';
  else if (p.fest) h += '<div class="hinweis-fest">Der Betrag wird in der Tabelle aus deinen Diensten berechnet: ' + euro(p.betrag) + '. Ändern kannst du hier nur den Namen.</div>';
  else {
    h += '<label for="f-betrag">' + (k.art === 'einkommen' ? 'Betrag in €' : 'Betrag je Abbuchung in €') + '</label><input id="f-betrag" name="betrag" inputmode="decimal" autocomplete="off" value="' + esc(neu ? '' : zahl(p.betrag)) + '" required>' +
      '<div class="diff" id="f-diff"></div>' +
      '<label>Rhythmus</label><div class="wahl' + (rhythmen.length > 2 ? ' vier waehlen' : '') + '">' + rhythmen.map(x => r(x, x[0].toUpperCase() + x.slice(1))).join('') + '</div>';
    if (k.extra) h += '<div id="f-extra-box"' + (extraNoetig(k, p.rhythmus) ? '' : ' hidden') + '><label for="f-extra">' + esc(/Läuft/.test(k.extra) ? k.extra : 'Eine Abbuchung am') + '</label><input id="f-extra" name="extra" type="date" value="' + esc(p.extra || '') + '"></div>';
    if (k.art !== 'einkommen') h += '<div class="zeile"><div><label for="f-konto">Konto</label><select id="f-konto" name="konto">' + opt(['', ...(F.konten || [])], p.konto) + '</select></div>' +
      '<div><label for="f-ab">Abgebucht</label><select id="f-ab" name="ab">' + opt(abListe(k, p.rhythmus), p.ab) + '</select></div></div>';
  }
  h += '<div class="knoepfe"><button type="button" class="abbr" data-zu>Abbrechen</button><button type="submit">Speichern</button></div>';
  if (!neu && !p.fest) h += '<button type="button" class="loeschen" data-loeschen>Posten löschen</button>';
  return h;
}
function proMonat(betrag, rhythmus) { const b = zahlAus(betrag); return isNaN(b) ? NaN : b / abstand(rhythmus); }
function diffZeigen(p) {
  const f = $('blatt-form'), el = $('f-diff'); if (!el || !p) return;
  const neu = proMonat(f.betrag.value, (f.querySelector('input[name=rhythmus]:checked') || {}).value), d = Math.round((neu - p.proMonat) * 100) / 100;
  el.className = 'diff' + (d > 0 ? ' plus' : d < 0 ? ' minus' : '');
  el.textContent = isNaN(d) || !d ? '' : (d > 0 ? '+' : '−') + euro(Math.abs(d)).replace('-', '') + ' pro Monat gegenüber vorher';
}

// Summen nach einer Änderung um d (pro Monat) in Kategorie k vorläufig nachziehen.
function finDelta(f, k, d) {
  k.summe = (k.summe || 0) + d;
  if (k.art === 'einkommen') { f.einkommen += d; f.uebrig += d; f.frei += d; }
  else { f.ausgaben += d; f.uebrig -= d; if (!k.budget) f.frei -= d; }
}
function finSofort(aktion, p, text, lokal) { sofort('fin', aktion, p, text, lokal); }
function postenLoeschen(ki, pi) {
  const k = F.kategorien[ki], p = k && k.posten[pi]; if (!p || p.fest) return;
  finSofort('posten', { modus: 'loeschen', kategorie: k.name, zeile: p.z, alt: p.name }, '„' + p.name + '“ gelöscht', f => { const kk = f.kategorien[ki], q = kk.posten.splice(pi, 1)[0]; finDelta(f, kk, -(q.proMonat || 0)); });
}

function postenBearbeiten(ki, pi) {
  const k = F.kategorien[ki], p = pi === undefined ? null : k.posten[pi];
  blattAuf(p ? p.name || 'Posten' : 'Neu in ' + (k.titel || k.name), postenForm(k, p), knopf => {
    const f = $('blatt-form'), werte = { kategorie: k.name, name: f.name.value.trim() };
    if (!(p && p.fest)) Object.assign(werte, { betrag: f.betrag.value.trim(), rhythmus: (f.querySelector('input[name=rhythmus]:checked') || {}).value || 'monatlich', extra: f.extra && !$('f-extra-box').hidden ? f.extra.value : '', konto: f.konto ? f.konto.value : '', ab: f.ab ? f.ab.value : '' });
    else Object.assign(werte, { betrag: p.betrag, rhythmus: p.rhythmus, extra: p.extra, konto: p.konto, ab: p.ab });
    if (!werte.name) { toast('Bitte einen Namen eintragen.'); return; }
    if (!(p && p.fest) && isNaN(zahlAus(werte.betrag))) { toast('Bitte einen Betrag eintragen.'); return; }
    const pm = rh => proMonat(werte.betrag, rh);
    if (p) finSofort('posten', Object.assign(werte, { modus: 'aendern', zeile: p.z, alt: p.name }), 'Gespeichert', f => {
      const kk = f.kategorien[ki], q = kk.posten[pi];
      q.name = werte.name;
      if (!q.fest) { const alt = q.proMonat || 0; Object.assign(q, { betrag: zahlAus(werte.betrag), rhythmus: werte.rhythmus, extra: werte.extra, konto: werte.konto, ab: werte.ab, proMonat: pm(werte.rhythmus) }); finDelta(f, kk, q.proMonat - alt); }
    });
    else finSofort('posten', Object.assign(werte, { modus: 'neu' }), '„' + werte.name + '“ hinzugefügt', f => {
      const kk = f.kategorien[ki], q = { z: 0, name: werte.name, betrag: zahlAus(werte.betrag), rhythmus: werte.rhythmus, extra: werte.extra, konto: werte.konto, ab: werte.ab, proMonat: pm(werte.rhythmus) };
      kk.posten.push(q); finDelta(f, kk, q.proMonat);
    });
  });
  $('blatt-form').querySelectorAll('input[name=rhythmus]').forEach(x => x.addEventListener('change', () => abNeu(k, p)));
  if (p) {
    $('blatt-form').addEventListener('input', () => diffZeigen(p));
    const l = $('blatt-form').querySelector('[data-loeschen]');
    if (l) l.addEventListener('click', () => { if (confirm('„' + p.name + '“ löschen? Du kannst es danach kurz rückgängig machen.')) postenLoeschen(ki, pi); });
  }
}
function kategorieForm(alt) {
  blattAuf(alt ? 'Kategorie umbenennen' : 'Neue Kategorie',
    '<label for="f-kname">Name</label><input id="f-kname" name="kname" maxlength="40" autocomplete="off" value="' + esc(alt || '') + '" required>' +
    (alt ? '' : '<p class="text klein abstand">Die Kategorie kommt vor die Budgets und erscheint auch im Überblick und im Dashboard Finanzen.</p>') +
    '<div class="knoepfe"><button type="button" class="abbr" data-zu>Abbrechen</button><button type="submit">' + (alt ? 'Umbenennen' : 'Anlegen') + '</button></div>',
    knopf => {
      const name = $('blatt-form').kname.value.trim();
      if (!name || name === alt) { blattZu(); return; }
      if (alt) { finOffen.delete(alt); finOffen.add(name); }
      else finOffen.add(name);
      finSofort('kategorie', alt ? { modus: 'umbenennen', alt, name } : { modus: 'neu', name }, alt ? 'Umbenannt in „' + name + '“' : 'Kategorie „' + name + '“ angelegt', f => {
        if (alt) { const k = f.kategorien.find(x => x.name === alt); if (k) { k.name = name; k.titel = name; } return; }
        const i = f.kategorien.findIndex(x => x.budget), k = { name, titel: name, art: 'ausgabe', extra: '', summe: 0, budget: false, posten: [] };
        if (i < 0) f.kategorien.push(k); else f.kategorien.splice(i, 0, k);
      });
    });
}

$('fin-filter').addEventListener('click', ev => { const b = ev.target.closest('button[data-konto]'); if (!b || !F) return; finFilter = b.dataset.konto; finZeigen(F, false); });
$('fin-kategorien').addEventListener('click', ev => {
  if (!F) return;
  if (ev.target.closest('[data-einnahme]')) { einnahmeBlatt(); return; }
  if (ev.target.closest('[data-spar]')) { seiteZeigen('erspartes'); scrollTo(0, 0); return; }
  const n = ev.target.closest('[data-neu]'); if (n) { postenBearbeiten(Number(n.dataset.neu)); return; }
  const u = ev.target.closest('[data-umbenennen]'); if (u) { kategorieForm(F.kategorien[Number(u.dataset.umbenennen)].name); return; }
  const p = ev.target.closest('.posten');
  if (p && p.dataset.e !== undefined) { const e = einListe(F).find(x => x.id && x.id === p.dataset.e); if (e) einnahmeBlatt(e); return; }
  if (p) { const k = F.kategorien[Number(p.dataset.k)], x = k.posten[Number(p.dataset.p)]; if (x.topf) { topfOeffnen(x.topf); return; } postenBearbeiten(Number(p.dataset.k), Number(p.dataset.p)); return; }
  const kopf = ev.target.closest('.kat-kopf');
  if (kopf) { const kat = kopf.parentElement, name = F.kategorien[Number(kat.dataset.k)].name; kat.classList.toggle('offen'); if (kat.classList.contains('offen')) finOffen.add(name); else finOffen.delete(name); }
});
$('plus').addEventListener('click', () => ausgabeNeu());
$('fin-kalender').addEventListener('click', ev => {
  if (!F) return;
  const m = ev.target.closest('[data-monat]');
  if (m) kalMonat = Number(m.dataset.monat); else if (ev.target.closest('[data-oft]')) kalAlle = !kalAlle; else return;
  kalenderZeigen(F);
});
$('fin-monat').addEventListener('click', ev => {
  if (ev.target.closest('[data-ausgabe]')) { ausgabeNeu(); return; }
  if (ausBereit() && ev.target.closest('[data-monat-start]')) monatBlatt();
});
$('fin-ausgaben').addEventListener('click', ev => {
  if (!F || !F.ausgabenMonat) return;
  const b = ev.target.closest('[data-budget]'); if (b) { ausgabeNeu(b.dataset.budget); return; }
  const p = ev.target.closest('.posten'), a = p && F.ausgabenMonat.liste.find(x => x.id && x.id === p.dataset.a);
  if (a) { ausgabeBlatt(a); return; }
  const kopf = ev.target.closest('[data-auf]'); if (!kopf) return;
  const bud = kopf.parentElement, name = bud.dataset.bud; if (bud.classList.toggle('offen')) budOffen.add(name); else budOffen.delete(name);
});
$('fin-wer').addEventListener('click', ev => { if (ausBereit() && ev.target.closest('[data-wer]')) personFragen(); });
$('fin-neueKat').addEventListener('click', () => { if (F) kategorieForm(''); });
$('blatt-hg').addEventListener('click', blattZu);
// Fenster nach unten wegwischen, wie bei iOS üblich.
(function wischen() {
  const b = $('blatt'), hg = $('blatt-hg');
  let y0 = null, dy = 0, t0 = 0, zieht = false;
  const zurueck = () => { b.style.transition = ''; b.style.transform = ''; hg.style.transition = ''; hg.style.opacity = ''; };
  const los = () => {
    if (y0 === null) return; y0 = null;
    if (!zieht) return; zieht = false;
    const schnell = dy / Math.max(1, Date.now() - t0) > 0.6;
    b.style.transition = 'transform .2s ease'; hg.style.transition = 'opacity .2s ease';
    if (dy > 110 || (schnell && dy > 40)) { b.style.transform = 'translateY(100%)'; hg.style.opacity = '0'; setTimeout(() => { blattZu(); zurueck(); }, 200); }
    else { b.style.transform = 'translateY(0)'; hg.style.opacity = ''; setTimeout(zurueck, 220); }
  };
  b.addEventListener('touchstart', ev => {
    if (ev.touches.length !== 1 || (b.scrollTop > 0 && !ev.target.closest('.griff, h2'))) { y0 = null; return; }
    y0 = ev.touches[0].clientY; dy = 0; t0 = Date.now(); zieht = false;
  }, { passive: true });
  b.addEventListener('touchmove', ev => {
    if (y0 === null) return;
    dy = ev.touches[0].clientY - y0;
    if (!zieht) {
      if (dy < -4) { y0 = null; return; }
      if (dy < 8) return;
      zieht = true; b.style.transition = 'none'; hg.style.transition = 'none';
      const fokus = document.activeElement; if (fokus && b.contains(fokus)) fokus.blur();
    }
    ev.preventDefault();
    b.style.transform = 'translateY(' + Math.max(0, dy) + 'px)';
    hg.style.opacity = String(Math.max(0, 1 - dy / 400));
  }, { passive: false });
  b.addEventListener('touchend', los);
  b.addEventListener('touchcancel', () => { dy = 0; los(); });
})();
$('blatt-form').addEventListener('click', ev => { if (ev.target.closest('[data-zu]')) blattZu(); });
$('blatt-form').addEventListener('submit', ev => { ev.preventDefault(); if (blattSenden) blattSenden(ev.submitter || $('blatt-form').querySelector('button[type=submit]')); });

// ---------- Erspartes ----------
let P = null, spLaeuft = false;
const SP_ALLE = [['Rücklage', 'Rücklagen'], ['Sparen', 'Sparen'], ['Depot', 'Depot'], ['Altersvorsorge', 'Altersvorsorge']], spOffen = new Set();
function spMerken(p) { try { localStorage.setItem(SPEICHER + '.spar', JSON.stringify(p)); } catch (e) {} }
function spOeffnen() {
  if (!P) { try { const alt = JSON.parse(localStorage.getItem(SPEICHER + '.spar')); if (alt) spZeigen(alt, true); } catch (e) {} }
  punkt('erspartes', 'laedt');
  spLaden();
}
async function spLaden() {
  if (spLaeuft || !S || laufend.spar) return;
  spLaeuft = true;
  try { const p = await anfrage('erspartes'); spMerken(p); if (!laufend.spar) spZeigen(p, false); }
  catch (e) { if (e instanceof Gesperrt) behandeln(e); else { $('sp-status').innerHTML = '<div class="status fehler">' + esc(e.message) + '</div>'; punkt('erspartes', 'fehler', e.message); } }
  finally { spLaeuft = false; }
}
function vorzeichen(n) { const r = Math.round(n * 100) / 100; return (r > 0 ? '+' : r < 0 ? '−' : '±') + euro(Math.abs(r)); }

// Summen einer Gruppe von Töpfen: Stand, Sparrate, Monatswerte für die Kurve.
function spSumme(liste) {
  const n = Math.max(0, ...liste.map(t => (t.reihe || []).length));
  const reihe = Array.from({ length: n }, (_, i) => liste.some(t => t.reihe && t.reihe[i] !== null && t.reihe[i] !== undefined) ? liste.reduce((a, t) => a + ((t.reihe && t.reihe[i]) || 0), 0) : null);
  return { stand: liste.reduce((a, t) => a + (t.stand || 0), 0), rate: liste.reduce((a, t) => a + (t.rate || 0), 0), reihe, vormonat: n > 1 ? reihe[n - 2] : null };
}
function kurveHtml(reihe, monate) {
  const w = (reihe || []).map((v, i) => ({ v, i })).filter(x => x.v !== null);
  if (w.length < 2) return '';
  const min = Math.min(...w.map(x => x.v)), max = Math.max(...w.map(x => x.v)), spanne = max - min || 1, x0 = w[0].i, xn = w[w.length - 1].i;
  const pts = w.map(x => (((x.i - x0) / Math.max(1, xn - x0)) * 300).toFixed(1) + ',' + (54 - ((x.v - min) / spanne) * 48).toFixed(1));
  return '<svg class="kurve" viewBox="0 0 300 60" preserveAspectRatio="none" aria-hidden="true"><path class="flaeche" d="M' + pts.join(' L') + ' L300,60 L0,60 Z"/><path class="linie" d="M' + pts.join(' L') + '"/></svg>' +
    '<div class="kurve-achse"><span>' + esc((monate || [])[x0] || '') + '</span><span>' + esc((monate || [])[xn] || '') + '</span></div>';
}
function seitVormonat(g) { return g.vormonat === null || g.vormonat === undefined ? '–' : vorzeichen(g.stand - g.vormonat); }

function diffHtml(d) { return d === null || Math.abs(d) < 0.005 ? '' : ' <span class="' + (d > 0 ? 'plus' : 'minus') + '">' + vorzeichen(d) + '</span>'; }
function topfHtml(t, i) {
  const vor = t.reihe && t.reihe.length > 1 ? t.reihe[t.reihe.length - 2] : null, info = [];
  info.push(t.leer ? 'Noch kein Stand' : t.datum ? 'Stand vom ' + datumDE(t.datum) : '');
  if (t.rate) info.push(euro(t.rate) + ' im Monat');
  if (t.zulage) info.push('Zulage ' + euro(t.zulage) + ' im Jahr');
  let ziel = '';
  if (t.ziel) {
    const fehlt = t.ziel - t.stand;
    ziel = '<div class="balken' + (fehlt > 0 ? ' gelb' : '') + '"><i data-w="' + Math.min(1, Math.max(0, t.stand / t.ziel)).toFixed(4) + '"></i></div>' +
      '<div class="m">' + (fehlt <= 0 ? '✓ Ziel von ' + euro(t.ziel) + ' erreicht' : 'Ziel ' + euro(t.ziel) + ' · fehlen ' + euro(fehlt)) + '</div>';
  }
  return wischHuelle(!t.fest, '<div class="' + (t.fest ? '' : 'wisch-vorn ') + 'posten topf" data-i="' + i + '"><div class="info"><div class="zeile-sb"><div class="n">' + esc(t.name) + '</div>' +
    '<div class="b' + (t.leer ? ' ohne' : '') + '">' + (t.leer ? 'eintragen' : euro(t.stand)) + '</div></div>' +
    '<div class="m">' + esc(info.filter(Boolean).join(' · ')) + diffHtml(t.leer || vor === null ? null : t.stand - vor) + '</div>' + ziel + '</div></div>');
}

// Wie bei den Finanzen: oben eine grüne Karte, darunter je Bereich eine Karte zum Aufklappen.
// Altersvorsorge zählt nicht zum Vermögen, ihre Sparrate aber zu den Sparraten.
function spZeigen(p, alt) {
  P = p;
  $('sp-status').innerHTML = ''; punkt('erspartes', alt ? 'laedt' : 'ok');
  const g = spSumme(p.toepfe.filter(t => t.art !== 'Altersvorsorge'));
  $('sp-gesamt').textContent = euro(g.stand);
  $('sp-diff').textContent = seitVormonat(g);
  $('sp-rate').textContent = euro(spSumme(p.toepfe).rate);
  $('sp-kurve').innerHTML = kurveHtml(g.reihe, p.monate);
  $('sp-gruppen').innerHTML = SP_ALLE.map(([art, titel]) => {
    const liste = p.toepfe.map((t, i) => ({ t, i })).filter(x => x.t.art === art);
    if (!liste.length) return '';
    const d = spSumme(liste.map(x => x.t)), leer = liste.every(x => x.t.leer), vorsorge = art === 'Altersvorsorge';
    const anteil = vorsorge || g.stand <= 0 ? 0 : Math.max(0, d.stand / g.stand), zulage = liste.reduce((a, x) => a + (x.t.zulage || 0), 0);
    const info = [d.rate ? euro(d.rate) + ' im Monat' : 'Keine Sparrate'];
    const diff = diffHtml(leer || d.vormonat === null ? null : d.stand - d.vormonat);
    if (zulage) info.push('Zulage ' + euro(zulage) + ' im Jahr');
    if (anteil) info.push((anteil < 0.01 ? 'unter 1' : Math.round(anteil * 100)) + ' % des Vermögens');
    return '<div class="kat' + (spOffen.has(art) ? ' offen' : '') + '" data-art="' + art + '">' +
      '<div class="kat-kopf"><div class="info"><div class="zeile-sb"><div class="t">' + titel + '</div><div class="betrag">' + (leer ? '–' : euro(d.stand)) + '</div></div>' +
      '<div class="u">' + esc(info.join(' · ')) + '</div>' + (diff ? '<div class="u">' + diff + ' seit Vormonat</div>' : '') +
      (vorsorge ? '<div class="u">Zählt nicht zum Vermögen</div>' : '') +
      (anteil ? '<div class="balken"><i data-w="' + Math.min(1, anteil).toFixed(4) + '"></i></div>' : '') + '</div>' +
      '<div class="pfeil"><svg><use href="#i-pfeil"/></svg></div></div>' +
      '<div class="kat-inhalt">' + kurveHtml(d.reihe, p.monate) + liste.map(x => topfHtml(x.t, x.i)).join('') + '</div></div>';
  }).join('') || '<div class="leer">Noch keine Töpfe.</div>';
  $('s-erspartes').querySelectorAll('i[data-w]').forEach(i => breite(i, Number(i.dataset.w)));
}

// Aus den Finanzen heraus: Sparplan antippen öffnet den passenden Topf unter „Erspartes“.
async function topfOeffnen(id) {
  seiteZeigen('erspartes'); scrollTo(0, 0);
  for (let w = 0; !P && w < 100; w++) await new Promise(r => setTimeout(r, 100));
  const i = P ? P.toepfe.findIndex(t => t.id === id) : -1;
  if (i < 0 || $('s-erspartes').hidden) return;
  spOffen.add(P.toepfe[i].art); spZeigen(P, true); topfBearbeiten(i);
}
function topfBearbeiten(i) {
  const t = i === undefined ? null : P.toepfe[i], art = t ? t.art : 'Sparen';
  const r = (v, txt) => '<label><input type="radio" name="art" value="' + v + '"' + (art === v ? ' checked' : '') + '>' + txt + '</label>';
  let h = '<label for="f-stand">Aktueller Stand in €</label><input id="f-stand" class="gross" inputmode="decimal" autocomplete="off" placeholder="0,00" value="' + esc(t && !t.leer ? zahl(t.stand) : '') + '">';
  if (t && t.ziel) h += '<div class="hinweis-fest">Ziel ' + euro(t.ziel) + ', wird automatisch berechnet' + (t.id === 'jaehrlich' ? ' aus deinen jährlichen Kosten (so viel sollte heute da sein).' : ' (3 Monate deiner festen Ausgaben).') + '</div>';
  h += '<label for="f-tname">Name</label><input id="f-tname" maxlength="40" autocomplete="off" value="' + esc(t ? t.name : '') + '">';
  if (!t || t.id !== 'jaehrlich') h += '<label>Art</label><div class="wahl vier">' + r('Rücklage', 'Rücklage') + r('Sparen', 'Sparen') + r('Depot', 'Depot') + r('Altersvorsorge', 'Altersvorsorge') + '</div>';
  h += '<label for="f-rate">Sparrate im Monat in € (optional)</label><input id="f-rate" inputmode="decimal" autocomplete="off" placeholder="0,00" value="' + esc(t && t.rate ? zahl(t.rate) : '') + '">';
  h += '<div id="f-zulage-feld"' + (art === 'Altersvorsorge' ? '' : ' hidden') + '><label for="f-zulage">Staatliche Zulage im Jahr in € (zählt nicht zur Sparrate)</label><input id="f-zulage" inputmode="decimal" autocomplete="off" placeholder="0,00" value="' + esc(t && t.zulage ? zahl(t.zulage) : '') + '"></div>';
  h += '<div class="knoepfe"><button type="button" class="abbr" data-zu>Abbrechen</button><button type="submit">Speichern</button></div>';
  if (t && !t.fest) h += '<button type="button" class="loeschen" data-loeschen>Topf löschen</button>';
  blattAuf(t ? t.name : 'Neuer Topf', h, knopf => {
    const f = $('blatt-form'), name = $('f-tname').value.trim(), stand = $('f-stand').value.trim(), rate = $('f-rate').value.trim();
    const neueArt = (f.querySelector('input[name=art]:checked') || {}).value || art;
    if (!name) { toast('Bitte einen Namen eintragen.'); return; }
    if (stand && isNaN(zahlAus(stand))) { toast('Bitte beim Stand eine Zahl eintragen.'); return; }
    if (rate && isNaN(zahlAus(rate))) { toast('Bitte bei der Sparrate eine Zahl eintragen.'); return; }
    const zulage = neueArt === 'Altersvorsorge' ? $('f-zulage').value.trim() : '';
    if (zulage && isNaN(zahlAus(zulage))) { toast('Bitte bei der Zulage eine Zahl eintragen.'); return; }
    const werte = { name, art: neueArt, stand: stand ? String(zahlAus(stand)) : '', rate: rate ? String(zahlAus(rate)) : '', zulage: zulage ? String(zahlAus(zulage)) : '' };
    const lokal = k => {
      const heute = new Date(), iso = heute.getFullYear() + '-' + String(heute.getMonth() + 1).padStart(2, '0') + '-' + String(heute.getDate()).padStart(2, '0');
      const x = t ? k.toepfe[i] : { id: 'neu', ziel: null, fest: false, datum: '', reihe: (k.monate || []).map(() => null), stand: 0, leer: true };
      const alt = x.leer ? null : x.stand;
      x.name = name; x.art = t && t.id === 'jaehrlich' ? 'Rücklage' : neueArt; x.rate = werte.rate === '' ? 0 : Number(werte.rate); x.zulage = werte.zulage === '' ? 0 : Number(werte.zulage);
      x.leer = werte.stand === ''; x.stand = x.leer ? 0 : Number(werte.stand);
      if ((x.leer ? null : x.stand) !== alt) { x.datum = x.leer ? '' : iso; if (x.reihe && x.reihe.length) x.reihe[x.reihe.length - 1] = x.leer ? null : x.stand; }
      if (!t) k.toepfe.push(x);
    };
    spSofort(t ? Object.assign(werte, { modus: 'aendern', id: t.id }) : Object.assign(werte, { modus: 'neu' }), t ? 'Gespeichert' : '„' + name + '“ angelegt', lokal);
  });
  $('blatt-form').querySelectorAll('input[name=art]').forEach(x => x.addEventListener('change', () => { $('f-zulage-feld').hidden = x.value !== 'Altersvorsorge'; }));
  if (!t) setTimeout(() => $('f-tname').focus(), 250);
  const l = $('blatt-form').querySelector('[data-loeschen]');
  if (l) l.addEventListener('click', () => { if (confirm('„' + t.name + '“ löschen? Du kannst es danach kurz rückgängig machen.')) topfLoeschen(i); });
}
wischBereich($('fin-ausgaben'), z => ausLoeschen(z.querySelector('.posten').dataset.a));
wischBereich($('fin-kategorien'), z => { const p = z.querySelector('.posten'); if (p.dataset.e) einLoeschen(p.dataset.e); else postenLoeschen(Number(p.dataset.k), Number(p.dataset.p)); });
wischBereich($('s-erspartes'), z => topfLoeschen(Number(z.querySelector('.topf').dataset.i)));
$('s-erspartes').addEventListener('click', ev => {
  if (!P) return;
  const t = ev.target.closest('.topf'); if (t) { topfBearbeiten(Number(t.dataset.i)); return; }
  const kopf = ev.target.closest('.kat-kopf'); if (!kopf) return;
  const kat = kopf.parentElement; if (kat.classList.toggle('offen')) spOffen.add(kat.dataset.art); else spOffen.delete(kat.dataset.art);
});
$('sp-neu').addEventListener('click', () => { if (P) topfBearbeiten(); });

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
  seiteZeigen('finanzen');
  laden();
})();
