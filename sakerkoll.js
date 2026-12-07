// Säkerkoll-konton i webbläsaren (2026-12-07). Webbläsaren loggar in med mejl som förut, eller med ett
// Säkerkoll-kontonummer (16 siffror, valfritt med användarnamn). Numret kontrolleras server till server mot
// sakerkoll-api (/internal/verify på samma maskin, hemligheten SK_INTERNAL_SECRET) och sparas aldrig här:
// bara ett opakt länk-id (users.sk_link). Pro = det senaste av AdRaze-Pro och Säkerkoll-Pro (users.sk_pro_until),
// och Pro köpt i webbläsaren skickas tillbaka till Säkerkoll (pro_external) så att det gäller på webbplatsen och i appen.
//
// Konton som bara har ett kontonummer (typ='sakerkoll') saknar mejl. De får en intern adress på
// konto.sakerkoll.invalid (users.email är UNIQUE NOT NULL); skickaMejl skickar aldrig dit och normEmail
// tar inte emot den, så inget mejlflöde och ingen inloggning med mejl kan nå de kontona.
'use strict';

const SK_DOMAN = 'konto.sakerkoll.invalid';
const arInternMejl = (e) => typeof e === 'string' && e.toLowerCase().endsWith('@' + SK_DOMAN);

module.exports = ({ rutt, q, db, fel, kravInloggad, loggaIn, nyttKonto, begransad, now, sha, ipAv, crypto, mig }) => {
  const BAS = (process.env.SK_INTERNAL_URL || 'http://100.83.66.87:9999/api').replace(/\/$/, '');
  const HEMLIG = process.env.SK_INTERNAL_SECRET || '';
  if (!HEMLIG) console.error('VARNING: SK_INTERNAL_SECRET saknas i .env – inloggning med Säkerkoll-nummer är avstängd');

  for (const [kol, typ] of [['typ', "TEXT NOT NULL DEFAULT 'mejl'"], ['sk_link', 'TEXT'], ['sk_pro_until', 'INTEGER'], ['sk_namn', 'TEXT'], ['sk_last4', 'TEXT']]) {
    if (!q(`SELECT 1 FROM pragma_table_info('users') WHERE name='${kol}'`).get()) db.exec(`ALTER TABLE users ADD COLUMN ${kol} ${typ}`);
  }
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS users_sk_link ON users(sk_link) WHERE sk_link IS NOT NULL');

  // Anrop till sakerkoll-api. Klientens IP följer med så att Säkerkolls inloggningslås gäller per användare.
  async function anrop(sokvag, kropp, req) {
    if (!HEMLIG) throw fel(503, 'Inloggning med Säkerkoll är inte igång just nu.');
    let r;
    try {
      r = await fetch(BAS + sokvag, {
        method: 'POST', signal: AbortSignal.timeout(8000),
        headers: { 'content-type': 'application/json', 'x-sakerkoll-internal': HEMLIG, ...(req ? { 'x-sakerkoll-client-ip': ipAv(req) } : {}) },
        body: JSON.stringify(kropp),
      });
    } catch { throw fel(503, 'Säkerkoll svarar inte just nu. Försök igen om en stund.'); }
    const d = await r.json().catch(() => ({}));
    return { status: r.status, d };
  }

  const NAMN_RE = /^[A-Za-z0-9_]{3,20}$/;
  // login_hash som Säkerkoll-webbplatsen räknar fram (assets/e2e.js): PBKDF2-SHA256(nummer, SHA-256("skll-v1:"+namn), 300 000, 512 bitar), första 32 byte
  const loginHash = (konto, namn) => new Promise((ok, nej) => crypto.pbkdf2(konto, crypto.createHash('sha256').update('skll-v1:' + namn.toLowerCase()).digest(), 300_000, 64, 'sha256',
    (e, bits) => (e ? nej(e) : ok(bits.subarray(0, 32).toString('base64')))));

  // b = { konto, anvandarnamn?, login_hash? } → { link_id, account_last4, username, pro, valid_until, sakerkoll_until }
  async function verifiera(b, req) {
    const konto = String(b.konto ?? '').replace(/[\s-]/g, '');
    const namn = typeof b.anvandarnamn === 'string' ? b.anvandarnamn.trim() : '';
    if (namn && !NAMN_RE.test(namn)) throw fel(400, 'Användarnamnet är 3–20 tecken: bokstäver, siffror och _.');
    if (konto && !/^\d{16}$/.test(konto)) throw fel(400, 'Skriv ditt kontonummer med 16 siffror.');
    let kropp;
    if (namn) {
      const lh = typeof b.login_hash === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(b.login_hash) ? b.login_hash : konto ? await loginHash(konto, namn) : null;
      if (!lh) throw fel(400, 'Skriv ditt kontonummer med 16 siffror.');
      kropp = { username: namn, login_hash: lh, ...(konto ? { account: konto } : {}) };
    } else {
      if (!konto) throw fel(400, 'Skriv ditt kontonummer med 16 siffror.');
      kropp = { account: konto };
    }
    const { status, d } = await anrop('/internal/verify', kropp, req);
    if (status === 200 && d.ok && typeof d.link_id === 'string') return d;
    if (status === 401) throw fel(401, namn ? 'Fel användarnamn eller kontonummer.' : 'Kontonumret finns inte. Kontrollera siffrorna.');
    if (status === 429) throw fel(429, d.message || 'För många försök. Vänta en stund.');
    if (status === 409) throw fel(409, 'Användarnamnet har inget kontonummer. Logga in med kontonumret på säkerkoll.se först.');
    if (status === 403) throw fel(403, d.message || 'Kontot är tillfälligt avstängt.');
    if (status === 400) throw fel(400, 'Skriv ditt kontonummer med 16 siffror.');
    console.error('sakerkoll verify', status, d.error);
    throw fel(503, 'Säkerkoll svarar inte just nu. Försök igen om en stund.');
  }

  const sparaSk = (id, d) => q('UPDATE users SET sk_pro_until=?, sk_namn=?, sk_last4=? WHERE id=?')
    .run(Number(d.sakerkoll_until) || null, d.username || null, /^\d{4}$/.test(d.account_last4 || '') ? d.account_last4 : null, id);

  // Läs Säkerkoll-Pro för ett kopplat konto. Utan Pro var 5:e minut (köp på webbplatsen ska synas snabbt), med Pro var 30:e.
  const senast = new Map();
  async function hamtaPro(u, tvinga) {
    if (!u?.sk_link || !HEMLIG) return u;
    const harPro = (Number(u.sk_pro_until) || 0) > now();
    if (!tvinga && now() - (senast.get(u.id) || 0) < (harPro ? 1_800_000 : 300_000)) return u;
    senast.set(u.id, now());
    try {
      const { status, d } = await anrop('/internal/pro', { link_id: u.sk_link });
      if (status === 200 && d.ok) sparaSk(u.id, d);
      else if (status === 404) q('UPDATE users SET sk_pro_until=NULL WHERE id=?').run(u.id);
    } catch {}
    return q('SELECT * FROM users WHERE id=?').get(u.id);
  }

  // AdRaze-Pro (prenumeration eller gåva) till Säkerkoll, så att det gäller på webbplatsen och i appen.
  async function pushaPro(u, nollstall) {
    if (!u?.sk_link || !HEMLIG) return;
    const tills = nollstall ? 0 : Math.max(Number(u.pro_until) || 0, Number(u.pro_gift_until) || 0);
    try {
      const { status } = await anrop('/internal/pro-external', { link_id: u.sk_link, valid_until: tills > now() ? tills : 0, source: 'browser', ref: u.pro_sub || null });
      if (status !== 200) console.error('sakerkoll pro-external', status);
    } catch (e) { console.error('sakerkoll pro-external', e.message); }
  }
  const pushaProId = (id) => pushaPro(q('SELECT * FROM users WHERE id=?').get(id));

  const internMejl = (linkId) => `sk-${sha('sk-link:' + linkId).slice(0, 24)}@${SK_DOMAN}`;
  const lankadFel = () => Object.assign(fel(409, 'Kontonumret är kopplat till ett AdRaze-konto med mejl.'), { kropp: { ok: false, error: 'linked_to_email',
    message: 'Det här kontonumret är kopplat till ett konto med mejladress. Logga in med mejladressen i stället.' } });

  // Logga in med Säkerkoll-nummer. Samma svar som /auth/verify och /auth/google: {me, token, enhet} med app:true, annars kakor.
  rutt('POST', '/auth/sakerkoll', async (req, res, b) => {
    if (begransad(`sklogin:${ipAv(req)}`, 20, 900_000)) throw fel(429, 'För många försök. Vänta en stund.');
    const v = await verifiera(b, req);
    let u = q('SELECT * FROM users WHERE sk_link=?').get(v.link_id);
    if (u && u.typ !== 'sakerkoll') throw lankadFel();
    if (!u) {
      try { nyttKonto({ email: internMejl(v.link_id), verified: 1 }); } catch {}   // samtidig första inloggning: UNIQUE på adressen
      const ny = q('SELECT * FROM users WHERE email=?').get(internMejl(v.link_id));
      if (!ny) throw fel(500, 'Kontot kunde inte skapas. Försök igen.');
      q("UPDATE users SET typ='sakerkoll', sk_link=?, pass=NULL, google_sub=NULL WHERE id=? AND (sk_link IS NULL OR sk_link=?)").run(v.link_id, ny.id, v.link_id);
      u = q('SELECT * FROM users WHERE sk_link=?').get(v.link_id);
      if (!u || u.typ !== 'sakerkoll') throw lankadFel();
    }
    sparaSk(u.id, v);
    senast.set(u.id, now());
    return loggaIn(res, q('SELECT * FROM users WHERE id=?').get(u.id), b);
  });

  // Inloggad mejlanvändare kopplar sitt Säkerkoll-konto. Ett nummer kan bara vara kopplat till ett konto.
  rutt('POST', '/me/sakerkoll/link', async (req, res, b) => {
    const u = kravInloggad(req);
    if (u.typ === 'sakerkoll') throw fel(400, 'Kontot är redan ett Säkerkoll-konto.');
    if (begransad(`sklink:${u.id}`, 10, 3_600_000)) throw fel(429, 'För många försök. Vänta en stund.');
    const v = await verifiera(b, req);
    if (u.sk_link === v.link_id) { sparaSk(u.id, v); return { me: mig(q('SELECT * FROM users WHERE id=?').get(u.id)) }; }
    if (u.sk_link) throw fel(409, 'Kontot är redan kopplat till ett annat Säkerkoll-nummer. Ta bort den kopplingen först.');
    const annan = q('SELECT id, typ FROM users WHERE sk_link=?').get(v.link_id);
    if (annan) throw Object.assign(fel(409, 'Kontonumret är redan kopplat.'), { kropp: { ok: false, error: 'already_linked',
      message: annan.typ === 'sakerkoll' ? 'Kontonumret används redan för inloggning i webbläsaren. Logga in med numret där i stället.' : 'Kontonumret är redan kopplat till ett annat konto.' } });
    try { q('UPDATE users SET sk_link=? WHERE id=? AND sk_link IS NULL').run(v.link_id, u.id); }
    catch { throw Object.assign(fel(409, 'Kontonumret är redan kopplat.'), { kropp: { ok: false, error: 'already_linked', message: 'Kontonumret är redan kopplat till ett annat konto.' } }); }
    sparaSk(u.id, v);
    senast.set(u.id, now());
    const ny = q('SELECT * FROM users WHERE id=?').get(u.id);
    await pushaPro(ny);
    return { me: mig(ny) };
  });

  rutt('POST', '/me/sakerkoll/unlink', async (req) => {
    const u = kravInloggad(req);
    if (u.typ === 'sakerkoll') throw fel(400, 'Kontot loggar in med Säkerkoll-numret och kan inte kopplas bort.');
    if (!u.sk_link) return { me: mig(u) };
    await pushaPro(u, true);   // Pro köpt här ska inte längre gälla på Säkerkoll-kontot
    q('UPDATE users SET sk_link=NULL, sk_pro_until=NULL, sk_namn=NULL, sk_last4=NULL WHERE id=?').run(u.id);
    senast.delete(u.id);
    return { me: mig(q('SELECT * FROM users WHERE id=?').get(u.id)) };
  });

  // Radering av ett Säkerkoll-konto: kräver kontonumret igen (det finns inget lösenord eller mejl att fråga efter)
  async function kravSammaKonto(u, b, req) {
    if (b.konto == null && b.login_hash == null) throw Object.assign(fel(400, 'Skriv ditt kontonummer för att radera kontot.'), { kropp: { ok: false, error: 'konto_kravs', message: 'Skriv ditt kontonummer för att radera kontot.' } });
    const v = await verifiera(b, req);
    if (v.link_id !== u.sk_link) throw fel(401, 'Kontonumret hör inte till det här kontot.');
  }

  return { verifiera, hamtaPro, pushaPro, pushaProId, kravSammaKonto, arInternMejl, SK_DOMAN };
};
module.exports.arInternMejl = arInternMejl;
