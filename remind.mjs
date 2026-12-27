// بيشتغل من GitHub Actions كل يوم الصبح ويبعت إشعارات الامتحانات. من غير أي مكتبات.
import crypto from 'node:crypto';
const PROJECT = 'dentomacom';
const VAPID_PUBLIC = 'BMnI2wd1UXP879m6rF5GTc7tJ3qCHkMX5N6p9yYlsB3vmkchv8xw3s-vDuJyyRLYDGX0LzP0_LFERlipTmCfpfQ';
const CONTACT = 'https://github.com';
const b64u = b => Buffer.from(b).toString('base64url');
const unb = s => Buffer.from(s, 'base64url');
const jwt = (header, claims, sign) => { const head = b64u(JSON.stringify(header)) + '.' + b64u(JSON.stringify(claims)); return head + '.' + b64u(sign(Buffer.from(head))); };

export function encrypt(sub, text) {            // RFC 8291 (aes128gcm)
  const ua = unb(sub.keys.p256dh), secret = unb(sub.keys.auth);
  const ecdh = crypto.createECDH('prime256v1'); const pub = ecdh.generateKeys(); const salt = crypto.randomBytes(16);
  const hkdf = (ikm, s, info, n) => Buffer.from(crypto.hkdfSync('sha256', ikm, s, info, n));
  const ikm = hkdf(ecdh.computeSecret(ua), secret, Buffer.concat([Buffer.from('WebPush: info\0'), ua, pub]), 32);
  const cipher = crypto.createCipheriv('aes-128-gcm', hkdf(ikm, salt, 'Content-Encoding: aes128gcm\0', 16), hkdf(ikm, salt, 'Content-Encoding: nonce\0', 12));
  const data = Buffer.concat([cipher.update(Buffer.concat([Buffer.from(text), Buffer.from([2])])), cipher.final(), cipher.getAuthTag()]);
  const size = Buffer.alloc(4); size.writeUInt32BE(4096);
  return Buffer.concat([salt, size, Buffer.from([pub.length]), pub, data]);
}
export function vapid(endpoint, privateKey) {
  const p = unb(VAPID_PUBLIC);
  const key = crypto.createPrivateKey({ format: 'jwk', key: { kty: 'EC', crv: 'P-256', d: privateKey, x: b64u(p.subarray(1, 33)), y: b64u(p.subarray(33)) } });
  const token = jwt({ typ: 'JWT', alg: 'ES256' }, { aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 3600, sub: CONTACT }, d => crypto.sign('sha256', d, { key, dsaEncoding: 'ieee-p1363' }));
  return `vapid t=${token}, k=${VAPID_PUBLIC}`;
}
const PUSH_HOSTS = /(^|\.)(fcm\.googleapis\.com|push\.apple\.com|push\.services\.mozilla\.com|notify\.windows\.com)$/;

export function messages(state, today) {
  const ar = state.lang !== 'en';
  const left = d => Math.round((Date.parse(d) - Date.parse(today)) / 864e5);
  const open = (state.tasks || []).filter(t => !t.done && !t.repeat && t.date);
  const out = open.filter(t => t.type === 'امتحان').map(t => ({ t, n: left(t.date) })).filter(x => x.n >= 0 && x.n <= 30)
    .sort((a, b) => a.n - b.n).slice(0, 5).map(({ t, n }) => ({ tag: 'exam-' + t.id, title: (ar ? 'امتحان: ' : 'Exam: ') + t.title,
      body: n === 0 ? (ar ? 'النهارده، بالتوفيق!' : 'Today, good luck!') : n === 1 ? (ar ? 'بكرة! فاضل يوم واحد.' : 'Tomorrow! One day left.') : ar ? `فاضل ${n} ${n === 2 ? 'يوم (يومين)' : n <= 10 ? 'أيام' : 'يوم'}` : `${n} days left` }));
  const due = open.filter(t => t.type !== 'امتحان' && left(t.date) === 0);
  if (due.length) out.push({ tag: 'tasks-' + today, title: ar ? 'مهام النهارده' : "Today's tasks", body: due.map(t => t.title).join('، ').slice(0, 300) });
  return out;
}

async function main() {
  const { FIREBASE_SERVICE_ACCOUNT, VAPID_PRIVATE } = process.env;
  if (!FIREBASE_SERVICE_ACCOUNT || !VAPID_PRIVATE) throw new Error('Missing secrets FIREBASE_SERVICE_ACCOUNT / VAPID_PRIVATE');
  const account = JSON.parse(FIREBASE_SERVICE_ACCOUNT), now = Math.floor(Date.now() / 1000);
  const assertion = jwt({ alg: 'RS256', typ: 'JWT' }, { iss: account.client_email, scope: 'https://www.googleapis.com/auth/datastore', aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600 }, d => crypto.sign('sha256', d, account.private_key));
  const auth = await (await fetch('https://oauth2.googleapis.com/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }) })).json();
  if (!auth.access_token) throw new Error('Google sign-in failed: ' + auth.error);
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'Africa/Cairo' }).format(new Date());
  let page = '', sent = 0, failed = 0;
  do {
    const r = await fetch(`https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/users?pageSize=300&pageToken=${page}`, { headers: { Authorization: 'Bearer ' + auth.access_token } });
    if (!r.ok) throw new Error('Firestore ' + r.status);
    const j = await r.json();
    for (const doc of j.documents || []) {
      let state; try { state = JSON.parse(doc.fields.data.stringValue); } catch { continue; }
      for (const sub of (state.push || []).slice(-5)) for (const m of messages(state, today)) {
        try {
          const url = new URL(sub.endpoint); if (url.protocol !== 'https:' || !PUSH_HOSTS.test(url.hostname)) continue;
          const res = await fetch(url, { method: 'POST', headers: { TTL: '43200', Urgency: 'high', 'Content-Encoding': 'aes128gcm', Authorization: vapid(sub.endpoint, VAPID_PRIVATE.trim()) }, body: encrypt(sub, JSON.stringify(m)) });
          res.ok ? sent++ : failed++;
        } catch { failed++; }
      }
    }
    page = j.nextPageToken || '';
  } while (page);
  console.log(`sent ${sent}, failed ${failed}`);   // اللوج عام، فمن غير بيانات المستخدمين
}
if (process.argv[1]?.endsWith('remind.mjs')) main().catch(e => { console.error(e.message); process.exit(1); });
