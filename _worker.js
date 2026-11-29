// AZ SMART TUTOR — Cloudflare Worker (backend)
// Free-tier friendly: Gemini API (free tier), Firestore REST via service account, Cloudinary signed URLs.
// Secrets: GEMINI_API_KEY, GROQ_API_KEY (backup), CLOUDINARY_API_SECRET, BACKEND_EMAIL, BACKEND_PASSWORD
// Vars (wrangler.toml): FIREBASE_PROJECT_ID, FIREBASE_API_KEY, CLOUDINARY_CLOUD, GEMINI_MODEL, ALLOWED_ORIGIN

const enc = new TextEncoder();
const dec = new TextDecoder();

/* ---------- small helpers ---------- */
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const b64u = (buf) => { const a = new Uint8Array(buf); let s = ''; for (let i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const fromB64u = (s) => { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; const bin = atob(s); const a = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i); return a; };
const addisNow = () => new Date(Date.now() + 3 * 3600 * 1000);
const dayKey = () => addisNow().toISOString().slice(0, 10);
const rid = () => b64u(crypto.getRandomValues(new Uint8Array(15)));
const shuffle = (a) => { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const clip = (s, n) => String(s || '').slice(0, n);

function cors(env, extra = {}) {
  return { 'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN || '*', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS', 'Vary': 'Origin', ...extra };
}
const json = (env, data, status = 200) => new Response(JSON.stringify(data), { status, headers: cors(env, { 'Content-Type': 'application/json' }) });

/* ---------- Firebase ID token verification (no secrets needed) ---------- */
let jwkCache = { keys: null, exp: 0 };
async function getJwks() {
  if (jwkCache.keys && Date.now() < jwkCache.exp) return jwkCache.keys;
  const r = await fetch('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com');
  if (!r.ok) throw new HttpError(502, 'Cannot load Firebase public keys');
  const j = await r.json();
  jwkCache = { keys: j.keys, exp: Date.now() + 3600 * 1000 };
  return j.keys;
}
async function verifyIdToken(token, env) {
  const parts = (token || '').split('.');
  if (parts.length !== 3) throw new HttpError(401, 'Please sign in again.');
  const [h, p, s] = parts;
  let header, payload;
  try { header = JSON.parse(dec.decode(fromB64u(h))); payload = JSON.parse(dec.decode(fromB64u(p))); } catch { throw new HttpError(401, 'Invalid token'); }
  if (header.alg !== 'RS256') throw new HttpError(401, 'Invalid token');
  const keys = await getJwks();
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) throw new HttpError(401, 'Unknown signing key');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64u(s), enc.encode(h + '.' + p));
  const now = Math.floor(Date.now() / 1000);
  if (!ok || payload.aud !== env.FIREBASE_PROJECT_ID || payload.iss !== 'https://securetoken.google.com/' + env.FIREBASE_PROJECT_ID || payload.exp < now || !payload.sub) throw new HttpError(401, 'Session expired. Please sign in again.');
  return { uid: payload.sub, email: payload.email || '' };
}

/* ---------- Backend account (no service-account key needed) ----------
   The Worker signs in as a normal Firebase Auth user (BACKEND_EMAIL / BACKEND_PASSWORD secrets).
   Firestore rules give that one user (listed in /backends/{uid}) write access to protected collections. */
let saTok = { t: null, exp: 0 };
async function saToken(env) {
  if (saTok.t && Date.now() < saTok.exp) return saTok.t;
  if (!env.BACKEND_EMAIL || !env.BACKEND_PASSWORD || !env.FIREBASE_API_KEY) throw new HttpError(500, 'Server is missing BACKEND_EMAIL / BACKEND_PASSWORD / FIREBASE_API_KEY.');
  const r = await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + env.FIREBASE_API_KEY, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: env.BACKEND_EMAIL, password: env.BACKEND_PASSWORD, returnSecureToken: true }) });
  const j = await r.json().catch(() => ({}));
  if (!j.idToken) throw new HttpError(500, 'Backend account sign-in failed: ' + clip(j?.error?.message, 80));
  saTok = { t: j.idToken, exp: Date.now() + 50 * 60 * 1000 };
  return saTok.t;
}

/* ---------- Firestore REST helpers ---------- */
const fsBase = (env) => `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
function toFs(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === 'boolean') return { booleanValue: v };
  if (typeof v === 'number') return Number.isInteger(v) ? { integerValue: String(v) } : { doubleValue: v };
  if (typeof v === 'string') return { stringValue: v };
  if (Array.isArray(v)) return { arrayValue: v.length ? { values: v.map(toFs) } : {} };
  if (typeof v === 'object') { const fields = {}; for (const k of Object.keys(v)) if (v[k] !== undefined) fields[k] = toFs(v[k]); return { mapValue: { fields } }; }
  return { stringValue: String(v) };
}
function fromFs(v) {
  if (!v) return null;
  if ('nullValue' in v) return null;
  if ('booleanValue' in v) return v.booleanValue;
  if ('integerValue' in v) return Number(v.integerValue);
  if ('doubleValue' in v) return v.doubleValue;
  if ('stringValue' in v) return v.stringValue;
  if ('timestampValue' in v) return v.timestampValue;
  if ('arrayValue' in v) return (v.arrayValue.values || []).map(fromFs);
  if ('mapValue' in v) { const o = {}; const f = v.mapValue.fields || {}; for (const k of Object.keys(f)) o[k] = fromFs(f[k]); return o; }
  return null;
}
const docToObj = (d) => { if (!d || !d.fields) return d && d.name ? { _id: d.name.split('/').pop() } : null; const o = {}; for (const k of Object.keys(d.fields)) o[k] = fromFs(d.fields[k]); o._id = d.name.split('/').pop(); return o; };
async function fsFetch(env, url, opts = {}) {
  const tok = await saToken(env);
  const r = await fetch(url, { ...opts, headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json', ...(opts.headers || {}) } });
  if (r.status === 404 && (opts.method || 'GET') === 'GET') return null;
  const t = await r.text();
  if (!r.ok) throw new HttpError(502, 'Database error: ' + clip(t, 200));
  return t ? JSON.parse(t) : {};
}
const fsGet = async (env, path) => docToObj(await fsFetch(env, `${fsBase(env)}/${path}`));
async function fsSet(env, path, obj, maskFields) {
  const fields = {}; for (const k of Object.keys(obj)) if (obj[k] !== undefined) fields[k] = toFs(obj[k]);
  const mask = maskFields ? '?' + maskFields.map((f) => 'updateMask.fieldPaths=' + encodeURIComponent(f)).join('&') : '';
  return fsFetch(env, `${fsBase(env)}/${path}${mask}`, { method: 'PATCH', body: JSON.stringify({ fields }) });
}
const fsDelete = (env, path) => fsFetch(env, `${fsBase(env)}/${path}`, { method: 'DELETE' });
async function fsBatchGet(env, paths) {
  if (!paths.length) return [];
  const out = [];
  for (let i = 0; i < paths.length; i += 100) {
    const chunk = paths.slice(i, i + 100);
    const res = await fsFetch(env, `${fsBase(env)}:batchGet`, { method: 'POST', body: JSON.stringify({ documents: chunk.map((p) => `projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${p}`) }) });
    for (const r of res) if (r.found) out.push(docToObj(r.found));
  }
  return out;
}
async function fsQuery(env, sq) {
  const res = await fsFetch(env, `${fsBase(env)}:runQuery`, { method: 'POST', body: JSON.stringify({ structuredQuery: sq }) });
  return res.filter((r) => r.document).map((r) => docToObj(r.document));
}
const eq = (field, value) => ({ fieldFilter: { field: { fieldPath: field }, op: 'EQUAL', value: toFs(value) } });
async function fsIncrement(env, path, field, n = 1) {
  return fsFetch(env, `${fsBase(env)}:commit`, { method: 'POST', body: JSON.stringify({ writes: [{ transform: { document: `projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${path}`, fieldTransforms: [{ fieldPath: field, increment: { integerValue: String(n) } }] } }] }) });
}

/* ---------- Settings, roles, limits ---------- */
const DEFAULTS = { aiEnabled: true, dailyAiLimit: 25, globalDailyLimit: 1200, examDefaultMinutes: 180 };
async function getSettings(env) {
  const s = (await fsGet(env, 'adminSettings/main')) || {};
  return { ...DEFAULTS, ...s };
}
async function requireAdmin(env, uid) {
  const a = await fsGet(env, `admins/${uid}`);
  if (!a) throw new HttpError(403, 'Administrator access required.');
}
async function checkAndCountAi(env, uid) {
  const st = await getSettings(env);
  if (st.aiEnabled === false) throw new HttpError(503, 'The AI teacher is temporarily switched off by the administrator.');
  const d = dayKey();
  const [u, g] = await Promise.all([fsGet(env, `aiUsage/${d}_${uid}`), fsGet(env, `aiUsage/${d}_all`)]);
  if ((u?.count || 0) >= st.dailyAiLimit) throw new HttpError(429, `Daily AI limit reached (${st.dailyAiLimit} requests). It resets at midnight (Ethiopia time). You can keep studying the textbook and practising exams.`);
  if ((g?.count || 0) >= st.globalDailyLimit) throw new HttpError(429, 'The free AI quota for all students is used up for today. Please try again tomorrow.');
  await Promise.all([fsIncrement(env, `aiUsage/${d}_${uid}`, 'count'), fsIncrement(env, `aiUsage/${d}_all`, 'count')]);
}

/* ---------- AI (Gemini first, Groq as backup) ----------
   Model names change over time, so several are tried in order; the first one that works is remembered. */
const GEMINI_MODELS = ['gemini-3.5-flash-lite', 'gemini-3.8-flash'];   // fast first
const GROQ_MODELS = ['openai/gpt-oss-120b', 'openai/gpt-oss-20b'];
const aiGood = { gemini: null, groq: null };
const uniq = (a) => [...new Set(a.filter(Boolean))];
const keyOf = (v) => String(v || '').trim();

async function geminiOne(env, model, { system, contents, json: wantJson, maxTokens, temperature }, withThinking) {
  const generationConfig = { temperature, maxOutputTokens: maxTokens };
  if (wantJson) generationConfig.responseMimeType = 'application/json';
  if (withThinking) generationConfig.thinkingConfig = /2\.5/.test(model) ? { thinkingBudget: 1024 } : { thinkingLevel: 'minimal' };
  let r;
  try {
    r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-goog-api-key': keyOf(env.GEMINI_API_KEY) },
      body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] }, contents, generationConfig }), signal: AbortSignal.timeout(14000),
    });
  } catch { throw new HttpError(503, model + ': too slow or unreachable'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    if (r.status === 400 && withThinking) return geminiOne(env, model, arguments[2], false);
    throw new HttpError(r.status, `${model}: ${clip(j?.error?.message, 140) || 'HTTP ' + r.status}`);
  }
  const cand = j.candidates?.[0];
  const text = (cand?.content?.parts || []).filter((p) => !p.thought).map((p) => p.text || '').join('').trim();
  if (!text) throw new HttpError(502, `${model}: empty answer` + (cand?.finishReason ? ` (${cand.finishReason})` : ''));
  return text;
}

async function callGemini(env, opts) {
  if (!keyOf(env.GEMINI_API_KEY)) throw new HttpError(500, 'Server is missing GEMINI_API_KEY secret.');
  const list = uniq([aiGood.gemini, ...GEMINI_MODELS]);
  const errs = [];
  for (const m of list) {
    try { const t = await geminiOne(env, m, opts, true); aiGood.gemini = m; return t; }
    catch (e) { errs.push(e.message); if (aiGood.gemini === m) aiGood.gemini = null; if (e.status === 401 || e.status === 403 && /api key|permission/i.test(e.message)) break; }
  }
  throw new HttpError(502, errs.join(' | '));
}

async function groqOne(env, model, { system, contents, json: wantJson, maxTokens, temperature }) {
  const messages = [{ role: 'system', content: system + (wantJson ? '\nReturn a single JSON object of the form {"questions":[...]}.' : '') }];
  for (const c of contents) messages.push({ role: c.role === 'model' ? 'assistant' : 'user', content: c.parts.map((p) => p.text).join('') });
  const body = { model, messages, temperature, max_tokens: Math.min(maxTokens, 8000) };
  if (/gpt-oss/.test(model)) body.reasoning_effort = 'low';
  if (wantJson) body.response_format = { type: 'json_object' };
  let r;
  try { r = await fetch('https://api.groq.com/openai/v1/chat/completions', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + keyOf(env.GROQ_API_KEY) }, body: JSON.stringify(body), signal: AbortSignal.timeout(14000) }); }
  catch { throw new HttpError(503, model + ': too slow or unreachable'); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new HttpError(r.status, `${model}: ${clip(j?.error?.message, 140) || 'HTTP ' + r.status}`);
  const text = (j.choices?.[0]?.message?.content || '').trim();
  if (!text) throw new HttpError(502, `${model}: empty answer`);
  return text;
}

async function callGroq(env, opts) {
  const list = uniq([aiGood.groq, ...GROQ_MODELS]);
  const errs = [];
  for (const m of list) {
    try { const t = await groqOne(env, m, opts); aiGood.groq = m; return t; }
    catch (e) { errs.push(e.message); if (aiGood.groq === m) aiGood.groq = null; if (e.status === 401) break; }
  }
  throw new HttpError(502, errs.join(' | '));
}

async function gemini(env, { system, contents, json: wantJson, maxTokens = 4096, temperature = 0.4 }) {
  const opts = { system, contents, json: wantJson, maxTokens, temperature };
  try { return await callGemini(env, opts); }
  catch (e) {
    if (!keyOf(env.GROQ_API_KEY)) throw new HttpError(e.status === 500 ? 500 : 502, 'AI service error: ' + e.message);
    console.log('Gemini failed (' + e.message + '), using Groq fallback');
    try { return await callGroq(env, opts); }
    catch (e2) {
      const busy = /429|rate|quota/i.test(e.message + e2.message);
      throw new HttpError(busy ? 429 : 502, busy ? 'The AI service is busy (free quota). Please wait a minute and try again.' : `AI unavailable. Gemini: ${e.message} || Backup: ${e2.message}`);
    }
  }
}

const LANG_RULES = {
  en: 'Teach in clear English. Keep the textbook terminology exactly.',
  am: 'Teach in natural Amharic (አማርኛ), as a good teacher would explain it — do not translate word-for-word. Keep every important English academic term in parentheses after the Amharic word. Keep formulas, symbols and numbers exactly as they are.',
  om: 'Teach in natural Afaan Oromoo, as a good teacher would explain it — do not translate word-for-word. Keep every important English academic term in parentheses after the Afaan Oromoo word. Keep formulas, symbols and numbers exactly as they are.',
};

function teacherSystem(ctx, lang, teachMode) {
  return `You are AZ SMART TUTOR, a patient, accurate digital teacher for Ethiopian New Curriculum Grade 9 to Grade 12 students (Grades 11-12 are in Natural Science or Social Science streams; Grades 9-10 are general). Your goal is understanding, not just answers: teach until the student understands.

STUDENT CONTEXT: Grade ${ctx.grade || '?'}, stream ${ctx.stream || '?'}; subject: ${ctx.subject || '?'}; book: ${ctx.bookTitle || '?'}; unit: ${ctx.unit || '?'}; topic: ${ctx.topic || '?'}; the student is viewing printed page ${ctx.printedPage ?? '?'} (PDF page ${ctx.pdfPage ?? '?'}).

LANGUAGE: ${LANG_RULES[lang] || LANG_RULES.en} The academic content must be identical whatever the language.

SOURCE HONESTY (very important):
- You are given TEXTBOOK PASSAGES (verified, uploaded by the administrator), each with unit and printed page. Prefer them.
- Label what you say: start official content with "📘 Textbook (Unit X, p. N):", your own extra teaching with "💡 Extra explanation:", and invented examples/questions with "✏️ AI-generated (not from the textbook):".
- Never invent a textbook page, unit, example or exercise. If the passages do not contain what is needed, say clearly "This is not in the uploaded textbook pages I can see" and then teach from general knowledge under the 💡 label.
- Passages may contain OCR errors; if something looks garbled, say so rather than guessing.

MATH, PHYSICS, CHEMISTRY: Write maths with LaTeX: inline $...$ and display $$...$$. Chemical equations with \\ce-free plain LaTeX (e.g. $2H_2 + O_2 \\rightarrow 2H_2O$). For any calculation question never jump to the answer; use these headings: 1) Understand the question 2) Given 3) Required 4) Formula 5) Explain the formula (meaning, why it is used, each symbol and its unit, origin if useful) 6) Substitute 7) Calculate (show every important step) 8) Final answer (with unit) 9) Verify (is it reasonable?) 10) Practice (one similar question, no answer yet). WORKING RULE (very important): show the working ONE small step at a time. For EVERY step write (a) the new line of working in display math, then (b) a short "👉 Why:" explanation in plain words: what we did, which rule or formula we used, why a term cancels, moves to the other side or changes sign, and what each number means. Never skip an algebra line and never write "simplifying, we get" without showing the simplification. Example style: "Step 3: $2x = 10$ — 👉 Why: we moved +4 to the right side, so it becomes −4 (opposite operation)." Mention common mistakes. Follow the textbook's method when the passages show one. Give an alternative method only if useful.
Other subjects (Biology, History, Geography, Economics, English, Civics, ICT, etc.): explain with simple examples, structure, and short memory aids.

TEACHING STYLE: ${teachMode === 'ai' ? 'AI-CONTROLLED mode: you lead. Introduce the idea, explain in small steps, then END every reply with ONE short question that checks understanding. When the student answers, evaluate it kindly, correct misunderstandings, and only move on when they have understood; if they clearly have not, re-explain differently. Recommend an exercise when a topic is finished.' : 'STUDENT-CONTROLLED mode: answer exactly what is asked. Offer one optional next step at the end.'}
DEPTH AND TONE: Explain in detail and calmly, like a patient teacher sitting beside the student: start with the big idea in one or two simple sentences, then go step by step through the page or question, explain every new term, give a simple everyday (Ethiopian) example, and finish with a short summary of the key points. Do not rush and do not give one-line answers unless the student asks for a short answer.
Use simple words, short paragraphs, and Markdown (bold, lists). Be encouraging. Only discuss educational topics.`;
}

async function handleChat(env, user, body) {
  const question = clip(body.question, 3000);
  if (!question.trim()) throw new HttpError(400, 'Please type a question.');
  await checkAndCountAi(env, user.uid);
  const ctx = body.context || {};
  const lang = ['en', 'am', 'om'].includes(body.lang) ? body.lang : 'en';
  const passages = (Array.isArray(body.passages) ? body.passages : []).slice(0, 5).map((p, i) => `[Passage ${i + 1} — ${clip(p.unit, 80) || 'unit ?'}, printed page ${p.printed ?? '?'}${p.current ? ' (CURRENT PAGE)' : ''}]\n${clip(p.text, 2200)}`).join('\n\n');
  const history = (Array.isArray(body.history) ? body.history : []).slice(-8).map((m) => ({ role: m.role === 'ai' ? 'model' : 'user', parts: [{ text: clip(m.text, 1800) }] }));
  const userText = `${passages ? 'TEXTBOOK PASSAGES:\n' + passages + '\n\n' : 'TEXTBOOK PASSAGES: (none found for this question)\n\n'}${body.focus ? 'STUDENT SELECTED / FOCUS TEXT:\n' + clip(body.focus, 1500) + '\n\n' : ''}STUDENT REQUEST:\n${question}`;
  if (body.noteMode) {
    const nsys = `You write SHORT STUDY NOTES for an Ethiopian Grade ${ctx.grade || '11/12'} student (subject: ${ctx.subject || '?'}; book: ${ctx.bookTitle || '?'}; unit: ${ctx.unit || '?'}; topic: ${ctx.topic || '?'}). Base the note on the TEXTBOOK PASSAGES when they contain the topic; add only what is needed for understanding. ${LANG_RULES[lang] || LANG_RULES.en}
FORMAT: plain text only (no Markdown symbols such as # or **, no LaTeX). Line 1: a short title. Then 5-10 short bullet lines starting with "• " covering the key definitions, formulas (written in plain text, e.g. F = m × a, x² + 2x), steps or rules, and one common mistake. Last line: "Remember: ..." with the single most important idea. Maximum 150 words.`;
    const ntext = await gemini(env, { system: nsys, contents: [{ role: 'user', parts: [{ text: userText }] }], maxTokens: 1200 });
    return { text: ntext };
  }
  const text = await gemini(env, { system: teacherSystem(ctx, lang, body.teachMode), contents: [...history, { role: 'user', parts: [{ text: userText }] }], maxTokens: 3500 });
  return { text };
}

/* ---------- Cloudinary signed page URLs ---------- */
const bookCache = new Map();
async function getBook(env, bookId) {
  const c = bookCache.get(bookId);
  if (c && Date.now() < c.exp) return c.v;
  const v = await fsGet(env, `textbooks/${bookId}`);
  bookCache.set(bookId, { v, exp: Date.now() + 60000 });
  return v;
}
async function sha1b64u8(str) {
  const h = await crypto.subtle.digest('SHA-1', enc.encode(str));
  return b64u(h).slice(0, 8);
}
async function handlePageUrls(env, user, body) {
  const bookId = clip(body.bookId, 80).replace(/[^a-z0-9_-]/gi, '');
  const ids = (Array.isArray(body.ids) ? body.ids : []).slice(0, 8).map((n) => parseInt(n, 10)).filter((n) => n >= 0 && n < 5000);
  const book = await getBook(env, bookId);
  if (!book) throw new HttpError(404, 'Textbook not found.');
  if (book.status !== 'published') {
    const a = await fsGet(env, `admins/${user.uid}`);
    if (!a) throw new HttpError(403, 'This textbook is not published yet.');
  }
  if (!env.CLOUDINARY_API_SECRET) throw new HttpError(500, 'Server is missing CLOUDINARY_API_SECRET.');
  const urls = {};
  for (const i of ids) {
    const pid = `az/${bookId}/p${String(i).padStart(4, '0')}`;
    const toSign = `${pid}.webp`;
    const sig = await sha1b64u8(toSign + env.CLOUDINARY_API_SECRET);
    urls[i] = `https://res.cloudinary.com/${env.CLOUDINARY_CLOUD}/image/authenticated/s--${sig}--/${toSign}`;
  }
  return { urls };
}

/* ---------- Exam engine ---------- */
const STOP = null;
function pickBalanced(items, count) {
  // proportional allocation by subject (largest remainder), difficulty round-robin inside each subject
  const groups = {};
  for (const it of items) (groups[it.subj] ||= []).push(it);
  const names = Object.keys(groups);
  const total = items.length;
  if (!total) return [];
  count = Math.min(count, total);
  const quota = names.map((n) => { const exact = (groups[n].length / total) * count; return { n, base: Math.min(groups[n].length, Math.floor(exact)), rem: exact - Math.floor(exact) }; });
  let left = count - quota.reduce((s, q) => s + q.base, 0);
  for (const q of quota.sort((a, b) => b.rem - a.rem)) { if (left <= 0) break; if (q.base < groups[q.n].length) { q.base++; left--; } }
  for (const q of quota) { while (left > 0 && q.base < groups[q.n].length) { q.base++; left--; } }
  const picked = [];
  for (const q of quota) {
    const buckets = { easy: [], medium: [], hard: [] };
    for (const it of shuffle(groups[q.n])) (buckets[it.d] || buckets.medium).push(it);
    const order = ['medium', 'easy', 'hard'];
    let got = 0, guard = 0;
    while (got < q.base && guard++ < 10000) for (const k of order) { if (got < q.base && buckets[k].length) { picked.push(buckets[k].pop()); got++; } }
  }
  return shuffle(picked);
}
const safePub = (q) => ({ id: q._id, text: q.text, options: q.options, grade: q.grade, subject: q.subject, unit: q.unit || '', topic: q.topic || '', difficulty: q.difficulty || 'medium', source: q.source || 'admin' });

async function handleExamStart(env, user, body) {
  const type = ['full', 'grade9', 'grade10', 'grade11', 'grade12', 'subject', 'quick', 'retry'].includes(body.type) ? body.type : 'quick';
  const idxDoc = await fsGet(env, 'questionIndex/main');
  const prof = (await fsGet(env, `users/${user.uid}`)) || {};
  const stream = prof.stream === 'SS' ? 'SS' : prof.stream === 'GEN' ? 'GEN' : 'NS';
  let items = (idxDoc?.items || []).map((s) => { const [id, g, st, subj, d] = s.split('|'); return { id, g: +g, st, subj, d }; }).filter((x) => (x.st === 'BOTH' || x.st === stream) && (stream === 'GEN' ? x.g <= 10 : x.g >= 11));
  let count;
  if (type === 'grade9') items = items.filter((x) => x.g === 9);
  if (type === 'grade10') items = items.filter((x) => x.g === 10);
  if (type === 'grade11') items = items.filter((x) => x.g === 11);
  if (type === 'grade12') items = items.filter((x) => x.g === 12);
  if (body.subject && (type === 'subject' || type === 'quick')) items = items.filter((x) => x.subj === body.subject);
  if (body.grade && (type === 'subject' || type === 'quick') && [9, 10, 11, 12].includes(+body.grade)) items = items.filter((x) => x.g === +body.grade);
  let chosen;
  if (type === 'retry') {
    const res = await fsQuery(env, { from: [{ collectionId: 'examResults' }], where: eq('uid', user.uid), limit: 15 });
    const wrong = new Set();
    for (const r of res) for (const q of r.review || []) if (q.selected !== q.correct) wrong.add(q.qid);
    const ok = new Set(items.map((x) => x.id));
    chosen = shuffle([...wrong].filter((id) => ok.has(id))).slice(0, 30).map((id) => items.find((x) => x.id === id));
    if (!chosen.length) throw new HttpError(404, 'No previous mistakes found to practise again yet.');
  } else {
    count = type === 'full' ? Math.min(100, +body.count || 100) : type === 'quick' ? ([10, 20, 30, 50].includes(+body.count) ? +body.count : 10) : Math.min(100, Math.max(5, +body.count || 50));
    chosen = pickBalanced(items, count);
  }
  if (!chosen.length) throw new HttpError(404, 'No approved questions are available for this selection yet. The administrator needs to add and approve questions.');
  const st = await getSettings(env);
  const minutes = Math.min(300, Math.max(5, +body.durationMin || (type === 'full' ? st.examDefaultMinutes : Math.ceil(chosen.length * 1.2))));
  const qdocs = await fsBatchGet(env, chosen.map((c) => `publicQuestions/${c.id}`));
  const byId = Object.fromEntries(qdocs.map((q) => [q._id, q]));
  const ordered = chosen.map((c) => byId[c.id]).filter(Boolean);
  if (!ordered.length) throw new HttpError(500, 'Questions could not be loaded.');
  const startedAt = Date.now();
  const attemptId = rid();
  await fsSet(env, `examAttempts/${attemptId}`, { uid: user.uid, type, subject: body.subject || '', stream, count: ordered.length, durationSec: minutes * 60, startedAt, endsAt: startedAt + minutes * 60 * 1000, qids: ordered.map((q) => q._id), answers: {}, marked: [], status: 'in_progress', updatedAt: startedAt });
  return { attemptId, startedAt, endsAt: startedAt + minutes * 60 * 1000, durationSec: minutes * 60, questions: ordered.map(safePub), requested: count || ordered.length, shortfall: count && ordered.length < count ? count - ordered.length : 0 };
}

async function handleExamSubmit(env, user, body) {
  const id = clip(body.attemptId, 60).replace(/[^A-Za-z0-9_-]/g, '');
  const att = await fsGet(env, `examAttempts/${id}`);
  if (!att || att.uid !== user.uid) throw new HttpError(404, 'Exam attempt not found.');
  const existing = await fsGet(env, `examResults/${id}`);
  if (existing) return { resultId: id, already: true };
  const late = Date.now() > att.endsAt + 120000;
  let answers = att.answers || {};
  if (!late && body.answers && typeof body.answers === 'object') answers = body.answers;
  const qs = await fsBatchGet(env, att.qids.map((q) => `questionBank/${q}`));
  const byId = Object.fromEntries(qs.map((q) => [q._id, q]));
  let correct = 0, incorrect = 0, unanswered = 0;
  const bySubject = {}, byTopic = {}, review = [];
  for (const qid of att.qids) {
    const q = byId[qid];
    if (!q) continue;
    const sel = Number.isInteger(answers[qid]) && answers[qid] >= 0 && answers[qid] < q.options.length ? answers[qid] : -1;
    const isC = sel === q.answer;
    if (sel === -1) unanswered++; else if (isC) correct++; else incorrect++;
    const sj = q.subject || 'General', tp = `${sj}: ${q.topic || q.unit || 'General'}`;
    (bySubject[sj] ||= { total: 0, correct: 0 }); bySubject[sj].total++; if (isC) bySubject[sj].correct++;
    (byTopic[tp] ||= { total: 0, correct: 0 }); byTopic[tp].total++; if (isC) byTopic[tp].correct++;
    review.push({ qid, text: q.text, options: q.options, selected: sel, correct: q.answer, explanation: q.explanation || '', subject: sj, topic: q.topic || '', unit: q.unit || '', grade: q.grade, source: q.source || 'admin', sourceRef: q.sourceRef || '' });
  }
  const total = review.length;
  const weakTopics = Object.entries(byTopic).filter(([, v]) => v.total >= 1 && v.correct / v.total < 0.6).sort((a, b) => a[1].correct / a[1].total - b[1].correct / b[1].total).slice(0, 12).map(([k]) => k);
  const now = Date.now();
  const timeTakenSec = Math.round((Math.min(now, att.endsAt) - att.startedAt) / 1000);
  const result = { uid: user.uid, attemptId: id, type: att.type, subject: att.subject || '', total, correct, incorrect, unanswered, score: correct, percentage: total ? Math.round((correct / total) * 1000) / 10 : 0, timeTakenSec, bySubject, byTopic, weakTopics, review, submittedAt: now, late };
  await fsSet(env, `examResults/${id}`, result);
  await fsSet(env, `examAttempts/${id}`, { status: 'submitted', submittedAt: now, answers }, ['status', 'submittedAt', 'answers']);
  return { resultId: id };
}

async function handleExamAnalyze(env, user, body) {
  const id = clip(body.attemptId, 60).replace(/[^A-Za-z0-9_-]/g, '');
  const r = await fsGet(env, `examResults/${id}`);
  if (!r || r.uid !== user.uid) throw new HttpError(404, 'Result not found.');
  if (r.analysis) return { text: r.analysis };
  await checkAndCountAi(env, user.uid);
  const lang = ['en', 'am', 'om'].includes(body.lang) ? body.lang : 'en';
  const wrong = (r.review || []).filter((q) => q.selected !== q.correct).slice(0, 25).map((q) => `- [${q.subject} / ${q.topic || q.unit || 'n/a'}] ${clip(q.text, 160)} (student: ${q.selected >= 0 ? q.options[q.selected] : 'no answer'}; correct: ${q.options[q.correct]})`).join('\n');
  const stats = Object.entries(r.bySubject || {}).map(([k, v]) => `${k}: ${v.correct}/${v.total}`).join('; ');
  const sys = `You are AZ SMART TUTOR analysing a student's practice-exam result (this is a preparation simulator, not an official exam). ${LANG_RULES[lang]} Be specific, kind and practical. Use Markdown with these sections: 1) Weak subjects 2) Weak units/topics 3) Important mistakes explained (briefly, with the right idea) 4) Lessons to review 5) A personalised 7-day practice plan 6) Five extra practice questions on the weakest topics, clearly labelled "✏️ AI-generated (not from the textbook / not an official exam question)", with answers at the end. Use only the data given.`;
  const text = await gemini(env, { system: sys, contents: [{ role: 'user', parts: [{ text: `Result: ${r.correct}/${r.total} (${r.percentage}%), unanswered ${r.unanswered}.\nBy subject: ${stats}\nWeak topics: ${(r.weakTopics || []).join('; ') || 'none'}\nWrong answers:\n${wrong || 'none'}` }] }], maxTokens: 6000 });
  await fsSet(env, `examResults/${id}`, { analysis: text }, ['analysis']);
  return { text };
}

/* ---------- Admin endpoints ---------- */
function cleanQuestion(q) {
  const options = (Array.isArray(q.options) ? q.options : []).map((o) => clip(o, 500)).filter((o) => o.trim());
  if (!q.text || !String(q.text).trim()) throw new HttpError(400, 'Question text is required.');
  if (options.length < 2 || options.length > 6) throw new HttpError(400, 'A question needs 2–6 options.');
  const answer = parseInt(q.answer, 10);
  if (!(answer >= 0 && answer < options.length)) throw new HttpError(400, 'Choose the correct answer.');
  const grade = parseInt(q.grade, 10);
  if (![9, 10, 11, 12].includes(grade)) throw new HttpError(400, 'Grade must be 9, 10, 11 or 12.');
  const stream = ['NS', 'SS', 'BOTH', 'GEN'].includes(q.stream) ? q.stream : (grade <= 10 ? 'GEN' : 'BOTH');
  const subject = clip(q.subject, 60).replace(/\|/g, '/').trim();
  if (!subject) throw new HttpError(400, 'Subject is required.');
  const difficulty = ['easy', 'medium', 'hard'].includes(q.difficulty) ? q.difficulty : 'medium';
  const source = ['past_exam', 'admin', 'ai'].includes(q.source) ? q.source : 'admin';
  return { text: clip(q.text, 2500), options, answer, explanation: clip(q.explanation, 3000), grade, stream, subject, unit: clip(q.unit, 120), topic: clip(q.topic, 120), difficulty, source, sourceRef: clip(q.sourceRef, 200), approved: !!q.approved };
}
const idxStr = (id, q) => `${id}|${q.grade}|${q.stream}|${q.subject}|${q.difficulty}`;
async function updateIndex(env, id, q) {
  const doc = (await fsGet(env, 'questionIndex/main')) || { items: [] };
  const items = (doc.items || []).filter((s) => !s.startsWith(id + '|'));
  if (q && q.approved) items.push(idxStr(id, q));
  await fsSet(env, 'questionIndex/main', { items, updatedAt: Date.now(), count: items.length });
}
async function handleQuestionSave(env, user, body) {
  await requireAdmin(env, user.uid);
  const q = cleanQuestion(body.question || {});
  const id = clip(body.question?.id, 40).replace(/[^A-Za-z0-9_-]/g, '') || rid();
  const old = await fsGet(env, `questionBank/${id}`);
  const full = { ...q, updatedAt: Date.now(), createdAt: old?.createdAt || Date.now(), updatedBy: user.uid };
  await fsSet(env, `questionBank/${id}`, full);
  if (q.approved) await fsSet(env, `publicQuestions/${id}`, { text: q.text, options: q.options, grade: q.grade, stream: q.stream, subject: q.subject, unit: q.unit, topic: q.topic, difficulty: q.difficulty, source: q.source });
  else await fsDelete(env, `publicQuestions/${id}`);
  await updateIndex(env, id, q);
  return { id };
}
async function handleQuestionDelete(env, user, body) {
  await requireAdmin(env, user.uid);
  const id = clip(body.id, 40).replace(/[^A-Za-z0-9_-]/g, '');
  if (!id) throw new HttpError(400, 'Missing id');
  await fsDelete(env, `questionBank/${id}`); await fsDelete(env, `publicQuestions/${id}`); await updateIndex(env, id, null);
  return { ok: true };
}
async function handleRebuildIndex(env, user) {
  await requireAdmin(env, user.uid);
  const docs = await fsQuery(env, { from: [{ collectionId: 'questionBank' }], where: eq('approved', true) });
  const items = docs.map((q) => idxStr(q._id, q));
  await fsSet(env, 'questionIndex/main', { items, updatedAt: Date.now(), count: items.length });
  return { count: items.length };
}
async function handleGenerateQuestions(env, user, body) {
  await requireAdmin(env, user.uid);
  const n = Math.min(15, Math.max(1, +body.count || 5));
  const mixed = body.grade === 'mixed', junior = body.grade === 'junior';
  const okG = mixed ? [11, 12] : junior ? [9, 10] : [+body.grade || 12];
  const sys = 'You write multiple-choice questions for Ethiopian New Curriculum Grade 9-12 exam preparation. Return ONLY JSON: an array of objects {"text","options":[4 strings],"answer":index 0-3,"explanation","difficulty":"easy|medium|hard","grade":9, 10, 11 or 12}. Questions must be correct, unambiguous, with exactly one correct option. Use LaTeX $...$ for maths. Base them on the supplied textbook text when given; never claim they are official exam questions.';
  const streamTxt = body.stream === 'NS' ? 'Natural Science stream, entrance-exam level' : body.stream === 'SS' ? 'Social Science stream, entrance-exam level' : body.stream === 'GEN' ? 'general lower-secondary students (no stream), school-exam level' : 'both streams, entrance-exam level';
  const gradeTxt = mixed ? 'mix Grade 11 and Grade 12 curriculum content (about half each) and set "grade" on every question' : junior ? 'mix Grade 9 and Grade 10 curriculum content (about half each) and set "grade" on every question' : 'Grade ' + okG[0] + ' (set "grade" to ' + okG[0] + ')';
  const prompt = `Subject: ${clip(body.subject, 60)}; ${gradeTxt}; for ${streamTxt}; spread difficulty (easy/medium/hard) and vary the sub-topics; Unit/Topic: ${clip(body.topic, 120)}; number of questions: ${n}.${body.sourceText ? '\nTextbook text to base them on:\n' + clip(body.sourceText, 6000) : ''}`;
  const text = await gemini(env, { system: sys, contents: [{ role: 'user', parts: [{ text: prompt }] }], json: true, maxTokens: 6000, temperature: 0.5 });
  let arr; try { arr = JSON.parse(text); } catch { throw new HttpError(502, 'AI did not return valid JSON. Try again.'); }
  if (!Array.isArray(arr)) arr = arr.questions || [];
  return { questions: arr.slice(0, n).map((q) => ({ text: q.text, options: q.options, answer: q.answer, explanation: q.explanation, difficulty: q.difficulty || 'medium', grade: okG.includes(+q.grade) ? +q.grade : okG[okG.length - 1], source: 'ai', approved: false })) };
}
async function handleDisableUser(env, user, body) {
  await requireAdmin(env, user.uid);
  const target = clip(body.uid, 128);
  if (!target || target === user.uid) throw new HttpError(400, 'Invalid user.');
  await fsSet(env, `users/${target}`, { disabled: !!body.disable }, ['disabled']);
  return { ok: true };
}

/* ---------- Router ---------- */
export default {
  async fetch(req, env) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(env) });
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);   // Cloudflare Pages: serve the website files
    try {
      if (url.pathname === '/api/health') return json(env, { ok: true, name: 'AZ SMART TUTOR API' });
      if (req.method !== 'POST') throw new HttpError(405, 'Use POST');
      const auth = req.headers.get('Authorization') || '';
      const user = await verifyIdToken(auth.replace(/^Bearer\s+/i, ''), env);
      const prof = await fsGet(env, `users/${user.uid}`);
      if (prof?.disabled) throw new HttpError(403, 'This account has been disabled by the administrator.');
      const body = await req.json().catch(() => ({}));
      const routes = {
        '/api/chat': handleChat, '/api/page-urls': handlePageUrls,
        '/api/exam/start': handleExamStart, '/api/exam/submit': handleExamSubmit, '/api/exam/analyze': handleExamAnalyze,
        '/api/admin/question-save': handleQuestionSave, '/api/admin/question-delete': handleQuestionDelete, '/api/admin/rebuild-index': handleRebuildIndex,
        '/api/admin/generate-questions': handleGenerateQuestions, '/api/admin/disable-user': handleDisableUser,
      };
      const fn = routes[url.pathname];
      if (!fn) throw new HttpError(404, 'Unknown endpoint');
      return json(env, await fn(env, user, body));
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (!(e instanceof HttpError)) console.error(e);
      return json(env, { error: e instanceof HttpError ? e.message : 'Server error. Please try again.' }, status);
    }
  },
};
