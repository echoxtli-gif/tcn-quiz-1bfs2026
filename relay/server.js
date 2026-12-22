'use strict';

/*
 * TCN Quiz · 1BFS 2026 — response collector relay
 * ------------------------------------------------
 * The static quiz cannot call the Feishu (Lark) anonymous share-form API
 * directly: cross-origin requests are blocked by CORS and the anonymous
 * submit flow needs a cookie + CSRF handshake. This tiny dependency-free
 * Node 20 service performs that handshake server-side and writes one record
 * into the "TCN Quiz Responses · 1BFS 2026" Base via its public share form.
 *
 * It also supports an authenticated OpenAPI mode (set APP_ID + APP_SECRET)
 * for higher-volume, non-IP-throttled ingestion; when those env vars are
 * absent it uses the anonymous share-token flow.
 *
 * Configuration (environment variables; no tenant identifiers are committed):
 *   LARK_SHARE_TOKEN   Anonymous Base share-form token (required for the
 *                      anonymous flow). Obtain from the Base share form URL:
 *                      https://<host>/share/base/<LARK_SHARE_TOKEN>
 *   LARK_BASE_TOKEN    Base app token (OpenAPI mode only)
 *   LARK_TABLE_ID      Table id (OpenAPI mode only)
 *   LARK_APP_ID        App id (OpenAPI mode, optional)
 *   LARK_APP_SECRET    App secret (OpenAPI mode, optional)
 *   PORT / HOST        Listen port / host (defaults 8000 / 0.0.0.0)
 *   FID_RESOURCES etc. Optional field-id overrides for the v3 columns.
 *
 * The FID / option-id tables below are Base *schema* identifiers that the
 * anonymous share snapshot already returns to any browser; they are not
 * credentials. The relay prefers the live schema from content_meta.
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT) || 8000;
const HOST = process.env.HOST || '0.0.0.0';

const LARK_BASE = 'https://bytedance.my.larkoffice.com';
const SHARE_TOKEN = process.env.LARK_SHARE_TOKEN || '';
const SHARE_PAGE = `${LARK_BASE}/share/base/${SHARE_TOKEN}`;
const SUBMIT_URL = `${LARK_BASE}/space/api/bitable/share/content`;
const CSRF_URL = `${LARK_BASE}/accounts/csrf`;

const APP_ID = process.env.LARK_APP_ID || '';
const APP_SECRET = process.env.LARK_APP_SECRET || '';
const BASE_TOKEN = process.env.LARK_BASE_TOKEN || '';
const TABLE_ID = process.env.LARK_TABLE_ID || '';

const UA =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 ' +
  '(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1';

const MAX_BODY_BYTES = 64 * 1024;

/* Field ids in the Base table "Quiz Responses". */
const FID = {
  responseId: 'fldHNEp53I',
  submittedAt: 'fld8SZjOQj',
  eventId: 'fldTj9Qe1X',
  region: 'fldaELdXXw',
  source: 'fldNxkw3yI',
  score: 'fldYWbMs3O',
  total: 'fld56aNwIV',
  rank: 'fldjj5wHn3',
  durationSec: 'fld3O0ZaDO',
  before: 'fld2B5RCjM',
  after: 'fldjyBhEEm',
  role: 'fldBq3thbe',
  roleOther: 'fldYjvhD8E',
  focus: 'fldMDYVyix',
  focusOther: 'fldkwTLHsU',
  interest: 'fldg3s4DJi',
  support: 'fldH2xi3vw',
  supportOther: 'fldUhcrr1T',
  satisfaction: 'fldzcxojrt',
  feedback: 'fldizXjoUn',
  answersJson: 'fldfzTQcjf',
  payloadJson: 'fld79HGGTy',
  // v3 (10-question merged flow) fields. Created in the Base and added to the
  // anonymous form on 2026-12-22. Env vars override these defaults.
  resources: process.env.FID_RESOURCES || 'fldggsak59',
  leadName: process.env.FID_LEAD_NAME || 'fldnfxDpkY',
  leadContact: process.env.FID_LEAD_CONTACT || 'fldnyeChKs',
  leadCompany: process.env.FID_LEAD_COMPANY || 'fldmz4r4kz'
};

const REGION_OPTIONS = ['MENA'];
const RANK_OPTIONS = ['Legend', 'Pro', 'Rising', 'Warm-up', 'Starter'];

// The quiz stores the display rank title (e.g. "TCN Legend", "Rising Partner",
// "Warming Up", "First Step"); the Base Quiz Rank options use the short codes.
const RANK_ALIASES = {
  'tcn legend': 'Legend',
  legend: 'Legend',
  'tcn pro': 'Pro',
  pro: 'Pro',
  'rising partner': 'Rising',
  rising: 'Rising',
  'warming up': 'Warm-up',
  'warm up': 'Warm-up',
  'warm-up': 'Warm-up',
  'first step': 'Starter',
  starter: 'Starter'
};

function mapRank(raw) {
  const s = asText(raw).trim();
  if (!s) return '';
  if (RANK_OPTIONS.includes(s)) return s;
  const key = normName(s);
  if (RANK_ALIASES[key]) return RANK_ALIASES[key];
  const loose = looseName(s);
  for (const opt of RANK_OPTIONS) {
    const o = looseName(opt);
    if (loose.includes(o) || o.includes(loose)) return opt;
  }
  return '';
}

/* ---------------------------------------------------------------- CORS */

function originAllowed(origin) {
  if (!origin) return false;
  if (
    origin === 'null' || // file:// local opens
    origin === 'https://37ra2zi8zevwhds0iyp.traesite.bytedance.net' ||
    /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)
  ) {
    return true;
  }
  if (/^https:\/\/[a-z0-9][a-z0-9-]*\.traesite\.bytedance\.net$/.test(origin)) return true;
  // GitHub Pages static hosting (project and user/org pages).
  if (/^https:\/\/[a-z0-9][a-z0-9-]*\.github\.io$/.test(origin)) return true;
  if (/^https:\/\/[a-z0-9][a-z0-9-]*\.github\.io\/.+/.test(origin)) return true;
  // Miaoda / aiforce public hosting for the full-stack relay and front end.
  if (/^https:\/\/[a-z0-9][a-z0-9-]*\.aiforce\.cloud$/.test(origin)) return true;
  if (/^https:\/\/[a-z0-9][a-z0-9-]*\.aiforce\.cloud\/.+/.test(origin)) return true;
  return false;
}

function applyCors(req, res) {
  const origin = req.headers.origin;
  if (originAllowed(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
  }
  res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age', '86400');
}

/* ------------------------------------------------------------- cookies */

function parseSetCookie(headerValue, requestHost) {
  // headerValue may be a string or an array (getSetCookie).
  const rawList = Array.isArray(headerValue) ? headerValue : [headerValue];
  const out = [];
  for (const raw of rawList) {
    if (!raw) continue;
    const parts = raw.split(';');
    const first = parts[0] || '';
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();
    if (!name) continue;
    let domain = requestHost;
    let hostOnly = true;
    let path = '/';
    for (const attr of parts.slice(1)) {
      const a = attr.trim();
      const ieq = a.indexOf('=');
      const k = (ieq >= 0 ? a.slice(0, ieq) : a).trim().toLowerCase();
      const v = ieq >= 0 ? a.slice(ieq + 1).trim() : '';
      if (k === 'domain' && v) {
        domain = v.replace(/^\./, '').toLowerCase();
        hostOnly = false;
      } else if (k === 'path' && v) {
        path = v;
      }
    }
    out.push({ name, value, domain: domain.toLowerCase(), hostOnly, path });
  }
  return out;
}

function domainMatches(cookieDomain, host, hostOnly) {
  const h = host.toLowerCase();
  if (hostOnly) return h === cookieDomain;
  return h === cookieDomain || h.endsWith('.' + cookieDomain);
}

function cookieHeaderFor(jar, url) {
  const u = new URL(url);
  const host = u.hostname;
  const path = u.pathname || '/';
  const pairs = [];
  for (const c of jar) {
    if (!domainMatches(c.domain, host, c.hostOnly)) continue;
    if (c.path && !path.startsWith(c.path)) continue;
    pairs.push(`${c.name}=${c.value}`);
  }
  return pairs.join('; ');
}

function upsertCookies(jar, incoming) {
  for (const nc of incoming) {
    const idx = jar.findIndex(
      (c) => c.name === nc.name && c.domain === nc.domain && c.path === nc.path
    );
    if (idx >= 0) jar[idx] = nc;
    else jar.push(nc);
  }
}

/* Cookie-aware fetch that manually follows redirects so every Set-Cookie
   across the guest/dual-domain redirect chain is captured. */
async function fetchWithJar(url, options = {}, jar = []) {
  let currentUrl = url;
  let method = (options.method || 'GET').toUpperCase();
  let body = options.body;
  const maxHops = 10;

  for (let hop = 0; hop <= maxHops; hop += 1) {
    const headers = new Headers(options.headers || {});
    const cookie = cookieHeaderFor(jar, currentUrl);
    if (cookie) headers.set('Cookie', cookie);
    if (!headers.has('User-Agent')) headers.set('User-Agent', UA);

    const res = await fetch(currentUrl, {
      method,
      headers,
      body: method === 'GET' || method === 'HEAD' ? undefined : body,
      redirect: 'manual'
    });

    let setCookie = [];
    if (typeof res.headers.getSetCookie === 'function') {
      setCookie = res.headers.getSetCookie();
    } else {
      const sc = res.headers.get('set-cookie');
      if (sc) setCookie = [sc];
    }
    upsertCookies(jar, parseSetCookie(setCookie, new URL(currentUrl).hostname));

    const status = res.status;
    const location = res.headers.get('location');
    if ([301, 302, 303, 307, 308].includes(status) && location) {
      const nextUrl = new URL(location, currentUrl).toString();
      if (status === 303) {
        method = 'GET';
        body = undefined;
      }
      currentUrl = nextUrl;
      continue;
    }
    return res;
  }
  throw new Error('Too many redirects while establishing Lark session');
}

/* ----------------------------------------------------- field schema */

function asText(v) {
  if (v === undefined || v === null) return '';
  if (typeof v === 'object') return '';
  return String(v);
}

function clip(s, n) {
  s = String(s || '');
  return s.length > n ? s.slice(0, n) : s;
}

function normName(s) {
  return String(s == null ? '' : s).trim().toLowerCase().replace(/\s+/g, ' ');
}

// Loose key: drop every non-alphanumeric character so punctuation/spacing
// differences (e.g. "&" vs "and", double spaces) still resolve.
function looseName(s) {
  return normName(s).replace(/[^a-z0-9]+/g, '');
}

// Normalize a single-choice answer that may be a plain string or
// { value:'Other', other:'...' }.
function normalizeChoice(v) {
  if (v && typeof v === 'object') {
    return { value: asText(v.value), other: asText(v.other).trim() };
  }
  return { value: asText(v), other: '' };
}

/* Option ids captured from the live anonymous share snapshot
   (content_meta -> data.snapshot.fieldMap). The relay prefers the live schema
   returned by content_meta; this table is only a fallback. */
const FALLBACK_SCHEMA = {
  [FID.region]: {
    type: 3,
    options: { mena: 'optPBm7kCC' }
  },
  [FID.rank]: {
    type: 3,
    options: {
      legend: 'optsV6Fsvx', pro: 'optK7Th7JG', rising: 'optotgGgcs',
      'warm-up': 'optlNW2SYZ', starter: 'optS8nS1R0'
    }
  },
  [FID.role]: {
    type: 3,
    options: {
      'existing tiktok live creator network': 'optoOaOJ3S',
      'talent / creator agency or mcn': 'opt4a5YSom',
      'creator / influencer': 'opt9bFNHhm',
      'entrepreneur / startup founder': 'optzDTcdnZ',
      'media / entertainment company or production studio': 'optl1AVBJ8',
      'brand / advertiser or marketing agency': 'optwlXXP9A',
      'technology / service provider': 'optKFW9TbN',
      investor: 'optUedr86F', other: 'optVPa4P29'
    }
  },
  [FID.focus]: {
    type: 3,
    options: {
      'entertainment / group live': 'optw6Zc2Kc',
      'music / performing arts': 'optcAdmMrd',
      'gaming / esports': 'optDETph4T',
      'lifestyle / beauty / fashion': 'opt6PE3ouI',
      'education / knowledge sharing': 'optZYEVMfe',
      'marketing / advertising': 'opttG5HT1g',
      'e-commerce': 'opt420B0Ip',
      'technology / ai': 'optgbPx6uT',
      other: 'optdQ3ofEB'
    }
  },
  [FID.interest]: {
    type: 3,
    options: {
      'very interested': 'optkLrkU6f',
      interested: 'optirtpaSb',
      'exploring / gathering information': 'optnczEGo4',
      'not interested at this time': 'optZJZhkHd'
    }
  },
  [FID.support]: {
    type: 4,
    options: {
      'starting a creator network business': 'optx0URel8',
      'growing an existing live business': 'opt81goM3X',
      'creator recruitment': 'optMNgLud6',
      'creator development & operational support': 'optoPyrYqe',
      'monetization opportunities': 'optq6FXo10',
      'industry insights & trends': 'optzLyT18j',
      'business partnerships & networking': 'opt96yEzVt',
      'cross-market / international expansion': 'opt5HMXcsp',
      other: 'optr26oq4O'
    }
  }
};

// Parse content_meta JSON into { [fid]: { type, name, options: {normName: optId} } }.
function parseSchema(metaText) {
  const schema = {};
  try {
    const j = typeof metaText === 'string' ? JSON.parse(metaText) : metaText;
    let snap = j && j.data && j.data.snapshot;
    if (typeof snap === 'string') snap = JSON.parse(snap);
    const fieldMap = (snap && snap.fieldMap) || {};
    for (const [fid, f] of Object.entries(fieldMap)) {
      const options = {};
      const opts = (f && f.property && f.property.options) || (f && f.options) || [];
      if (Array.isArray(opts)) {
        for (const o of opts) {
          if (o && o.id && o.name != null) options[normName(o.name)] = o.id;
        }
      }
      schema[fid] = { type: f && f.type, name: f && f.name, options };
    }
  } catch (e) {
    console.warn('[relay] schema parse failed:', e.message);
  }
  return schema;
}

function resolveOptionId(fid, name, schema) {
  const key = normName(name);
  if (!key) return null;
  const live = schema && schema[fid] && schema[fid].options;
  if (live && live[key]) return live[key];
  const fallback = FALLBACK_SCHEMA[fid] && FALLBACK_SCHEMA[fid].options;
  if (fallback && fallback[key]) return fallback[key];
  // Loose alphanumeric match against live then fallback.
  const loose = looseName(name);
  for (const table of [live, fallback]) {
    if (!table) continue;
    for (const [optName, id] of Object.entries(table)) {
      if (looseName(optName) === loose) return id;
    }
  }
  return null;
}

/* Build a SEMANTIC map keyed by fid. Selects keep human option names here;
   encodeWire() turns them into the option ids the anonymous API requires. */
function buildSemantic(p) {
  const sem = {};
  const putText = (fid, v) => {
    const s = asText(v);
    if (s.trim() !== '') sem[fid] = { k: 'text', v: clip(s, 8000) };
  };
  const putNum = (fid, v) => {
    const n = Number(v);
    if (Number.isFinite(n)) sem[fid] = { k: 'num', v: n };
  };
  const putSel = (fid, name) => {
    const s = asText(name).trim();
    if (s) sem[fid] = { k: 'sel', v: s };
  };
  const putMulti = (fid, arr) => {
    if (Array.isArray(arr)) {
      const vals = arr.map((x) => asText(x).trim()).filter(Boolean);
      if (vals.length) sem[fid] = { k: 'multi', v: vals };
    }
  };

  const quiz = p.quiz || {};
  const survey = p.survey || {};

  const rand = Math.random().toString(36).slice(2, 8);
  const responseId =
    p.responseId || `TCN-${Date.now().toString(36).toUpperCase()}-${rand.toUpperCase()}`;
  putText(FID.responseId, responseId);
  putText(FID.submittedAt, p.submittedAt || new Date().toISOString());
  putText(FID.eventId, p.eventId || '1BillionSummit2026');

  // Base Region currently only contains the option "MENA"; the quiz sends MENAT.
  const regionRaw = normName(p.region || 'MENA');
  const regionName = REGION_OPTIONS.find((o) => regionRaw.includes(normName(o))) || 'MENA';
  putSel(FID.region, regionName);

  putText(FID.source, p.source || 'tcn-quiz-mobile-web');

  putNum(FID.score, quiz.score);
  putNum(FID.total, quiz.total);
  const rankName = mapRank(quiz.rank);
  if (rankName) putSel(FID.rank, rankName);
  putNum(FID.durationSec, quiz.durationSec);

  putNum(FID.before, survey.understanding_before);
  putNum(FID.after, survey.understanding_after);

  // Role (single + Other text)
  const role = normalizeChoice(survey.role);
  if (role.value) putSel(FID.role, role.value);
  if (role.other) putText(FID.roleOther, role.other);

  // Focus (single + Other text)
  const focus = normalizeChoice(survey.focus);
  if (focus.value) putSel(FID.focus, focus.value);
  if (focus.other) putText(FID.focusOther, focus.other);

  // Interest (single)
  const interest = normalizeChoice(survey.interest);
  if (interest.value) putSel(FID.interest, interest.value);

  // Support (multi + Other text)
  const supportRaw = Array.isArray(survey.support) ? survey.support : [];
  const supportVals = [];
  const supportOthers = [];
  for (const item of supportRaw) {
    const c = normalizeChoice(item);
    if (!c.value) continue;
    if (c.value === 'Other') {
      if (!supportVals.includes('Other')) supportVals.push('Other');
      if (c.other) supportOthers.push(c.other);
    } else if (!supportVals.includes(c.value)) {
      supportVals.push(c.value);
    }
  }
  putMulti(FID.support, supportVals);
  if (supportOthers.length) putText(FID.supportOther, supportOthers.join('; '));

  putNum(FID.satisfaction, survey.satisfaction);
  putText(FID.feedback, survey.feedback);

  // v3 Resources multi-select (exact six options). Only written when the Base
  // column FID is configured; otherwise preserved in the JSON payload below.
  if (FID.resources) {
    putMulti(FID.resources, Array.isArray(survey.resources) ? survey.resources : []);
  }

  // v3 single lead form (Become a Creator Network Today).
  const lead = p.lead || {};
  if (FID.leadName) putText(FID.leadName, lead.name);
  if (FID.leadContact) putText(FID.leadContact, lead.contact);
  if (FID.leadCompany) putText(FID.leadCompany, lead.company);

  try { putText(FID.answersJson, JSON.stringify(quiz.answers || [])); } catch (_) {}
  try { putText(FID.payloadJson, JSON.stringify(p)); } catch (_) {}

  return { sem, responseId };
}

/* Convert semantic map to the anonymous share/content wire shape.
   Proven shapes (captured from a real browser submit):
     text   -> { type:1, value:[{type:'text', text:'...'}] }
     number -> { type:2, value:<number> }            (also rating stars)
     single -> { type:3, value:'optXXXX' }          (option id)
     multi  -> { type:4, value:['optXXXX', ...] }    (option ids) */
function encodeWire(sem, schema) {
  const dataMap = {};
  const unresolved = [];
  for (const [fid, spec] of Object.entries(sem)) {
    if (spec.k === 'text') {
      dataMap[fid] = { type: 1, value: [{ type: 'text', text: spec.v }] };
    } else if (spec.k === 'num') {
      dataMap[fid] = { type: 2, value: spec.v };
    } else if (spec.k === 'sel') {
      const id = resolveOptionId(fid, spec.v, schema);
      if (id) dataMap[fid] = { type: 3, value: id };
      else unresolved.push({ fid, value: spec.v });
    } else if (spec.k === 'multi') {
      const ids = [];
      for (const name of spec.v) {
        const id = resolveOptionId(fid, name, schema);
        if (id && !ids.includes(id)) ids.push(id);
        else if (!id) unresolved.push({ fid, value: name });
      }
      if (ids.length) dataMap[fid] = { type: 4, value: ids };
    }
  }
  return { dataMap, unresolved };
}

/* ------------------------------------------- anonymous share-token write */

function pickCsrfToken(jar) {
  // The browser reads the `_csrf_token` cookie (value already "<40hex>-<ts>")
  // issued by the most recent /space/api response and sends it verbatim.
  const candidates = jar.filter((c) => c.name === '_csrf_token');
  if (candidates.length) {
    // Prefer the root-path persistent cookie; fall back to newest stored.
    const root = candidates.filter((c) => c.path === '/' || c.path === '');
    const pool = root.length ? root : candidates;
    return pool[pool.length - 1].value;
  }
  // Fallback: legacy t_beda37-derived token.
  const host = 'bytedance.my.larkoffice.com';
  const tb = jar.filter((c) => c.name === 't_beda37');
  if (!tb.length) return null;
  const score = (c) => (domainMatches(c.domain, host, c.hostOnly) ? c.domain.length : -100);
  tb.sort((a, b) => score(b) - score(a));
  return `${tb[0].value}-${Math.floor(Date.now() / 1000)}`;
}

async function postJson(jar, url, body, extraHeaders = {}) {
  const res = await fetchWithJar(
    url,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/plain, */*',
        Origin: LARK_BASE,
        Referer: SHARE_PAGE,
        ...extraHeaders
      },
      body: JSON.stringify(body)
    },
    jar
  );
  const text = await res.text().catch(() => '');
  let json = null;
  try { json = JSON.parse(text); } catch (_) {}
  return { status: res.status, json, text: text.slice(0, 300) };
}

/* Replicate the exact guest-form bootstrap order observed in the browser so
   the anonymous session and rotating _csrf_token are fully established. */
async function establishSession(jar) {
  const pageRes = await fetchWithJar(SHARE_PAGE, { method: 'GET' }, jar);
  await pageRes.text().catch(() => {});

  // Early /space calls (csrf header optional at this stage).
  await postJson(jar, `${LARK_BASE}/space/api/suite/permission/document/actions/state`, {
    token: SHARE_TOKEN, type: 80, actions: ['view', 'edit']
  }).catch(() => {});

  await postJson(jar, `${LARK_BASE}/space/api/bitable/form/external/get_experience_version`, {
    shareToken: SHARE_TOKEN
  }).catch(() => {});

  try {
    const csrfRes = await fetchWithJar(
      `${CSRF_URL}?_t=${Date.now()}`,
      { method: 'POST', headers: { Accept: 'application/json' }, body: '' },
      jar
    );
    await csrfRes.text().catch(() => {});
  } catch (e) {
    console.warn('[relay] csrf prime failed:', e.message);
  }

  // This GET issues the `_csrf_token` used by the submit.
  await fetchWithJar(
    `${LARK_BASE}/space/api/bitable/external/share/content_meta?shareToken=${SHARE_TOKEN}`,
    { method: 'GET', headers: { Accept: 'application/json' } },
    jar
  ).then((r) => r.text().catch(() => {})).catch(() => {});

  // Remaining priming calls (keeps the guest processing/draw session warm).
  await postJson(jar, `${LARK_BASE}/space/api/bitable/share/content/get_depends`, {
    shareToken: SHARE_TOKEN
  }).catch(() => {});
  await postJson(jar, `${LARK_BASE}/space/api/bitable/form/external/get_processing_draw_record`, {
    shareToken: SHARE_TOKEN
  }).catch(() => {});
  await postJson(jar, `${LARK_BASE}/space/api/bitable/form/recommend_template_list`, {
    shareToken: SHARE_TOKEN, lang: 'en'
  }).catch(() => {});

  // Refresh the token one last time immediately before submit and capture the
  // field schema (field types + option ids) from the same response.
  let metaText = '';
  try {
    const metaRes = await fetchWithJar(
      `${LARK_BASE}/space/api/bitable/external/share/content_meta?shareToken=${SHARE_TOKEN}`,
      { method: 'GET', headers: { Accept: 'application/json' } },
      jar
    );
    metaText = await metaRes.text().catch(() => '');
  } catch (e) {
    console.warn('[relay] final content_meta failed:', e.message);
  }

  return { csrfToken: pickCsrfToken(jar), schema: parseSchema(metaText) };
}

async function submitAnonymous(p) {
  const { sem, responseId } = buildSemantic(p);
  if (!SHARE_TOKEN) {
    return {
      ok: false,
      status: 500,
      error: 'server_not_configured',
      detail: 'LARK_SHARE_TOKEN is not set',
      responseId
    };
  }
  const jar = [];

  const { csrfToken, schema } = await establishSession(jar);
  if (!csrfToken) {
    return {
      ok: false,
      status: 502,
      error: 'no_csrf_token',
      responseId,
      cookieNames: jar.map((c) => c.name)
    };
  }

  const { dataMap, unresolved } = encodeWire(sem, schema);

  const payload = {
    shareToken: SHARE_TOKEN,
    data: JSON.stringify(dataMap),
    preUploadEnable: false
  };
  const res = await fetchWithJar(
    SUBMIT_URL,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/plain, */*',
        Origin: LARK_BASE,
        Referer: SHARE_PAGE,
        'X-CSRFToken': csrfToken,
        'X-Base-Io': '1'
      },
      body: JSON.stringify(payload)
    },
    jar
  );
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch (_) {}

  const code = json && typeof json.code === 'number' ? json.code : null;
  return {
    ok: res.status === 200 && code === 0,
    httpStatus: res.status,
    code,
    upstream: json || text.slice(0, 500),
    responseId,
    fieldCount: Object.keys(dataMap).length,
    schemaFields: Object.keys(schema).length,
    unresolved,
    csrfPrefix: csrfToken.slice(0, 12),
    cookieNames: jar.map((c) => c.name)
  };
}

/* ------------------------------------------------------- OpenAPI fallback */

let tenantTokenCache = { token: '', exp: 0 };

async function getTenantToken() {
  if (tenantTokenCache.token && Date.now() < tenantTokenCache.exp - 60_000) {
    return tenantTokenCache.token;
  }
  const r = await fetch(
    `${LARK_BASE}/open-apis/auth/v3/tenant_access_token/internal`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ app_id: APP_ID, app_secret: APP_SECRET })
    }
  );
  const j = await r.json();
  if (j.code !== 0) throw new Error(`tenant token error: ${JSON.stringify(j)}`);
  tenantTokenCache = {
    token: j.tenant_access_token,
    exp: Date.now() + (j.expire || 7200) * 1000
  };
  return tenantTokenCache.token;
}

// Base field display names for the authenticated OpenAPI path.
const FID_BASE_NAME = {
  [FID.responseId]: 'Response ID',
  [FID.submittedAt]: 'Submitted At (UTC ISO)',
  [FID.eventId]: 'Event ID',
  [FID.region]: 'Region',
  [FID.source]: 'Source',
  [FID.score]: 'Quiz Score',
  [FID.total]: 'Quiz Total',
  [FID.rank]: 'Quiz Rank',
  [FID.durationSec]: 'Duration Sec',
  [FID.before]: 'Understanding Before',
  [FID.after]: 'Understanding After',
  [FID.role]: 'Role',
  [FID.roleOther]: 'Role Other',
  [FID.focus]: 'Focus',
  [FID.focusOther]: 'Focus Other',
  [FID.interest]: 'Interest',
  [FID.support]: 'Support Needed',
  [FID.supportOther]: 'Support Other',
  [FID.satisfaction]: 'Satisfaction',
  [FID.feedback]: 'Feedback',
  [FID.resources]: 'Resources',
  [FID.leadName]: 'Lead Name',
  [FID.leadContact]: 'Lead Contact',
  [FID.leadCompany]: 'Company / Network',
  [FID.answersJson]: 'Quiz Answers JSON',
  [FID.payloadJson]: 'Full Payload JSON'
};

// Authenticated OpenAPI write (requires LARK_APP_ID + LARK_APP_SECRET and the
// app added as a collaborator on the Base). Uses option NAMES, not ids.
async function submitOpenApi(p) {
  const { sem, responseId } = buildSemantic(p);
  const token = await getTenantToken();
  const fields = {};
  for (const [fid, spec] of Object.entries(sem)) {
    const baseName = FID_BASE_NAME[fid];
    if (!baseName) continue;
    if (spec.k === 'text') fields[baseName] = [{ type: 'text', text: spec.v }];
    else if (spec.k === 'num') fields[baseName] = spec.v;
    else if (spec.k === 'sel') fields[baseName] = spec.v;
    else if (spec.k === 'multi') fields[baseName] = spec.v;
  }
  const r = await fetch(
    `${LARK_BASE}/open-apis/bitable/v1/apps/${BASE_TOKEN}/tables/${TABLE_ID}/records`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ fields })
    }
  );
  const j = await r.json();
  return {
    ok: j.code === 0,
    code: j.code,
    upstream: j,
    responseId,
    recordId: j && j.data && j.data.record && j.data.record.record_id
  };
}

function fidToName(fid) {
  const entry = Object.entries(FID).find(([, v]) => v === fid);
  return entry ? entry[0] : null;
}

/* ------------------------------------------------------------ rate limit */

const hits = new Map(); // ip -> number[] timestamps
function rateLimited(ip) {
  const now = Date.now();
  const win = 60_000;
  const max = 30; // generous per-IP ceiling
  const arr = (hits.get(ip) || []).filter((t) => now - t < win);
  arr.push(now);
  hits.set(ip, arr);
  if (hits.size > 5000) {
    for (const [k, v] of hits) if (!v.some((t) => now - t < win)) hits.delete(k);
  }
  return arr.length > max;
}

/* ---------------------------------------------------------------- server */

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error('body_too_large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/* ------------------------------------------------------------- static UI */

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8'
};

// The relay can serve the self-contained quiz from the project root so the
// page and /api/submit share one origin (used by the public tunnel and any
// combined host). Resolve the first existing directory that contains index.html.
function resolvePublicDir() {
  const candidates = [
    process.env.PUBLIC_DIR,
    path.join(__dirname, 'public'),
    path.join(__dirname, '..'),
    path.join(__dirname, '..', 'public')
  ].filter(Boolean);
  for (const dir of candidates) {
    try {
      if (fs.existsSync(path.join(dir, 'index.html'))) return path.resolve(dir);
    } catch (_) { /* ignore */ }
  }
  return null;
}
const PUBLIC_DIR = resolvePublicDir();

function serveStatic(req, res, pathname) {
  if (!PUBLIC_DIR) {
    sendJson(res, 404, { ok: false, error: 'not_found' });
    return;
  }
  let rel = decodeURIComponent(pathname.split('?')[0]);
  if (rel === '/' ) rel = '/index.html';
  // Prevent path traversal.
  const filePath = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!filePath.startsWith(PUBLIC_DIR + path.sep) && filePath !== PUBLIC_DIR) {
    sendJson(res, 403, { ok: false, error: 'forbidden' });
    return;
  }
  fs.stat(filePath, (err, st) => {
    if (err || !st.isFile()) {
      // SPA-ish fallback to index for unknown non-file routes.
      const idx = path.join(PUBLIC_DIR, 'index.html');
      fs.readFile(idx, (e2, data) => {
        if (e2) { sendJson(res, 404, { ok: false, error: 'not_found' }); return; }
        res.writeHead(200, { 'Content-Type': MIME['.html'], 'Cache-Control': 'no-cache' });
        res.end(data);
      });
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Content-Length': st.size,
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=3600'
    });
    fs.createReadStream(filePath).pipe(res);
  });
}

const server = http.createServer(async (req, res) => {
  applyCors(req, res);

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const url = new URL(req.url, 'http://localhost');

  if (req.method === 'GET' && (url.pathname === '/health' || url.pathname === '/api/health')) {
    sendJson(res, 200, {
      ok: true,
      mode: APP_ID && APP_SECRET ? 'openapi' : 'anonymous',
      ts: new Date().toISOString()
    });
    return;
  }

  if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
    // API-only deployments (e.g. a FunctionWeb relay with the front end hosted
    // separately on GitHub Pages) have no bundled static dir. Answer 200 so
    // platform root health probes succeed.
    if (!PUBLIC_DIR) {
      sendJson(res, 200, {
        ok: true,
        service: 'tcn-quiz-collector',
        mode: APP_ID && APP_SECRET ? 'openapi' : 'anonymous',
        ts: new Date().toISOString()
      });
      return;
    }
    serveStatic(req, res, '/index.html');
    return;
  }

  if (req.method === 'POST' && url.pathname === '/api/submit') {
    const ip =
      (req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
      req.socket.remoteAddress ||
      'unknown';
    if (rateLimited(ip)) {
      sendJson(res, 429, { ok: false, error: 'rate_limited' });
      return;
    }

    let payload;
    try {
      const raw = await readBody(req);
      payload = JSON.parse(raw || '{}');
    } catch (e) {
      sendJson(res, 400, { ok: false, error: 'invalid_json' });
      return;
    }

    if (!payload || typeof payload !== 'object' || !payload.quiz) {
      sendJson(res, 400, { ok: false, error: 'invalid_payload' });
      return;
    }

    try {
      const result =
        APP_ID && APP_SECRET ? await submitOpenApi(payload) : await submitAnonymous(payload);
      console.log(
        `[submit] ip=${ip} ok=${result.ok} code=${result.code ?? ''} ` +
          `rid=${result.responseId} fields=${result.fieldCount ?? ''} ` +
          `record=${result.recordId || ''}`
      );
      sendJson(res, result.ok ? 200 : 502, result);
    } catch (e) {
      console.error('[submit] error:', e && e.stack ? e.stack : e);
      sendJson(res, 502, { ok: false, error: 'upstream_error', detail: String(e && e.message) });
    }
    return;
  }

  // Any other GET (static asset / client route) -> static handler.
  if (req.method === 'GET' && !url.pathname.startsWith('/api/')) {
    serveStatic(req, res, url.pathname);
    return;
  }

  sendJson(res, 404, { ok: false, error: 'not_found' });
});

server.listen(PORT, HOST, () => {
  console.log(`[tcn-collector] listening on http://${HOST}:${PORT} mode=${APP_ID && APP_SECRET ? 'openapi' : 'anonymous'}`);
});
