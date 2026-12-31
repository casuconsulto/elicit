#!/usr/bin/env bun
// elicit — structured elicitation service for oz.
//
// agents create sessions of items over the api (ratification is one
// session type; pairwise a/b, verdicts, ratings, notes, images are
// others); oz taps answers in the ui;
// responses save live to sqlite; oz says done, agent GETs results.
// bun stdlib only (bun:sqlite). server-rendered static-first ui
// (works with zero js), js enhancement for in-place saves.
// spec: docs/spec.md.
//
// javascript/bun port of server/app.py (oz 2026-12-31 python->js
// port): same routes, status codes, auth/session cookies
// (SameSite=Lax __Host-), oidc flow, sqlite schema/data, env
// names (ELICIT_* with RATIFY_* fallback), static dist, healthz
// shape. human login is unified auth (spec unified-auth slice 2):
// oidc-lite code+PKCE against auth.casuconsulto.click, client
// `elicit`, scopes elicit:sessions:read / elicit:sessions:answer.
// no passcode form. agent session-create token unchanged.
//
// environments of the elicit component (oz 2026-12-31 model):
// prod resident; dev is an on-demand tenant — systemd
// socket-activated (fd 3) with idle exit after
// ELICIT_IDLE_EXIT_SECONDS, never resident. placement is
// independent of environment (same ec2 host, logical separation
// by subdomain/unit/dir/db).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Database } from "bun:sqlite";
import { OIDCClient } from "./oidc.js";

const KINDS = new Set(["pairwise", "verdict", "choice", "rating",
  "note", "image-verdict", "tuple"]);
const TUPLE_TYPES = new Set(["audio", "image", "text", "record", "code"]);
const MEMBER_LABEL = /^[a-z0-9][a-z0-9-]{0,15}$/;
const SLUG = /^[a-z0-9][a-z0-9-]{0,63}$/;

class ValueError extends Error {}

function memberLabel(member, i) {
  // tuple member's label: payload label, else a/b/c/... by position.
  if (member && typeof member === "object" && member.label) {
    return member.label;
  }
  let label = "";
  let n = i;
  for (;;) {
    label = String.fromCharCode(97 + (n % 26)) + label;
    n = Math.floor(n / 26) - 1;
    if (n < 0) return label;
  }
}

function tupleLabels(payload) {
  // ordered member labels for a tuple payload.
  return (payload.members || []).map((m, i) => memberLabel(m, i));
}

// python json.dumps shape: ", " / ": " separators, ensure_ascii.
// healthz verify checks and results count keys carry that shape.
// listen/engagement totals are floats in the python service
// (30.0 in json, not 30); js numbers lose that, so render those
// known keys float-shaped for byte parity.
const PY_FLOAT_KEYS = new Set(
  ["played_s", "max_pos_s", "dwell_s", "max_frac"]);
function pyJson(obj, sortKeys = false, key = null) {
  if (obj === null || obj === undefined) return "null";
  if (obj === true) return "true";
  if (obj === false) return "false";
  if (typeof obj === "number") {
    if (!Number.isFinite(obj)) return "null";
    return PY_FLOAT_KEYS.has(key) ? pyFloat(obj) : String(obj);
  }
  if (typeof obj === "string") {
    return JSON.stringify(obj).replace(/[\u007f-\uffff]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
  }
  if (Array.isArray(obj)) {
    return "[" + obj.map((v) => pyJson(v, sortKeys)).join(", ") + "]";
  }
  const keys = Object.keys(obj);
  if (sortKeys) keys.sort();
  return "{" + keys.map(
    (k) => pyJson(k, sortKeys) + ": " + pyJson(obj[k], sortKeys, k))
    .join(", ") + "}";
}

// python str(float) for the sanitized listen/engagement/peaks
// values rendered into hidden fields: 50.0, not 50.
function pyFloat(x) {
  const n = Number(x);
  if (Number.isInteger(n)) return n.toFixed(1);
  return String(n);
}

function pyStr(x) {
  if (x === null || x === undefined) return "None";
  if (x === true) return "True";
  if (x === false) return "False";
  return String(x);
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

export function createApp(cfg = {}) {
  const CFG = {
    root: path.resolve(cfg.root || "."),
    db: cfg.db || "elicit.db",
    channel: cfg.channel || "dev",
  };
  const envMap = cfg.env || process.env;
  // ELICIT_* primary; RATIFY_* fallback while consumers rename.
  const env = (name) =>
    envMap["ELICIT_" + name] || envMap["RATIFY_" + name] || undefined;

  fs.mkdirSync(path.dirname(path.resolve(CFG.db)), { recursive: true });
  const db = new Database(CFG.db);
  db.exec("PRAGMA journal_mode=WAL");
  db.exec("PRAGMA busy_timeout=5000");
  db.exec("PRAGMA foreign_keys=ON");
  db.exec(`
        CREATE TABLE IF NOT EXISTS sessions(
          id TEXT PRIMARY KEY, title TEXT NOT NULL, purpose TEXT DEFAULT '',
          created_by TEXT DEFAULT '', decision_rule TEXT DEFAULT '',
          status TEXT NOT NULL DEFAULT 'open',
          created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS items(
          id TEXT PRIMARY KEY, session_id TEXT NOT NULL REFERENCES sessions(id),
          position INTEGER NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS responses(
          item_id TEXT PRIMARY KEY REFERENCES items(id),
          session_id TEXT NOT NULL, value TEXT NOT NULL, note TEXT DEFAULT '',
          created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_log(
          id INTEGER PRIMARY KEY AUTOINCREMENT, principal_id TEXT,
          action TEXT NOT NULL, session_id TEXT, created_at INTEGER NOT NULL);
        `);

  const now = () => Math.floor(Date.now() / 1000);

  // true when a response value carries an actual answer
  // (selected/choice/rating), not just listen/engagement totals
  // flushed before answering.
  function hasAnswer(value) {
    return isPlainObject(value)
      && ("selected" in value || "choice" in value || "rating" in value);
  }

  function sessionDict(row) {
    // session row as dict plus answered/total progress counts.
    // listen-only flushes save totals without counting as answered.
    const total = db.query(
      "SELECT COUNT(*) AS n FROM items WHERE session_id=?")
      .get(row.id).n;
    let answered = 0;
    for (const r of db.query(
      "SELECT value FROM responses WHERE session_id=?").all(row.id)) {
      if (hasAnswer(JSON.parse(r.value))) answered++;
    }
    return {
      id: row.id, title: row.title, purpose: row.purpose,
      created_by: row.created_by, decision_rule: row.decision_rule,
      status: row.status, created_at: row.created_at,
      updated_at: row.updated_at,
      progress: { answered, total },
    };
  }

  function createSession(body) {
    // validate and insert a session and its items; return the
    // session id. throws ValueError on bad id/title/items or
    // duplicate id.
    if (!isPlainObject(body)) throw new ValueError("bad session");
    const sid = body.id || ("s-" + crypto.randomBytes(4).toString("hex"));
    if (typeof sid !== "string" || !SLUG.test(sid)) {
      throw new ValueError("bad session id");
    }
    const items = body.items || [];
    if (!body.title || !items.length) {
      throw new ValueError("title and items required");
    }
    for (const it of items) {
      if (!isPlainObject(it) || !KINDS.has(it.kind)
          || !isPlainObject(it.payload)) {
        throw new ValueError(
          `bad item kind/payload: ${it && it.kind}`);
      }
      const p0 = it.payload;
      if ("ansi_lines" in p0 && !(Array.isArray(p0.ansi_lines)
          && p0.ansi_lines.every((x) => typeof x === "string"))) {
        throw new ValueError("ansi_lines must be a list of strings");
      }
      if ("keys" in p0 && !(isPlainObject(p0.keys)
          && Object.entries(p0.keys).every(
            ([k, v]) => typeof v === "string" && v.length === 1))) {
        throw new ValueError("keys must map option -> single character");
      }
      if (it.kind === "tuple") {
        const p = it.payload;
        if (!TUPLE_TYPES.has(p.type)) {
          throw new ValueError(
            `tuple type must be one of ${pyJson([...TUPLE_TYPES].sort()).replace(/"/g, "'")}`);
        }
        const members = p.members;
        if (!Array.isArray(members) || members.length < 2) {
          throw new ValueError("tuple needs at least 2 members");
        }
        if (p.prompt != null && typeof p.prompt !== "string") {
          throw new ValueError("tuple prompt must be text");
        }
        for (const flag of ["track_listen", "track_engagement"]) {
          if (flag in p && typeof p[flag] !== "boolean") {
            throw new ValueError(`tuple ${flag} must be true or false`);
          }
        }
        const labels = tupleLabels(p);
        if (new Set(labels).size !== labels.length) {
          throw new ValueError("tuple member labels must be unique");
        }
        members.forEach((m, i) => {
          const label = labels[i];
          if (!isPlainObject(m) || typeof label !== "string"
              || !MEMBER_LABEL.test(label)) {
            throw new ValueError("bad tuple member/label");
          }
          if (p.type === "record") {
            if (!isPlainObject(m.record)) {
              throw new ValueError(
                "tuple record member needs record object");
            }
          } else if (p.type === "code") {
            if (!((typeof m.code === "string" && m.code.trim())
                || (typeof m.diff === "string" && m.diff.trim()))) {
              throw new ValueError("tuple code member needs code or diff");
            }
            for (const opt of ["lang", "path"]) {
              if (opt in m && typeof m[opt] !== "string") {
                throw new ValueError(
                  `tuple code member ${opt} must be text`);
              }
            }
          } else {
            const field = p.type === "text" ? "text" : "src";
            if (typeof m[field] !== "string" || !m[field].trim()) {
              throw new ValueError(`tuple ${p.type} member needs ${field}`);
            }
          }
          if ("peaks" in m) {
            const peaks = m.peaks;
            if (p.type !== "audio" || !Array.isArray(peaks)
                || peaks.length < 2 || peaks.length > 400
                || peaks.some((x) => typeof x !== "number"
                    || !Number.isFinite(x))) {
              throw new ValueError(
                "tuple audio member peaks must be 2-400 numbers");
            }
          }
        });
      }
    }
    if (db.query("SELECT 1 AS x FROM sessions WHERE id=?").get(sid)) {
      throw new ValueError("session exists");
    }
    db.query("INSERT INTO sessions VALUES (?,?,?,?,?,'open',?,?)")
      .run(sid, body.title, body.purpose || "", body.created_by || "",
           body.decision_rule || "", now(), now());
    items.forEach((it, i) => {
      const iid = it.id || `${sid}-${i + 1}`;
      if (typeof iid !== "string" || !SLUG.test(iid)) {
        throw new ValueError("bad item id");
      }
      db.query("INSERT INTO items VALUES (?,?,?,?,?)")
        .run(iid, sid, i, it.kind, JSON.stringify(it.payload));
    });
    return sid;
  }

  function getSession(sid) {
    // full session dict with items in position order and each
    // item's response (or null); null if no such session.
    const row = db.query("SELECT * FROM sessions WHERE id=?").get(sid);
    if (!row) return null;
    const d = sessionDict(row);
    d.items = db.query(
      "SELECT * FROM items WHERE session_id=? ORDER BY position")
      .all(sid).map((r) => {
        const resp = db.query(
          "SELECT * FROM responses WHERE item_id=?").get(r.id);
        const value = resp ? JSON.parse(resp.value) : null;
        return {
          id: r.id, position: r.position, kind: r.kind,
          payload: JSON.parse(r.payload),
          answered: hasAnswer(value),
          response: resp ? { value, note: resp.note,
                             updated_at: resp.updated_at } : null,
        };
      });
    return d;
  }

  function clampNum(x, hi) {
    // x as a float clamped to [0, hi]; non-numeric/bool/nan/inf
    // become 0. rounded to 3 places (python round, half-even vs
    // js half-up differs only at exact .0005 boundaries).
    if (typeof x !== "number" || !Number.isFinite(x)) return 0;
    return Math.round(Math.min(Math.max(x, 0), hi) * 1000) / 1000;
  }

  function sanitizeListen(raw, labels) {
    // listen dict {label: {played_s, plays, max_pos_s}} for
    // labels, every field clamped; junk becomes zeros.
    const src = isPlainObject(raw) ? raw : {};
    const out = {};
    for (const label of labels) {
      const s = isPlainObject(src[label]) ? src[label] : {};
      out[label] = {
        played_s: clampNum(s.played_s, 86400),
        plays: Math.trunc(clampNum(s.plays, 10000)),
        max_pos_s: clampNum(s.max_pos_s, 86400),
      };
    }
    return out;
  }

  function mergeListen(prior, next, labels) {
    // per-label per-field max of two sanitized listen dicts, so
    // re-answering never loses listen data.
    const out = {};
    for (const label of labels) {
      out[label] = {};
      for (const k of ["played_s", "plays", "max_pos_s"]) {
        out[label][k] = Math.max(prior[label][k], next[label][k]);
      }
    }
    return out;
  }

  function sanitizeEngagement(raw, labels) {
    // engagement dict {label: {dwell_s, expands, max_frac}}
    // clamped; junk zeros. general opt-in shape for non-audio
    // tuple types (audio keeps listen).
    const src = isPlainObject(raw) ? raw : {};
    const out = {};
    for (const label of labels) {
      const e = isPlainObject(src[label]) ? src[label] : {};
      out[label] = {
        dwell_s: clampNum(e.dwell_s, 86400),
        expands: Math.trunc(clampNum(e.expands, 10000)),
        max_frac: clampNum(e.max_frac, 1),
      };
    }
    return out;
  }

  function mergeEngagement(prior, next, labels) {
    // per-label per-field max, re-answering never loses engagement.
    const out = {};
    for (const label of labels) {
      out[label] = {};
      for (const k of ["dwell_s", "expands", "max_frac"]) {
        out[label][k] = Math.max(prior[label][k], next[label][k]);
      }
    }
    return out;
  }

  function saveResponse(sid, itemId, value, note = "") {
    // upsert one item's response value+note and touch the
    // session's updated_at. throws ValueError if the item is not
    // in the session, or a tuple selected list names a
    // non-member. tuple answers are subset selection
    // ({selected: [labels]}, empty = neither, a real answer);
    // audio tuple listen data is sanitized and merged (max) with
    // any prior answer's, so re-answering without replaying
    // keeps the totals.
    const row = db.query(
      "SELECT kind, payload FROM items WHERE id=? AND session_id=?")
      .get(itemId, sid);
    if (!row) throw new ValueError("no such item");
    if (!isPlainObject(value)) {
      throw new ValueError("value must be an object");
    }
    if (row.kind === "tuple") {
      const payload = JSON.parse(row.payload);
      const labels = tupleLabels(payload);
      const prior = db.query(
        "SELECT value, note FROM responses WHERE item_id=?").get(itemId);
      const priorValue = prior ? JSON.parse(prior.value) : {};
      const tracked = payload.type === "audio"
        && Boolean(payload.track_listen);
      // listen-only flush (pause/periodic/page-hide, before or
      // after answering): merge totals into whatever is already
      // saved, preserving selection and note exactly; with no
      // prior answer it stores totals only and does not count as
      // answered.
      const listenOnly = tracked && !("selected" in value)
        && "listen" in value;
      if (listenOnly) {
        value = { ...priorValue, listen: value.listen };
        note = prior ? prior.note : "";
      } else {
        const selected = value.selected;
        if (!Array.isArray(selected)
            || selected.some((s) => !labels.includes(s))) {
          throw new ValueError(
            "tuple selected must be a list of member labels");
        }
        value = { ...value,
                  selected: labels.filter((l) => selected.includes(l)) };
      }
      if (tracked) {
        value.listen = mergeListen(
          sanitizeListen(priorValue.listen, labels),
          sanitizeListen(value.listen, labels), labels);
      } else {
        delete value.listen;
      }
      if (payload.track_engagement) {
        value.engagement = mergeEngagement(
          sanitizeEngagement(priorValue.engagement, labels),
          sanitizeEngagement(value.engagement, labels), labels);
      } else {
        delete value.engagement;
      }
    }
    db.query(`INSERT INTO responses VALUES (?,?,?,?,?,?)
                 ON CONFLICT(item_id) DO UPDATE SET value=excluded.value,
                   note=excluded.note, updated_at=excluded.updated_at`)
      .run(itemId, sid, JSON.stringify(value), note || "", now(), now());
    db.query("UPDATE sessions SET updated_at=? WHERE id=?")
      .run(now(), sid);
  }

  // ---------- auth ----------
  function oidc() {
    // unified-auth client for this surface (registry: client elicit).
    const dbDir = path.dirname(path.resolve(CFG.db || "elicit.db"));
    return new OIDCClient({
      clientId: env("OIDC_CLIENT_ID") || "elicit",
      secretVar: env("OIDC_SECRET_VAR") || "AUTH_CLIENT_ELICIT_SECRET",
      redirectUri: env("OIDC_REDIRECT_URI")
        || "https://elicit.casuconsulto.click/auth/callback",
      scopes: ["elicit:sessions:read", "elicit:sessions:answer"],
      cookie: "__Host-elicit_session",
      sessionFile: path.join(dbDir, "oidc-sessions.json"),
      sessionFileVar: "ELICIT_OIDC_SESSION_FILE",
      oldCookies: ["elicit_session", "ratify_session"],
      env: envMap,
    });
  }
  function authConfigured() {
    // true when agent token and the oidc client secret are both set.
    return Boolean(env("AGENT_TOKEN") && oidc().configured);
  }
  function audit(principalId, action, sessionId = null) {
    db.query("INSERT INTO audit_log(principal_id, action, session_id,"
      + " created_at) VALUES (?,?,?,?)")
      .run(principalId, action, sessionId, now());
  }

  function safeNext(nxt) {
    // post-login redirect target: local absolute paths only, else '/'.
    if (nxt && nxt.startsWith("/") && !nxt.startsWith("//")) return nxt;
    return "/";
  }

  // ---------- ui ----------
  const CSS = `
*{box-sizing:border-box}body{font-family:system-ui,sans-serif;margin:0 auto;
max-width:760px;padding:16px;line-height:1.5;background:var(--bg);color:var(--fg)}
:root{--bg:#111418;--fg:#eee;--card:#1a1f26;--line:#3a424e;--acc:#7ee787}
body[data-theme=light]{--bg:#f6f6f2;--fg:#16181c;--card:#fff;--line:#c9cdd4;--acc:#0a7d33}
body[data-palette=glitch]{--acc:#ff5fd2}body[data-palette=amber]{--acc:#ffb454}
.card form{display:flex;flex-wrap:wrap;gap:8px}.card form textarea,.card form .member,.card form .saved{flex:1 1 100%}
.card{border:1px solid var(--line);border-radius:12px;padding:14px;margin:12px 0;background:var(--card)}
.reply{white-space:pre-wrap;border:1px solid var(--line);border-radius:8px;padding:10px;margin:8px 0}
button,input[type=submit]{min-height:64px;flex:1 1 140px;padding:12px 20px;border-radius:10px;font-size:17px;
border:2px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer;margin:6px 6px 6px 0}
button.sel{border:3px solid var(--fg);outline:3px solid var(--acc);outline-offset:2px;
background:var(--acc);color:#111;font-weight:800;text-decoration:underline;text-underline-offset:4px}
button .mark{display:inline-block;min-width:1.2em;font-weight:900}
input[type=text],input[type=password],textarea{width:100%;padding:12px;font-size:16px;
border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg)}
#bar{position:sticky;top:0;background:var(--bg);padding:10px 0;font-weight:700;z-index:2}
a{color:var(--acc)}img{max-width:100%;border-radius:8px}.muted{opacity:.75}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin:8px 0}
@media(min-width:600px){.grid{grid-template-columns:repeat(4,1fr)}}
.grid img{width:100%;aspect-ratio:1;object-fit:cover;display:block}
#zoom{position:fixed;inset:0;background:rgba(0,0,0,.92);display:none;
align-items:center;justify-content:center;z-index:9;cursor:zoom-out}
#zoom.open{display:flex}#zoom img{max-width:100vw;max-height:100vh;border-radius:0}
.pill{position:fixed;right:10px;bottom:10px;background:var(--card);border:1px solid var(--line);
border-radius:999px;padding:4px 12px;font-size:13px}
.member{border:1px solid var(--line);border-radius:10px;padding:10px;margin:10px 0}
.member.sel{border:3px solid var(--fg);outline:3px solid var(--acc);outline-offset:2px}
.member-toggle{display:flex;align-items:center;gap:12px;min-height:52px;cursor:pointer;
font-weight:800;font-size:20px}
.member-toggle input[type=checkbox]{width:30px;height:30px;flex:none;accent-color:var(--acc)}
audio{width:100%;min-height:52px;display:block;margin:4px 0}
canvas.wave{width:100%;height:64px;display:block;margin:4px 0;cursor:pointer;
border:1px solid var(--line);border-radius:8px;touch-action:manipulation}
canvas.wave:focus{outline:3px solid var(--acc);outline-offset:2px}
pre.code{white-space:pre-wrap;word-break:break-word;border:1px solid var(--line);
border-radius:8px;padding:10px;margin:8px 0;font-size:14px;overflow-x:auto}
pre.code .add{font-weight:700}pre.code .del{opacity:.65;text-decoration:line-through}
dl.record{margin:8px 0}dl.record dt{font-weight:700;opacity:.75;font-size:13px}
dl.record dd{margin:0 0 8px;white-space:pre-wrap;word-break:break-word}
pre.ansi{background:#000;color:#ddd;border:1px solid var(--line);border-radius:8px;padding:12px;margin:8px 0;overflow:auto;max-height:62vh;white-space:pre;font:14px/1.25 ui-monospace,monospace}
.ctx{opacity:.75;font-size:14px;margin:4px 0}
kbd{opacity:.75}
details.member-more summary{min-height:52px;display:flex;align-items:center;cursor:pointer;font-weight:700}
/* question screens are just questions: compact bar, no front matter */
body.session{max-width:none;padding:0}
.topbar{position:sticky;top:0;z-index:3;display:flex;align-items:center;gap:14px;
padding:8px 14px;background:var(--bg);border-bottom:1px solid var(--line);font-weight:700}
.topbar .spacer{flex:1}
.topbar a,.topbar summary{text-decoration:none;min-height:44px;display:inline-flex;align-items:center}
details.about{position:relative}
details.about summary{cursor:pointer;list-style:none;color:var(--acc)}
details.about .about-body{position:absolute;right:0;top:48px;width:min(86vw,420px);
background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;
font-weight:400;z-index:4;box-shadow:0 12px 32px rgba(0,0,0,.45)}
details.about .about-body h2{margin:0 0 8px;font-size:19px}
details.about .about-body label{display:block;margin:8px 0}
main.session-main{max-width:760px;margin:0 auto;padding:10px 14px 84px}
body.one main.session-main .card{min-height:calc(100dvh - 150px);display:flex;flex-direction:column;margin:0}
body.one main.session-main .card form{margin-top:auto}
.card form textarea{height:48px;min-height:48px;resize:vertical}
.card form textarea:focus{height:96px}
.bottomnav{position:fixed;left:0;right:0;bottom:0;z-index:3;display:flex;gap:8px;
padding:8px 14px calc(8px + env(safe-area-inset-bottom));background:var(--bg);
border-top:1px solid var(--line)}
.bottomnav a{flex:1;text-decoration:none}
.bottomnav button,.bottomnav form{flex:1;margin:0}
.bottomnav button{width:100%;min-height:52px;margin:0}
.welcome{max-width:620px;margin:0 auto;padding:32px 18px}
.welcome h1{font-size:28px;line-height:1.2}
.welcome .start{display:block;text-decoration:none}
.welcome .start button{width:100%;min-height:72px;font-size:20px;font-weight:800}
.progress-track{height:4px;background:var(--line)}
.progress-track i{display:block;height:100%;background:var(--acc)}
`;

  const JS = `
function markSelected(f,btn){
 f.querySelectorAll('button[name=choice],button[name=rating]').forEach(b=>{
  const on=b===btn;b.classList.toggle('sel',on);
  b.setAttribute('aria-pressed',on?'true':'false');
  const m=b.querySelector('.mark');if(m)m.textContent=on?'✓ ':'';});}
// tuple subset selection: toggling a member saves live (empty
// selection is a real answer); neither/all presets set every box.
document.querySelectorAll('input[type=checkbox][name=selected]').forEach(cb=>{
 cb.addEventListener('change',()=>{
  cb.closest('.member').classList.toggle('sel',cb.checked);
  const f=cb.form,save=f.querySelector('button[name=save]');
  if(save)f.requestSubmit(save);});});
document.querySelectorAll('audio[data-side]').forEach(a=>{
 a.addEventListener('play',()=>{const card=a.closest('.card');
  if(card)card.querySelectorAll('audio[data-side]').forEach(o=>{
   if(o!==a&&!o.paused)o.pause()});});});
// audio member listen tracking (opt-in per item, track_listen): accumulate actually-played seconds per
// player. timeupdate deltas are capped by wall-clock elapsed, so a
// seek forward cannot inflate played time; hidden fields are seeded
// with any prior answer's totals, so totals carry across page loads.
const listenState=new Map();
// audio is not a form-associated element: its .form is undefined even
// inside a form (2026-12-24 bug: tracking state accumulated and the
// waveform marker moved, but hidden fields never got written and
// every saved listen value was zeros). always closest('form').
function listenForm(a){return a.closest('form');}
function listenFields(f,side){
 const g=n=>f.querySelector('input[name=listen_'+side+'_'+n+']');
 return{played_s:g('played_s'),plays:g('plays'),max_pos_s:g('max_pos_s')};}
function writeListen(a){
 const st=listenState.get(a),f=listenForm(a);if(!st||!f)return;
 const fd=listenFields(f,a.dataset.side);
 if(fd.played_s)fd.played_s.value=st.played.toFixed(3);
 if(fd.plays)fd.plays.value=st.plays;
 if(fd.max_pos_s)fd.max_pos_s.value=st.maxPos.toFixed(3);
 const shown=a.closest('.member').querySelector(
  '[data-listened-for="'+a.dataset.side+'"]');
 if(shown){const s=Math.floor(st.played);
  shown.textContent=Math.floor(s/60)+':'+String(s%60).padStart(2,'0');}}
function flushListen(a){
 const st=listenState.get(a);if(!st||!st.playing)return;
 const wall=(performance.now()-st.lastWall)/1000;
 const delta=a.currentTime-st.lastTime;
 if(delta>0)st.played+=Math.min(delta,wall+0.25);
 st.maxPos=Math.max(st.maxPos,a.currentTime);
 st.lastTime=a.currentTime;st.lastWall=performance.now();
 writeListen(a);}
// listen totals save on their own (pause/ended, every 15s while
// playing, page hide) via listen_only=1: server merges totals and
// preserves any selection/note, and a flush before answering does
// not count as answered. no choice re-tap required.
function listenSignature(f){
 return[...f.querySelectorAll('input[name^=listen_]')]
  .map(i=>i.name+'='+i.value).join('&');}
function saveListen(f){
 if(!f||f.dataset.listenSaving)return;
 f.querySelectorAll('audio[data-track-listen]').forEach(flushListen);
 const sig=listenSignature(f);
 if(sig===f.dataset.listenSaved)return;
 const body=new URLSearchParams();
 body.set('item_id',f.querySelector('input[name=item_id]').value);
 body.set('listen_only','1');
 f.querySelectorAll('input[name^=listen_]').forEach(i=>body.set(i.name,i.value));
 f.dataset.listenSaving='1';
 fetch(f.action,{method:'POST',body,keepalive:true,
  headers:{'x-elicit-ajax':'1'}}).then(async r=>{
  if(r.ok){f.dataset.listenSaved=sig;const d=await r.json();
   const bar=document.getElementById('bar');
   if(bar&&d.progress)bar.textContent=d.progress.answered+' / '+d.progress.total;const pf=document.getElementById('progfill');if(pf&&d.progress.total)pf.style.width=(100*d.progress.answered/d.progress.total)+'%';}
 }).catch(()=>{}).finally(()=>{delete f.dataset.listenSaving;});}
document.querySelectorAll('audio[data-track-listen]').forEach(a=>{
 const f=listenForm(a);
 const fd=f?listenFields(f,a.dataset.side):{};
 if(f&&f.dataset.listenSaved===undefined)
  f.dataset.listenSaved=listenSignature(f);
 const num=el=>{const v=parseFloat(el&&el.value);return isFinite(v)&&v>0?v:0};
 listenState.set(a,{played:num(fd.played_s),plays:Math.round(num(fd.plays)),
  maxPos:num(fd.max_pos_s),playing:false,seeking:false,lastTime:0,lastWall:0});
 a.addEventListener('play',()=>{
  const st=listenState.get(a);st.plays++;st.playing=true;
  st.lastTime=a.currentTime;st.lastWall=performance.now();
  const card=a.closest('.card');
  if(card)card.querySelectorAll('audio[data-side]').forEach(o=>{
   if(o!==a&&!o.paused)o.pause()});
  writeListen(a);});
 a.addEventListener('timeupdate',()=>{
  const st=listenState.get(a);
  if(st.playing&&!st.seeking)flushListen(a);});
 a.addEventListener('seeking',()=>{listenState.get(a).seeking=true});
 a.addEventListener('seeked',()=>{const st=listenState.get(a);
  st.seeking=false;st.lastTime=a.currentTime;st.lastWall=performance.now();
  st.maxPos=Math.max(st.maxPos,a.currentTime);writeListen(a);});
 ['pause','ended'].forEach(ev=>a.addEventListener(ev,()=>{
  flushListen(a);listenState.get(a).playing=false;writeListen(a);
  saveListen(listenForm(a));}));});
setInterval(()=>{
 const forms=new Set();
 document.querySelectorAll('audio[data-track-listen]').forEach(a=>{
  const st=listenState.get(a);
  if(st&&st.playing)forms.add(listenForm(a));});
 forms.forEach(saveListen);},15000);
function flushAllListen(){
 const forms=new Set();
 document.querySelectorAll('audio[data-track-listen]').forEach(a=>{
  flushListen(a);forms.add(listenForm(a));});
 forms.forEach(saveListen);}
document.addEventListener('visibilitychange',()=>{
 if(document.hidden)flushAllListen();});
addEventListener('pagehide',flushAllListen);
// audio waveforms (payload peaks): bars fill/darken along progress,
// playhead line + time readout, furthest-listened tick when listen
// tracking is on. distinctions are opacity + marker + numbers, never
// color alone. tap/click seeks; arrow keys seek when focused.
function fmtTime(s){if(!isFinite(s)||s<0)return'--:--';s=Math.floor(s);
 return Math.floor(s/60)+':'+String(s%60).padStart(2,'0');}
document.querySelectorAll('canvas.wave').forEach(cv=>{
 const member=cv.closest('.member');
 const a=member.querySelector('audio[data-side]');
 const peaks=JSON.parse(cv.dataset.peaks||'[]');
 const timeEl=member.querySelector('[data-time-for]');
 function draw(){
  const dpr=window.devicePixelRatio||1;
  const w=cv.clientWidth,h=cv.clientHeight;
  if(!w)return;
  if(cv.width!==Math.round(w*dpr)){cv.width=w*dpr;cv.height=h*dpr;}
  const ctx=cv.getContext('2d');ctx.setTransform(dpr,0,0,dpr,0,0);
  ctx.clearRect(0,0,w,h);
  const dur=a.duration||0,frac=dur?a.currentTime/dur:0;
  const fg=getComputedStyle(document.body).getPropertyValue('--fg');
  const acc=getComputedStyle(document.body).getPropertyValue('--acc');
  const bw=w/peaks.length;
  peaks.forEach((p,i)=>{
   const bh=Math.max(2,p*(h-8)),x=i*bw;
   const played=(i+0.5)/peaks.length<=frac;
   ctx.globalAlpha=played?1:0.28;
   ctx.fillStyle=played?acc:fg;
   ctx.fillRect(x+0.5,(h-bh)/2,Math.max(1,bw-1),bh);});
  ctx.globalAlpha=1;
  // furthest-listened tick (tracked items only): short bar at top
  const st=listenState.get(a);
  if(st&&dur&&st.maxPos>0){
   const fx=Math.min(w-2,(st.maxPos/dur)*w);
   ctx.fillStyle=fg;ctx.fillRect(fx-1,0,2,10);}
  // playhead: full-height line + triangle at top
  const px=Math.min(w-1,frac*w);
  ctx.fillStyle=fg;ctx.fillRect(px-1,0,2,h);
  ctx.beginPath();ctx.moveTo(px-5,0);ctx.lineTo(px+5,0);
  ctx.lineTo(px,7);ctx.closePath();ctx.fill();
  if(timeEl)timeEl.textContent=fmtTime(a.currentTime)+' / '+fmtTime(dur);
  cv.setAttribute('aria-valuenow',Math.round(frac*100));}
 ['timeupdate','play','pause','seeked','loadedmetadata','ended']
  .forEach(ev=>a.addEventListener(ev,draw));
 addEventListener('resize',draw);
 function seekTo(clientX){
  if(!a.duration)return;
  const r=cv.getBoundingClientRect();
  const ratio=Math.min(Math.max((clientX-r.left)/r.width,0),1);
  a.currentTime=ratio*a.duration;draw();}
 cv.addEventListener('click',e=>seekTo(e.clientX));
 cv.addEventListener('keydown',e=>{
  if(!a.duration)return;
  if(e.key==='ArrowRight'){a.currentTime=Math.min(a.duration,a.currentTime+5);e.preventDefault();}
  if(e.key==='ArrowLeft'){a.currentTime=Math.max(0,a.currentTime-5);e.preventDefault();}});
 draw();});
// general engagement (opt-in track_engagement): dwell while member
// visible, expand count, max visible fraction. shown in ui, never
// invisible; hidden fields seeded from prior answer.
const engState=new Map();
document.querySelectorAll('.member[data-engage]').forEach(el=>{
 const label=el.dataset.engage,f=el.closest('form');
 const g=n=>f.querySelector('input[name=engage_'+label+'_'+n+']');
 const num=n=>{const v=parseFloat(g(n)&&g(n).value);return isFinite(v)&&v>0?v:0};
 const st={dwell:num('dwell_s'),expands:Math.round(num('expands')),
  maxFrac:num('max_frac'),visible:false,last:performance.now()};
 engState.set(el,st);
 const write=()=>{if(g('dwell_s'))g('dwell_s').value=st.dwell.toFixed(3);
  if(g('expands'))g('expands').value=st.expands;
  if(g('max_frac'))g('max_frac').value=st.maxFrac.toFixed(3);
  const shown=el.querySelector('[data-viewed-for="'+label+'"]');
  if(shown){const s=Math.floor(st.dwell);
   shown.textContent=Math.floor(s/60)+':'+String(s%60).padStart(2,'0');}};
 st.write=write;
 el.querySelectorAll('details').forEach(d=>d.addEventListener('toggle',()=>{
  if(d.open){st.expands++;write();}}));
 new IntersectionObserver(es=>{es.forEach(e=>{
  const now=performance.now();
  if(st.visible)st.dwell+=(now-st.last)/1000;
  st.last=now;st.visible=e.isIntersecting;
  st.maxFrac=Math.max(st.maxFrac,e.intersectionRatio);write();});},
  {threshold:[0,.25,.5,.75,1]}).observe(el);
 setInterval(()=>{if(st.visible&&!document.hidden){
  const now=performance.now();st.dwell+=(now-st.last)/1000;st.last=now;write();}},1000);
 write();});
document.querySelectorAll('form[data-ajax]').forEach(f=>{
 f.addEventListener('submit',async e=>{
  f.querySelectorAll('audio[data-track-listen]').forEach(flushListen);
  if(f.dataset.native)return;
  e.preventDefault();
  const btn=e.submitter;
  if(btn&&(btn.name==='choice'||btn.name==='rating'))markSelected(f,btn);
  if(btn&&btn.name==='preset'){
   f.querySelectorAll('input[type=checkbox][name=selected]').forEach(cb=>{
    cb.checked=btn.value==='all';
    cb.closest('.member').classList.toggle('sel',cb.checked);});}
  const fd=new FormData(f);
  if(btn&&btn.name&&fd.get(btn.name)!==btn.value)fd.set(btn.name,btn.value);
  const r=await fetch(f.action,{method:'POST',body:new URLSearchParams(fd),
    headers:{'x-elicit-ajax':'1'}});
  if(r.ok){const d=await r.json();
    if(f.querySelector('audio[data-track-listen]'))
     f.dataset.listenSaved=listenSignature(f);
    const bar=document.getElementById('bar');
    if(bar&&d.progress)bar.textContent=d.progress.answered+' / '+d.progress.total;
    const st=f.querySelector('.saved');if(st)st.textContent='saved ✓';
    if(btn&&btn.name==='choice'){
     if(!location.pathname.endsWith('/list'))location.reload();
     else{const cs=cards(),card=f.closest('.card');
      const nxt=cs.slice(cs.indexOf(card)+1).find(c=>!c.querySelector('button.sel'));
      if(nxt)gotoCard(nxt);}}
  }else{f.dataset.native='1';f.requestSubmit(btn)}})});

// keyboard labeling: buttons may carry data-key (e.g. a=art c=chat);
// s skips to next card, u goes back. current card = first card whose
// top is at/above viewport middle, else first unanswered.
function cards(){return[...document.querySelectorAll('.card')];}
function currentCard(){
 const cs=cards();if(!cs.length)return null;
 let cur=cs[0];
 for(const c of cs){if(c.getBoundingClientRect().top<=innerHeight/2)cur=c;}
 return cur;}
function gotoCard(c){if(c)c.scrollIntoView({block:'start'});}
document.addEventListener('keydown',e=>{
 if(e.metaKey||e.ctrlKey||e.altKey)return;
 const t=e.target;
 if(t&&(t.tagName==='TEXTAREA'||t.tagName==='INPUT'||t.tagName==='SELECT'))return;
 const k=e.key.toLowerCase(),cur=currentCard();if(!cur)return;
 const cs=cards(),idx=cs.indexOf(cur);
 if(k==='s'||k==='arrowright'){
  if(cs.length>1&&cs[idx+1])gotoCard(cs[idx+1]);
  else{const a=[...document.querySelectorAll('a')].find(x=>x.textContent.includes('skip'));if(a)location.href=a.href;}
  e.preventDefault();return;}
 if(k==='u'||k==='arrowleft'){
  if(cs.length>1&&cs[idx-1])gotoCard(cs[idx-1]);
  else{const a=[...document.querySelectorAll('a')].find(x=>x.textContent.includes('back'));if(a)location.href=a.href;}
  e.preventDefault();return;}
 const btn=cur.querySelector('button[data-key="'+k+'"]');
 if(btn){btn.click();e.preventDefault();return;}
 const cb=cur.querySelector('input[type=checkbox][data-key="'+k+'"]');
 if(cb){cb.checked=!cb.checked;cb.dispatchEvent(new Event('change'));e.preventDefault();}});
const t=document.getElementById('theme'),p=document.getElementById('palette');
function apply(){document.body.dataset.theme=localStorage.elicitTheme||localStorage.ratifyTheme||'dark';
 document.body.dataset.palette=localStorage.elicitPalette||localStorage.ratifyPalette||'default';
 if(t)t.value=document.body.dataset.theme;if(p)p.value=document.body.dataset.palette}
if(t)t.onchange=()=>{localStorage.elicitTheme=t.value;apply()};
if(p)p.onchange=()=>{localStorage.elicitPalette=p.value;apply()};
apply();
const zoom=document.createElement('div');zoom.id='zoom';
zoom.innerHTML='<img alt="">';document.body.appendChild(zoom);
zoom.onclick=()=>zoom.classList.remove('open');
document.addEventListener('keydown',e=>{if(e.key==='Escape')zoom.classList.remove('open')});
document.querySelectorAll('a.zoom').forEach(a=>a.addEventListener('click',e=>{
 e.preventDefault();zoom.querySelector('img').src=a.href;zoom.classList.add('open')}));
addEventListener('pageshow',e=>{
 if(e.persisted&&document.getElementById('login'))location.reload()});
`;

  function page(title, body, bodyClass = "") {
    // wrap body html in the page shell. session pages (bodyClass
    // set) skip the site header — question screens carry only a
    // compact bar; theme/palette live in the session about panel.
    const pill = CFG.channel === "prod" ? ""
      : '<div class="pill">under development</div>';
    const header = bodyClass ? "" : `<header><a href="/">elicit</a>
<label>theme <select id="theme"><option>dark</option><option>light</option></select></label>
<label>palette <select id="palette"><option>default</option><option>glitch</option>
<option>amber</option></select></label></header>`;
    return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>
<meta name="description" content="elicit: structured questions for oz — tap answers, they save live.">
<meta property="og:type" content="website">
<meta property="og:url" content="https://elicit.casuconsulto.click/">
<meta property="og:site_name" content="elicit">
<meta property="og:title" content="elicit">
<meta property="og:description" content="structured elicitation: oz taps answers, they save live, agent checks results.">
<meta property="og:image" content="https://elicit.casuconsulto.click/assets/og.png">
<meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta property="og:image:alt" content="two stacked cards with a check and an x, tap targets">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="elicit">
<meta name="twitter:description" content="structured elicitation: oz taps answers, they save live, agent checks results.">
<meta name="twitter:image" content="https://elicit.casuconsulto.click/assets/og.png">
<meta name="theme-color" content="#111418">
<link rel="canonical" href="https://elicit.casuconsulto.click/">
<link rel="icon" href="/assets/favicon.svg">
<link rel="manifest" href="/assets/manifest.webmanifest">
<style>${CSS}</style></head><body class="${bodyClass}">
${header}
${body}${pill}
<script>${JS}</script></body></html>`;
  }

  function esc(x) {
    // html-escape a value for interpolation into markup
    // (python html.escape: & < > " ').
    return pyStr(x)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;")
      .replace(/'/g, "&#x27;");
  }

  function choiceButton(name, value, label, selected, key = null) {
    // one tap-target choice/rating button, marked selected
    // (class, aria-pressed, check) when it is the saved value.
    const cls = selected ? "sel" : "";
    const pressed = selected ? "true" : "false";
    const mark = selected ? "✓ " : "";
    return `<button class="${cls}" name="${name}" value="${esc(value)}" `
      + `aria-pressed="${pressed}"`
      + (key ? ` data-key="${esc(key)}"` : "")
      + `><span class="mark" aria-hidden="true">${mark}</span>${esc(label)}`
      + (key ? ` <kbd>${esc(key)}</kbd>` : "") + "</button>";
  }

  function recordHtml(value, depth = 0) {
    // structured record as definition rows; nested objects/lists
    // expand via details. text fallback is the rendering itself.
    if (isPlainObject(value)) {
      const rows = [];
      for (const [k, v] of Object.entries(value)) {
        if ((isPlainObject(v) || Array.isArray(v)) && depth < 4) {
          rows.push(`<dt>${esc(k)}</dt><dd><details class="member-more">`
            + `<summary>expand ${esc(k)}</summary>`
            + `${recordHtml(v, depth + 1)}</details></dd>`);
        } else {
          rows.push(`<dt>${esc(k)}</dt><dd>${esc(
            isPlainObject(v) || Array.isArray(v) ? pyJson(v) : v)}</dd>`);
        }
      }
      return rows.length ? `<dl class="record">${rows.join("")}</dl>`
        : '<div class="reply">(empty record)</div>';
    }
    if (Array.isArray(value)) {
      return value.map((v) => (isPlainObject(v) || Array.isArray(v))
        ? recordHtml(v, depth + 1)
        : `<div class="reply">${esc(v)}</div>`).join("")
        || '<div class="reply">(empty list)</div>';
    }
    return `<div class="reply">${esc(value)}</div>`;
  }

  function codeHtml(member) {
    // code or diff member: pre block, diff lines marked +/- in
    // text (never color alone), optional path/lang.
    const meta = ["path", "lang"].filter((k) => member[k])
      .map((k) => esc(member[k])).join(" · ");
    const head = meta ? `<div class="muted">${meta}</div>` : "";
    if (member.diff) {
      const lines = member.diff.split(/\r\n|\r|\n/);
      if (lines.length && lines[lines.length - 1] === "") lines.pop();
      const rendered = lines.map((line) => {
        const cls = line.startsWith("+") && !line.startsWith("+++")
          ? "add"
          : line.startsWith("-") && !line.startsWith("---") ? "del" : "";
        return cls ? `<span class="${cls}">${esc(line)}</span>`
          : esc(line);
      });
      return head + `<pre class="code">${rendered.join("\n")}</pre>`;
    }
    return head + `<pre class="code">${esc(member.code)}</pre>`;
  }

  function textHtml(text) {
    // text member; long text shows head + expandable rest
    // (no-js details).
    if (text.length <= 600) {
      return `<div class="reply">${esc(text)}</div>`;
    }
    return `<div class="reply">${esc(text.slice(0, 600))}…</div>`
      + `<details class="member-more"><summary>expand full text `
      + `(${text.length} chars)</summary>`
      + `<div class="reply">${esc(text)}</div></details>`;
  }

  const MIRC = ["#ffffff","#000000","#00007f","#009300","#ff0000","#7f0000","#9c009c",
        "#fc7f00","#ffff00","#00fc00","#009393","#00ffff","#0000fc","#ff00ff",
        "#7f7f7f","#d2d2d2",
        "#470000","#472100","#474700","#324700","#004700","#00472c","#004747","#002747",
        "#000047","#2e0047","#470047","#47002a","#740000","#743a00","#747400","#517400",
        "#007400","#007449","#007474","#004074","#000074","#4b0074","#740074","#740045",
        "#b50000","#b56300","#b5b500","#7db500","#00b500","#00b571","#00b5b5","#0063b5",
        "#0000b5","#7500b5","#b500b5","#b5006b","#ff0000","#ff8c00","#ffff00","#b2ff00",
        "#00ff00","#00ffa0","#00ffff","#008cff","#0000ff","#a500ff","#ff00ff","#ff0098",
        "#ff5959","#ffb459","#ffff71","#cfff60","#6fff6f","#65ffc9","#6dffff","#59b4ff",
        "#5959ff","#c459ff","#ff66ff","#ff59bc","#ff9c9c","#ffd39c","#ffff9c","#e2ff9c",
        "#9cff9c","#9cffdb","#9cffff","#9cd3ff","#9c9cff","#dc9cff","#ff9cff","#ff94d3",
        "#000000","#131313","#282828","#363636","#4d4d4d","#656565","#818181","#9f9f9f",
        "#bcbcbc","#e2e2e2","#ffffff"];

  function ansiHtml(lines) {
    // render irc burst lines as appeared: mirc codes (\x03 fg,bg
    // incl. extended 16-98, \x02 bold, \x1d italic, \x1f
    // underline, \x16 reverse, \x0f reset, \x04 hex) + ansi sgr,
    // in a black monospace pre. text is escaped; control codes
    // never reach the page.
    const out = [];
    for (const line of lines) {
      let fg = null, bg = null;
      let bold = false, ital = false, under = false, rev = false;
      let buf = [];
      const flush = () => {
        if (!buf.length) return;
        const f = rev ? (bg || "#000000") : fg;
        const b = rev ? (fg || "#dddddd") : bg;
        const style = [
          f ? `color:${f};` : "", b ? `background:${b};` : "",
          bold ? "font-weight:bold;" : "",
          ital ? "font-style:italic;" : "",
          under ? "text-decoration:underline;" : ""].join("");
        const text = esc(buf.join(""));
        out.push(style ? `<span style="${style}">${text}</span>` : text);
        buf = [];
      };
      let i = 0;
      while (i < line.length) {
        const ch = line[i];
        if (ch === "\x03") {
          flush();
          const m = /^(\d{1,2})(?:,(\d{1,2}))?/.exec(line.slice(i + 1));
          if (m) {
            const n = parseInt(m[1], 10);
            fg = n < MIRC.length ? MIRC[n] : null;
            if (m[2] !== undefined) {
              const n2 = parseInt(m[2], 10);
              bg = n2 < MIRC.length ? MIRC[n2] : null;
            }
            i += 1 + m[0].length;
          } else {
            fg = bg = null;
            i += 1;
          }
          continue;
        }
        if (ch === "\x04") {
          flush();
          const m = /^([0-9a-fA-F]{6})(?:,([0-9a-fA-F]{6}))?/
            .exec(line.slice(i + 1));
          if (m) {
            fg = "#" + m[1];
            if (m[2]) bg = "#" + m[2];
            i += 1 + m[0].length;
          } else i += 1;
          continue;
        }
        if (ch === "\x02") { flush(); bold = !bold; i += 1; continue; }
        if (ch === "\x1d") { flush(); ital = !ital; i += 1; continue; }
        if (ch === "\x1f") { flush(); under = !under; i += 1; continue; }
        if (ch === "\x16") { flush(); rev = !rev; i += 1; continue; }
        if (ch === "\x0f") {
          flush(); fg = bg = null;
          bold = ital = under = rev = false; i += 1; continue;
        }
        if (ch === "\x1b") {
          flush();
          const m = /^\[([0-9;]*)m/.exec(line.slice(i + 1));
          if (m) {
            for (const part of m[1].split(";")) {
              const c = part ? parseInt(part, 10) : 0;
              if (c === 0) { fg = bg = null; bold = false; }
              else if (c === 1) bold = true;
              else if (c >= 30 && c <= 37) fg = MIRC[c - 30];
              else if (c >= 40 && c <= 47) bg = MIRC[c - 40];
              else if (c >= 90 && c <= 97) fg = MIRC[c - 90 + 8];
              else if (c >= 100 && c <= 107) bg = MIRC[c - 100 + 8];
            }
            i += 1 + m[0].length;
          } else i += 1;
          continue;
        }
        if (ch < " " && ch !== "\t") { i += 1; continue; }
        buf.push(ch); i += 1;
      }
      flush();
      out.push("\n");
    }
    return `<pre class="ansi">${out.join("")}</pre>`;
  }

  function itemHtml(sess, item, csrf = "") {
    // render one item card: prompt, kind-specific
    // subject/images, and its respond form with saved state.
    const p = item.payload;
    const resp = item.response;
    const cur = (resp || {}).value || {};
    const out = [`<div class="card" id="${esc(item.id)}">`,
      `<div><b>${item.position + 1}.</b> ${esc(p.prompt || "")}</div>`];
    if (p.subject) {
      out.push(`<div class="reply">${esc(p.subject)}</div>`);
    }
    if (p.context) {
      out.push(`<div class="ctx">${esc(p.context)}</div>`);
    }
    if (Array.isArray(p.ansi_lines)) {
      out.push(ansiHtml(p.ansi_lines.map((x) => String(x))));
    }
    if (item.kind === "image-verdict") {
      const imgs = p.images || (p.image_url ? [p.image_url] : []);
      if (imgs.length > 1) {
        const cells = imgs.map((u, n) =>
          `<a class="zoom" href="${esc(u)}"><img src="${esc(u)}" loading="lazy" `
          + `alt="${esc(p.alt || "sampled member")} ${n + 1} of ${imgs.length}"></a>`)
          .join("");
        out.push(`<div class="grid">${cells}</div>`);
      } else if (imgs.length) {
        out.push(`<img src="${esc(imgs[0])}" alt="${esc(p.alt || "item image")}">`);
      }
    }
    if (item.kind === "pairwise") {
      for (const side of ["a", "b"]) {
        out.push(`<div class="reply"><b>reply ${side}</b>\n${esc(p[side] || "")}</div>`);
      }
    }
    const form = [`<form method="post" data-ajax action="/s/${esc(sess.id)}/respond">`,
      `<input type="hidden" name="item_id" value="${esc(item.id)}">`,
      `<input type="hidden" name="csrf" value="${esc(csrf)}">`];
    if (item.kind === "tuple") {
      // generalized x-tuple of one data type; members labeled
      // a/b/c/… unless the payload labels them, no other
      // labeling. answer is subset selection via per-member
      // checkboxes (empty = neither, a real answer), plus
      // neither/all preset buttons. audio members carry hidden
      // listen fields seeded from any prior answer so the js
      // tracker accumulates across page loads.
      const labels = tupleLabels(p);
      const selected = cur.selected || [];
      // listen tracking is opt-in per item (track_listen: true on
      // an audio tuple); absent/false tracks and submits nothing.
      // when on, listened time is shown in the ui — never invisible.
      const tracked = p.type === "audio" && Boolean(p.track_listen);
      const engaged = Boolean(p.track_engagement);
      const listen = sanitizeListen(cur.listen, labels);
      const engagement = sanitizeEngagement(cur.engagement, labels);
      p.members.forEach((member, idx) => {
        const label = labels[idx];
        const on = selected.includes(label);
        let content = "";
        if (p.type === "audio") {
          const peaks = member.peaks;
          if (peaks) {
            // waveform bars from payload peaks (clamped 0..1); js
            // draws progress fill + playhead + furthest marker,
            // tap seeks. no peaks = plain player.
            const clamped = peaks.map((x) =>
              Math.round(Math.min(Math.max(Number(x), 0), 1) * 1000) / 1000);
            content +=
              `<canvas class="wave" data-wave-for="${esc(label)}" `
              + `data-peaks="${esc("[" + clamped.map(pyFloat).join(", ") + "]")}" tabindex="0" `
              + `role="slider" aria-label="${esc(label)} waveform, `
              + `tap to seek" aria-valuemin="0" aria-valuemax="100" `
              + `aria-valuenow="0"></canvas>`
              + `<div class="muted"><span data-time-for="${esc(label)}">`
              + `0:00 / --:--</span></div>`;
          }
          content += `<audio controls preload="metadata" `
            + `data-side="${esc(label)}"`
            + `${tracked ? " data-track-listen=1" : ""} `
            + `src="${esc(member.src)}"></audio>`;
          if (tracked) {
            const secs = Math.trunc(listen[label].played_s);
            content += `<div class="muted">listened `
              + `<span data-listened-for="${esc(label)}">`
              + `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}</span></div>`;
          }
        } else if (p.type === "image") {
          content = `<a class="zoom" href="${esc(member.src)}">`
            + `<img src="${esc(member.src)}" loading="lazy" `
            + `alt="${esc(member.alt || label)}"></a>`;
        } else if (p.type === "record") {
          content = recordHtml(member.record);
        } else if (p.type === "code") {
          content = codeHtml(member);
        } else {
          content = textHtml(member.text);
        }
        if (engaged) {
          const secs = Math.trunc(engagement[label].dwell_s);
          content += `<div class="muted">viewed `
            + `<span data-viewed-for="${esc(label)}">`
            + `${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}</span></div>`;
        }
        form.push(
          `<div class="member${on ? " sel" : ""}"`
          + `${engaged ? ` data-engage="${esc(label)}"` : ""}>`
          + `<label class="member-toggle">`
          + `<input type="checkbox" name="selected" value="${esc(label)}"`
          + `${on ? " checked" : ""}> ${esc(label)}</label>`
          + `${content}</div>`);
        if (engaged) {
          for (const field of ["dwell_s", "expands", "max_frac"]) {
            const v = engagement[label][field];
            form.push(
              `<input type="hidden" name="engage_${esc(label)}_${field}" `
              + `value="${esc(field === "expands" ? v : pyFloat(v))}">`);
          }
        }
        if (tracked) {
          for (const field of ["played_s", "plays", "max_pos_s"]) {
            const v = listen[label][field];
            form.push(
              `<input type="hidden" name="listen_${esc(label)}_${field}" `
              + `value="${esc(field === "plays" ? v : pyFloat(v))}">`);
          }
        }
      });
      form.push('<button name="save" value="1">save answer</button>');
      form.push('<button name="preset" value="neither">neither</button>');
      form.push('<button name="preset" value="all">all</button>');
    } else if (item.kind === "pairwise") {
      for (const side of ["a", "b"]) {
        form.push(choiceButton("choice", side, `prefer ${side}`,
                               cur.choice === side, side));
      }
    } else if (["verdict", "choice", "image-verdict"].includes(item.kind)) {
      const opts = p.options || ["right", "wrong", "other"];
      const keys = p.keys || {};
      opts.forEach((o, n) => {
        form.push(choiceButton("choice", o, o, cur.choice === o,
                               keys[o] || String(n + 1)));
      });
    } else if (item.kind === "rating") {
      const lo = Math.trunc(Number(p.min ?? 1));
      const hi = Math.trunc(Number(p.max ?? 5));
      for (let n = lo; n <= hi; n++) {
        form.push(choiceButton("rating", n, n, cur.rating === n,
                               String(n)));
      }
    }
    form.push(`<textarea name="note" placeholder="note (optional)" rows="2">`
      + `${esc((resp || {}).note || "")}</textarea>`);
    if (item.kind === "note") {
      form.push(choiceButton("choice", "noted", "save note",
                             cur.choice === "noted"));
    } else {
      form.push('<span class="saved muted">'
        + (hasAnswer(cur) ? "saved ✓" : "") + "</span>");
    }
    form.push("</form>");
    out.push(...form, "</div>");
    return out.join("");
  }

  // ---------- http ----------
  // python urllib.parse.parse_qs: blank values dropped, '+' is
  // space, percent-decoding with replacement on bad bytes.
  function parseQs(qs) {
    const out = new Map();
    for (const pair of String(qs || "").split("&")) {
      if (!pair) continue;
      const i = pair.indexOf("=");
      const rawK = i < 0 ? pair : pair.slice(0, i);
      const rawV = i < 0 ? "" : pair.slice(i + 1);
      const dec = (s) => {
        try {
          return decodeURIComponent(s.replace(/\+/g, " "));
        } catch {
          return s.replace(/\+/g, " ");
        }
      };
      const k = dec(rawK);
      const v = dec(rawV);
      if (!v) continue; // keep_blank_values=False
      if (!out.has(k)) out.set(k, []);
      out.get(k).push(v);
    }
    return out;
  }

  // raw path+query from req.url without dot-segment
  // normalization (python urlparse keeps /media/../t.db, and the
  // media handler refuses it; new URL() would collapse it).
  function rawPathQuery(url) {
    let s = String(url || "/");
    const scheme = /^[a-z][a-z0-9+.-]*:\/\//i.exec(s);
    if (scheme) {
      const rest = s.slice(scheme[0].length);
      const slash = rest.indexOf("/");
      s = slash < 0 ? "/" : rest.slice(slash);
    }
    const hash = s.indexOf("#");
    if (hash >= 0) s = s.slice(0, hash);
    const q = s.indexOf("?");
    return q < 0 ? { path: s, query: "" }
      : { path: s.slice(0, q), query: s.slice(q + 1) };
  }

  function parseRange(header, size) {
    // http byte range -> inclusive [start, end] clamped to size,
    // or null to serve the whole file (absent/malformed/
    // multi-range). throws ValueError when well-formed but
    // unsatisfiable.
    if (!header || header.includes(",")) return null;
    const m = /^bytes=(\d*)-(\d*)$/.exec(header.trim());
    if (!m || (!m[1] && !m[2])) return null;
    if (!m[1]) { // suffix: last n bytes
      const n = parseInt(m[2], 10);
      if (n === 0 || size === 0) {
        throw new ValueError("unsatisfiable range");
      }
      return [Math.max(size - n, 0), size - 1];
    }
    const start = parseInt(m[1], 10);
    if (start >= size) throw new ValueError("unsatisfiable range");
    const end = m[2] ? parseInt(m[2], 10) : size - 1;
    if (end < start) throw new ValueError("unsatisfiable range");
    return [start, Math.min(end, size - 1)];
  }

  async function handler(req) {
    const headOnly = req.method === "HEAD";
    const sendBody = (code, body, ctype = "text/html; charset=utf-8",
                      extra = null, cache = "no-store") => {
      const b = typeof body === "string" ? Buffer.from(body) : body;
      const headers = new Headers();
      headers.set("content-type", ctype);
      headers.set("content-length", String(b.length));
      headers.set("cache-control", cache);
      for (const [k, v] of Object.entries(extra || {})) {
        for (const one of Array.isArray(v) ? v : [v]) {
          headers.append(k, one);
        }
      }
      return new Response(headOnly ? null : b,
                          { status: code, headers });
    };
    const sendJson = (code, obj, extra = null) =>
      sendBody(code, pyJson(obj), "application/json", extra);
    const redirect = (to, extra = null) =>
      sendBody(303, "", "text/html; charset=utf-8",
               { location: to, ...(extra || {}) });
    const sendHeaders = (status, headers, body = "") => {
      const b = Buffer.from(body);
      const h = new Headers();
      for (const [k, v] of headers) h.append(k, v);
      h.set("content-length", String(b.length));
      h.set("cache-control", "no-store");
      return new Response(headOnly ? null : b, { status, headers: h });
    };

    let sessionCache;
    let sessionLoaded = false;
    const session = async () => {
      if (!sessionLoaded) {
        sessionLoaded = true;
        sessionCache = await oidc().liveSession(
          req.headers.get("cookie") || "");
      }
      return sessionCache;
    };
    const authed = async () => {
      const auth = req.headers.get("authorization") || "";
      const token = env("AGENT_TOKEN");
      if (auth.startsWith("Bearer ") && token) {
        const a = Buffer.from(auth.slice(7));
        const b = Buffer.from(token);
        if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
          return "agent";
        }
      }
      return (await session()) ? "oz" : null;
    };
    const scopeOk = async (scope) =>
      OIDCClient.requireScope(await session(), scope);
    const csrfOk = async (data = null) => {
      let given = req.headers.get("x-csrf-token")
        || (data || {}).csrf || "";
      if (Array.isArray(given)) given = given[0] || "";
      return OIDCClient.csrfOk(await session(), given);
    };
    const csrf = async () => {
      const sess = await session();
      return sess ? sess.csrf : "";
    };
    const beginLogin = (returnTo) => {
      const r = oidc().beginLogin(returnTo);
      return sendHeaders(r.status, r.headers, r.body);
    };

    const { path: reqPath, query } = rawPathQuery(req.url);

    async function apiGet(pathname) {
      if (pathname === "/api/sessions") {
        const rows = db.query(
          "SELECT * FROM sessions ORDER BY updated_at DESC").all();
        return sendJson(200,
          { sessions: rows.map((r) => sessionDict(r)) });
      }
      const m = /^\/api\/sessions\/([a-z0-9-]+)(\/results)?$/
        .exec(pathname);
      if (m) {
        const sess = getSession(m[1]);
        if (!sess) return sendJson(404, { error: "no such session" });
        if (m[2]) {
          const counts = {};
          const verdicts = [];
          for (const i of sess.items) {
            const v = (i.response || {}).value ?? null;
            const key = v ? pyJson(v, true) : "unanswered";
            counts[key] = (counts[key] || 0) + 1;
            verdicts.push({ item_id: i.id, kind: i.kind, value: v,
                            note: (i.response || {}).note || "" });
          }
          return sendJson(200, {
            id: sess.id, title: sess.title, status: sess.status,
            decision_rule: sess.decision_rule,
            progress: sess.progress, counts, verdicts });
        }
        return sendJson(200, sess);
      }
      return sendJson(404, { error: "not found" });
    }

    async function doGet() {
      const pathname = reqPath;
      if (pathname === "/healthz") {
        return sendJson(200, { ok: true, service: "elicit",
          channel: CFG.channel || "dev",
          auth_configured: authConfigured(),
          oidc_configured: oidc().configured });
      }
      if (pathname === "/.deploy-token"
          || pathname.startsWith("/assets/")) {
        const fp = path.join(CFG.root, pathname.replace(/^\//, ""));
        const abs = path.resolve(fp);
        if (fs.existsSync(abs) && fs.statSync(abs).isFile()
            && (abs === CFG.root
                || abs.startsWith(CFG.root + path.sep))) {
          const ctype = { png: "image/png", svg: "image/svg+xml",
            webmanifest: "application/manifest+json" }[
            abs.split(".").pop()] || "text/plain";
          const cache = pathname === "/.deploy-token" ? "no-store"
            : "public, max-age=3600";
          return sendBody(200, fs.readFileSync(abs), ctype,
                          null, cache);
        }
        return sendJson(404, { error: "not found" });
      }
      if (pathname.startsWith("/media/")) {
        let base;
        try {
          base = fs.realpathSync(env("MEDIA_DIR") || path.join(
            path.dirname(path.resolve(CFG.db)), "media"));
        } catch {
          return sendJson(404, { error: "not found" });
        }
        let rel = pathname.slice("/media/".length);
        try { rel = decodeURIComponent(rel); } catch { /* keep raw */ }
        let fp;
        try {
          fp = fs.realpathSync(path.join(base, rel));
        } catch {
          return sendJson(404, { error: "not found" });
        }
        const ext = fp.split(".").pop().toLowerCase();
        const ctype = { jpg: "image/jpeg", jpeg: "image/jpeg",
          png: "image/png", webp: "image/webp", gif: "image/gif",
          mp3: "audio/mpeg", m4a: "audio/mp4",
          ogg: "audio/ogg" }[ext];
        if (!(ctype && fp.startsWith(base + path.sep)
            && fs.statSync(fp).isFile())) {
          return sendJson(404, { error: "not found" });
        }
        if (["mp3", "m4a", "ogg"].includes(ext)) {
          // audio is private-test material (copyrighted human +
          // suno tracks): oz cookie or agent bearer only, never
          // public. range requests for ios safari seeking.
          if ((await authed()) !== "agent"
              && !(await scopeOk("elicit:sessions:read"))) {
            return sendJson(
              (await session()) ? 403 : 401,
              { error: "elicit:sessions:read required" });
          }
          const size = fs.statSync(fp).size;
          let rng;
          try {
            rng = parseRange(req.headers.get("range"), size);
          } catch (e) {
            if (e instanceof ValueError) {
              return sendBody(416, "", "text/plain", {
                "content-range": `bytes */${size}`,
                "accept-ranges": "bytes" });
            }
            throw e;
          }
          const data = rng
            ? fs.readFileSync(fp).subarray(rng[0], rng[1] + 1)
            : fs.readFileSync(fp);
          const extra = { "accept-ranges": "bytes" };
          if (rng) {
            extra["content-range"] = `bytes ${rng[0]}-${rng[1]}/${size}`;
          }
          return sendBody(rng ? 206 : 200, data, ctype, extra,
                          "private, max-age=3600");
        }
        // thumbs are content-addressed; caching them keeps the
        // browser from re-requesting hundreds per page load
        return sendBody(200, fs.readFileSync(fp), ctype, null,
                        "public, max-age=604800, immutable");
      }
      const qs = parseQs(query);
      if (pathname === "/login") {
        if (await session()) {
          return redirect(safeNext((qs.get("next") || ["/"])[0]));
        }
        return beginLogin((qs.get("next") || ["/"])[0]);
      }
      if (pathname === "/auth/callback") {
        const r = await oidc().handleCallback(
          qs, req.headers.get("cookie") || "");
        if (r.session) audit(r.session.principal_id, "oidc-login");
        return sendHeaders(r.status, r.headers, r.body);
      }
      if (pathname === "/logout") {
        const r = oidc().endSession(req.headers.get("cookie") || "", "/");
        return sendHeaders(r.status, r.headers, r.body);
      }
      if (pathname === "/api/session") {
        const sess = await session();
        return sendJson(200, { ok: true,
          who: await authed(),
          principal_id: sess ? sess.principal_id : null,
          username: sess ? (sess.username ?? null) : null,
          scopes: sess ? (sess.scopes ?? null) : [],
          csrf: sess ? (sess.csrf ?? null) : null });
      }
      if (!env("AGENT_TOKEN") && !oidc().configured) {
        return sendJson(503, { error: "auth unconfigured" });
      }
      const who = await authed();
      if (pathname.startsWith("/api/")) {
        if (who !== "agent"
            && !(await scopeOk("elicit:sessions:read"))) {
          return sendJson((await session()) ? 403 : 401,
            { error: "elicit:sessions:read required" });
        }
        return apiGet(pathname);
      }
      if (who !== "agent"
          && !(await scopeOk("elicit:sessions:read"))) {
        if (await session()) {
          return sendBody(403, page("elicit",
            "<p>elicit:sessions:read scope required</p>"));
        }
        return beginLogin(pathname);
      }
      if (pathname === "/") {
        const rows = db.query(
          "SELECT * FROM sessions ORDER BY updated_at DESC").all();
        const cards = rows.map((r) => {
          const prog = sessionDict(r).progress;
          return `<div class="card"><a href="/s/${esc(r.id)}"><b>${esc(r.title)}</b></a>`
            + ` <span class="muted">${esc(r.status)} · `
            + `${prog.answered}/${prog.total} answered</span>`
            + `<div>${esc(r.purpose)}</div>`
            + `<div class="muted">${esc(r.decision_rule)}</div></div>`;
        }).join("") || "<p>no sessions yet.</p>";
        return sendBody(200, page("elicit", `<h1>sessions</h1>${cards}`));
      }
      const m = /^\/s\/([a-z0-9-]+)(\/one|\/list)?$/.exec(pathname);
      if (m) {
        const sess = getSession(m[1]);
        if (!sess) {
          return sendBody(404,
            page("elicit", "<p>no such session.</p>"));
        }
        const prog = sess.progress;
        const sid = esc(sess.id);
        // front matter once: a fresh session (nothing answered,
        // welcome not yet seen) opens on a welcome screen —
        // title/purpose/decision rule + start. every question
        // screen after that is just the question; explanation
        // lives in the collapsed about panel and the session
        // list, never replicated above questions.
        const seen = (req.headers.get("cookie") || "")
          .includes(`elicit_seen_${sess.id}=1`);
        const begin = (qs.get("begin") || [null])[0] === "1";
        const cookies = [];
        if ((begin || m[2] || qs.get("item")) && !seen) {
          cookies.push(
            `elicit_seen_${sess.id}=1; Path=/s/${sess.id}; `
            + "SameSite=Lax; Secure; Max-Age=2592000");
        }
        const cookieExtra = cookies.length
          ? { "set-cookie": cookies } : {};
        if (!m[2] && !seen && !begin && prog.answered === 0
            && !qs.get("item")) {
          const welcome =
            `<main class="welcome"><h1>${esc(sess.title)}</h1>`
            + (sess.purpose ? `<p>${esc(sess.purpose)}</p>` : "")
            + (sess.decision_rule
              ? `<p class="muted">${esc(sess.decision_rule)}</p>` : "")
            + `<p class="muted">${prog.total} questions</p>`
            + `<a class="start" href="/s/${sid}?begin=1">`
            + '<button type="button">start</button></a>'
            + '<p><a href="/">sessions</a></p></main>';
          return sendBody(200, page(sess.title, welcome, "session"),
                          "text/html; charset=utf-8", cookieExtra);
        }
        const listing = m[2] === "/list";
        const pct = prog.total
          ? Math.round(100 * prog.answered / prog.total) : 100;
        const about =
          '<details class="about"><summary>about</summary>'
          + '<div class="about-body">'
          + `<h2>${esc(sess.title)}</h2>`
          + (sess.purpose ? `<p>${esc(sess.purpose)}</p>` : "")
          + (sess.decision_rule
            ? `<p class="muted">${esc(sess.decision_rule)}</p>` : "")
          + '<label>theme <select id="theme"><option>dark</option>'
          + '<option>light</option></select></label>'
          + '<label>palette <select id="palette">'
          + '<option>default</option><option>glitch</option>'
          + '<option>amber</option></select></label>'
          + "</div></details>";
        const toggle = listing
          ? `<a href="/s/${sid}">one at a time</a>`
          : `<a href="/s/${sid}/list">list</a>`;
        const head =
          '<div class="topbar"><a href="/">‹ sessions</a>'
          + `<span id="bar">${prog.answered} / ${prog.total}</span>`
          + '<span class="spacer"></span>'
          + `${toggle}${about}</div>`
          + `<div class="progress-track"><i id="progfill" style="width:${pct}%">`
          + "</i></div>";
        const done = `<form method="post" action="/s/${sid}/done">`
          + '<input type="hidden" name="csrf" '
          + `value="${esc(await csrf())}">`
          + '<button type="submit">done</button></form>';
        let nav = "";
        let body;
        if (listing) {
          const csrfVal = await csrf();
          body = sess.items.map((i) => itemHtml(sess, i, csrfVal))
            .join("");
          nav = `<div class="bottomnav">${done}</div>`;
        } else {
          // one at a time is the shape: first unanswered,
          // resumable; ?item=<id> revisits a specific item
          const want = (qs.get("item") || [null])[0];
          const nxt = sess.items.find((i) => i.id === want)
            || sess.items.find((i) => !i.answered);
          if (nxt) {
            const pos = nxt.position;
            const prevI = pos > 0 ? sess.items[pos - 1] : null;
            const nextI = pos + 1 < sess.items.length
              ? sess.items[pos + 1] : null;
            nav = '<div class="bottomnav">';
            if (prevI) {
              nav += `<a href="/s/${sid}?item=${esc(prevI.id)}">`
                + '<button type="button">← back <kbd>u</kbd>'
                + "</button></a>";
            }
            if (nextI) {
              nav += `<a href="/s/${sid}?item=${esc(nextI.id)}">`
                + '<button type="button">skip → <kbd>s</kbd>'
                + "</button></a>";
            }
            nav += done + "</div>";
            body = itemHtml(sess, nxt, await csrf());
          } else {
            body = '<div class="card"><p>all answered. 🎉</p>'
              + done + "</div>";
          }
        }
        return sendBody(200,
          page(sess.title,
               head + `<main class="session-main">${body}</main>` + nav,
               "session " + (listing ? "list" : "one")),
          "text/html; charset=utf-8", cookieExtra);
      }
      return sendBody(404, page("elicit", "<p>not found.</p>"));
    }

    async function doPost() {
      const pathname = reqPath;
      const raw = Buffer.from(await req.arrayBuffer());
      if (pathname === "/logout") {
        if ((await session()) && !(await csrfOk(
            Object.fromEntries(
              [...parseQs(raw.toString("utf8", 0, raw.length))]
                .map(([k, v]) => [k, v]))))) {
          return sendJson(403, { error: "csrf required" });
        }
        const r = oidc().endSession(req.headers.get("cookie") || "", "/");
        return sendHeaders(r.status, r.headers, r.body);
      }
      if (!env("AGENT_TOKEN") && !oidc().configured) {
        return sendJson(503, { error: "auth unconfigured" });
      }
      const who = await authed();
      if (!who) return sendJson(401, { error: "auth required" });
      if (who === "oz") {
        // session writes: answer scope + csrf, distinct from read
        if (!(await scopeOk("elicit:sessions:answer"))) {
          return sendJson(403,
            { error: "elicit:sessions:answer required" });
        }
        const form = parseQs(raw.toString("utf8"));
        let bodyCsrf = null;
        try {
          bodyCsrf = JSON.parse(raw.toString("utf8") || "{}").csrf;
        } catch { bodyCsrf = null; }
        if (!(await csrfOk(
            { csrf: form.get("csrf") || bodyCsrf }))) {
          return sendJson(403, { error: "csrf required" });
        }
      }
      const parseJsonBody = () => {
        try {
          return JSON.parse(raw.toString("utf8") || "{}");
        } catch (e) {
          throw new ValueError(e.message);
        }
      };
      try {
        if (pathname === "/api/sessions") {
          if (who !== "agent") {
            return sendJson(403, { error: "agent token required" });
          }
          const body = parseJsonBody();
          const sid = db.transaction(() => createSession(body))();
          return sendJson(201, getSession(sid));
        }
        let m = /^\/api\/sessions\/([a-z0-9-]+)\/(responses|done|close|reopen)$/
          .exec(pathname);
        if (m) {
          const [, sid, action] = m;
          if (!db.query("SELECT 1 AS x FROM sessions WHERE id=?")
              .get(sid)) {
            return sendJson(404, { error: "no such session" });
          }
          const body = action === "responses" ? parseJsonBody() : null;
          if (action === "responses"
              && (!isPlainObject(body) || !("item_id" in body)
                  || !("value" in body))) {
            throw new ValueError(
              `'${isPlainObject(body) && "item_id" in body
                ? "value" : "item_id"}'`);
          }
          const sessRow = await session();
          db.transaction(() => {
            if (action === "responses") {
              saveResponse(sid, body.item_id, body.value,
                           body.note || "");
            } else {
              const status = { done: "done", close: "closed",
                               reopen: "open" }[action];
              db.query("UPDATE sessions SET status=?, updated_at=? WHERE id=?")
                .run(status, now(), sid);
            }
            if (who === "oz") {
              audit(sessRow.principal_id, action, sid);
            }
          })();
          return sendJson(200, getSession(sid));
        }
        m = /^\/s\/([a-z0-9-]+)\/(respond|done)$/.exec(pathname);
        if (m) {
          const [, sid, action] = m;
          const sessRow = await session();
          if (action === "done") {
            db.transaction(() => {
              db.query("UPDATE sessions SET status='done', updated_at=? WHERE id=?")
                .run(now(), sid);
              if (who === "oz") audit(sessRow.principal_id, "done", sid);
            })();
            return redirect(`/s/${sid}`);
          }
          const form = parseQs(raw.toString("utf8"));
          const itemId = (form.get("item_id") || [null])[0];
          if (!itemId) throw new ValueError("'item_id'");
          const kindRow = db.query(
            "SELECT kind, payload FROM items WHERE id=? AND session_id=?")
            .get(itemId, sid);
          const value = {};
          if (form.get("choice")) value.choice = form.get("choice")[0];
          if (form.get("rating")) {
            const r = form.get("rating")[0].trim();
            if (!/^[+-]?\d+$/.test(r)) {
              throw new ValueError(
                `invalid literal for int(): '${r}'`);
            }
            value.rating = parseInt(r, 10);
          }
          if (kindRow && kindRow.kind === "tuple") {
            const payload = JSON.parse(kindRow.payload);
            const labels = tupleLabels(payload);
            // listen-only flush: totals only, selection and note
            // in the form are ignored (server merge preserves
            // whatever is already saved)
            const listenOnly = Boolean(form.get("listen_only"));
            if (listenOnly) {
              delete value.choice;
              delete value.rating;
            } else {
              const preset = (form.get("preset") || [""])[0];
              if (preset === "neither") value.selected = [];
              else if (preset === "all") value.selected = labels;
              else if (preset) {
                return sendJson(400, { error: "bad preset" });
              } else {
                // absent checkboxes = empty selection, a real
                // answer (neither), not unanswered
                value.selected = form.get("selected") || [];
              }
            }
            if (payload.type === "audio" && payload.track_listen) {
              const listen = {};
              for (const label of labels) {
                const fields = {};
                for (const field of ["played_s", "plays", "max_pos_s"]) {
                  const rawV = (form.get(
                    `listen_${label}_${field}`) || [""])[0];
                  const n = Number(rawV);
                  fields[field] = rawV.trim() !== ""
                    && Number.isFinite(n) ? n : 0;
                }
                listen[label] = fields;
              }
              if (listenOnly || Object.values(listen).some(
                  (s) => Object.values(s).some((v) => v))) {
                value.listen = listen;
              }
            }
            if (payload.track_engagement) {
              const engagement = {};
              for (const label of labels) {
                const fields = {};
                for (const field of ["dwell_s", "expands", "max_frac"]) {
                  const rawV = (form.get(
                    `engage_${label}_${field}`) || [""])[0];
                  const n = Number(rawV);
                  fields[field] = rawV.trim() !== ""
                    && Number.isFinite(n) ? n : 0;
                }
                engagement[label] = fields;
              }
              if (Object.values(engagement).some(
                  (s) => Object.values(s).some((v) => v))) {
                value.engagement = engagement;
              }
            }
          }
          if (kindRow && kindRow.kind !== "note"
              && !Object.keys(value).length) {
            return sendJson(400, { error: "choice required" });
          }
          db.transaction(() => {
            saveResponse(sid, itemId, value,
                         (form.get("note") || [""])[0]);
            if (who === "oz") {
              audit(sessRow.principal_id, "respond", sid);
            }
          })();
          if (req.headers.get("x-elicit-ajax")
              || req.headers.get("x-ratify-ajax")) {
            const sess = getSession(sid);
            return sendJson(200, { ok: true, progress: sess.progress });
          }
          return redirect(`/s/${sid}#${itemId}`);
        }
      } catch (e) {
        if (e instanceof ValueError) {
          return sendJson(400, { error: e.message });
        }
        throw e;
      }
      return sendJson(404, { error: "not found" });
    }

    try {
      if (req.method === "GET" || headOnly) return await doGet();
      if (req.method === "POST") return await doPost();
      return sendBody(501,
        `<!DOCTYPE HTML>\n<html lang="en">\n    <head>\n`
        + `        <meta charset="utf-8">\n`
        + `        <title>Error response</title>\n    </head>\n    <body>\n`
        + `        <h1>Error response</h1>\n`
        + `        <p>Error code: 501</p>\n`
        + `        <p>Message: Unsupported method ('${req.method}').</p>\n`
        + `        <p>Error code explanation: 501 - Server does not support this operation.</p>\n`
        + `    </body>\n</html>\n`);
    } catch (e) {
      // client aborts on back-nav are not server errors; anything
      // else is a plain 500 like the python _guard.
      try {
        return sendJson(500, { error: "internal" });
      } catch { return new Response(null, { status: 500 }); }
    }
  }

  return { handler, db, parseRange, CFG,
           close: () => db.close() };
}

// load KEY=VALUE lines from path into process.env without
// overriding set vars (python load_env parity: strips one layer
// of surrounding double quotes only).
export function loadEnvFile(file) {
  if (!file || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    return;
  }
  for (const line of fs.readFileSync(file, "utf8").split("\n")) {
    const t = line.trim();
    if (!t || t.startsWith("#") || !t.includes("=")) continue;
    const i = t.indexOf("=");
    const k = t.slice(0, i).trim();
    const v = t.slice(i + 1).trim().replace(/^"+|"+$/g, "");
    if (!(k in process.env)) process.env[k] = v;
  }
}

function parseArgs(argv) {
  const args = { root: ".", port: 8127, db: null, channel: null,
                 env: null };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--root") args.root = argv[++i];
    else if (argv[i] === "--port") args.port = parseInt(argv[++i], 10);
    else if (argv[i] === "--db") args.db = argv[++i];
    else if (argv[i] === "--channel") args.channel = argv[++i];
    else if (argv[i] === "--env") args.env = argv[++i];
  }
  return args;
}

// http serving via node:http in both modes: raw request path
// preserved (bun.serve normalizes dot segments before the
// handler sees them; python urlparse does not, and the media
// traversal refusal keys on the raw path), multiple set-cookie
// headers preserved (getSetCookie).
//
// socket-activated mode (dev environment is an on-demand tenant,
// oz 2026-12-31: spun up on request, idle-evicted, not resident;
// prod stays loaded): systemd passes the listen socket as fd 3
// and this process idle-exits after ELICIT_IDLE_EXIT_SECONDS
// (default 600) with no active request.
async function serveHttp(handler, { fd = null, port = null,
                                    idleSeconds = null } = {}) {
  const { createServer } = await import("node:http");
  let active = 0;
  let lastActivity = Date.now();
  if (idleSeconds !== null) {
    const timer = setInterval(() => {
      if (active === 0
          && Date.now() - lastActivity > idleSeconds * 1000) {
        process.exit(0);
      }
    }, 1000);
    timer.unref?.();
  }
  const server = createServer(async (req, res) => {
    active++;
    lastActivity = Date.now();
    try {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks);
      const request = {
        url: req.url,
        method: req.method,
        headers: new Headers(req.headers),
        arrayBuffer: async () =>
          body.buffer.slice(body.byteOffset,
                            body.byteOffset + body.byteLength),
      };
      const response = await handler(request);
      const headers = {};
      for (const [k, v] of response.headers) {
        if (k !== "set-cookie") headers[k] = v;
      }
      const cookies = response.headers.getSetCookie
        ? response.headers.getSetCookie() : [];
      if (cookies.length) headers["set-cookie"] = cookies;
      res.writeHead(response.status, headers);
      if (response.body && req.method !== "HEAD") {
        for await (const chunk of response.body) res.write(chunk);
      }
      res.end();
    } catch {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    } finally {
      active--;
      lastActivity = Date.now();
    }
  });
  if (fd !== null) {
    // bun node:http listen({fd}) never accepts (verified bun
    // 1.4.4: connections queue, handler never fires);
    // node:net listen({fd}) accepts fine, so accept there and
    // hand sockets to the http server.
    const { createServer: netServer } = await import("node:net");
    const ns = netServer((c) => server.emit("connection", c));
    ns.listen({ fd });
    return ns;
  }
  server.listen(port, "127.0.0.1");
  return server;
}

if (import.meta.main) {
  const args = parseArgs(process.argv.slice(2));
  const here = path.dirname(new URL(import.meta.url).pathname);
  loadEnvFile(args.env || path.join(here, ".env"));
  const envName = (name) =>
    process.env["ELICIT_" + name] || process.env["RATIFY_" + name];
  const app = createApp({
    root: args.root,
    db: args.db || envName("DB") || "elicit.db",
    channel: args.channel || envName("CHANNEL") || "dev",
  });
  if (parseInt(process.env.LISTEN_FDS || "0", 10) >= 1) {
    await serveHttp(app.handler, { fd: 3, idleSeconds: parseInt(
      process.env.ELICIT_IDLE_EXIT_SECONDS || "600", 10) });
  } else {
    await serveHttp(app.handler, { port: args.port,
      idleSeconds: process.env.ELICIT_IDLE_EXIT_SECONDS
        ? parseInt(process.env.ELICIT_IDLE_EXIT_SECONDS, 10)
        : null });
  }
}
