#!/usr/bin/env python3
"""elicit — structured elicitation service for oz.

agents create sessions of items over the api (ratification is one
session type; pairwise a/b, verdicts, ratings, notes, images are
others); oz taps answers in the ui;
responses save live to sqlite; oz says done, agent GETs results.
stdlib only. server-rendered static-first ui (works with zero js),
js enhancement for in-place saves. spec: docs/spec.md.

human login is unified auth (spec unified-auth slice 2): oidc-lite
code+PKCE against auth.casuconsulto.click, client `elicit`,
scopes elicit:sessions:read / elicit:sessions:answer. no passcode
form. agent session-create token unchanged.
"""
import argparse
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import time
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oidc_auth

KINDS = {"pairwise", "verdict", "choice", "rating", "note", "image-verdict",
         "tuple"}
TUPLE_TYPES = {"audio", "image", "text", "record", "code"}
MEMBER_LABEL = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


def member_label(member, i):
    """tuple member's label: payload label, else a/b/c/... by position."""
    if isinstance(member, dict) and member.get("label"):
        return member["label"]
    label, n = "", i
    while True:
        label = chr(97 + n % 26) + label
        n = n // 26 - 1
        if n < 0:
            return label


def tuple_labels(payload):
    """ordered member labels for a tuple payload."""
    return [member_label(m, i) for i, m in enumerate(payload.get("members") or [])]

CFG = {}


def env(name):
    """ELICIT_* primary; RATIFY_* fallback while consumers rename."""
    return os.environ.get("ELICIT_" + name) or os.environ.get("RATIFY_" + name)


def load_env(path):
    """load KEY=VALUE lines from path into os.environ without overriding set vars."""
    if path and os.path.isfile(path):
        for line in open(path):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"'))


def db():
    """open a sqlite connection to CFG['db']: row factory, WAL, busy timeout, foreign keys on."""
    conn = sqlite3.connect(CFG["db"])
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """create the sessions/items/responses tables if absent."""
    os.makedirs(os.path.dirname(os.path.abspath(CFG["db"])), exist_ok=True)
    with db() as c:
        c.executescript("""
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
        """)


def now():
    """current unix time in whole seconds."""
    return int(time.time())


def has_answer(value):
    """true when a response value carries an actual answer (selected/choice/rating), not just listen/engagement totals flushed before answering."""
    return isinstance(value, dict) and any(
        k in value for k in ("selected", "choice", "rating"))


def session_dict(c, row):
    """session row as dict plus answered/total progress counts. listen-only flushes save totals without counting as answered."""
    total = c.execute("SELECT COUNT(*) FROM items WHERE session_id=?",
                      (row["id"],)).fetchone()[0]
    answered = sum(
        1 for r in c.execute(
            "SELECT value FROM responses WHERE session_id=?", (row["id"],))
        if has_answer(json.loads(r["value"])))
    d = dict(row)
    d["progress"] = {"answered": answered, "total": total}
    return d


def create_session(c, body):
    """validate and insert a session and its items; return the session id. raises ValueError on bad id/title/items or duplicate id."""
    sid = body.get("id") or ("s-" + secrets.token_hex(4))
    if not SLUG.match(sid):
        raise ValueError("bad session id")
    items = body.get("items") or []
    if not body.get("title") or not items:
        raise ValueError("title and items required")
    for it in items:
        if it.get("kind") not in KINDS or not isinstance(it.get("payload"), dict):
            raise ValueError(f"bad item kind/payload: {it.get('kind')}")
        p0 = it["payload"]
        if "ansi_lines" in p0 and not (isinstance(p0["ansi_lines"], list)
                and all(isinstance(x, str) for x in p0["ansi_lines"])):
            raise ValueError("ansi_lines must be a list of strings")
        if "keys" in p0 and not (isinstance(p0["keys"], dict) and all(
                isinstance(k, str) and isinstance(v, str) and len(v) == 1
                for k, v in p0["keys"].items())):
            raise ValueError("keys must map option -> single character")
        if it["kind"] == "tuple":
            p = it["payload"]
            if p.get("type") not in TUPLE_TYPES:
                raise ValueError(f"tuple type must be one of {sorted(TUPLE_TYPES)}")
            members = p.get("members")
            if not isinstance(members, list) or len(members) < 2:
                raise ValueError("tuple needs at least 2 members")
            if p.get("prompt") is not None and not isinstance(p["prompt"], str):
                raise ValueError("tuple prompt must be text")
            for flag in ("track_listen", "track_engagement"):
                if flag in p and not isinstance(p[flag], bool):
                    raise ValueError(f"tuple {flag} must be true or false")
            labels = tuple_labels(p)
            if len(set(labels)) != len(labels):
                raise ValueError("tuple member labels must be unique")
            for m, label in zip(members, labels):
                if not isinstance(m, dict) or not MEMBER_LABEL.match(label):
                    raise ValueError("bad tuple member/label")
                if p["type"] == "record":
                    if not isinstance(m.get("record"), dict):
                        raise ValueError("tuple record member needs record object")
                elif p["type"] == "code":
                    if not ((isinstance(m.get("code"), str) and m["code"].strip())
                            or (isinstance(m.get("diff"), str)
                                and m["diff"].strip())):
                        raise ValueError("tuple code member needs code or diff")
                    for opt in ("lang", "path"):
                        if opt in m and not isinstance(m[opt], str):
                            raise ValueError(f"tuple code member {opt} must be text")
                else:
                    field = "text" if p["type"] == "text" else "src"
                    if not isinstance(m.get(field), str) or not m[field].strip():
                        raise ValueError(f"tuple {p['type']} member needs {field}")
                if "peaks" in m:
                    peaks = m["peaks"]
                    if (p["type"] != "audio" or not isinstance(peaks, list)
                            or not 2 <= len(peaks) <= 400
                            or any(isinstance(x, bool)
                                   or not isinstance(x, (int, float))
                                   or x != x or x in (float("inf"),
                                                      float("-inf"))
                                   for x in peaks)):
                        raise ValueError(
                            "tuple audio member peaks must be 2-400 numbers")
    if c.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone():
        raise ValueError("session exists")
    c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,'open',?,?)",
              (sid, body["title"], body.get("purpose", ""),
               body.get("created_by", ""), body.get("decision_rule", ""),
               now(), now()))
    for i, it in enumerate(items):
        iid = it.get("id") or f"{sid}-{i+1}"
        if not SLUG.match(iid):
            raise ValueError("bad item id")
        c.execute("INSERT INTO items VALUES (?,?,?,?,?)",
                  (iid, sid, i, it["kind"], json.dumps(it["payload"])))
    return sid


def get_session(c, sid):
    """full session dict with items in position order and each item's response (or None); None if no such session."""
    row = c.execute("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
    if not row:
        return None
    d = session_dict(c, row)
    items = []
    for r in c.execute("SELECT * FROM items WHERE session_id=? ORDER BY position", (sid,)):
        resp = c.execute("SELECT * FROM responses WHERE item_id=?", (r["id"],)).fetchone()
        value = json.loads(resp["value"]) if resp else None
        items.append({"id": r["id"], "position": r["position"], "kind": r["kind"],
                      "payload": json.loads(r["payload"]),
                      "answered": has_answer(value),
                      "response": ({"value": value,
                                    "note": resp["note"],
                                    "updated_at": resp["updated_at"]} if resp else None)})
    d["items"] = items
    return d


def _clamp_num(x, hi):
    """x as a float clamped to [0, hi]; non-numeric/bool/nan/inf become 0."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return 0.0
    x = float(x)
    if x != x or x in (float("inf"), float("-inf")):
        return 0.0
    return round(min(max(x, 0.0), hi), 3)


def sanitize_listen(raw, labels):
    """listen dict {label: {played_s, plays, max_pos_s}} for labels, every field clamped; junk becomes zeros."""
    raw = raw if isinstance(raw, dict) else {}
    out = {}
    for label in labels:
        s = raw.get(label) if isinstance(raw.get(label), dict) else {}
        out[label] = {"played_s": _clamp_num(s.get("played_s"), 86400),
                      "plays": int(_clamp_num(s.get("plays"), 10000)),
                      "max_pos_s": _clamp_num(s.get("max_pos_s"), 86400)}
    return out


def parse_range(header, size):
    """http byte range -> inclusive (start, end) clamped to size, or None to serve the whole file (absent/malformed/multi-range). raises ValueError when well-formed but unsatisfiable."""
    if not header or "," in header:
        return None
    m = re.match(r"^bytes=(\d*)-(\d*)$", header.strip())
    if not m or (not m.group(1) and not m.group(2)):
        return None
    if not m.group(1):  # suffix: last n bytes
        n = int(m.group(2))
        if n == 0 or size == 0:
            raise ValueError("unsatisfiable range")
        return (max(size - n, 0), size - 1)
    start = int(m.group(1))
    if start >= size:
        raise ValueError("unsatisfiable range")
    end = int(m.group(2)) if m.group(2) else size - 1
    if end < start:
        raise ValueError("unsatisfiable range")
    return (start, min(end, size - 1))


def merge_listen(prior, new, labels):
    """per-label per-field max of two sanitized listen dicts, so re-answering never loses listen data."""
    return {label: {k: max(prior[label][k], new[label][k])
                    for k in ("played_s", "plays", "max_pos_s")}
            for label in labels}


def sanitize_engagement(raw, labels):
    """engagement dict {label: {dwell_s, expands, max_frac}} clamped; junk zeros. general opt-in shape for non-audio tuple types (audio keeps listen)."""
    raw = raw if isinstance(raw, dict) else {}
    out = {}
    for label in labels:
        e = raw.get(label) if isinstance(raw.get(label), dict) else {}
        out[label] = {"dwell_s": _clamp_num(e.get("dwell_s"), 86400),
                      "expands": int(_clamp_num(e.get("expands"), 10000)),
                      "max_frac": _clamp_num(e.get("max_frac"), 1)}
    return out


def merge_engagement(prior, new, labels):
    """per-label per-field max, re-answering never loses engagement."""
    return {label: {k: max(prior[label][k], new[label][k])
                    for k in ("dwell_s", "expands", "max_frac")}
            for label in labels}


def save_response(c, sid, item_id, value, note=""):
    """upsert one item's response value+note and touch the session's updated_at. raises ValueError if the item is not in the session, or a tuple selected list names a non-member. tuple answers are subset selection ({selected: [labels]}, empty = neither, a real answer); audio tuple listen data is sanitized and merged (max) with any prior answer's, so re-answering without replaying keeps the totals."""
    row = c.execute("SELECT kind, payload FROM items WHERE id=? AND session_id=?",
                    (item_id, sid)).fetchone()
    if not row:
        raise ValueError("no such item")
    if not isinstance(value, dict):
        raise ValueError("value must be an object")
    if row["kind"] == "tuple":
        payload = json.loads(row["payload"])
        labels = tuple_labels(payload)
        prior = c.execute("SELECT value, note FROM responses WHERE item_id=?",
                          (item_id,)).fetchone()
        prior_value = json.loads(prior["value"]) if prior else {}
        tracked = (payload.get("type") == "audio"
                   and payload.get("track_listen"))
        # listen-only flush (pause/periodic/page-hide, before or after
        # answering): merge totals into whatever is already saved,
        # preserving selection and note exactly; with no prior answer
        # it stores totals only and does not count as answered.
        listen_only = tracked and "selected" not in value and "listen" in value
        if listen_only:
            new_listen = value["listen"]
            value = {**prior_value, "listen": new_listen}
            note = prior["note"] if prior else ""
        else:
            selected = value.get("selected")
            if (not isinstance(selected, list)
                    or any(s not in labels for s in selected)):
                raise ValueError("tuple selected must be a list of member labels")
            value = {**value,
                     "selected": [label for label in labels if label in selected]}
        if tracked:
            value["listen"] = merge_listen(
                sanitize_listen(prior_value.get("listen"), labels),
                sanitize_listen(value.get("listen"), labels),
                labels)
        else:
            value.pop("listen", None)
        if payload.get("track_engagement"):
            value["engagement"] = merge_engagement(
                sanitize_engagement(prior_value.get("engagement"), labels),
                sanitize_engagement(value.get("engagement"), labels),
                labels)
        else:
            value.pop("engagement", None)
    c.execute("""INSERT INTO responses VALUES (?,?,?,?,?,?)
                 ON CONFLICT(item_id) DO UPDATE SET value=excluded.value,
                   note=excluded.note, updated_at=excluded.updated_at""",
              (item_id, sid, json.dumps(value), note or "", now(), now()))
    c.execute("UPDATE sessions SET updated_at=? WHERE id=?", (now(), sid))


# ---------- auth ----------
def oidc():
    """unified-auth client for this surface (registry: client elicit)."""
    db_dir = os.path.dirname(os.path.abspath(CFG.get("db") or "elicit.db"))
    return oidc_auth.OIDCClient(
        client_id=env("OIDC_CLIENT_ID") or "elicit",
        secret_var=env("OIDC_SECRET_VAR") or "AUTH_CLIENT_ELICIT_SECRET",
        redirect_uri=env("OIDC_REDIRECT_URI")
        or "https://elicit.casuconsulto.click/auth/callback",
        scopes=["elicit:sessions:read", "elicit:sessions:answer"],
        cookie="__Host-elicit_session",
        session_file=os.path.join(db_dir, "oidc-sessions.json"),
        session_file_var="ELICIT_OIDC_SESSION_FILE",
        old_cookies=("elicit_session", "ratify_session"))
def auth_configured():
    """true when agent token and the oidc client secret are both set."""
    return bool(env("AGENT_TOKEN") and oidc().configured)
def audit(c, principal_id, action, session_id=None):
    c.execute("INSERT INTO audit_log(principal_id, action, session_id,"
              " created_at) VALUES (?,?,?,?)",
              (principal_id, action, session_id, now()))


def safe_next(nxt):
    """post-login redirect target: local absolute paths only, else '/'."""
    if nxt and nxt.startswith("/") and not nxt.startswith("//"):
        return nxt
    return "/"


# ---------- ui ----------
CSS = """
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
"""

JS = """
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
"""


def page(title, body, body_class=""):
    """wrap body html in the page shell. session pages (body_class set) skip the site header — question screens carry only a compact bar; theme/palette live in the session about panel."""
    pill = "" if CFG.get("channel") == "prod" else \
        '<div class="pill">under development</div>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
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
<style>{CSS}</style></head><body class="{body_class}">
{"" if body_class else """<header><a href="/">elicit</a>
<label>theme <select id="theme"><option>dark</option><option>light</option></select></label>
<label>palette <select id="palette"><option>default</option><option>glitch</option>
<option>amber</option></select></label></header>"""}
{body}{pill}
<script>{JS}</script></body></html>"""


def esc(x):
    """html-escape a value for interpolation into markup."""
    return html.escape(str(x))


def choice_button(name, value, label, selected, key=None):
    """one tap-target choice/rating button, marked selected (class, aria-pressed, check) when it is the saved value."""
    cls = "sel" if selected else ""
    pressed = "true" if selected else "false"
    mark = "✓ " if selected else ""
    return (f'<button class="{cls}" name="{name}" value="{esc(value)}" '
            f'aria-pressed="{pressed}"'
            + (f' data-key="{esc(key)}"' if key else "")
            + f'><span class="mark" aria-hidden="true">'
            f'{mark}</span>{esc(label)}'
            + (f' <kbd>{esc(key)}</kbd>' if key else "") + '</button>')


def record_html(value, depth=0):
    """structured record as definition rows; nested objects/lists expand via details. text fallback is the rendering itself."""
    if isinstance(value, dict):
        rows = []
        for k, v in value.items():
            if isinstance(v, (dict, list)) and depth < 4:
                rows.append(f'<dt>{esc(k)}</dt><dd><details class="member-more">'
                            f'<summary>expand {esc(k)}</summary>'
                            f'{record_html(v, depth + 1)}</details></dd>')
            else:
                rows.append(f'<dt>{esc(k)}</dt><dd>{esc(v)}</dd>')
        return f'<dl class="record">{"".join(rows)}</dl>' if rows else \
            '<div class="reply">(empty record)</div>'
    if isinstance(value, list):
        return "".join(record_html(v, depth + 1) if isinstance(v, (dict, list))
                       else f'<div class="reply">{esc(v)}</div>' for v in value) \
            or '<div class="reply">(empty list)</div>'
    return f'<div class="reply">{esc(value)}</div>'


def code_html(member):
    """code or diff member: pre block, diff lines marked +/- in text (never color alone), optional path/lang."""
    meta = " · ".join(esc(member[k]) for k in ("path", "lang") if member.get(k))
    head = f'<div class="muted">{meta}</div>' if meta else ""
    if member.get("diff"):
        lines = []
        for line in member["diff"].splitlines():
            cls = "add" if line.startswith("+") and not line.startswith("+++") else \
                "del" if line.startswith("-") and not line.startswith("---") else ""
            lines.append(f'<span class="{cls}">{esc(line)}</span>' if cls
                         else esc(line))
        return head + f'<pre class="code">{"\n".join(lines)}</pre>'
    return head + f'<pre class="code">{esc(member["code"])}</pre>'


def text_html(text):
    """text member; long text shows head + expandable rest (no-js details)."""
    if len(text) <= 600:
        return f'<div class="reply">{esc(text)}</div>'
    return (f'<div class="reply">{esc(text[:600])}…</div>'
            f'<details class="member-more"><summary>expand full text '
            f'({len(text)} chars)</summary>'
            f'<div class="reply">{esc(text)}</div></details>')


MIRC = ["#ffffff","#000000","#00007f","#009300","#ff0000","#7f0000","#9c009c",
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
        "#bcbcbc","#e2e2e2","#ffffff"]


def ansi_html(lines):
    """render irc burst lines as appeared: mirc codes (\x03 fg,bg incl. extended 16-98, \x02 bold, \x1d italic, \x1f underline, \x16 reverse, \x0f reset, \x04 hex) + ansi sgr, in a black monospace pre. text is escaped; control codes never reach the page."""
    out = []
    for line in lines:
        fg = bg = None
        bold = ital = under = rev = False
        buf = []
        def flush():
            if not buf:
                return
            f = (bg or "#000000") if rev else fg
            b = (fg or "#dddddd") if rev else bg
            style = "".join([
                f"color:{f};" if f else "", f"background:{b};" if b else "",
                "font-weight:bold;" if bold else "",
                "font-style:italic;" if ital else "",
                "text-decoration:underline;" if under else ""])
            text = esc("".join(buf))
            out.append(f'<span style="{style}">{text}</span>' if style else text)
            buf.clear()
        i = 0
        while i < len(line):
            ch = line[i]
            if ch == "\x03":
                flush()
                m = re.match(r"(\d{1,2})(?:,(\d{1,2}))?", line[i+1:])
                if m:
                    n = int(m.group(1))
                    fg = MIRC[n] if n < len(MIRC) else None
                    if m.group(2) is not None:
                        n = int(m.group(2))
                        bg = MIRC[n] if n < len(MIRC) else None
                    i += 1 + len(m.group(0))
                else:
                    fg = bg = None
                    i += 1
                continue
            if ch == "\x04":
                flush()
                m = re.match(r"([0-9a-fA-F]{6})(?:,([0-9a-fA-F]{6}))?", line[i+1:])
                if m:
                    fg = "#" + m.group(1)
                    if m.group(2):
                        bg = "#" + m.group(2)
                    i += 1 + len(m.group(0))
                else:
                    i += 1
                continue
            if ch == "\x02":
                flush(); bold = not bold; i += 1; continue
            if ch == "\x1d":
                flush(); ital = not ital; i += 1; continue
            if ch == "\x1f":
                flush(); under = not under; i += 1; continue
            if ch == "\x16":
                flush(); rev = not rev; i += 1; continue
            if ch == "\x0f":
                flush(); fg = bg = None
                bold = ital = under = rev = False; i += 1; continue
            if ch == "\x1b":
                flush()
                m = re.match(r"\[([0-9;]*)m", line[i+1:])
                if m:
                    for c in [int(x) if x else 0 for x in m.group(1).split(";")]:
                        if c == 0: fg = bg = None; bold = False
                        elif c == 1: bold = True
                        elif 30 <= c <= 37: fg = MIRC[c-30]
                        elif 40 <= c <= 47: bg = MIRC[c-40]
                        elif 90 <= c <= 97: fg = MIRC[c-90+8]
                        elif 100 <= c <= 107: bg = MIRC[c-100+8]
                    i += 1 + len(m.group(0))
                else:
                    i += 1
                continue
            if ch < " " and ch != "\t":
                i += 1; continue
            buf.append(ch); i += 1
        flush()
        out.append("\n")
    return f'<pre class="ansi">{"".join(out)}</pre>'



def item_html(sess, item, csrf=""):
    """render one item card: prompt, kind-specific subject/images, and its respond form with saved state."""
    p, resp = item["payload"], item["response"]
    cur = (resp or {}).get("value", {})
    out = [f'<div class="card" id="{esc(item["id"])}">',
           f'<div><b>{item["position"]+1}.</b> {esc(p.get("prompt", ""))}</div>']
    if p.get("subject"):
        out.append(f'<div class="reply">{esc(p["subject"])}</div>')
    if p.get("context"):
        out.append(f'<div class="ctx">{esc(p["context"])}</div>')
    if isinstance(p.get("ansi_lines"), list):
        out.append(ansi_html([str(x) for x in p["ansi_lines"]]))
    if item["kind"] == "image-verdict":
        imgs = p.get("images") or ([p["image_url"]] if p.get("image_url") else [])
        if len(imgs) > 1:
            cells = "".join(
                f'<a class="zoom" href="{esc(u)}"><img src="{esc(u)}" loading="lazy" '
                f'alt="{esc(p.get("alt", "sampled member"))} {n + 1} of {len(imgs)}"></a>'
                for n, u in enumerate(imgs))
            out.append(f'<div class="grid">{cells}</div>')
        elif imgs:
            out.append(f'<img src="{esc(imgs[0])}" alt="{esc(p.get("alt", "item image"))}">')
    if item["kind"] == "pairwise":
        for side in ("a", "b"):
            out.append(f'<div class="reply"><b>reply {side}</b>\n{esc(p.get(side, ""))}</div>')
    form = [f'<form method="post" data-ajax action="/s/{esc(sess["id"])}/respond">',
            f'<input type="hidden" name="item_id" value="{esc(item["id"])}">',
            f'<input type="hidden" name="csrf" value="{esc(csrf)}">']
    if item["kind"] == "tuple":
        # generalized x-tuple of one data type; members labeled a/b/c/…
        # unless the payload labels them, no other labeling. answer is
        # subset selection via per-member checkboxes (empty = neither,
        # a real answer), plus neither/all preset buttons. audio
        # members carry hidden listen fields seeded from any prior
        # answer so the js tracker accumulates across page loads.
        labels = tuple_labels(p)
        selected = cur.get("selected") or []
        # listen tracking is opt-in per item (track_listen: true on an
        # audio tuple); absent/false tracks and submits nothing. when
        # on, listened time is shown in the ui — never invisible.
        tracked = p["type"] == "audio" and bool(p.get("track_listen"))
        engaged = bool(p.get("track_engagement"))
        listen = sanitize_listen(cur.get("listen"), labels)
        engagement = sanitize_engagement(cur.get("engagement"), labels)
        for member, label in zip(p["members"], labels):
            on = label in selected
            if p["type"] == "audio":
                content = ""
                peaks = member.get("peaks")
                if peaks:
                    # waveform bars from payload peaks (clamped 0..1);
                    # js draws progress fill + playhead + furthest
                    # marker, tap seeks. no peaks = plain player.
                    clamped = [round(min(max(float(x), 0.0), 1.0), 3)
                               for x in peaks]
                    content += (
                        f'<canvas class="wave" data-wave-for="{esc(label)}" '
                        f'data-peaks="{esc(json.dumps(clamped))}" tabindex="0" '
                        f'role="slider" aria-label="{esc(label)} waveform, '
                        f'tap to seek" aria-valuemin="0" aria-valuemax="100" '
                        f'aria-valuenow="0"></canvas>'
                        f'<div class="muted"><span data-time-for="{esc(label)}">'
                        f'0:00 / --:--</span></div>')
                content += (f'<audio controls preload="metadata" '
                            f'data-side="{esc(label)}"'
                            f'{" data-track-listen=1" if tracked else ""} '
                            f'src="{esc(member["src"])}"></audio>')
                if tracked:
                    secs = int(listen[label]["played_s"])
                    content += (f'<div class="muted">listened '
                                f'<span data-listened-for="{esc(label)}">'
                                f'{secs // 60}:{secs % 60:02d}</span></div>')
            elif p["type"] == "image":
                content = (f'<a class="zoom" href="{esc(member["src"])}">'
                           f'<img src="{esc(member["src"])}" loading="lazy" '
                           f'alt="{esc(member.get("alt") or label)}"></a>')
            elif p["type"] == "record":
                content = record_html(member["record"])
            elif p["type"] == "code":
                content = code_html(member)
            else:
                content = text_html(member["text"])
            if engaged:
                secs = int(engagement[label]["dwell_s"])
                content += (f'<div class="muted">viewed '
                            f'<span data-viewed-for="{esc(label)}">'
                            f'{secs // 60}:{secs % 60:02d}</span></div>')
            form.append(
                f'<div class="member{" sel" if on else ""}"'
                f'{" data-engage=" + chr(34) + esc(label) + chr(34) if engaged else ""}>'
                f'<label class="member-toggle">'
                f'<input type="checkbox" name="selected" value="{esc(label)}"'
                f'{" checked" if on else ""}> {esc(label)}</label>'
                f'{content}</div>')
            if engaged:
                for field in ("dwell_s", "expands", "max_frac"):
                    form.append(
                        f'<input type="hidden" name="engage_{esc(label)}_{field}" '
                        f'value="{esc(engagement[label][field])}">')
            if tracked:
                for field in ("played_s", "plays", "max_pos_s"):
                    form.append(
                        f'<input type="hidden" name="listen_{esc(label)}_{field}" '
                        f'value="{esc(listen[label][field])}">')
        form.append('<button name="save" value="1">save answer</button>')
        form.append('<button name="preset" value="neither">neither</button>')
        form.append('<button name="preset" value="all">all</button>')
    elif item["kind"] == "pairwise":
        for side in ("a", "b"):
            form.append(choice_button("choice", side, f"prefer {side}",
                                      cur.get("choice") == side, key=side))
    elif item["kind"] in ("verdict", "choice", "image-verdict"):
        opts = p.get("options") or ["right", "wrong", "other"]
        keys = p.get("keys") or {}
        for n, o in enumerate(opts):
            form.append(choice_button("choice", o, o, cur.get("choice") == o,
                                      key=keys.get(o) or str(n + 1)))
    elif item["kind"] == "rating":
        for n in range(int(p.get("min", 1)), int(p.get("max", 5)) + 1):
            form.append(choice_button("rating", n, n, cur.get("rating") == n,
                                      key=str(n)))
    form.append(f'<textarea name="note" placeholder="note (optional)" rows="2">'
                f'{esc((resp or {}).get("note", ""))}</textarea>')
    if item["kind"] == "note":
        form.append(choice_button("choice", "noted", "save note",
                                  cur.get("choice") == "noted"))
    else:
        form.append('<span class="saved muted">' + ("saved ✓" if has_answer(cur) else "") + "</span>")
    form.append("</form>")
    out += form + ["</div>"]
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    """http handler: healthz/assets/media, oidc login, session ui, and the agent api. see module docstring."""
    protocol_version = "HTTP/1.1"
    def log_message(self, *a):
        pass

    # helpers
    def send_body(self, code, body, ctype="text/html; charset=utf-8",
                  extra=None, cache="no-store"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(b)))
        self.send_header("cache-control", cache)
        for k, v in (extra or {}).items():
            for one in (v if isinstance(v, list) else [v]):
                self.send_header(k, one)
        self.end_headers()
        if not getattr(self, "head_only", False):
            self.wfile.write(b)

    def send_json(self, code, obj, extra=None):
        self.send_body(code, json.dumps(obj), "application/json", extra)

    def redirect(self, to, extra=None):
        self.send_body(303, "", extra={"location": to, **(extra or {})})

    def session(self):
        """live unified-auth property session dict, or None."""
        if not hasattr(self, "_session"):
            self._session = oidc().live_session(
                self.headers.get("cookie", ""))
        return self._session
    def authed(self):
        auth = self.headers.get("authorization", "")
        if auth.startswith("Bearer ") and env("AGENT_TOKEN") and \
                hmac.compare_digest(auth[7:], env("AGENT_TOKEN")):
            return "agent"
        return "oz" if self.session() else None
    def scope_ok(self, scope):
        return oidc_auth.OIDCClient.require_scope(self.session(), scope)
    def csrf_ok(self, data=None):
        given = self.headers.get("x-csrf-token") or \
            (data or {}).get("csrf") or ""
        if isinstance(given, list):
            given = given[0] if given else ""
        return oidc_auth.OIDCClient.csrf_ok(self.session(), given)
    def send_headers(self, status, headers, body=b""):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        self.end_headers()
        if body and not getattr(self, "head_only", False):
            self.wfile.write(body)
    def _csrf(self):
        sess = self.session()
        return sess["csrf"] if sess else ""
    def begin_login(self, return_to):
        status, headers, body = oidc().begin_login(return_to)
        return self.send_headers(status, headers, body.encode())

    def read_body(self):
        n = int(self.headers.get("content-length") or 0)
        return self.rfile.read(n) if n else b""

    # routes
    def do_GET(self):
        return self._guard(self._get)

    def do_HEAD(self):
        self.head_only = True
        return self._guard(self._get)

    def _guard(self, fn):
        try:
            return fn()
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            try:
                return self.send_json(500, {"error": "internal"})
            except Exception:
                pass

    def _get(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            return self.send_json(200, {"ok": True, "service": "elicit",
                                        "channel": CFG.get("channel", "dev"),
                                        "auth_configured": auth_configured(),
                                        "oidc_configured": oidc().configured})
        if path == "/.deploy-token" or path.startswith("/assets/"):
            fp = os.path.join(CFG["root"], path.lstrip("/"))
            if os.path.isfile(fp) and os.path.abspath(fp).startswith(os.path.abspath(CFG["root"])):
                ctype = {"png": "image/png", "svg": "image/svg+xml",
                         "webmanifest": "application/manifest+json"}.get(
                             fp.rsplit(".", 1)[-1], "text/plain")
                cache = "no-store" if path == "/.deploy-token" else "public, max-age=3600"
                return self.send_body(200, open(fp, "rb").read(), ctype, cache=cache)
            return self.send_json(404, {"error": "not found"})
        if path.startswith("/media/"):
            base = os.path.realpath(env("MEDIA_DIR") or os.path.join(
                os.path.dirname(os.path.abspath(CFG["db"])), "media"))
            fp = os.path.realpath(os.path.join(
                base, urllib.parse.unquote(path[len("/media/"):])))
            ext = fp.rsplit(".", 1)[-1].lower()
            ctype = {"jpg": "image/jpeg", "jpeg": "image/jpeg",
                     "png": "image/png", "webp": "image/webp",
                     "gif": "image/gif", "mp3": "audio/mpeg",
                     "m4a": "audio/mp4", "ogg": "audio/ogg"}.get(ext)
            if not (ctype and fp.startswith(base + os.sep)
                    and os.path.isfile(fp)):
                return self.send_json(404, {"error": "not found"})
            if ext in ("mp3", "m4a", "ogg"):
                # audio is private-test material (copyrighted human +
                # suno tracks): oz cookie or agent bearer only, never
                # public. range requests for ios safari seeking.
                if self.authed() != "agent" and \
                        not self.scope_ok("elicit:sessions:read"):
                    return self.send_json(
                        401 if not self.session() else 403,
                        {"error": "elicit:sessions:read required"})
                size = os.path.getsize(fp)
                try:
                    rng = parse_range(self.headers.get("range"), size)
                except ValueError:
                    return self.send_body(
                        416, "", "text/plain",
                        extra={"content-range": f"bytes */{size}",
                               "accept-ranges": "bytes"})
                with open(fp, "rb") as fh:
                    if rng:
                        fh.seek(rng[0])
                        data = fh.read(rng[1] - rng[0] + 1)
                    else:
                        data = fh.read()
                extra = {"accept-ranges": "bytes"}
                if rng:
                    extra["content-range"] = f"bytes {rng[0]}-{rng[1]}/{size}"
                return self.send_body(206 if rng else 200, data, ctype,
                                      extra=extra,
                                      cache="private, max-age=3600")
            # thumbs are content-addressed; caching them keeps the
            # browser from re-requesting hundreds per page load
            return self.send_body(200, open(fp, "rb").read(), ctype,
                                  cache="public, max-age=604800, immutable")
        qs = urllib.parse.parse_qs(
            urllib.parse.urlparse(self.path).query)
        if path == "/login":
            if self.session():
                return self.redirect(safe_next(qs.get("next", ["/"])[0]))
            return self.begin_login(qs.get("next", ["/"])[0])
        if path == "/auth/callback":
            status, headers, body, sess = oidc().handle_callback(
                qs, self.headers.get("cookie", ""))
            if sess:
                with db() as c:
                    audit(c, sess["principal_id"], "oidc-login")
            return self.send_headers(status, headers, body.encode())
        if path == "/logout":
            status, headers, body = oidc().end_session(
                self.headers.get("cookie", ""), "/")
            return self.send_headers(status, headers, body.encode())
        if path == "/api/session":
            sess = self.session()
            return self.send_json(200, {"ok": True,
                "who": self.authed(),
                "principal_id": sess["principal_id"] if sess else None,
                "username": sess.get("username") if sess else None,
                "scopes": sess.get("scopes") if sess else [],
                "csrf": sess.get("csrf") if sess else None})
        if not env("AGENT_TOKEN") and not oidc().configured:
            return self.send_json(503, {"error": "auth unconfigured"})
        who = self.authed()
        if path.startswith("/api/"):
            if who != "agent" and \
                    not self.scope_ok("elicit:sessions:read"):
                return self.send_json(
                    401 if not self.session() else 403,
                    {"error": "elicit:sessions:read required"})
            return self.api_get(path)
        if who != "agent" and \
                not self.scope_ok("elicit:sessions:read"):
            if self.session():
                return self.send_body(403, page(
                    "elicit",
                    "<p>elicit:sessions:read scope required</p>"))
            return self.begin_login(path)
        with db() as c:
            if path == "/":
                rows = c.execute("SELECT * FROM sessions ORDER BY updated_at DESC").fetchall()
                cards = "".join(
                    f'<div class="card"><a href="/s/{esc(r["id"])}"><b>{esc(r["title"])}</b></a>'
                    f' <span class="muted">{esc(r["status"])} · '
                    f'{session_dict(c, r)["progress"]["answered"]}/'
                    f'{session_dict(c, r)["progress"]["total"]} answered</span>'
                    f'<div>{esc(r["purpose"])}</div>'
                    f'<div class="muted">{esc(r["decision_rule"])}</div></div>'
                    for r in rows) or "<p>no sessions yet.</p>"
                return self.send_body(200, page("elicit", f"<h1>sessions</h1>{cards}"))
            m = re.match(r"^/s/([a-z0-9-]+)(/one|/list)?$", path)
            if m:
                sess = get_session(c, m.group(1))
                if not sess:
                    return self.send_body(404, page("elicit", "<p>no such session.</p>"))
                prog = sess["progress"]
                qs = urllib.parse.parse_qs(
                    urllib.parse.urlparse(self.path).query)
                sid = esc(sess["id"])
                # front matter once: a fresh session (nothing answered,
                # welcome not yet seen) opens on a welcome screen —
                # title/purpose/decision rule + start. every question
                # screen after that is just the question; explanation
                # lives in the collapsed about panel and the session
                # list, never replicated above questions.
                seen = f"elicit_seen_{sess['id']}=1" in \
                    self.headers.get("cookie", "")
                begin = qs.get("begin", [None])[0] == "1"
                cookies = []
                if (begin or m.group(2) or qs.get("item")) and not seen:
                    cookies.append(
                        f"elicit_seen_{sess['id']}=1; Path=/s/{sess['id']}; "
                        "SameSite=Lax; Secure; Max-Age=2592000")
                if (not m.group(2) and not seen and not begin
                        and prog["answered"] == 0
                        and not qs.get("item")):
                    welcome = (
                        f'<main class="welcome"><h1>{esc(sess["title"])}</h1>'
                        + (f'<p>{esc(sess["purpose"])}</p>'
                           if sess["purpose"] else "")
                        + (f'<p class="muted">{esc(sess["decision_rule"])}</p>'
                           if sess["decision_rule"] else "")
                        + f'<p class="muted">{prog["total"]} questions</p>'
                        f'<a class="start" href="/s/{sid}?begin=1">'
                        '<button type="button">start</button></a>'
                        f'<p><a href="/">sessions</a></p></main>')
                    return self.send_body(
                        200, page(sess["title"], welcome, "session"),
                        extra={"set-cookie": cookies})
                listing = m.group(2) == "/list"
                pct = round(100 * prog["answered"] / prog["total"]) \
                    if prog["total"] else 100
                about = (
                    '<details class="about"><summary>about</summary>'
                    '<div class="about-body">'
                    f'<h2>{esc(sess["title"])}</h2>'
                    + (f'<p>{esc(sess["purpose"])}</p>'
                       if sess["purpose"] else "")
                    + (f'<p class="muted">{esc(sess["decision_rule"])}</p>'
                       if sess["decision_rule"] else "")
                    + '<label>theme <select id="theme"><option>dark</option>'
                      '<option>light</option></select></label>'
                      '<label>palette <select id="palette">'
                      '<option>default</option><option>glitch</option>'
                      '<option>amber</option></select></label>'
                      '</div></details>')
                toggle = (f'<a href="/s/{sid}">one at a time</a>' if listing
                          else f'<a href="/s/{sid}/list">list</a>')
                head = (
                    f'<div class="topbar"><a href="/">‹ sessions</a>'
                    f'<span id="bar">{prog["answered"]} / {prog["total"]}</span>'
                    '<span class="spacer"></span>'
                    f'{toggle}{about}</div>'
                    f'<div class="progress-track"><i id="progfill" style="width:{pct}%">'
                    '</i></div>')
                done = (f'<form method="post" action="/s/{sid}/done">'
                        f'<input type="hidden" name="csrf" '
                        f'value="{esc(self._csrf())}">'
                        '<button type="submit">done</button></form>')
                nav = ""
                if listing:
                    body = "".join(item_html(sess, i, self._csrf()) for i in sess["items"])
                    nav = f'<div class="bottomnav">{done}</div>'
                else:
                    # one at a time is the shape: first unanswered,
                    # resumable; ?item=<id> revisits a specific item
                    want = qs.get("item", [None])[0]
                    nxt = next((i for i in sess["items"] if i["id"] == want), None) or \
                        next((i for i in sess["items"] if not i["answered"]), None)
                    if nxt:
                        pos = nxt["position"]
                        prev_i = sess["items"][pos - 1] if pos > 0 else None
                        next_i = sess["items"][pos + 1] if pos + 1 < len(sess["items"]) else None
                        nav = '<div class="bottomnav">'
                        if prev_i:
                            nav += (f'<a href="/s/{sid}?item={esc(prev_i["id"])}">'
                                    '<button type="button">← back <kbd>u</kbd>'
                                    '</button></a>')
                        if next_i:
                            nav += (f'<a href="/s/{sid}?item={esc(next_i["id"])}">'
                                    '<button type="button">skip → <kbd>s</kbd>'
                                    '</button></a>')
                        nav += done + "</div>"
                        body = item_html(sess, nxt, self._csrf())
                    else:
                        body = ('<div class="card"><p>all answered. 🎉</p>'
                                + done + '</div>')
                return self.send_body(
                    200,
                    page(sess["title"],
                         head + f'<main class="session-main">{body}</main>'
                         + nav,
                         "session " + ("list" if listing else "one")),
                    extra={"set-cookie": cookies})
        return self.send_body(404, page("elicit", "<p>not found.</p>"))

    def api_get(self, path):
        with db() as c:
            if path == "/api/sessions":
                rows = c.execute("SELECT * FROM sessions ORDER BY updated_at DESC").fetchall()
                return self.send_json(200, {"sessions": [session_dict(c, r) for r in rows]})
            m = re.match(r"^/api/sessions/([a-z0-9-]+)(/results)?$", path)
            if m:
                sess = get_session(c, m.group(1))
                if not sess:
                    return self.send_json(404, {"error": "no such session"})
                if m.group(2):
                    counts = {}
                    verdicts = []
                    for i in sess["items"]:
                        v = (i["response"] or {}).get("value")
                        key = json.dumps(v, sort_keys=True) if v else "unanswered"
                        counts[key] = counts.get(key, 0) + 1
                        verdicts.append({"item_id": i["id"], "kind": i["kind"],
                                         "value": v,
                                         "note": (i["response"] or {}).get("note", "")})
                    return self.send_json(200, {
                        "id": sess["id"], "title": sess["title"],
                        "status": sess["status"], "decision_rule": sess["decision_rule"],
                        "progress": sess["progress"], "counts": counts,
                        "verdicts": verdicts})
                return self.send_json(200, sess)
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        return self._guard(self._post)

    def _post(self):
        path = urllib.parse.urlparse(self.path).path
        raw = self.read_body()
        if path == "/logout":
            if self.session() and not self.csrf_ok(
                    urllib.parse.parse_qs(raw.decode(errors="ignore"))):
                return self.send_json(403, {"error": "csrf required"})
            status, headers, body = oidc().end_session(
                self.headers.get("cookie", ""), "/")
            return self.send_headers(status, headers, body.encode())
        if not env("AGENT_TOKEN") and not oidc().configured:
            return self.send_json(503, {"error": "auth unconfigured"})
        who = self.authed()
        if not who:
            return self.send_json(401, {"error": "auth required"})
        if who == "oz":
            # session writes: answer scope + csrf, distinct from read
            if not self.scope_ok("elicit:sessions:answer"):
                return self.send_json(
                    403, {"error": "elicit:sessions:answer required"})
            form = urllib.parse.parse_qs(raw.decode(errors="ignore"))
            try:
                body_csrf = json.loads(raw or b"{}").get("csrf")
            except Exception:
                body_csrf = None
            if not self.csrf_ok({"csrf": form.get("csrf")
                                 or body_csrf}):
                return self.send_json(403, {"error": "csrf required"})
        try:
            with db() as c:
                if path == "/api/sessions":
                    if who != "agent":
                        return self.send_json(403, {"error": "agent token required"})
                    sid = create_session(c, json.loads(raw or b"{}"))
                    return self.send_json(201, get_session(c, sid))
                m = re.match(r"^/api/sessions/([a-z0-9-]+)/(responses|done|close|reopen)$", path)
                if m:
                    sid, action = m.groups()
                    if not c.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone():
                        return self.send_json(404, {"error": "no such session"})
                    if action == "responses":
                        body = json.loads(raw or b"{}")
                        save_response(c, sid, body["item_id"], body["value"],
                                      body.get("note", ""))
                    else:
                        status = {"done": "done", "close": "closed",
                                  "reopen": "open"}[action]
                        c.execute("UPDATE sessions SET status=?, updated_at=? WHERE id=?",
                                  (status, now(), sid))
                    if who == "oz":
                        audit(c, self.session()["principal_id"],
                              action, sid)
                    return self.send_json(200, get_session(c, sid))
                m = re.match(r"^/s/([a-z0-9-]+)/(respond|done)$", path)
                if m:
                    sid, action = m.groups()
                    if action == "done":
                        c.execute("UPDATE sessions SET status='done', updated_at=? WHERE id=?",
                                  (now(), sid))
                        if who == "oz":
                            audit(c, self.session()["principal_id"],
                                  "done", sid)
                        return self.redirect(f"/s/{sid}")
                    form = urllib.parse.parse_qs(raw.decode())
                    kind_row = c.execute(
                        "SELECT kind, payload FROM items WHERE id=? AND session_id=?",
                        (form["item_id"][0], sid)).fetchone()
                    value = {}
                    if form.get("choice"):
                        value["choice"] = form["choice"][0]
                    if form.get("rating"):
                        value["rating"] = int(form["rating"][0])
                    if kind_row and kind_row["kind"] == "tuple":
                        payload = json.loads(kind_row["payload"])
                        labels = tuple_labels(payload)
                        # listen-only flush: totals only, selection and
                        # note in the form are ignored (server merge
                        # preserves whatever is already saved)
                        listen_only = bool(form.get("listen_only"))
                        if listen_only:
                            value.pop("choice", None)
                            value.pop("rating", None)
                        else:
                            preset = form.get("preset", [""])[0]
                            if preset == "neither":
                                value["selected"] = []
                            elif preset == "all":
                                value["selected"] = labels
                            elif preset:
                                return self.send_json(400, {"error": "bad preset"})
                            else:
                                # absent checkboxes = empty selection,
                                # a real answer (neither), not unanswered
                                value["selected"] = form.get("selected", [])
                        if (payload.get("type") == "audio"
                                and payload.get("track_listen")):
                            listen = {}
                            for label in labels:
                                fields = {}
                                for field in ("played_s", "plays", "max_pos_s"):
                                    raw_v = form.get(
                                        f"listen_{label}_{field}", [""])[0]
                                    try:
                                        fields[field] = float(raw_v)
                                    except ValueError:
                                        fields[field] = 0
                                listen[label] = fields
                            if listen_only or any(
                                    any(v for v in s.values())
                                    for s in listen.values()):
                                value["listen"] = listen
                        if payload.get("track_engagement"):
                            engagement = {}
                            for label in labels:
                                fields = {}
                                for field in ("dwell_s", "expands", "max_frac"):
                                    raw_v = form.get(
                                        f"engage_{label}_{field}", [""])[0]
                                    try:
                                        fields[field] = float(raw_v)
                                    except ValueError:
                                        fields[field] = 0
                                engagement[label] = fields
                            if any(any(v for v in s.values())
                                   for s in engagement.values()):
                                value["engagement"] = engagement
                    if kind_row and kind_row["kind"] != "note" and not value:
                        return self.send_json(400, {"error": "choice required"})
                    save_response(c, sid, form["item_id"][0], value,
                                  form.get("note", [""])[0])
                    if who == "oz":
                        audit(c, self.session()["principal_id"],
                              "respond", sid)
                    if self.headers.get("x-elicit-ajax") or self.headers.get("x-ratify-ajax"):
                        sess = get_session(c, sid)
                        return self.send_json(200, {"ok": True,
                                                    "progress": sess["progress"]})
                    return self.redirect(f"/s/{sid}#{form['item_id'][0]}")
        except (ValueError, KeyError, json.JSONDecodeError) as e:
            return self.send_json(400, {"error": str(e)})
        return self.send_json(404, {"error": "not found"})


def main():
    """parse args, load env file, init db, serve on 127.0.0.1:--port forever."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--port", type=int, default=8127)
    ap.add_argument("--db", default=env("DB") or "elicit.db")
    ap.add_argument("--channel", default=env("CHANNEL") or "dev")
    ap.add_argument("--env", default=None)
    args = ap.parse_args()
    load_env(args.env or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
    CFG["root"] = os.path.abspath(args.root)
    CFG["db"] = args.db
    CFG["channel"] = args.channel
    init_db()
    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128  # default 5 drops image bursts -> 502s

        def handle_error(self, request, client_address):
            pass  # client aborts on back-nav are not server errors

    Server(("127.0.0.1", args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
