#!/usr/bin/env python3
"""elicit — structured elicitation service for oz.

agents create sessions of items over the api (ratification is one
session type; pairwise a/b, verdicts, ratings, notes, images are
others); oz taps answers in the ui;
responses save live to sqlite; oz says done, agent GETs results.
stdlib only. server-rendered static-first ui (works with zero js),
js enhancement for in-place saves. spec: docs/spec.md.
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
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KINDS = {"pairwise", "verdict", "choice", "rating", "note", "image-verdict"}
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")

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
        """)


def now():
    """current unix time in whole seconds."""
    return int(time.time())


def session_dict(c, row):
    """session row as dict plus answered/total progress counts."""
    total = c.execute("SELECT COUNT(*) FROM items WHERE session_id=?",
                      (row["id"],)).fetchone()[0]
    answered = c.execute("SELECT COUNT(*) FROM responses WHERE session_id=?",
                         (row["id"],)).fetchone()[0]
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
        items.append({"id": r["id"], "position": r["position"], "kind": r["kind"],
                      "payload": json.loads(r["payload"]),
                      "response": ({"value": json.loads(resp["value"]),
                                    "note": resp["note"],
                                    "updated_at": resp["updated_at"]} if resp else None)})
    d["items"] = items
    return d


def save_response(c, sid, item_id, value, note=""):
    """upsert one item's response value+note and touch the session's updated_at. raises ValueError if the item is not in the session."""
    if not c.execute("SELECT 1 FROM items WHERE id=? AND session_id=?",
                     (item_id, sid)).fetchone():
        raise ValueError("no such item")
    c.execute("""INSERT INTO responses VALUES (?,?,?,?,?,?)
                 ON CONFLICT(item_id) DO UPDATE SET value=excluded.value,
                   note=excluded.note, updated_at=excluded.updated_at""",
              (item_id, sid, json.dumps(value), note or "", now(), now()))
    c.execute("UPDATE sessions SET updated_at=? WHERE id=?", (now(), sid))


# ---------- auth ----------
def auth_configured():
    """true when passcode hash, session secret, and agent token are all set."""
    return bool(os.environ.get("CASU_UI_PASSCODE_HASH")
                and env("SECRET") and env("AGENT_TOKEN"))


def session_cookie():
    """signed session cookie value: expiry unix time + hmac-sha256 of it, 30-day life."""
    exp = str(now() + 30 * 86400)
    sig = hmac.new(env("SECRET").encode(), exp.encode(),
                   hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def cookie_ok(val):
    """true when val is an unexpired session_cookie() value with a valid signature."""
    try:
        exp, sig = val.split(".", 1)
        want = hmac.new(env("SECRET").encode(), exp.encode(),
                        hashlib.sha256).hexdigest()
        return int(exp) > now() and hmac.compare_digest(sig, want)
    except Exception:
        return False


def cookie_header():
    """Set-Cookie header value for a fresh session cookie (HttpOnly, SameSite=Lax, Secure)."""
    # Lax, not Strict: oz arrives by tapping links in other apps, and
    # Strict withholds the cookie on cross-site top-level GETs, which
    # showed a passcode prompt despite a valid session (2026-12-23).
    # Lax still withholds on cross-site POSTs.
    return (f"elicit_session={session_cookie()}; Path=/; HttpOnly; "
            "SameSite=Lax; Secure; Max-Age=2592000")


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
.card{border:1px solid var(--line);border-radius:12px;padding:14px;margin:12px 0;background:var(--card)}
.reply{white-space:pre-wrap;border:1px solid var(--line);border-radius:8px;padding:10px;margin:8px 0}
button,input[type=submit]{min-height:52px;padding:12px 20px;border-radius:10px;font-size:17px;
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
"""

JS = """
function markSelected(f,btn){
 f.querySelectorAll('button[name=choice],button[name=rating]').forEach(b=>{
  const on=b===btn;b.classList.toggle('sel',on);
  b.setAttribute('aria-pressed',on?'true':'false');
  const m=b.querySelector('.mark');if(m)m.textContent=on?'✓ ':'';});}
document.querySelectorAll('form[data-ajax]').forEach(f=>{
 f.addEventListener('submit',async e=>{
  if(f.dataset.native)return;
  e.preventDefault();
  const btn=e.submitter;
  if(btn&&(btn.name==='choice'||btn.name==='rating'))markSelected(f,btn);
  const fd=new FormData(f);
  if(btn&&btn.name&&fd.get(btn.name)!==btn.value)fd.set(btn.name,btn.value);
  const r=await fetch(f.action,{method:'POST',body:new URLSearchParams(fd),
    headers:{'x-elicit-ajax':'1'}});
  if(r.ok){const d=await r.json();
    const bar=document.getElementById('bar');
    if(bar&&d.progress)bar.textContent='answered '+d.progress.answered+' / '+d.progress.total;
    const st=f.querySelector('.saved');if(st)st.textContent='saved ✓';
  }else{f.dataset.native='1';f.requestSubmit(btn)}})});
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


def page(title, body):
    """wrap body html in the page shell (head metadata, theme/palette pickers, inline css/js)."""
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
<link rel="icon" href="/assets/favicon.svg">
<link rel="manifest" href="/assets/manifest.webmanifest">
<style>{CSS}</style></head><body>
<header><a href="/">elicit</a>
<label>theme <select id="theme"><option>dark</option><option>light</option></select></label>
<label>palette <select id="palette"><option>default</option><option>glitch</option>
<option>amber</option></select></label></header>
{body}{pill}
<script>{JS}</script></body></html>"""


def esc(x):
    """html-escape a value for interpolation into markup."""
    return html.escape(str(x))


def choice_button(name, value, label, selected):
    """one tap-target choice/rating button, marked selected (class, aria-pressed, check) when it is the saved value."""
    cls = "sel" if selected else ""
    pressed = "true" if selected else "false"
    mark = "✓ " if selected else ""
    return (f'<button class="{cls}" name="{name}" value="{esc(value)}" '
            f'aria-pressed="{pressed}"><span class="mark" aria-hidden="true">'
            f'{mark}</span>{esc(label)}</button>')


def item_html(sess, item):
    """render one item card: prompt, kind-specific subject/images, and its respond form with saved state."""
    p, resp = item["payload"], item["response"]
    cur = (resp or {}).get("value", {})
    out = [f'<div class="card" id="{esc(item["id"])}">',
           f'<div><b>{item["position"]+1}.</b> {esc(p.get("prompt", ""))}</div>']
    if p.get("subject"):
        out.append(f'<div class="reply">{esc(p["subject"])}</div>')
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
            f'<input type="hidden" name="item_id" value="{esc(item["id"])}">']
    if item["kind"] == "pairwise":
        for side in ("a", "b"):
            form.append(choice_button("choice", side, f"prefer {side}",
                                      cur.get("choice") == side))
    elif item["kind"] in ("verdict", "choice", "image-verdict"):
        opts = p.get("options") or ["right", "wrong", "other"]
        for o in opts:
            form.append(choice_button("choice", o, o, cur.get("choice") == o))
    elif item["kind"] == "rating":
        for n in range(int(p.get("min", 1)), int(p.get("max", 5)) + 1):
            form.append(choice_button("rating", n, n, cur.get("rating") == n))
    form.append(f'<textarea name="note" placeholder="note (optional)" rows="2">'
                f'{esc((resp or {}).get("note", ""))}</textarea>')
    if item["kind"] == "note":
        form.append(choice_button("choice", "noted", "save note",
                                  cur.get("choice") == "noted"))
    else:
        form.append('<span class="saved muted">' + ("saved ✓" if resp else "") + "</span>")
    form.append("</form>")
    out += form + ["</div>"]
    return "".join(out)


def login_page(nxt="/", error=""):
    """passcode login page; nxt is the post-login redirect, error shows above the form."""
    err = f"<p><b>{esc(error)}</b></p>" if error else ""
    return page("elicit — login", f"""
<h1>elicit</h1>{err}<form id="login" method="post" action="/login">
<input type="hidden" name="next" value="{esc(safe_next(nxt))}">
<label>passcode <input type="password" name="passcode"
autocomplete="current-password"></label>
<button type="submit">log in</button></form>""")


class Handler(BaseHTTPRequestHandler):
    """http handler: healthz/assets/media, passcode login, session ui, and the agent api. see module docstring."""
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
            self.send_header(k, v)
        self.end_headers()
        if not getattr(self, "head_only", False):
            self.wfile.write(b)

    def send_json(self, code, obj, extra=None):
        self.send_body(code, json.dumps(obj), "application/json", extra)

    def redirect(self, to, extra=None):
        self.send_body(303, "", extra={"location": to, **(extra or {})})

    def authed(self):
        auth = self.headers.get("authorization", "")
        if auth.startswith("Bearer ") and hmac.compare_digest(
                auth[7:], env("AGENT_TOKEN") or "\0"):
            return "agent"
        for part in self.headers.get("cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k in ("elicit_session", "ratify_session") and cookie_ok(v):
                return "oz"
        return None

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
                                        "auth_configured": auth_configured()})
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
            base = os.path.abspath(env("MEDIA_DIR") or os.path.join(
                os.path.dirname(os.path.abspath(CFG["db"])), "media"))
            fp = os.path.abspath(os.path.join(base, path[len("/media/"):]))
            ctype = {"jpg": "image/jpeg", "jpeg": "image/jpeg",
                     "png": "image/png", "webp": "image/webp",
                     "gif": "image/gif"}.get(fp.rsplit(".", 1)[-1].lower())
            if ctype and fp.startswith(base + os.sep) and os.path.isfile(fp):
                # thumbs are content-addressed; caching them keeps the
                # browser from re-requesting hundreds per page load
                return self.send_body(200, open(fp, "rb").read(), ctype,
                                      cache="public, max-age=604800, immutable")
            return self.send_json(404, {"error": "not found"})
        if not auth_configured():
            return self.send_json(503, {"error": "auth unconfigured"})
        who = self.authed()
        if path.startswith("/api/"):
            if not who:
                return self.send_json(401, {"error": "auth required"})
            return self.api_get(path)
        if not who:
            return self.send_body(200, login_page(path))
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
                return self.send_body(200, page("elicit", f"<h1>sessions</h1>{cards}"),
                                      extra={"set-cookie": cookie_header()})
            m = re.match(r"^/s/([a-z0-9-]+)(/one)?$", path)
            if m:
                sess = get_session(c, m.group(1))
                if not sess:
                    return self.send_body(404, page("elicit", "<p>no such session.</p>"))
                prog = sess["progress"]
                head = (f'<div id="bar">answered {prog["answered"]} / {prog["total"]}'
                        f' · {esc(sess["status"])}</div>'
                        f'<h1>{esc(sess["title"])}</h1><p>{esc(sess["purpose"])}</p>'
                        f'<p class="muted">{esc(sess["decision_rule"])}</p>'
                        f'<p><a href="/s/{esc(sess["id"])}">list view</a> · '
                        f'<a href="/s/{esc(sess["id"])}/one">one by one</a></p>')
                if m.group(2):
                    nxt = next((i for i in sess["items"] if not i["response"]), None)
                    body = item_html(sess, nxt) if nxt else "<p>all answered. 🎉</p>"
                else:
                    body = "".join(item_html(sess, i) for i in sess["items"])
                done = (f'<form method="post" action="/s/{esc(sess["id"])}/done">'
                        '<button type="submit">i\'m done — tell tacitus</button></form>')
                return self.send_body(200, page(sess["title"], head + body + done),
                                      extra={"set-cookie": cookie_header()})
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
        if not auth_configured():
            return self.send_json(503, {"error": "auth unconfigured"})
        if path == "/login":
            form = urllib.parse.parse_qs(raw.decode())
            nxt = safe_next(form.get("next", ["/"])[0])
            given = hashlib.sha256((form.get("passcode", [""])[0]).encode()).hexdigest()
            if hmac.compare_digest(given, os.environ["CASU_UI_PASSCODE_HASH"]):
                return self.redirect(nxt, {"set-cookie": cookie_header()})
            # no set-cookie here: a wrong passcode must not clear a
            # valid existing session
            return self.send_body(401, login_page(nxt, "wrong passcode."))
        who = self.authed()
        if not who:
            return self.send_json(401, {"error": "auth required"})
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
                    return self.send_json(200, get_session(c, sid))
                m = re.match(r"^/s/([a-z0-9-]+)/(respond|done)$", path)
                if m:
                    sid, action = m.groups()
                    if action == "done":
                        c.execute("UPDATE sessions SET status='done', updated_at=? WHERE id=?",
                                  (now(), sid))
                        return self.redirect(f"/s/{sid}")
                    form = urllib.parse.parse_qs(raw.decode())
                    value = {}
                    if form.get("choice"):
                        value["choice"] = form["choice"][0]
                    if form.get("rating"):
                        value["rating"] = int(form["rating"][0])
                    kind_row = c.execute(
                        "SELECT kind FROM items WHERE id=? AND session_id=?",
                        (form["item_id"][0], sid)).fetchone()
                    if kind_row and kind_row["kind"] != "note" and not value:
                        return self.send_json(400, {"error": "choice required"})
                    save_response(c, sid, form["item_id"][0], value,
                                  form.get("note", [""])[0])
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
