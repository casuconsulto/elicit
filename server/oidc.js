// unified-auth oidc-lite client (spec: unified-auth slice 2).
//
// javascript/bun port of server/oidc_auth.py (oz 2026-12-31
// python->js port), mirroring the estate client
// deploy-budget router/modules/_shared/oidc.js: authorization
// code + PKCE S256 redirect to the IdP at
// auth.casuconsulto.click, opaque server-side property session
// (24h, then silent re-authorize), scope guards, csrf.
// properties never see a passcode. fail closed: unconfigured
// client secret or IdP unreachable = no new login; existing
// property sessions keep working until expiry (introspection is
// cached and a network failure never kills a live session, an
// active:false does).
//
// parity notes vs the python client: same session-file format
// (hashed ids, mode 600), same cookie names/attributes
// (__Host-…; Path=/; HttpOnly; Secure; SameSite=Lax), same
// pending-cookie payload keys (return_to) and hmac, so sessions
// and in-flight logins minted by the python service stay valid
// across the cutover. id_token ES256 verification uses
// node:crypto against the IdP jwks (python did pure-python
// p-256 math; same accept/reject semantics incl. kid-rotation
// refresh, sub required, userinfo sub mismatch refused).
// secret + issuer override come from the environment at call
// time: AUTH_ISSUER (tests/stub) and the per-client secret var
// named in the client registry
// (deploy-budget router/modules/auth/clients.js).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ISSUER = "https://auth.casuconsulto.click";
const SESSION_S = 24 * 3600;
const PENDING_S = 600;
const INTROSPECT_CACHE_S = 300;
const HTTP_TIMEOUT_MS = 5000;

const sha = (s) =>
  crypto.createHash("sha256").update(String(s)).digest("hex");
const rand = (n = 32) => crypto.randomBytes(n).toString("base64url");
const nowS = () => Math.floor(Date.now() / 1000);

export function scopeAllowed(granted, wanted) {
  const w = wanted.split(":");
  for (const g of granted || []) {
    if (g === "*:*") return true;
    const gp = g.split(":");
    if (gp.length === w.length
        && gp.every((seg, i) => seg === "*" || seg === w[i])) {
      return true;
    }
  }
  return false;
}

export function parseCookies(header) {
  const out = {};
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    else if (part.trim()) out[part.trim()] = "";
  }
  return out;
}

export class OIDCError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

// jwks cache shared across client instances (the python app
// built a client per request and refetched; caching per issuer
// for 1h matches the estate js client).
let jwksCache = null; // {issuer, keys, at}

export class OIDCClient {
  // one registered IdP client bound to one property surface.
  // env: mapping read at call time (default process.env).
  // sessionFile: json store of hashed session ids, mode 600;
  // sessionFileVar names an env override. oldCookies:
  // pre-cutover cookie names cleared on callback/logout and
  // never accepted.
  constructor({ clientId, secretVar, redirectUri, scopes, cookie,
                sessionFile = null, sessionFileVar = null,
                oldCookies = [], env = null, fetchImpl = null }) {
    this.clientId = clientId;
    this.secretVar = secretVar;
    this.redirectUri = redirectUri;
    this.scopes = [...scopes];
    this.cookie = cookie;
    this._sessionFile = sessionFile;
    this.sessionFileVar = sessionFileVar;
    this.oldCookies = [...oldCookies];
    this._env = env;
    this.fetchImpl = fetchImpl || fetch;
  }

  get env() { return this._env || process.env; }
  get issuer() {
    return (this.env.AUTH_ISSUER || ISSUER).replace(/\/+$/, "");
  }
  get secret() { return this.env[this.secretVar] || null; }
  get configured() { return Boolean(this.secret); }
  get sessionFile() {
    if (this.sessionFileVar && this.env[this.sessionFileVar]) {
      return this.env[this.sessionFileVar];
    }
    return this._sessionFile
      || path.join("/tmp", `oidc-sessions-${this.clientId}.json`);
  }

  // ---- server-side property sessions (json file, hashed ids) --
  _loadSessions() {
    try {
      const data = JSON.parse(fs.readFileSync(this.sessionFile, "utf8"));
      return data && typeof data === "object" && !Array.isArray(data)
        ? data : {};
    } catch { return {}; }
  }

  _saveSessions(sessions) {
    const file = this.sessionFile;
    fs.mkdirSync(path.dirname(path.resolve(file)),
                 { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
    fs.writeFileSync(tmp, JSON.stringify(sessions), { mode: 0o600 });
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, file);
  }

  static _prune(sessions) {
    const t = nowS();
    const out = {};
    for (const [k, v] of Object.entries(sessions)) {
      if (v && typeof v === "object" && (v.expires_at || 0) > t) {
        out[k] = v;
      }
    }
    return out;
  }

  // live property session dict for the cookie, or null.
  // old pre-cutover cookies are never read.
  session(cookieHeader) {
    const token = parseCookies(cookieHeader)[this.cookie];
    if (!token) return null;
    const s = OIDCClient._prune(this._loadSessions())[sha(token)];
    if (!s) return null;
    return { ...s, id_hash: sha(token) };
  }

  // session() + cached introspection: definitive active:false
  // kills it, IdP trouble leaves it standing until expiry.
  async liveSession(cookieHeader) {
    const s = this.session(cookieHeader);
    if (!s || !s.access_token || !this.configured) return s;
    if (nowS() - (s.introspected_at || 0) < INTROSPECT_CACHE_S) return s;
    let data;
    try {
      data = await this._postForm("/introspect", {
        token: s.access_token, client_id: this.clientId,
        client_secret: this.secret });
    } catch { return s; }
    const sessions = OIDCClient._prune(this._loadSessions());
    if (!data.active) {
      delete sessions[s.id_hash];
      this._saveSessions(sessions);
      return null;
    }
    if (sessions[s.id_hash]) {
      sessions[s.id_hash].introspected_at = nowS();
      this._saveSessions(sessions);
    }
    return s;
  }

  static requireScope(session, scope) {
    return Boolean(session) && scopeAllowed(session.scopes, scope);
  }

  static csrfOk(session, given) {
    const want = (session || {}).csrf || "";
    if (!want || !given) return false;
    const a = Buffer.from(String(given));
    const b = Buffer.from(want);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  // ---- idp http ------------------------------------------------
  async _postForm(pathname, fields) {
    const r = await this.fetchImpl(this.issuer + pathname, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(fields).toString(),
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });
    if (!r.ok) {
      const e = new Error(`idp http ${r.status}`);
      e.httpStatus = r.status;
      throw e;
    }
    return r.json();
  }

  async _getJson(pathname, token = null) {
    const r = await this.fetchImpl(this.issuer + pathname, {
      headers: token ? { authorization: `Bearer ${token}` } : {},
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });
    if (!r.ok) {
      const e = new Error(`idp http ${r.status}`);
      e.httpStatus = r.status;
      throw e;
    }
    return r.json();
  }

  async _fetchJwks() {
    let keys;
    try {
      keys = (await this._getJson("/jwks.json")).keys || [];
    } catch { throw new OIDCError("jwks fetch failed", 503); }
    jwksCache = { issuer: this.issuer, keys, at: nowS() };
    return keys;
  }

  async _verifyIdToken(idToken, nonce) {
    const parts = String(idToken || "").split(".");
    if (parts.length !== 3) throw new OIDCError("id_token malformed", 401);
    let header, claims, sig;
    try {
      header = JSON.parse(Buffer.from(parts[0], "base64url").toString());
      claims = JSON.parse(Buffer.from(parts[1], "base64url").toString());
      sig = Buffer.from(parts[2], "base64url");
    } catch { throw new OIDCError("id_token malformed", 401); }
    if (header.alg !== "ES256") throw new OIDCError("id_token alg", 401);
    if (!jwksCache || jwksCache.issuer !== this.issuer
        || nowS() - jwksCache.at > 3600) {
      await this._fetchJwks();
    }
    let jwk = jwksCache.keys.find((k) => k.kid === header.kid);
    if (!jwk) {
      // key rotation: one forced refresh, then refuse.
      const keys = await this._fetchJwks();
      jwk = keys.find((k) => k.kid === header.kid);
      if (!jwk) throw new OIDCError("id_token kid unknown", 401);
    }
    let ok = false;
    try {
      const key = crypto.createPublicKey({ key: jwk, format: "jwk" });
      ok = crypto.verify("sha256",
        Buffer.from(`${parts[0]}.${parts[1]}`),
        { key, dsaEncoding: "ieee-p1363" }, sig);
    } catch { ok = false; }
    if (!ok) throw new OIDCError("id_token signature", 401);
    if (claims.iss !== this.issuer || claims.aud !== this.clientId
        || (claims.exp || 0) < nowS()
        || (nonce && claims.nonce !== nonce)
        || !claims.sub) {
      throw new OIDCError("id_token claims", 401);
    }
    return claims;
  }

  // ---- login redirect + callback -------------------------------
  _signPending(payload) {
    const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
    const mac = crypto.createHmac("sha256", this.secret || "unconfigured")
      .update(body).digest("base64url");
    return `${body}.${mac}`;
  }

  _readPending(value) {
    if (!value || !value.includes(".")) return null;
    const i = value.lastIndexOf(".");
    const body = value.slice(0, i);
    const mac = value.slice(i + 1);
    const want = crypto.createHmac("sha256", this.secret || "unconfigured")
      .update(body).digest("base64url");
    const a = Buffer.from(mac);
    const b = Buffer.from(want);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    let payload;
    try {
      payload = JSON.parse(Buffer.from(body, "base64url").toString());
    } catch { return null; }
    return (payload.exp || 0) > nowS() ? payload : null;
  }

  static _safeReturn(r, fallback = "/") {
    if (typeof r === "string" && r.startsWith("/")
        && !r.startsWith("//") && !r.includes("\\")) {
      return r;
    }
    return fallback;
  }

  _cookie(name, value, maxAge) {
    return `${name}=${value}; Path=/; HttpOnly; Secure; `
      + `SameSite=Lax; Max-Age=${maxAge}`;
  }

  _clearOld() {
    return this.oldCookies.map(
      (name) => ["set-cookie", this._cookie(name, "", 0)]);
  }

  // {status, headers, body}: 303 to the IdP authorize, or
  // 503 fail-closed when the client secret is unconfigured.
  beginLogin(returnTo = "/") {
    if (!this.configured) {
      return { status: 503,
               headers: [["content-type", "text/plain"]],
               body: "auth client unconfigured" };
    }
    const verifier = rand(48);
    const challenge = crypto.createHash("sha256").update(verifier)
      .digest("base64url");
    const state = rand(24);
    const nonce = rand(24);
    const pending = this._signPending({
      state, nonce, verifier,
      return_to: OIDCClient._safeReturn(returnTo),
      exp: nowS() + PENDING_S });
    const q = new URLSearchParams({
      client_id: this.clientId, response_type: "code",
      redirect_uri: this.redirectUri,
      scope: ["openid", "profile", ...this.scopes].join(" "),
      state, nonce,
      code_challenge: challenge,
      code_challenge_method: "S256" });
    return { status: 303, headers: [
      ["location", `${this.issuer}/authorize?${q}`],
      ["set-cookie", this._cookie(
        `${this.cookie}_pending`, pending, PENDING_S)],
    ], body: "" };
  }

  // {status, headers, body, session}. query: Map or plain object
  // of name -> string | string[]. mints the 24h property session.
  async handleCallback(query, cookieHeader) {
    const q = (name) => {
      const v = query instanceof Map ? query.get(name) : query[name];
      return Array.isArray(v) ? v[0] : v;
    };
    const clearPending = ["set-cookie", this._cookie(
      `${this.cookie}_pending`, "", 0)];
    const fail = (msg, status = 400) => ({
      status,
      headers: [clearPending, ["content-type", "text/plain"]],
      body: `login failed: ${msg}`, session: null });
    if (!this.configured) return fail("auth client unconfigured", 503);
    if (q("error")) return fail(String(q("error")), 401);
    const pending = this._readPending(
      parseCookies(cookieHeader)[`${this.cookie}_pending`]);
    if (!pending || q("state") !== pending.state) {
      return fail("state mismatch");
    }
    if (!q("code")) return fail("no code");
    let tok;
    try {
      tok = await this._postForm("/token", {
        grant_type: "authorization_code", code: q("code"),
        client_id: this.clientId,
        client_secret: this.secret,
        redirect_uri: this.redirectUri,
        code_verifier: pending.verifier });
    } catch (e) {
      return e.httpStatus
        ? fail("token exchange refused", 401)
        : fail("identity provider unreachable", 503);
    }
    let claims;
    try {
      claims = await this._verifyIdToken(tok.id_token, pending.nonce);
    } catch (e) {
      if (e instanceof OIDCError) return fail(e.message, e.status);
      throw e;
    }
    let profile = {};
    try {
      profile = await this._getJson("/userinfo", tok.access_token);
      if (profile.sub != null && profile.sub !== claims.sub) {
        return fail("userinfo sub mismatch", 401);
      }
    } catch (e) {
      if (e instanceof OIDCError) throw e;
      profile = {}; // claims suffice
    }
    const token = rand(32);
    const record = {
      principal_id: claims.sub,
      username: claims.preferred_username
        || profile.preferred_username || null,
      display: claims.name || profile.name || null,
      scopes: (tok.scope || "").split(/\s+/).filter(Boolean),
      roles: profile.roles || [],
      access_token: tok.access_token || null,
      csrf: rand(24),
      created_at: nowS(), expires_at: nowS() + SESSION_S,
      introspected_at: nowS(),
    };
    const sessions = OIDCClient._prune(this._loadSessions());
    sessions[sha(token)] = record;
    this._saveSessions(sessions);
    const headers = [["location", pending.return_to || "/"],
      ["set-cookie", this._cookie(this.cookie, token, SESSION_S)],
      clearPending, ...this._clearOld()];
    return { status: 303, headers, body: "",
             session: { ...record, id_hash: sha(token) } };
  }

  // {status, headers, body}: drop the server-side session,
  // clear cookies, 303 to redirectTo (local path only).
  endSession(cookieHeader, redirectTo = "/") {
    const token = parseCookies(cookieHeader)[this.cookie];
    if (token) {
      const sessions = OIDCClient._prune(this._loadSessions());
      delete sessions[sha(token)];
      this._saveSessions(sessions);
    }
    return { status: 303, headers: [
      ["location", OIDCClient._safeReturn(redirectTo)],
      ["set-cookie", this._cookie(this.cookie, "", 0)],
      ...this._clearOld()], body: "" };
  }
}
