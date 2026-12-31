// unified-auth cutover tests: synthetic IdP stub, redirect,
// callback, scope guards, csrf, old cookie refused.
// javascript/bun port of tests/test_oidc_auth.py
// (oz 2026-12-31 python->js port); the app runs as a real
// subprocess (bun server/app.js) against the stub issuer.
import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.dirname(import.meta.dir);
const PORT = 18148;
const BASE = `http://127.0.0.1:${PORT}`;
const AGENT = { authorization: "Bearer tok" };

// synthetic IdP stub: authorize/token/userinfo/introspect/jwks
// over local http, es256 id_tokens signed with a generated test
// key. grantScopes=null grants everything requested; set a list
// to simulate a read-only principal. revokeAll() flips
// introspection.
const { publicKey, privateKey } = crypto.generateKeyPairSync("ec",
  { namedCurve: "P-256" });
const pubJwk = publicKey.export({ format: "jwk" });

class StubIdP {
  constructor(clientId, clientSecret,
              principalId = "principal-test-1", username = "oz") {
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.principalId = principalId;
    this.username = username;
    this.grantScopes = null;
    this.codes = new Map();
    this.tokens = new Map();
    const stub = this;
    this.server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        const json = (code, obj) => new Response(JSON.stringify(obj),
          { status: code,
            headers: { "content-type": "application/json" } });
        if (req.method === "GET" && url.pathname === "/authorize") {
          const q = url.searchParams;
          const code = crypto.randomBytes(24).toString("base64url");
          stub.codes.set(code, {
            challenge: q.get("code_challenge"),
            nonce: q.get("nonce"),
            scope: q.get("scope") || "",
            redirect_uri: q.get("redirect_uri"),
            client_id: q.get("client_id") });
          const loc = q.get("redirect_uri") + "?"
            + new URLSearchParams(
              { code, state: q.get("state") || "" });
          return new Response(null,
            { status: 303, headers: { location: loc } });
        }
        if (req.method === "GET" && url.pathname === "/jwks.json") {
          return json(200, { keys: [{
            kty: "EC", crv: "P-256", kid: "stub1",
            alg: "ES256", use: "sig", x: pubJwk.x, y: pubJwk.y }] });
        }
        if (req.method === "GET" && url.pathname === "/userinfo") {
          const tok = (req.headers.get("authorization") || "").slice(7);
          if (!stub.tokens.has(tok)) {
            return json(401, { error: "invalid_token" });
          }
          return json(200, {
            sub: stub.principalId,
            preferred_username: stub.username,
            name: stub.username, roles: ["admin"] });
        }
        if (req.method === "POST") {
          const form = new URLSearchParams(await req.text());
          if (url.pathname === "/token") {
            const row = stub.codes.get(form.get("code"));
            stub.codes.delete(form.get("code"));
            const challenge = crypto.createHash("sha256")
              .update(form.get("code_verifier") || "")
              .digest("base64url");
            if (!row || form.get("client_id") !== stub.clientId
                || form.get("client_secret") !== stub.clientSecret
                || form.get("redirect_uri") !== row.redirect_uri
                || challenge !== row.challenge) {
              return json(400, { error: "invalid_grant" });
            }
            const requested = row.scope.split(/\s+/).filter(Boolean);
            const granted = stub.grantScopes === null ? requested
              : requested.filter((s) => stub.grantScopes.includes(s)
                || s === "openid" || s === "profile");
            const access = crypto.randomBytes(32).toString("base64url");
            stub.tokens.set(access,
              { scope: granted.join(" "), active: true });
            return json(200, {
              access_token: access, token_type: "Bearer",
              expires_in: 3600, scope: granted.join(" "),
              id_token: stub.signIdToken(row.nonce) });
          }
          if (url.pathname === "/introspect") {
            if (form.get("client_secret") !== stub.clientSecret) {
              return json(401, { error: "invalid_client" });
            }
            const row = stub.tokens.get(form.get("token"));
            if (!row || !row.active) return json(200, { active: false });
            return json(200, {
              active: true, sub: stub.principalId,
              client_id: stub.clientId, scope: row.scope });
          }
        }
        return json(404, { error: "not found" });
      },
    });
    this.issuer = `http://127.0.0.1:${this.server.port}`;
  }

  signIdToken(nonce) {
    const b64u = (obj) => Buffer.from(JSON.stringify(obj))
      .toString("base64url");
    const head = b64u({ alg: "ES256", kid: "stub1", typ: "JWT" });
    const now = Math.floor(Date.now() / 1000);
    const pay = b64u({
      iss: this.issuer, sub: this.principalId, aud: this.clientId,
      exp: now + 600, iat: now, nonce,
      preferred_username: this.username, name: this.username });
    const sig = crypto.sign("sha256", Buffer.from(`${head}.${pay}`),
      { key: privateKey, dsaEncoding: "ieee-p1363" })
      .toString("base64url");
    return `${head}.${pay}.${sig}`;
  }

  revokeAll() {
    for (const row of this.tokens.values()) row.active = false;
  }

  stop() { this.server.stop(true); }
}

let stub;
let proc;
let tmp;

async function req(method, pathname, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  let body;
  if (opts.body !== undefined) {
    body = JSON.stringify(opts.body);
    headers["content-type"] = "application/json";
  }
  if (opts.form !== undefined) {
    body = opts.form;
    headers["content-type"] = "application/x-www-form-urlencoded";
  }
  const r = await fetch(BASE + pathname,
    { method, headers, body, redirect: "manual" });
  return { code: r.status, headers: r.headers, body: await r.text() };
}

async function login(grantScopes = null) {
  stub.grantScopes = grantScopes;
  let r = await req("GET", "/login?next=/");
  expect(r.code).toBe(303);
  const pending = r.headers.get("set-cookie").split(";")[0];
  expect(pending.startsWith("__Host-elicit_session_pending=")).toBe(true);
  const loc = r.headers.get("location");
  const q = new URL(loc).searchParams;
  expect(q.get("client_id")).toBe("elicit");
  expect(q.get("code_challenge_method")).toBe("S256");
  expect(q.get("scope")).toContain("elicit:sessions:answer");
  const auth = await fetch(loc, { redirect: "manual" });
  expect(auth.status).toBe(303);
  const cb = auth.headers.get("location");
  const cbPath = cb.slice(cb.indexOf("/auth/callback"));
  r = await req("GET", cbPath, { headers: { cookie: pending } });
  expect(r.code).toBe(303);
  const cookies = r.headers.getSetCookie();
  const sess = cookies.find(
    (c) => c.startsWith("__Host-elicit_session="));
  expect(sess).toBeTruthy();
  expect(sess).toContain("HttpOnly");
  expect(sess).toContain("Secure");
  expect(sess).toContain("SameSite=Lax");
  expect(sess).toContain("Max-Age=86400");
  expect(cookies.some((c) => c.startsWith("elicit_session=;"))).toBe(true);
  expect(cookies.some((c) => c.startsWith("ratify_session=;"))).toBe(true);
  const cookie = sess.split(";")[0];
  r = await req("GET", "/api/session", { headers: { cookie } });
  const info = JSON.parse(r.body);
  expect(info.principal_id).toBe("principal-test-1");
  return [cookie, info.csrf, info];
}

async function makeSession(sid) {
  const r = await req("POST", "/api/sessions", { headers: AGENT, body: {
    id: sid, title: "t", items: [
      { kind: "pairwise",
        payload: { prompt: "q", a: "aaa", b: "bbb" } }] } });
  expect(r.code).toBe(201);
}

beforeAll(async () => {
  stub = new StubIdP("elicit", "test-client-secret");
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "elicit-oidc-"));
  proc = Bun.spawn(
    ["bun", path.join(ROOT, "server/app.js"), "--root", ROOT,
     "--port", String(PORT), "--db", path.join(tmp, "e.db")],
    { env: { ...process.env, AUTH_ISSUER: stub.issuer,
             AUTH_CLIENT_ELICIT_SECRET: "test-client-secret",
             ELICIT_OIDC_REDIRECT_URI: BASE + "/auth/callback",
             ELICIT_AGENT_TOKEN: "tok" },
      stdout: "ignore", stderr: "ignore" });
  for (let i = 0; i < 50; i++) {
    try {
      if ((await req("GET", "/healthz")).code === 200) break;
    } catch { /* not up yet */ }
    await Bun.sleep(100);
  }
});
afterAll(() => {
  proc.kill();
  stub.stop();
});

describe("elicit oidc", () => {
  test("unauthed redirect and old cookie refused", async () => {
    let r = await req("GET", "/s/oidc-t1");
    expect(r.code).toBe(303);
    expect(r.headers.get("location")).toContain("/authorize?");
    for (const old of ["elicit_session=999.x", "ratify_session=999.x"]) {
      r = await req("GET", "/api/sessions",
                    { headers: { cookie: old } });
      expect(r.code).toBe(401);
    }
  });

  test("callback answer and csrf", async () => {
    await makeSession("oidc-t1");
    const [cookie, csrf] = await login();
    let r = await req("GET", "/s/oidc-t1/list",
                      { headers: { cookie } });
    expect(r.code).toBe(200);
    expect(r.body).toContain('name="csrf"');
    // csrf required on session answer POST
    r = await req("POST", "/s/oidc-t1/respond",
      { headers: { cookie }, form: "item_id=oidc-t1-1&choice=a" });
    expect(r.code).toBe(403);
    r = await req("POST", "/s/oidc-t1/respond",
      { headers: { cookie },
        form: `item_id=oidc-t1-1&choice=a&csrf=${csrf}` });
    expect(r.code).toBe(303);
    r = await req("GET", "/api/sessions/oidc-t1/results",
                  { headers: { cookie } });
    expect(JSON.parse(r.body).progress.answered).toBe(1);
  });

  test("read-only cannot answer", async () => {
    await makeSession("oidc-t3");
    const [cookie, csrf] = await login(["elicit:sessions:read"]);
    let r = await req("GET", "/api/sessions", { headers: { cookie } });
    expect(r.code).toBe(200);
    r = await req("POST", "/s/oidc-t3/respond",
      { headers: { cookie },
        form: `item_id=oidc-t3-1&choice=b&csrf=${csrf}` });
    expect(r.code).toBe(403);
    r = await req("POST", "/api/sessions/oidc-t3/responses",
      { headers: { cookie, "x-csrf-token": csrf },
        body: { item_id: "oidc-t3-1", value: { choice: "b" } } });
    expect(r.code).toBe(403);
    // agent create still separate
    r = await req("POST", "/api/sessions",
      { headers: { cookie, "x-csrf-token": csrf },
        body: { id: "oidc-t2", title: "t",
                items: [{ kind: "note", payload: {} }] } });
    expect(r.code).toBe(403);
  });
});
