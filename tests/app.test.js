// elicit app tests — javascript/bun port of tests/test_app.py
// (oz 2026-12-31 python->js port): same cases, same assertions,
// driving the fetch handler directly (raw paths preserved, like
// urllib did) with a seeded unified-auth property session.
// real oidc flow: tests/oidc.test.js.
import { describe, test, expect, beforeAll, afterAll } from "bun:test";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createApp } from "../server/app.js";
import { computePeaks } from "../tools/peaks.js";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "elicit-test-"));
const env = { AUTH_CLIENT_ELICIT_SECRET: "test-client-secret",
              ELICIT_AGENT_TOKEN: "test-agent-token" };
let app;

beforeAll(() => {
  app = createApp({ root: tmp, db: path.join(tmp, "t.db"),
                    channel: "prod", env });
  // seeded unified-auth property session (real oidc flow:
  // oidc.test.js)
  const rec = { principal_id: "principal-test-1", username: "oz",
    scopes: ["openid", "profile",
             "elicit:sessions:read", "elicit:sessions:answer"],
    csrf: "test-csrf",
    created_at: Math.floor(Date.now() / 1000),
    expires_at: Math.floor(Date.now() / 1000) + 86400,
    introspected_at: Math.floor(Date.now() / 1000) };
  fs.writeFileSync(path.join(tmp, "oidc-sessions.json"), JSON.stringify({
    [crypto.createHash("sha256").update("test-session-token")
      .digest("hex")]: rec }));
});
afterAll(() => app.close());

const COOKIE = "__Host-elicit_session=test-session-token";

async function req(method, pathname, opts = {}) {
  const headers = new Headers(opts.headers || {});
  let body = null;
  if (opts.body !== undefined) {
    body = JSON.stringify(opts.body);
    headers.set("content-type", "application/json");
  }
  if (opts.form !== undefined) {
    body = opts.form;
    headers.set("content-type", "application/x-www-form-urlencoded");
  }
  if (opts.token) headers.set("authorization", `Bearer ${opts.token}`);
  if (opts.cookie) {
    headers.set("cookie", opts.cookie);
    if (!headers.has("x-csrf-token")) {
      headers.set("x-csrf-token", "test-csrf");
    }
  }
  const r = await app.handler({
    url: pathname, method, headers,
    arrayBuffer: async () =>
      new TextEncoder().encode(body || "").buffer,
  });
  return { code: r.status, body: await r.text(), headers: r.headers };
}
const agent = { token: "test-agent-token" };
const oz = { cookie: COOKIE };

describe("elicit app", () => {
  test("roundtrip", async () => {
    // unauth api refused
    expect((await req("GET", "/api/sessions")).code).toBe(401);
    // create session (agent)
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t1", title: "test session", purpose: "p",
      created_by: "tacitus", decision_rule: "majority",
      items: [
        { kind: "pairwise", payload: { prompt: "which?", a: "aaa", b: "bbb" } },
        { kind: "verdict", payload: { prompt: "right?", subject: "thing" } },
        { kind: "rating", payload: { prompt: "how good", min: 1, max: 5 } },
        { kind: "image-verdict", payload: { prompt: "label ok?",
          image_url: "https://example.invalid/x.png" } },
        { kind: "image-verdict", payload: { prompt: "one group?",
          images: ["/media/reaction-families/aa/a.jpg",
                   "/media/reaction-families/bb/b.jpg"],
          options: ["group-right", "split", "merge-note"] } },
      ] } });
    expect(r.code).toBe(201);
    // duplicate refused, bad kind refused
    expect((await req("POST", "/api/sessions", { ...agent, body: {
      id: "t1", title: "x", items: [{ kind: "note", payload: {} }] } }))
      .code).toBe(400);
    expect((await req("POST", "/api/sessions", { ...agent, body: {
      id: "t2", title: "x", items: [{ kind: "nope", payload: {} }] } }))
      .code).toBe(400);
    // oz login + static-first ui contains items without js
    r = await req("GET", "/s/t1/list", oz);
    expect(r.code).toBe(200);
    expect(r.body).toContain("aaa");
    expect(r.body).toContain("prefer a");
    // form response (no js path) + api response
    await req("POST", "/s/t1/respond",
              { ...oz, form: "item_id=t1-1&choice=a&note=clear" });
    r = await req("POST", "/api/sessions/t1/responses",
      { ...agent, body: { item_id: "t1-2", value: { choice: "wrong" } } });
    expect(r.code).toBe(200);
    // re-answer replaces
    await req("POST", "/api/sessions/t1/responses",
      { ...agent, body: { item_id: "t1-1", value: { choice: "b" } } });
    // done + results
    await req("POST", "/api/sessions/t1/done", { ...agent, body: {} });
    r = await req("GET", "/api/sessions/t1/results", agent);
    const res = JSON.parse(r.body);
    expect(res.status).toBe("done");
    expect(res.progress).toEqual({ answered: 2, total: 5 });
    expect(res.verdicts[0].value).toEqual({ choice: "b" });
    r = await req("GET", "/healthz");
    expect(r.code).toBe(200);
    const health = JSON.parse(r.body);
    expect(health.service).toBe("elicit");
    expect(health.channel).toBe("prod");
    expect(r.body).toContain('"channel": "prod"');
    expect(r.body).toContain('"auth_configured": true');
    // unauthed root: 303 to the IdP authorize (unified auth)
    r = await req("GET", "/");
    expect(r.code).toBe(303);
    expect(r.headers.get("location"))
      .toContain("auth.casuconsulto.click/authorize?");
    expect(r.headers.get("location")).toContain("client_id=elicit");
    r = await req("GET", "/s/t1/list", oz);
    // member grid renders server-side, options labelled
    expect(r.body).toContain('class="grid"');
    expect(r.body).toContain("group-right");
    // media route: image beside db served, traversal + non-image refused
    const media = path.join(tmp, "media", "reaction-families", "aa");
    fs.mkdirSync(media, { recursive: true });
    fs.writeFileSync(path.join(media, "a.jpg"), "fake-jpeg");
    r = await req("GET", "/media/reaction-families/aa/a.jpg");
    expect(r.code).toBe(200);
    expect(r.headers.get("content-type")).toBe("image/jpeg");
    expect((await req("GET", "/media/../t.db")).code).toBe(404);
    expect((await req("GET", "/media/reaction-families/aa/a.txt")).code)
      .toBe(404);
  });

  test("selected state all kinds", async () => {
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-sel", title: "selected", items: [
        { kind: "pairwise", payload: { prompt: "p", a: "A", b: "B" } },
        { kind: "verdict", payload: { prompt: "v", options: ["right", "wrong"] } },
        { kind: "choice", payload: { prompt: "c", options: ["red", "blue"] } },
        { kind: "rating", payload: { prompt: "r", min: 1, max: 5 } },
        { kind: "image-verdict", payload: { prompt: "i",
          images: ["/media/x.jpg"], options: ["group-right", "split"] } },
      ] } });
    expect(r.code).toBe(201);
    const answers = ["item_id=t-sel-1&choice=b",
      "item_id=t-sel-2&choice=wrong", "item_id=t-sel-3&choice=blue",
      "item_id=t-sel-4&rating=4", "item_id=t-sel-5&choice=split"];
    for (const form of answers) {
      expect((await req("POST", "/s/t-sel/respond", { ...oz, form })).code)
        .toBe(303);
    }
    // empty choice (the ajax submitter bug shape) refused, not counted
    expect((await req("POST", "/s/t-sel/respond",
      { ...oz, form: "item_id=t-sel-1&note=x" })).code).toBe(400);
    r = await req("GET", "/s/t-sel/list", oz);
    expect(r.code).toBe(200);
    // exactly one selected per item, check marker + aria, not color alone
    expect(r.body.split('class="sel"').length - 1).toBe(5);
    expect(r.body.split('aria-pressed="true"').length - 1).toBe(5);
    expect(r.body.split(">✓ </span>").length - 1).toBe(5);
    for (const value of ["b", "wrong", "blue", "4", "split"]) {
      expect(r.body).toMatch(new RegExp(
        'class="sel" name="(?:choice|rating)" value="'
        + value + '" aria-pressed="true"'));
    }
    // ajax path must capture the clicked submitter into FormData
    expect(r.body).toContain("e.submitter");
    expect(r.body).toContain("fd.set(btn.name,btn.value)");
    expect(r.body).toContain("markSelected(f,btn)");
    // response round trip
    r = await req("GET", "/api/sessions/t-sel/results", agent);
    const res = JSON.parse(r.body);
    expect(res.progress).toEqual({ answered: 5, total: 5 });
    expect(res.verdicts.map((v) => v.value)).toEqual(
      [{ choice: "b" }, { choice: "wrong" }, { choice: "blue" },
       { rating: 4 }, { choice: "split" }]);
  });

  test("session survives cross-site arrival and back", async () => {
    // unauthed deep link: 303 to IdP authorize carrying the
    // return path in the signed pending cookie; session cookie
    // is __Host- Lax (Strict withheld it on cross-site top-level
    // GETs, 2026-12-23) — minted at /auth/callback, covered in
    // oidc.test.js.
    let r = await req("GET", "/s/t1");
    expect(r.code).toBe(303);
    expect(r.headers.get("location")).toContain("/authorize?");
    expect(r.headers.get("location"))
      .toContain("code_challenge_method=S256");
    const pending = r.headers.get("set-cookie");
    expect(pending).toContain("__Host-elicit_session_pending=");
    expect(pending).toContain("SameSite=Lax");
    expect(pending).toContain("HttpOnly");
    expect(pending).toContain("Secure");
    // old passcode-era cookies never accepted
    for (const old of ["elicit_session=999.x", "ratify_session=999.x"]) {
      r = await req("GET", "/s/t1",
        { cookie: old, headers: { "x-csrf-token": "" } });
      expect(r.code).toBe(303);
    }
    // seeded session still valid; authed html no-store
    r = await req("GET", "/s/t1/list", oz);
    expect(r.code).toBe(200);
    expect(r.body).toContain("aaa");
    expect(r.headers.get("cache-control")).toBe("no-store");
    // image click is a lightbox, not a navigation away
    expect(r.body).toContain('class="zoom"');
    expect(r.body).toContain("zoom.classList.add('open')");
    // media is cacheable; authed html is not
    const media = path.join(tmp, "media", "reaction-families", "aa");
    fs.mkdirSync(media, { recursive: true });
    fs.writeFileSync(path.join(media, "a.jpg"), "fake-jpeg");
    r = await req("GET", "/media/reaction-families/aa/a.jpg");
    expect(r.code).toBe(200);
    expect(r.headers.get("cache-control")).toContain("immutable");
  });

  test("tuple kind generalized", async () => {
    // payload validation: type, >=2 members, member field per
    // type, unique valid labels
    for (const bad of [
      { prompt: "q", type: "video",
        members: [{ src: "x" }, { src: "y" }] },
      { prompt: "q", type: "audio",
        members: [{ src: "/media/x/q01-a.mp3" }] },
      { prompt: "q", type: "audio",
        members: [{ src: "/media/x/q01-a.mp3" }, {}] },
      { prompt: "q", type: "text",
        members: [{ text: "one" }, { src: "nope" }] },
      { prompt: "q", type: "audio",
        members: [{ src: "x", label: "a" }, { src: "y", label: "a" }] },
      { prompt: "q", type: "audio",
        members: [{ src: "x", label: "Bad Label" }, { src: "y" }] },
    ]) {
      expect((await req("POST", "/api/sessions", { ...agent, body: {
        id: "t-tuple-bad", title: "x",
        items: [{ kind: "tuple", payload: bad }] } })).code).toBe(400);
    }
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-tuple", title: "ai radar", items: [
        { kind: "tuple", payload: {
          prompt: "which one sounds like ai?", type: "audio",
          track_listen: true,
          members: [{ src: "/media/ai-radar/q01-a.mp3" },
                    { src: "/media/ai-radar/q01-b.mp3" }] } },
        { kind: "tuple", payload: {
          prompt: "which sound like ai?", type: "audio",
          track_listen: true,
          members: [{ src: "/media/ai-radar/q02-a.mp3" },
                    { src: "/media/ai-radar/q02-b.mp3" },
                    { src: "/media/ai-radar/q02-c.mp3" }] } },
        { kind: "tuple", payload: {
          prompt: "which read like ai?", type: "text",
          members: [{ text: "first reply" }, { text: "second reply" },
                    { text: "third reply" }] } },
        { kind: "tuple", payload: {
          prompt: "which look generated?", type: "image",
          members: [{ src: "/media/x/a.jpg" },
                    { src: "/media/x/b.jpg" }] } },
        { kind: "tuple", payload: {
          prompt: "untracked audio", type: "audio",
          members: [{ src: "/media/ai-radar/q03-a.mp3" },
                    { src: "/media/ai-radar/q03-b.mp3" }] } },
      ] } });
    expect(r.code).toBe(201);
    for (const view of ["/s/t-tuple?begin=1", "/s/t-tuple/one"]) {
      r = await req("GET", view, oz);
      expect(r.code).toBe(200);
      expect(r.body).toContain('data-side="a"');
      expect(r.body).toContain('data-side="b"');
      expect(r.body)
        .toContain('type="checkbox" name="selected" value="a"');
      expect(r.body).toContain('name="preset" value="neither"');
      expect(r.body).toContain('name="preset" value="all"');
      expect(r.body).toContain('name="note"');
    }
    r = await req("GET", "/s/t-tuple/list", oz);
    // 3-member tuple labels a/b/c; text and image members render
    // through the same kind
    expect(r.body).toContain('data-side="c"');
    expect(r.body).toContain("first reply");
    expect(r.body).toContain('src="/media/x/a.jpg"');
    // selected must name members only, api and form
    expect((await req("POST", "/api/sessions/t-tuple/responses",
      { ...agent, body: { item_id: "t-tuple-1",
                          value: { selected: ["z"] } } })).code).toBe(400);
    expect((await req("POST", "/api/sessions/t-tuple/responses",
      { ...agent, body: { item_id: "t-tuple-1",
                          value: { choice: "a" } } })).code).toBe(400);
    expect((await req("POST", "/s/t-tuple/respond",
      { ...oz, form: "item_id=t-tuple-1&selected=z" })).code).toBe(400);
    // empty selection via neither preset: answered, distinct from
    // unanswered; no-js listen absent -> zeros
    expect((await req("POST", "/s/t-tuple/respond",
      { ...oz, form: "item_id=t-tuple-2&preset=neither&note=none+of+them" }))
      .code).toBe(303);
    // js-shaped audio answer with listen totals, junk clamped
    r = await req("POST", "/s/t-tuple/respond", { ...oz,
      form: "item_id=t-tuple-1&selected=a&selected=b&note=x"
        + "&listen_a_played_s=42.5&listen_a_plays=2&listen_a_max_pos_s=60"
        + "&listen_b_played_s=999999&listen_b_plays=-3&listen_b_max_pos_s=12.25" });
    expect(r.code).toBe(303);
    // text tuple subset + image tuple all preset, same kind
    expect((await req("POST", "/s/t-tuple/respond",
      { ...oz, form: "item_id=t-tuple-3&selected=a&selected=c" })).code)
      .toBe(303);
    expect((await req("POST", "/s/t-tuple/respond",
      { ...oz, form: "item_id=t-tuple-4&preset=all" })).code).toBe(303);
    // untracked audio: listen submitted anyway is not stored
    expect((await req("POST", "/s/t-tuple/respond",
      { ...oz, form: "item_id=t-tuple-5&selected=a&listen_a_played_s=99" }))
      .code).toBe(303);
    r = await req("GET", "/api/sessions/t-tuple/results", agent);
    const res = JSON.parse(r.body);
    expect(res.progress).toEqual({ answered: 5, total: 5 });
    const v = res.verdicts.map((x) => x.value);
    expect(v[0].selected).toEqual(["a", "b"]); // both
    expect(v[0].listen.a)
      .toEqual({ played_s: 42.5, plays: 2, max_pos_s: 60 });
    expect(v[0].listen.b.played_s).toBe(86400); // clamped
    expect(v[0].listen.b.plays).toBe(0); // clamped
    expect(v[1].selected).toEqual([]); // neither, answered
    expect(v[1].listen.c.played_s).toBe(0);
    expect(v[2]).toEqual({ selected: ["a", "c"] }); // no listen, text
    expect(v[3]).toEqual({ selected: ["a", "b"] });
    expect(v[4]).toEqual({ selected: ["a"] }); // no listen, untracked
    // re-answer without replaying: listen survives; api smaller
    // listen merges by max, never shrinks
    expect((await req("POST", "/s/t-tuple/respond",
      { ...oz, form: "item_id=t-tuple-1&selected=a&note=y" })).code)
      .toBe(303);
    expect((await req("POST", "/api/sessions/t-tuple/responses",
      { ...agent, body: { item_id: "t-tuple-1", value: {
        selected: [],
        listen: { a: { played_s: 50, plays: 1, max_pos_s: 55 },
                  b: { played_s: "junk", plays: true } } } } })).code)
      .toBe(200);
    r = await req("GET", "/api/sessions/t-tuple/results", agent);
    const v1 = JSON.parse(r.body).verdicts[0].value;
    expect(v1.selected).toEqual([]);
    expect(v1.listen.a).toEqual({ played_s: 50, plays: 2, max_pos_s: 60 });
    expect(v1.listen.b.max_pos_s).toBe(12.25);
    // saved state: checkbox checked + member marked, not
    // color-only; hidden fields carry listen totals across reloads
    await req("POST", "/s/t-tuple/respond",
              { ...oz, form: "item_id=t-tuple-1&selected=b" });
    r = await req("GET", "/s/t-tuple/list", oz);
    expect(r.body).toContain('class="member sel"');
    expect(r.body).toMatch(
      /type="checkbox" name="selected" value="b" checked/);
    expect(r.body).toContain('name="listen_a_played_s" value="50.0"');
    // tracked players show listened time; untracked have no
    // listen fields or tracking attribute at all
    expect(r.body).toContain('data-listened-for="a">0:50<');
    expect(r.body.split("data-track-listen=1").length - 1)
      .toBe(5); // 2+3 tracked, untracked none
    expect(r.body).not.toContain('listen_a_played_s" value="99');
    // tracker js present: seek cannot inflate (wall-clock cap)
    expect(r.body).toContain("Math.min(delta,wall+0.25)");
    expect(r.body).toContain("audio[data-side]");
  });

  test("listen tracking flush preserves answer", async () => {
    // regression 2026-12-24: oz listened on iphone (waveforms
    // moved) but every saved listen value was zeros. mechanism:
    // HTMLMediaElement is not form-associated, so audio.form is
    // undefined and writeListen() always bailed before touching
    // the hidden fields. tracker must find its form via closest().
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-listen", title: "listen flush", items: [
        { kind: "tuple", payload: {
          prompt: "which one sounds like ai?", type: "audio",
          track_listen: true,
          members: [{ src: "/media/x/q01-a.mp3" },
                    { src: "/media/x/q01-b.mp3" }] } },
        { kind: "tuple", payload: {
          prompt: "which one sounds like ai?", type: "audio",
          track_listen: true,
          members: [{ src: "/media/x/q02-a.mp3" },
                    { src: "/media/x/q02-b.mp3" }] } },
      ] } });
    expect(r.code).toBe(201);
    r = await req("GET", "/s/t-listen/list", oz);
    expect(r.code).toBe(200);
    expect(r.body).not.toContain("a.form");
    expect(r.body).toContain("closest('form')");
    // robust flush hooks: pause/ended save, periodic + hide flush
    expect(r.body).toContain("saveListen");
    expect(r.body).toContain("visibilitychange");
    expect(r.body).toContain("pagehide");
    // listen-only flush before any answer: totals save, but the
    // item is not answered (no fake neither) and one-by-one
    // still presents it
    r = await req("POST", "/s/t-listen/respond", { ...oz,
      headers: { "x-elicit-ajax": "1" },
      form: "item_id=t-listen-1&listen_only=1"
        + "&listen_a_played_s=31.5&listen_a_plays=1&listen_a_max_pos_s=31.5"
        + "&listen_b_played_s=12&listen_b_plays=1&listen_b_max_pos_s=40" });
    expect(r.code).toBe(200);
    expect(JSON.parse(r.body).progress).toEqual({ answered: 0, total: 2 });
    r = await req("GET", "/api/sessions/t-listen/results", agent);
    let res = JSON.parse(r.body);
    expect(res.progress).toEqual({ answered: 0, total: 2 });
    const v = res.verdicts[0].value;
    expect(v).not.toHaveProperty("selected");
    expect(v.listen.a.played_s).toBe(31.5);
    r = await req("GET", "/s/t-listen/one", oz);
    expect(r.body).toContain('id="t-listen-1"');
    // restore on reload: hidden fields seed the tracker, listened
    // time re-renders, furthest marker state seeds from max_pos
    expect(r.body).toContain('name="listen_a_played_s" value="31.5"');
    expect(r.body).toContain('name="listen_b_max_pos_s" value="40.0"');
    expect(r.body).toContain('data-listened-for="a">0:31<');
    expect(r.body).toContain("maxPos:num(fd.max_pos_s)");
    // answer, then a later listen-only flush (even one carrying
    // stale selected/note fields) preserves selection + note and
    // merges listen by max
    expect((await req("POST", "/s/t-listen/respond",
      { ...oz, form: "item_id=t-listen-1&selected=b&note=keep+me" })).code)
      .toBe(303);
    r = await req("POST", "/s/t-listen/respond", { ...oz,
      headers: { "x-elicit-ajax": "1" },
      form: "item_id=t-listen-1&listen_only=1&selected=a&note=stale"
        + "&listen_a_played_s=20&listen_a_plays=1&listen_a_max_pos_s=20"
        + "&listen_b_played_s=55&listen_b_plays=2&listen_b_max_pos_s=55" });
    expect(r.code).toBe(200);
    expect(JSON.parse(r.body).progress).toEqual({ answered: 1, total: 2 });
    // api listen-only value (no selected) preserves too
    expect((await req("POST", "/api/sessions/t-listen/responses",
      { ...agent, body: { item_id: "t-listen-1", value: {
        listen: { a: { played_s: 44, plays: 2, max_pos_s: 44 } } } } }))
      .code).toBe(200);
    r = await req("GET", "/api/sessions/t-listen/results", agent);
    res = JSON.parse(r.body);
    expect(res.progress).toEqual({ answered: 1, total: 2 });
    expect(res.verdicts[0].value.selected).toEqual(["b"]);
    expect(res.verdicts[0].note).toBe("keep me");
    const listen = res.verdicts[0].value.listen;
    expect(listen.a).toEqual({ played_s: 44, plays: 2, max_pos_s: 44 });
    expect(listen.b).toEqual({ played_s: 55, plays: 2, max_pos_s: 55 });
  });

  test("tuple waveform peaks", async () => {
    // peaks validation: audio only, 2-400 finite numbers
    for (const bad of [
      { prompt: "q", type: "audio", members: [
        { src: "x", peaks: [0.5] }, { src: "y" }] },
      { prompt: "q", type: "audio", members: [
        { src: "x", peaks: Array(401).fill(0.1) }, { src: "y" }] },
      { prompt: "q", type: "audio", members: [
        { src: "x", peaks: [0.1, "loud"] }, { src: "y" }] },
      { prompt: "q", type: "text", members: [
        { text: "x", peaks: [0.1, 0.2] }, { text: "y" }] },
    ]) {
      expect((await req("POST", "/api/sessions", { ...agent, body: {
        id: "t-wave-bad", title: "x",
        items: [{ kind: "tuple", payload: bad }] } })).code).toBe(400);
    }
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-wave", title: "wave", items: [
        { kind: "tuple", payload: {
          prompt: "which one sounds like ai?", type: "audio",
          track_listen: true,
          members: [
            { src: "/media/ai-radar/q01-a.mp3",
              peaks: [0.1, 2.5, -1, 0.9] }, // clamped in render
            { src: "/media/ai-radar/q01-b.mp3" }] } },
      ] } });
    expect(r.code).toBe(201);
    r = await req("GET", "/s/t-wave/list", oz);
    expect(r.code).toBe(200);
    // waveform only for the member with peaks; plain player fallback
    expect(r.body.split('class="wave"').length - 1).toBe(1);
    expect(r.body).toContain('data-wave-for="a"');
    expect(r.body).toContain('data-peaks="[0.1, 1.0, 0.0, 0.9]"');
    expect(r.body).toContain('data-time-for="a"');
    expect(r.body).toContain('role="slider"');
    expect(r.body.split("<audio").length - 1).toBe(2);
    // progress fill + playhead + seek js present
    expect(r.body).toContain("canvas.wave");
    expect(r.body).toContain("seekTo");
  });

  test("peaks tool", () => {
    const file = path.join(tmp, "tone.wav");
    const samples = new Int16Array(8000);
    for (let i = 0; i < 8000; i++) { // 0.5s quiet, 0.5s loud
      const amp = i < 4000 ? 1000 : 20000;
      samples[i] = Math.trunc(amp * Math.sin(i / 10));
    }
    const data = Buffer.from(samples.buffer);
    const header = Buffer.alloc(44);
    header.write("RIFF", 0); header.writeUInt32LE(36 + data.length, 4);
    header.write("WAVEfmt ", 8); header.writeUInt32LE(16, 16);
    header.writeUInt16LE(1, 20); header.writeUInt16LE(1, 22);
    header.writeUInt32LE(8000, 24); header.writeUInt32LE(16000, 28);
    header.writeUInt16LE(2, 32); header.writeUInt16LE(16, 34);
    header.write("data", 36); header.writeUInt32LE(data.length, 40);
    fs.writeFileSync(file, Buffer.concat([header, data]));
    const got = computePeaks(file, 10);
    expect(got.length).toBe(10);
    expect(got.every((p) => p >= 0 && p <= 1)).toBe(true);
    expect(Math.max(...got.slice(0, 5))).toBeLessThan(0.2);
    expect(Math.min(...got.slice(5))).toBeGreaterThan(0.8);
    expect(Math.max(...got)).toBe(1);
  });

  test("audio media gated and range", async () => {
    const media = path.join(tmp, "media", "ai-radar");
    fs.mkdirSync(media, { recursive: true });
    const payload = "0123456789".repeat(10); // 100 bytes
    fs.writeFileSync(path.join(media, "q01-a.mp3"), payload);
    fs.writeFileSync(path.join(media, "q01-b.m4a"), payload);
    // unauth audio refused; images keep public behavior
    expect((await req("GET", "/media/ai-radar/q01-a.mp3")).code).toBe(401);
    expect((await req("GET", "/media/ai-radar/q01-b.m4a")).code).toBe(401);
    // agent bearer: full + range shapes
    let r = await req("GET", "/media/ai-radar/q01-a.mp3", agent);
    expect([r.code, r.body.length]).toEqual([200, 100]);
    expect(r.headers.get("content-type")).toBe("audio/mpeg");
    expect(r.headers.get("accept-ranges")).toBe("bytes");
    expect(r.headers.get("cache-control")).toContain("private");
    r = await req("GET", "/media/ai-radar/q01-a.mp3",
      { ...agent, headers: { range: "bytes=10-19" } });
    expect(r.code).toBe(206);
    expect(r.body).toBe("0123456789");
    expect(r.headers.get("content-range")).toBe("bytes 10-19/100");
    expect(r.headers.get("content-length")).toBe("10");
    r = await req("GET", "/media/ai-radar/q01-a.mp3",
      { ...agent, headers: { range: "bytes=90-" } });
    expect([r.code, r.body.length]).toEqual([206, 10]);
    expect(r.headers.get("content-range")).toBe("bytes 90-99/100");
    r = await req("GET", "/media/ai-radar/q01-a.mp3",
      { ...agent, headers: { range: "bytes=-5" } });
    expect([r.code, r.body]).toEqual([206, "56789"]);
    expect(r.headers.get("content-range")).toBe("bytes 95-99/100");
    // end past eof clamps; unsatisfiable -> 416 with */size
    r = await req("GET", "/media/ai-radar/q01-a.mp3",
      { ...agent, headers: { range: "bytes=95-9999" } });
    expect([r.code, r.body.length]).toEqual([206, 5]);
    expect(r.headers.get("content-range")).toBe("bytes 95-99/100");
    r = await req("GET", "/media/ai-radar/q01-a.mp3",
      { ...agent, headers: { range: "bytes=100-" } });
    expect(r.code).toBe(416);
    expect(r.headers.get("content-range")).toBe("bytes */100");
    // oz cookie works too; traversal still refused, even encoded
    expect((await req("GET", "/media/ai-radar/q01-a.mp3", oz)).code)
      .toBe(200);
    expect((await req("GET", "/media/../t.db", agent)).code).toBe(404);
    expect((await req("GET", "/media/%2e%2e/t.db", agent)).code).toBe(404);
    expect((await req("GET", "/media/ai-radar/q01-a.txt", agent)).code)
      .toBe(404);
    // range math unit-level
    expect(app.parseRange(null, 100)).toBeNull();
    expect(app.parseRange("bytes=0-1,5-6", 100)).toBeNull();
    expect(app.parseRange("nonsense", 100)).toBeNull();
    expect(app.parseRange("bytes=-200", 100)).toEqual([0, 99]);
    expect(() => app.parseRange("bytes=50-40", 100)).toThrow();
    expect(() => app.parseRange("bytes=-0", 100)).toThrow();
  });

  test("tuple record code engagement", async () => {
    for (const bad of [
      { prompt: "q", type: "record",
        members: [{ record: { a: 1 } }, { text: "x" }] },
      { prompt: "q", type: "code",
        members: [{ code: "x=1" }, {}] },
      { prompt: "q", type: "code", track_engagement: "yes",
        members: [{ code: "x" }, { diff: "+y" }] },
    ]) {
      expect((await req("POST", "/api/sessions", { ...agent, body: {
        id: "t-rc-bad", title: "x",
        items: [{ kind: "tuple", payload: bad }] } })).code).toBe(400);
    }
    const longText = "word ".repeat(200);
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-rc", title: "rc", items: [
        { kind: "tuple", payload: {
          prompt: "which record is real?", type: "record",
          track_engagement: true,
          members: [{ record: { name: "alpha", score: 3,
                                meta: { src: "x" } } },
                    { record: { name: "beta", score: 9 } }] } },
        { kind: "tuple", payload: {
          prompt: "which diff is safe?", type: "code",
          members: [{ diff: "-old\n+new", path: "a.py" },
                    { code: "x = 1", lang: "python" }] } },
        { kind: "tuple", payload: {
          prompt: "which reads human?", type: "text",
          track_engagement: true,
          members: [{ text: longText }, { text: "short" }] } },
      ] } });
    expect(r.code).toBe(201);
    r = await req("GET", "/s/t-rc/list", oz);
    expect(r.code).toBe(200);
    expect(r.body).toContain("<dt>name</dt><dd>alpha</dd>");
    expect(r.body).toContain("expand meta");
    expect(r.body).toContain('<span class="del">-old</span>');
    expect(r.body).toContain('<span class="add">+new</span>');
    expect(r.body).toContain("expand full text");
    expect(r.body).toContain('data-engage="a"');
    expect(r.body).toContain('data-viewed-for="a">0:00<');
    // engagement stored clamped, merged by max, stripped when untracked
    expect((await req("POST", "/s/t-rc/respond", { ...oz,
      form: "item_id=t-rc-1&selected=a&engage_a_dwell_s=12.5"
        + "&engage_a_expands=2&engage_a_max_frac=1.7"
        + "&engage_b_dwell_s=-5" })).code).toBe(303);
    expect((await req("POST", "/api/sessions/t-rc/responses",
      { ...agent, body: { item_id: "t-rc-1", value: {
        selected: ["b"],
        engagement: { a: { dwell_s: 3, expands: 5,
                           max_frac: 0.5 } } } } })).code).toBe(200);
    expect((await req("POST", "/api/sessions/t-rc/responses",
      { ...agent, body: { item_id: "t-rc-2", value: {
        selected: ["a"],
        engagement: { a: { dwell_s: 99 } } } } })).code).toBe(200);
    r = await req("GET", "/api/sessions/t-rc/results", agent);
    const v = JSON.parse(r.body).verdicts.map((x) => x.value);
    expect(v[0].engagement.a)
      .toEqual({ dwell_s: 12.5, expands: 5, max_frac: 1 });
    expect(v[0].engagement.b.dwell_s).toBe(0);
    expect(v[1]).not.toHaveProperty("engagement");
  });

  test("front matter once", async () => {
    // welcome once, then question screens never replicate the
    // explanation: purpose/decision live in welcome + collapsed
    // about + session list only.
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-front", title: "front session",
      purpose: "why this exists", decision_rule: "majority rules",
      items: [{ id: "t-front-1", kind: "verdict",
                payload: { prompt: "ok?", options: ["yes", "no"] } }] } });
    expect(r.code).toBe(201);
    r = await req("GET", "/s/t-front", oz);
    expect(r.code).toBe(200);
    expect(r.body).toContain("why this exists");
    expect(r.body).toContain('href="/s/t-front?begin=1"');
    expect(r.body).not.toContain('name="choice"');
    r = await req("GET", "/s/t-front?begin=1", oz);
    expect(r.code).toBe(200);
    expect(r.body).toContain('name="choice"');
    expect(r.headers.getSetCookie().join(" "))
      .toContain("elicit_seen_t-front=1");
    // explanation only inside collapsed about, no heading block
    expect(r.body).not.toContain("<h1>");
    const about = r.body.split('<details class="about">')[1]
      .split("</details>")[0];
    expect(about).toContain("why this exists");
    expect(r.body.split("why this exists").length - 1).toBe(1);
    // seen cookie: straight to questions, no welcome again
    r = await req("GET", "/s/t-front",
      { cookie: COOKIE + "; elicit_seen_t-front=1" });
    expect(r.body).toContain('name="choice"');
    expect(r.body).not.toContain('class="welcome"');
    // list view: same rule
    r = await req("GET", "/s/t-front/list", oz);
    expect(r.body).not.toContain("<h1>");
    expect(r.body.split("why this exists").length - 1).toBe(1);
  });

  test("ansi verdict keyboard", async () => {
    // ansi/mirc burst rendered as appeared, blind binary, a/c keys
    let r = await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-ansi", title: "ansi", items: [{
        id: "t-ansi-1", kind: "verdict",
        payload: { prompt: "art or chat?",
                   options: ["art", "chat"],
                   keys: { art: "a", chat: "c" },
                   context: "#tcpdirect <nick> 2026-12-27",
                   ansi_lines: ["\x0376,30▍ \x02bold\x0f plain",
                                "\x1b[31mred\x1b[0m <script>"] } }] } });
    expect(r.code).toBe(201);
    r = await req("GET", "/s/t-ansi?begin=1", oz);
    expect(r.code).toBe(200);
    expect(r.body).toContain('class="ansi"');
    expect(r.body).toContain("#ff9c9c"); // extended mirc 76 fg
    expect(r.body).toContain("background:#747400"); // extended 30 bg
    expect(r.body).toContain("font-weight:bold");
    expect(r.body).toContain('data-key="a"');
    expect(r.body).toContain('data-key="c"');
    expect(r.body).toContain("#tcpdirect &lt;nick&gt;");
    expect(r.body.split('class="ansi"')[1].split("</pre>")[0])
      .not.toContain("<script>");
    expect(r.body).not.toContain("\x03");
    // bad ansi_lines refused
    expect((await req("POST", "/api/sessions", { ...agent, body: {
      id: "t-ansi-bad", title: "x", items: [{
        kind: "verdict", payload: { ansi_lines: "nope" } }] } })).code)
      .toBe(400);
  });
});
