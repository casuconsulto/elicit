#!/usr/bin/env bun
// agent cli: create a session from json, check results.
// token: ~/.config/elicit/agent-token (never printed)
// usage: elicit.js create session.json | results <id> | list
// javascript/bun port of tools/elicit.py (oz 2026-12-31).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const BASE = process.env.ELICIT_URL || process.env.RATIFY_URL
  || "https://elicit.casuconsulto.click";
let tokPath = path.join(os.homedir(), ".config/elicit/agent-token");
if (!fs.existsSync(tokPath)) {
  tokPath = path.join(os.homedir(), ".config/ratify/agent-token");
}
const TOKEN = fs.readFileSync(tokPath, "utf8").trim();

async function call(method, pathname, body = null) {
  const r = await fetch(BASE + pathname, {
    method,
    headers: { authorization: `Bearer ${TOKEN}`,
               "content-type": "application/json" },
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) {
    throw new Error(`${method} ${pathname}: http ${r.status} `
      + (await r.text()).slice(0, 200));
  }
  return r.json();
}

if (import.meta.main) {
  const cmd = process.argv[2];
  if (cmd === "create") {
    const session = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
    const s = await call("POST", "/api/sessions", session);
    console.log(`${BASE}/s/${s.id}`);
  } else if (cmd === "results") {
    console.log(JSON.stringify(
      await call("GET", `/api/sessions/${process.argv[3]}/results`),
      null, 1));
  } else if (cmd === "list") {
    console.log(JSON.stringify(await call("GET", "/api/sessions"),
                               null, 1));
  } else {
    console.error(
      "usage: elicit.js create session.json | results <id> | list");
    process.exit(2);
  }
}
