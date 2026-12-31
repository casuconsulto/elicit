#!/usr/bin/env bun
// materialize a reaction-prosthesis family-verdict session
// (pool+sampler).
//
// pool: families.json {generated_at, families[{family,kind,
// members,size}]} plus classified-catalog.json for member id ->
// thumbnail path. sampler: largest families first within each
// kind, quotas weighted toward the big kinds so character
// families are not drowned by mega attribute families; members
// sampled deterministically by sha256(seed:member). writes
// session json + a thumb copy manifest (src<TAB>media-relpath).
// images themselves never enter git; they ship to the box media
// dir.
//
// refresh mode (--prior session-export.json --session-id ID):
// carries the prior session's unanswered items (rebuilt from the
// current pool when the family still exists, original payload
// verbatim when it does not), then a new stratified tranche,
// same quotas, largest-first per kind, excluding every family
// that was in the prior session — answered verdicts are never
// re-asked. no creation-time pool snapshot is retained, so "new"
// means not in the prior session, drawn from the current pool;
// the purpose text says so plainly instead of claiming a diff
// that cannot be proven.
//
// javascript/bun port of tools/groups_session.py
// (oz 2026-12-31 python->js port); sampler output identical
// (same sha256 ranking, quotas, ordering, purpose text).
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const QUOTAS = { character: 32, aesthetic: 20, register: 12,
  source: 12, composition: 8, format: 6, era: 6 }; // 96 items total
export const SEED = "20261222";
export const MEMBERS_PER_ITEM = 12;
export const OPTIONS = ["group-right", "split", "merge-note"];

// python dict repr for the purpose text: {'character': 32, ...}
function quotasRepr() {
  return "{" + Object.entries(QUOTAS)
    .map(([k, v]) => `'${k}': ${v}`).join(", ") + "}";
}

export function memberSample(members, n = MEMBERS_PER_ITEM) {
  const ranked = [...members].sort((a, b) => {
    const ha = crypto.createHash("sha256")
      .update(`${SEED}:${a}`).digest("hex");
    const hb = crypto.createHash("sha256")
      .update(`${SEED}:${b}`).digest("hex");
    return ha < hb ? -1 : ha > hb ? 1 : 0;
  });
  return ranked.slice(0, n);
}

export function loadPool(collection) {
  const pool = JSON.parse(fs.readFileSync(
    path.join(collection, "families.json"), "utf8"));
  const catalog = JSON.parse(fs.readFileSync(
    path.join(collection, "classified-catalog.json"), "utf8"));
  const thumb = {};
  for (const a of catalog.archetypes) thumb[a.id] = a.thumbnail;
  return [pool, thumb];
}

export function makeItem(collection, thumb, pool, f,
                         promptNote = "", provenance = null) {
  const sample = memberSample(f.members.filter((m) => m in thumb));
  const urls = [];
  const manifest = [];
  for (const m of sample) {
    const rel = thumb[m]; // thumbs/xx/<hash>.jpg in the collection
    const mediaRel = "reaction-families/" + rel.slice("thumbs/".length);
    urls.push("/media/" + mediaRel);
    manifest.push([path.join(collection, rel), mediaRel]);
  }
  const prov = { pool: "reaction-prosthesis-collection/families.json",
    pool_generated_at: pool.generated_at,
    sampler: "largest-first per kind, quotas "
      + `${quotasRepr()}, member sha256 seed ${SEED}, `
      + `${MEMBERS_PER_ITEM}/item` };
  Object.assign(prov, provenance || {});
  const item = { kind: "image-verdict", payload: {
    prompt: `is this one group? ${f.family} — ${f.kind}, `
      + `${f.size} members, showing ${sample.length} sampled. `
      + "group-right if it holds together, split if it is "
      + "really several groups, merge-note if it belongs "
      + "with another group (say which in the note)."
      + promptNote,
    images: urls,
    alt: `sampled member of ${f.family}`,
    options: OPTIONS,
    family: f.family, family_kind: f.kind,
    family_size: f.size, members_sampled: sample,
    provenance: prov } };
  return [item, manifest];
}

export function interleave(picked) {
  // interleave kinds round-robin so a partial run still covers
  // all kinds
  const byKind = {};
  for (const k of Object.keys(QUOTAS)) {
    byKind[k] = picked.filter((f) => f.kind === k);
  }
  const ordered = [];
  while (Object.values(byKind).some((v) => v.length)) {
    for (const k of Object.keys(QUOTAS)) {
      if (byKind[k].length) ordered.push(byKind[k].shift());
    }
  }
  return ordered;
}

export function stratified(fams, exclude = new Set()) {
  const picked = [];
  for (const [kind, quota] of Object.entries(QUOTAS)) {
    const top = fams
      .filter((f) => f.kind === kind
        && !exclude.has(`${f.family}\0${kind}`))
      .sort((a, b) => (b.size - a.size)
        || (a.family < b.family ? -1 : a.family > b.family ? 1 : 0))
      .slice(0, quota);
    picked.push(...top);
  }
  return picked;
}

export const DECISION_RULE =
  "per family: group-right = keep as one group; "
  + "split = break apart; merge-note = fold into "
  + "another group named in the note. verdicts feed "
  + "the next grouping pass; unanswered families "
  + "stay as derived.";

export function build(collection) {
  const [pool, thumb] = loadPool(collection);
  const fams = pool.families;
  const items = [];
  const manifest = [];
  for (const f of interleave(stratified(fams))) {
    const [item, man] = makeItem(collection, thumb, pool, f);
    items.push(item);
    manifest.push(...man);
  }
  const session = {
    id: "groups-families-1",
    title: "reaction families — is this one group?",
    purpose: `eyeball check of the derived families: ${items.length} of `
      + `${fams.length} families, largest first within each kind, `
      + `stratified quotas ${quotasRepr()} so character families are `
      + "not drowned by mega attribute families. each item "
      + `shows ${MEMBERS_PER_ITEM} members sampled `
      + `deterministically (sha256 seed ${SEED}). pool `
      + `families.json generated ${pool.generated_at}. `
      + "stopping halfway is fine; kinds are interleaved so a "
      + "partial run still covers every kind.",
    created_by: "tacitus",
    decision_rule: DECISION_RULE,
    items };
  return [session, manifest];
}

export function buildRefresh(collection, prior, sessionId) {
  // prior: exported session dict (GET /api/sessions/<id>) with
  // items carrying payload.family/family_kind and response
  // (null=unanswered).
  const [pool, thumb] = loadPool(collection);
  const fams = pool.families;
  const byKey = new Map(
    fams.map((f) => [`${f.family}\0${f.kind}`, f]));
  const priorKeys = new Set(prior.items.map(
    (i) => `${i.payload.family}\0${i.payload.family_kind}`));
  const unanswered = prior.items.filter((i) => !i.response);
  const answered = prior.items.length - unanswered.length;

  const carried = [];
  const manifest = [];
  for (const i of unanswered) {
    const p = i.payload;
    const f = byKey.get(`${p.family}\0${p.family_kind}`);
    if (f) {
      const [item, man] = makeItem(
        collection, thumb, pool, f,
        ` carried over unanswered from ${prior.id}; size/sample `
          + "refreshed from the current pool.",
        { carried_from: prior.id,
          prior_item_id: i.id,
          prior_family_size: p.family_size ?? null });
      carried.push(item);
      manifest.push(...man);
    } else {
      // family left the pool (merged/renamed): keep the exact
      // item oz never answered, labeled as such.
      const item = { kind: "image-verdict", payload: { ...p } };
      item.payload.prompt =
        p.prompt + ` carried over unanswered from ${prior.id}; `
        + "this family is no longer in the current pool "
        + "(merged or renamed since).";
      item.payload.provenance = {
        ...(p.provenance || {}),
        carried_from: prior.id, prior_item_id: i.id,
        in_current_pool: false };
      carried.push(item);
    }
  }

  const fresh = [];
  for (const f of interleave(stratified(fams, priorKeys))) {
    const [item, man] = makeItem(
      collection, thumb, pool, f, "",
      { refresh_of: prior.id,
        excluded_prior_families: priorKeys.size });
    fresh.push(item);
    manifest.push(...man);
  }

  // carried first (they are the owed answers), then the fresh
  // interleaved tranche; stopping halfway still covers every
  // kind in the fresh tranche.
  const items = [...carried, ...fresh];
  const session = {
    id: sessionId,
    title: "reaction families — is this one group? (refresh)",
    purpose:
      `refresh of ${prior.id} (${answered}/${prior.items.length} `
      + "answered there; those families are excluded, never "
      + "re-asked). first "
      + `${carried.length} items are its unanswered families `
      + "carried over, sizes/samples refreshed from the current "
      + "pool where the family still exists. then "
      + `${fresh.length} more families not in ${prior.id}, largest `
      + "first within each kind, stratified quotas "
      + `${quotasRepr()}. `
      + "no creation-time pool snapshot was retained, so 'new' "
      + "means not in the prior session and drawn from the current "
      + `pool (${fams.length} families, families.json generated `
      + `${pool.generated_at}), not a proven diff against the `
      + "old pool. each item shows "
      + `${MEMBERS_PER_ITEM} members sampled deterministically `
      + `(sha256 seed ${SEED}). stopping halfway is fine.`,
    created_by: "tacitus",
    decision_rule: DECISION_RULE,
    items };
  return [session, manifest];
}

function expandUser(p) {
  return p.startsWith("~/") ? path.join(os.homedir(), p.slice(2)) : p;
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  const args = { sessionId: "groups-families-2" };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--collection") args.collection = argv[++i];
    else if (argv[i] === "--out") args.out = argv[++i];
    else if (argv[i] === "--manifest") args.manifest = argv[++i];
    else if (argv[i] === "--prior") args.prior = argv[++i];
    else if (argv[i] === "--session-id") args.sessionId = argv[++i];
  }
  if (!args.collection || !args.out || !args.manifest) {
    console.error("usage: groups_session.js --collection DIR "
      + "--out FILE --manifest FILE [--prior FILE] "
      + "[--session-id ID]");
    process.exit(2);
  }
  const collection = expandUser(args.collection);
  let session, manifest;
  if (args.prior) {
    const prior = JSON.parse(
      fs.readFileSync(expandUser(args.prior), "utf8"));
    [session, manifest] = buildRefresh(collection, prior,
                                       args.sessionId);
  } else {
    [session, manifest] = build(collection);
  }
  fs.writeFileSync(args.out, JSON.stringify(session, null, 1));
  const unique = [...new Map(
    manifest.map(([src, rel]) => [`${src}\t${rel}`, [src, rel]]))
    .values()].sort(([a, ar], [b, br]) => a !== b ? (a < b ? -1 : 1) : (ar < br ? -1 : ar > br ? 1 : 0));
  fs.writeFileSync(args.manifest,
    unique.map(([src, rel]) => `${src}\t${rel}\n`).join(""));
  console.log(`${session.items.length} items, `
    + `${unique.length} unique thumbs`);
}
