// groups_session refresh test — javascript/bun port of
// tests/test_groups_session.py (oz 2026-12-31 python->js port).
import { describe, test, expect } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as gs from "../tools/groups_session.js";

function fixture(tmp) {
  // one family per kind, big enough for a full 12-sample, plus a
  // second character family so the fresh tranche has somewhere to go
  const fams = [];
  const arts = [];
  const specs = [["alpha", "character", 30], ["beta", "character", 20],
                 ["gamma", "aesthetic", 25], ["delta", "register", 15],
                 ["gone", "source", 14]];
  for (const [name, kind, size] of specs) {
    const members = Array.from({ length: size },
                               (_, i) => `${name}-${i}`);
    fams.push({ family: name, kind, members, size });
    for (const m of members) {
      arts.push({ id: m, thumbnail: `thumbs/ab/${m}.jpg` });
    }
  }
  fs.writeFileSync(path.join(tmp, "families.json"), JSON.stringify(
    { generated_at: "2026-12-23T00:00:00+00:00", families: fams }));
  fs.writeFileSync(path.join(tmp, "classified-catalog.json"),
                   JSON.stringify({ archetypes: arts }));
}

function priorItem(family, kind, response, size = 10) {
  return { id: `groups-families-1-${family}`, kind: "image-verdict",
    response,
    payload: { prompt: `is this one group? ${family}`,
               images: ["/media/reaction-families/ab/x.jpg"],
               options: gs.OPTIONS, family,
               family_kind: kind, family_size: size,
               provenance: { pool_generated_at: "old" } } };
}

describe("groups_session refresh", () => {
  test("carry unanswered, exclude answered", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "elicit-groups-"));
    fixture(tmp);
    const prior = { id: "groups-families-1", items: [
      priorItem("alpha", "character", { value: { choice: "group-right" } }),
      priorItem("gamma", "aesthetic", null),
      priorItem("vanished", "source", null),
    ] };
    const [session, manifest] = gs.buildRefresh(
      tmp, prior, "groups-families-2");
    const fams = session.items.map(
      (i) => [i.payload.family, i.payload.family_kind]);
    // carried first: gamma rebuilt at current size, vanished
    // verbatim + labeled out of pool
    expect(fams.slice(0, 2)).toEqual(
      [["gamma", "aesthetic"], ["vanished", "source"]]);
    expect(session.items[0].payload.family_size).toBe(25);
    expect(session.items[1].payload.prompt)
      .toContain("no longer in the current pool");
    // answered alpha never re-asked; fresh tranche draws the
    // remaining families, stratified, same options
    expect(fams).not.toContainEqual(["alpha", "character"]);
    expect(fams).toContainEqual(["beta", "character"]);
    expect(session.items.every(
      (i) => JSON.stringify(i.payload.options)
        === JSON.stringify(gs.OPTIONS))).toBe(true);
    expect(session.purpose).toContain("1/3 answered");
    expect(manifest.length).toBeGreaterThan(0);
  });
});
