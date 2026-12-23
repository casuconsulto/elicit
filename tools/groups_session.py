#!/usr/bin/env python3
"""materialize a reaction-prosthesis family-verdict session (pool+sampler).

pool: families.json {generated_at, families[{family,kind,members,size}]}
plus classified-catalog.json for member id -> thumbnail path.
sampler: largest families first within each kind, quotas weighted toward
the big kinds so character families are not drowned by mega attribute
families; members sampled deterministically by sha256(seed:member).
writes session json + a thumb copy manifest (src<TAB>media-relpath).
images themselves never enter git; they ship to the box media dir.
"""
import argparse
import hashlib
import json
import os

QUOTAS = {"character": 32, "aesthetic": 20, "register": 12, "source": 12,
          "composition": 8, "format": 6, "era": 6}  # 96 items total
SEED = "20261222"
MEMBERS_PER_ITEM = 12
OPTIONS = ["group-right", "split", "merge-note"]


def member_sample(members, n=MEMBERS_PER_ITEM):
    ranked = sorted(members, key=lambda m: hashlib.sha256(
        f"{SEED}:{m}".encode()).hexdigest())
    return ranked[:n]


def build(collection):
    pool = json.load(open(os.path.join(collection, "families.json")))
    catalog = json.load(open(os.path.join(collection,
                                          "classified-catalog.json")))
    thumb = {a["id"]: a["thumbnail"] for a in catalog["archetypes"]}
    fams = pool["families"]
    picked = []
    for kind, quota in QUOTAS.items():
        top = sorted((f for f in fams if f["kind"] == kind),
                     key=lambda f: (-f["size"], f["family"]))[:quota]
        picked.extend(top)
    # interleave kinds round-robin so a partial run still covers all kinds
    by_kind = {k: [f for f in picked if f["kind"] == k] for k in QUOTAS}
    ordered = []
    while any(by_kind.values()):
        for k in QUOTAS:
            if by_kind[k]:
                ordered.append(by_kind[k].pop(0))
    items, manifest = [], []
    for f in ordered:
        sample = member_sample(f["members"])
        urls = []
        for m in sample:
            rel = thumb[m]  # thumbs/xx/<hash>.jpg in the collection
            media_rel = "reaction-families/" + rel[len("thumbs/"):]
            urls.append("/media/" + media_rel)
            manifest.append((os.path.join(collection, rel), media_rel))
        items.append({"kind": "image-verdict", "payload": {
            "prompt": (f"is this one group? {f['family']} — {f['kind']}, "
                       f"{f['size']} members, showing {len(sample)} sampled. "
                       "group-right if it holds together, split if it is "
                       "really several groups, merge-note if it belongs "
                       "with another group (say which in the note)."),
            "images": urls,
            "alt": f"sampled member of {f['family']}",
            "options": OPTIONS,
            "family": f["family"], "family_kind": f["kind"],
            "family_size": f["size"], "members_sampled": sample,
            "provenance": {"pool": "reaction-prosthesis-collection/families.json",
                           "pool_generated_at": pool["generated_at"],
                           "sampler": "largest-first per kind, quotas "
                                      f"{QUOTAS}, member sha256 seed {SEED}, "
                                      f"{MEMBERS_PER_ITEM}/item"}}})
    session = {
        "id": "groups-families-1",
        "title": "reaction families — is this one group?",
        "purpose": (f"eyeball check of the derived families: {len(items)} of "
                    f"{len(fams)} families, largest first within each kind, "
                    f"stratified quotas {QUOTAS} so character families are "
                    "not drowned by mega attribute families. each item "
                    f"shows {MEMBERS_PER_ITEM} members sampled "
                    f"deterministically (sha256 seed {SEED}). pool "
                    f"families.json generated {pool['generated_at']}. "
                    "stopping halfway is fine; kinds are interleaved so a "
                    "partial run still covers every kind."),
        "created_by": "tacitus",
        "decision_rule": ("per family: group-right = keep as one group; "
                          "split = break apart; merge-note = fold into "
                          "another group named in the note. verdicts feed "
                          "the next grouping pass; unanswered families "
                          "stay as derived."),
        "items": items}
    return session, manifest


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--collection", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--manifest", required=True)
    a = ap.parse_args()
    session, manifest = build(os.path.expanduser(a.collection))
    json.dump(session, open(a.out, "w"), indent=1)
    with open(a.manifest, "w") as fh:
        for src, rel in sorted(set(manifest)):
            fh.write(f"{src}\t{rel}\n")
    print(f"{len(session['items'])} items, "
          f"{len(set(manifest))} unique thumbs")
