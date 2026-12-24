#!/usr/bin/env python3
"""materialize a reaction-prosthesis family-verdict session (pool+sampler).

pool: families.json {generated_at, families[{family,kind,members,size}]}
plus classified-catalog.json for member id -> thumbnail path.
sampler: largest families first within each kind, quotas weighted toward
the big kinds so character families are not drowned by mega attribute
families; members sampled deterministically by sha256(seed:member).
writes session json + a thumb copy manifest (src<TAB>media-relpath).
images themselves never enter git; they ship to the box media dir.

refresh mode (--prior session-export.json --session-id ID): carries the
prior session's unanswered items (rebuilt from the current pool when the
family still exists, original payload verbatim when it does not), then a
new stratified tranche, same quotas, largest-first per kind, excluding
every family that was in the prior session — answered verdicts are never
re-asked. no creation-time pool snapshot is retained, so "new" means
not in the prior session, drawn from the current pool; the purpose text
says so plainly instead of claiming a diff that cannot be proven.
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


def load_pool(collection):
    pool = json.load(open(os.path.join(collection, "families.json")))
    catalog = json.load(open(os.path.join(collection,
                                          "classified-catalog.json")))
    thumb = {a["id"]: a["thumbnail"] for a in catalog["archetypes"]}
    return pool, thumb


def make_item(collection, thumb, pool, f, prompt_note="", provenance=None):
    sample = member_sample([m for m in f["members"] if m in thumb])
    urls, manifest = [], []
    for m in sample:
        rel = thumb[m]  # thumbs/xx/<hash>.jpg in the collection
        media_rel = "reaction-families/" + rel[len("thumbs/"):]
        urls.append("/media/" + media_rel)
        manifest.append((os.path.join(collection, rel), media_rel))
    prov = {"pool": "reaction-prosthesis-collection/families.json",
            "pool_generated_at": pool["generated_at"],
            "sampler": "largest-first per kind, quotas "
                       f"{QUOTAS}, member sha256 seed {SEED}, "
                       f"{MEMBERS_PER_ITEM}/item"}
    prov.update(provenance or {})
    item = {"kind": "image-verdict", "payload": {
        "prompt": (f"is this one group? {f['family']} — {f['kind']}, "
                   f"{f['size']} members, showing {len(sample)} sampled. "
                   "group-right if it holds together, split if it is "
                   "really several groups, merge-note if it belongs "
                   "with another group (say which in the note)."
                   + prompt_note),
        "images": urls,
        "alt": f"sampled member of {f['family']}",
        "options": OPTIONS,
        "family": f["family"], "family_kind": f["kind"],
        "family_size": f["size"], "members_sampled": sample,
        "provenance": prov}}
    return item, manifest


def interleave(picked):
    # interleave kinds round-robin so a partial run still covers all kinds
    by_kind = {k: [f for f in picked if f["kind"] == k] for k in QUOTAS}
    ordered = []
    while any(by_kind.values()):
        for k in QUOTAS:
            if by_kind[k]:
                ordered.append(by_kind[k].pop(0))
    return ordered


def stratified(fams, exclude=frozenset()):
    picked = []
    for kind, quota in QUOTAS.items():
        top = sorted((f for f in fams if f["kind"] == kind
                      and (f["family"], kind) not in exclude),
                     key=lambda f: (-f["size"], f["family"]))[:quota]
        picked.extend(top)
    return picked


DECISION_RULE = ("per family: group-right = keep as one group; "
                 "split = break apart; merge-note = fold into "
                 "another group named in the note. verdicts feed "
                 "the next grouping pass; unanswered families "
                 "stay as derived.")


def build(collection):
    pool, thumb = load_pool(collection)
    fams = pool["families"]
    items, manifest = [], []
    for f in interleave(stratified(fams)):
        item, man = make_item(collection, thumb, pool, f)
        items.append(item)
        manifest.extend(man)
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
        "decision_rule": DECISION_RULE,
        "items": items}
    return session, manifest


def build_refresh(collection, prior, session_id):
    """prior: exported session dict (GET /api/sessions/<id>) with items
    carrying payload.family/family_kind and response (null=unanswered)."""
    pool, thumb = load_pool(collection)
    fams = pool["families"]
    by_key = {(f["family"], f["kind"]): f for f in fams}
    prior_keys = {(i["payload"]["family"], i["payload"]["family_kind"])
                  for i in prior["items"]}
    unanswered = [i for i in prior["items"] if not i.get("response")]
    answered = len(prior["items"]) - len(unanswered)

    carried, manifest = [], []
    for i in unanswered:
        p = i["payload"]
        key = (p["family"], p["family_kind"])
        f = by_key.get(key)
        if f is not None:
            item, man = make_item(
                collection, thumb, pool, f,
                prompt_note=(f" carried over unanswered from "
                             f"{prior['id']}; size/sample refreshed "
                             "from the current pool."),
                provenance={"carried_from": prior["id"],
                            "prior_item_id": i["id"],
                            "prior_family_size": p.get("family_size")})
            carried.append(item)
            manifest.extend(man)
        else:
            # family left the pool (merged/renamed): keep the exact
            # item oz never answered, labeled as such.
            item = {"kind": "image-verdict", "payload": dict(p)}
            item["payload"]["prompt"] = (
                p["prompt"] + f" carried over unanswered from "
                f"{prior['id']}; this family is no longer in the "
                "current pool (merged or renamed since).")
            item["payload"]["provenance"] = {
                **p.get("provenance", {}),
                "carried_from": prior["id"], "prior_item_id": i["id"],
                "in_current_pool": False}
            carried.append(item)

    fresh = []
    for f in interleave(stratified(fams, exclude=prior_keys)):
        item, man = make_item(
            collection, thumb, pool, f,
            provenance={"refresh_of": prior["id"],
                        "excluded_prior_families": len(prior_keys)})
        fresh.append(item)
        manifest.extend(man)

    # carried first (they are the owed answers), then the fresh
    # interleaved tranche; stopping halfway still covers every kind
    # in the fresh tranche.
    items = carried + fresh
    session = {
        "id": session_id,
        "title": "reaction families — is this one group? (refresh)",
        "purpose": (
            f"refresh of {prior['id']} ({answered}/{len(prior['items'])} "
            f"answered there; those families are excluded, never "
            f"re-asked). first {len(carried)} items are its unanswered "
            "families carried over, sizes/samples refreshed from the "
            "current pool where the family still exists. then "
            f"{len(fresh)} more families not in {prior['id']}, largest "
            f"first within each kind, stratified quotas {QUOTAS}. "
            "no creation-time pool snapshot was retained, so 'new' "
            "means not in the prior session and drawn from the current "
            f"pool ({len(fams)} families, families.json generated "
            f"{pool['generated_at']}), not a proven diff against the "
            "old pool. each item shows "
            f"{MEMBERS_PER_ITEM} members sampled deterministically "
            f"(sha256 seed {SEED}). stopping halfway is fine."),
        "created_by": "tacitus",
        "decision_rule": DECISION_RULE,
        "items": items}
    return session, manifest


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--collection", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--prior", help="prior session export json "
                    "(GET /api/sessions/<id>); enables refresh mode")
    ap.add_argument("--session-id", default="groups-families-2")
    a = ap.parse_args()
    collection = os.path.expanduser(a.collection)
    if a.prior:
        prior = json.load(open(os.path.expanduser(a.prior)))
        session, manifest = build_refresh(collection, prior,
                                          a.session_id)
    else:
        session, manifest = build(collection)
    json.dump(session, open(a.out, "w"), indent=1)
    with open(a.manifest, "w") as fh:
        for src, rel in sorted(set(manifest)):
            fh.write(f"{src}\t{rel}\n")
    print(f"{len(session['items'])} items, "
          f"{len(set(manifest))} unique thumbs")
