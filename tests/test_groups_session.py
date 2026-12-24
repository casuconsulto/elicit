import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import groups_session as gs


def fixture(tmp):
    # one family per kind, big enough for a full 12-sample, plus a
    # second character family so the fresh tranche has somewhere to go
    fams, arts = [], []
    specs = [("alpha", "character", 30), ("beta", "character", 20),
             ("gamma", "aesthetic", 25), ("delta", "register", 15),
             ("gone", "source", 14)]
    for name, kind, size in specs:
        members = [f"{name}-{i}" for i in range(size)]
        fams.append({"family": name, "kind": kind, "members": members,
                     "size": size})
        arts += [{"id": m, "thumbnail": f"thumbs/ab/{m}.jpg"}
                 for m in members]
    json.dump({"generated_at": "2026-12-23T00:00:00+00:00",
               "families": fams}, open(tmp + "/families.json", "w"))
    json.dump({"archetypes": arts},
              open(tmp + "/classified-catalog.json", "w"))


def prior_item(family, kind, response, size=10):
    return {"id": f"groups-families-1-{family}", "kind": "image-verdict",
            "response": response,
            "payload": {"prompt": f"is this one group? {family}",
                        "images": ["/media/reaction-families/ab/x.jpg"],
                        "options": gs.OPTIONS, "family": family,
                        "family_kind": kind, "family_size": size,
                        "provenance": {"pool_generated_at": "old"}}}


class Refresh(unittest.TestCase):
    def test_carry_unanswered_exclude_answered(self):
        with tempfile.TemporaryDirectory() as tmp:
            fixture(tmp)
            prior = {"id": "groups-families-1", "items": [
                prior_item("alpha", "character",
                           {"value": {"choice": "group-right"}}),
                prior_item("gamma", "aesthetic", None),
                prior_item("vanished", "source", None),
            ]}
            session, manifest = gs.build_refresh(
                tmp, prior, "groups-families-2")
            fams = [(i["payload"]["family"],
                     i["payload"]["family_kind"])
                    for i in session["items"]]
            # carried first: gamma rebuilt at current size, vanished
            # verbatim + labeled out of pool
            self.assertEqual(fams[:2], [("gamma", "aesthetic"),
                                        ("vanished", "source")])
            self.assertEqual(session["items"][0]["payload"]
                             ["family_size"], 25)
            self.assertIn("no longer in the current pool",
                          session["items"][1]["payload"]["prompt"])
            # answered alpha never re-asked; fresh tranche draws the
            # remaining families, stratified, same options
            self.assertNotIn(("alpha", "character"), fams)
            self.assertIn(("beta", "character"), fams)
            self.assertTrue(all(
                i["payload"]["options"] == gs.OPTIONS
                for i in session["items"]))
            self.assertIn("1/3 answered", session["purpose"])
            self.assertTrue(manifest)


if __name__ == "__main__":
    unittest.main()
