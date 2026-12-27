import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "server"))
os.environ["CASU_UI_PASSCODE_HASH"] = hashlib.sha256(b"test-pass").hexdigest()
os.environ["ELICIT_SECRET"] = "test-secret"
os.environ["ELICIT_AGENT_TOKEN"] = "test-agent-token"
import app  # noqa: E402


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class ElicitTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        app.CFG["db"] = os.path.join(cls.tmp, "t.db")
        app.CFG["root"] = cls.tmp
        app.CFG["channel"] = "prod"
        app.init_db()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    def req(self, method, path, body=None, token=None, cookie=None, form=None,
            headers=None):
        data = None
        headers = dict(headers or {})
        if body is not None:
            data = json.dumps(body).encode()
            headers["content-type"] = "application/json"
        if form is not None:
            data = form.encode()
            headers["content-type"] = "application/x-www-form-urlencoded"
        if token:
            headers["authorization"] = f"Bearer {token}"
        if cookie:
            headers["cookie"] = cookie
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                   data=data, method=method, headers=headers)
        opener = urllib.request.build_opener(NoRedirect)
        try:
            with opener.open(r) as resp:
                return resp.status, resp.read().decode(), resp.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode(), e.headers

    def test_roundtrip(self):
        # unauth api refused
        self.assertEqual(self.req("GET", "/api/sessions")[0], 401)
        # create session (agent)
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token", body={
            "id": "t1", "title": "test session", "purpose": "p",
            "created_by": "tacitus", "decision_rule": "majority",
            "items": [
                {"kind": "pairwise", "payload": {"prompt": "which?", "a": "aaa", "b": "bbb"}},
                {"kind": "verdict", "payload": {"prompt": "right?", "subject": "thing"}},
                {"kind": "rating", "payload": {"prompt": "how good", "min": 1, "max": 5}},
                {"kind": "image-verdict", "payload": {"prompt": "label ok?",
                 "image_url": "https://example.invalid/x.png"}},
                {"kind": "image-verdict", "payload": {"prompt": "one group?",
                 "images": ["/media/reaction-families/aa/a.jpg",
                            "/media/reaction-families/bb/b.jpg"],
                 "options": ["group-right", "split", "merge-note"]}},
            ]})
        self.assertEqual(code, 201, body)
        # duplicate refused, bad kind refused
        self.assertEqual(self.req("POST", "/api/sessions", token="test-agent-token",
                                  body={"id": "t1", "title": "x", "items": [
                                      {"kind": "note", "payload": {}}]})[0], 400)
        self.assertEqual(self.req("POST", "/api/sessions", token="test-agent-token",
                                  body={"id": "t2", "title": "x", "items": [
                                      {"kind": "nope", "payload": {}}]})[0], 400)
        # oz login + static-first ui contains items without js
        code, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        code, body, _ = self.req("GET", "/s/t1/list", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn("aaa", body)
        self.assertIn("prefer a", body)
        # form response (no js path) + api response
        self.req("POST", "/s/t1/respond", cookie=cookie,
                 form="item_id=t1-1&choice=a&note=clear")
        code, body, _ = self.req("POST", "/api/sessions/t1/responses",
                                 token="test-agent-token",
                                 body={"item_id": "t1-2", "value": {"choice": "wrong"}})
        self.assertEqual(code, 200, body)
        # re-answer replaces
        self.req("POST", "/api/sessions/t1/responses", token="test-agent-token",
                 body={"item_id": "t1-1", "value": {"choice": "b"}})
        # done + results
        self.req("POST", "/api/sessions/t1/done", token="test-agent-token", body={})
        code, body, _ = self.req("GET", "/api/sessions/t1/results",
                                 token="test-agent-token")
        res = json.loads(body)
        self.assertEqual(res["status"], "done")
        self.assertEqual(res["progress"], {"answered": 2, "total": 5})
        self.assertEqual(res["verdicts"][0]["value"], {"choice": "b"})
        code, body, _ = self.req("GET", "/healthz")
        self.assertEqual(code, 200)
        health = json.loads(body)
        self.assertEqual(health["service"], "elicit")
        self.assertEqual(health["channel"], "prod")
        # prod login page: canonical og, passcode gate, no dev pill
        code, body, _ = self.req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("elicit", body)
        self.assertIn("passcode", body)
        self.assertIn("https://elicit.casuconsulto.click/assets/og.png", body)
        self.assertNotIn("under development", body)
        self.assertNotIn("ratify.dev", body)
        code, body, _ = self.req("GET", "/s/t1/list", cookie=cookie)
        # member grid renders server-side, options labelled
        self.assertIn('class="grid"', body)
        self.assertIn("group-right", body)
        # media route: image beside db served, traversal + non-image refused
        media = os.path.join(self.tmp, "media", "reaction-families", "aa")
        os.makedirs(media, exist_ok=True)
        open(os.path.join(media, "a.jpg"), "wb").write(b"fake-jpeg")
        code, _, headers = self.req(
            "GET", "/media/reaction-families/aa/a.jpg")
        self.assertEqual(code, 200)
        self.assertEqual(headers["content-type"], "image/jpeg")
        self.assertEqual(self.req("GET", "/media/../t.db")[0], 404)
        self.assertEqual(self.req("GET", "/media/reaction-families/aa/a.txt")[0], 404)

    def test_selected_state_all_kinds(self):
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token", body={
            "id": "t-sel", "title": "selected", "items": [
                {"kind": "pairwise", "payload": {"prompt": "p", "a": "A", "b": "B"}},
                {"kind": "verdict", "payload": {"prompt": "v", "options": ["right", "wrong"]}},
                {"kind": "choice", "payload": {"prompt": "c", "options": ["red", "blue"]}},
                {"kind": "rating", "payload": {"prompt": "r", "min": 1, "max": 5}},
                {"kind": "image-verdict", "payload": {"prompt": "i",
                 "images": ["/media/x.jpg"], "options": ["group-right", "split"]}},
            ]})
        self.assertEqual(code, 201, body)
        _, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        answers = ["item_id=t-sel-1&choice=b", "item_id=t-sel-2&choice=wrong",
                   "item_id=t-sel-3&choice=blue", "item_id=t-sel-4&rating=4",
                   "item_id=t-sel-5&choice=split"]
        for form in answers:
            self.assertEqual(self.req("POST", "/s/t-sel/respond", cookie=cookie,
                                      form=form)[0], 303)
        # empty choice (the ajax submitter bug shape) refused, not counted
        self.assertEqual(self.req("POST", "/s/t-sel/respond", cookie=cookie,
                                  form="item_id=t-sel-1&note=x")[0], 400)
        code, body, _ = self.req("GET", "/s/t-sel/list", cookie=cookie)
        self.assertEqual(code, 200)
        # exactly one selected per item, check marker + aria, not color alone
        self.assertEqual(body.count('class="sel"'), 5)
        self.assertEqual(body.count('aria-pressed="true"'), 5)
        self.assertEqual(body.count('>✓ </span>'), 5)
        for value in ("b", "wrong", "blue", "4", "split"):
            self.assertRegex(body, r'class="sel" name="(?:choice|rating)" value="'
                             + value + r'" aria-pressed="true"')
        # ajax path must capture the clicked submitter into FormData
        self.assertIn("e.submitter", body)
        self.assertIn("fd.set(btn.name,btn.value)", body)
        self.assertIn("markSelected(f,btn)", body)
        # response round trip
        code, body, _ = self.req("GET", "/api/sessions/t-sel/results",
                                 token="test-agent-token")
        res = json.loads(body)
        self.assertEqual(res["progress"], {"answered": 5, "total": 5})
        self.assertEqual([v["value"] for v in res["verdicts"]],
                         [{"choice": "b"}, {"choice": "wrong"},
                          {"choice": "blue"}, {"rating": 4},
                          {"choice": "split"}])


    def test_session_survives_cross_site_arrival_and_back(self):
        # login cookie is Lax: Strict withheld it on cross-site
        # top-level GETs (link tapped in another app), showing a
        # passcode prompt despite a valid session (2026-12-23)
        code, _, headers = self.req("POST", "/login",
                                    form="passcode=test-pass&next=/s/t1")
        self.assertEqual(code, 303)
        self.assertEqual(headers["location"], "/s/t1")
        set_cookie = headers["set-cookie"]
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("Secure", set_cookie)
        self.assertIn("Path=/", set_cookie)
        cookie = set_cookie.split(";")[0]
        # authed page reissues cookie (upgrades old Strict cookie)
        code, body, headers = self.req("GET", "/s/t1", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn("SameSite=Lax", headers["set-cookie"])
        self.assertEqual(headers["cache-control"], "no-store")
        # wrong passcode: form rerendered with next, cookie NOT cleared,
        # existing session still valid afterwards
        code, body, headers = self.req(
            "POST", "/login", cookie=cookie,
            form="passcode=nope&next=/s/t1")
        self.assertEqual(code, 401)
        self.assertIn("wrong passcode", body)
        self.assertIn('name="next" value="/s/t1"', body)
        self.assertIsNone(headers.get("set-cookie"))
        code, body, _ = self.req("GET", "/s/t1/list", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn("aaa", body)
        # unauthed deep link: login carries next back to the session
        code, body, _ = self.req("GET", "/s/t1")
        self.assertEqual(code, 200)
        self.assertIn('name="next" value="/s/t1"', body)
        # open-redirect next refused
        code, _, headers = self.req(
            "POST", "/login", form="passcode=test-pass&next=//evil.example")
        self.assertEqual(headers["location"], "/")
        # image click is a lightbox, not a navigation away
        code, body, _ = self.req("GET", "/s/t1/list", cookie=cookie)
        self.assertIn('class="zoom"', body)
        self.assertIn("zoom.classList.add('open')", body)
        # bfcache-restored login page reloads instead of prompting
        self.assertIn("e.persisted", body)
        # media is cacheable; authed html is not
        media = os.path.join(self.tmp, "media", "reaction-families", "aa")
        os.makedirs(media, exist_ok=True)
        open(os.path.join(media, "a.jpg"), "wb").write(b"fake-jpeg")
        code, _, headers = self.req("GET", "/media/reaction-families/aa/a.jpg")
        self.assertEqual(code, 200)
        self.assertIn("immutable", headers["cache-control"])

    def test_tuple_kind_generalized(self):
        # payload validation: type, >=2 members, member field per type,
        # unique valid labels
        for bad in ({"prompt": "q", "type": "video",
                     "members": [{"src": "x"}, {"src": "y"}]},
                    {"prompt": "q", "type": "audio",
                     "members": [{"src": "/media/x/q01-a.mp3"}]},
                    {"prompt": "q", "type": "audio",
                     "members": [{"src": "/media/x/q01-a.mp3"}, {}]},
                    {"prompt": "q", "type": "text",
                     "members": [{"text": "one"}, {"src": "nope"}]},
                    {"prompt": "q", "type": "audio",
                     "members": [{"src": "x", "label": "a"},
                                 {"src": "y", "label": "a"}]},
                    {"prompt": "q", "type": "audio",
                     "members": [{"src": "x", "label": "Bad Label"},
                                 {"src": "y"}]}):
            self.assertEqual(self.req(
                "POST", "/api/sessions", token="test-agent-token",
                body={"id": "t-tuple-bad", "title": "x", "items": [
                    {"kind": "tuple", "payload": bad}]})[0], 400, bad)
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token", body={
            "id": "t-tuple", "title": "ai radar", "items": [
                {"kind": "tuple", "payload": {
                    "prompt": "which one sounds like ai?", "type": "audio",
                    "track_listen": True,
                    "members": [{"src": "/media/ai-radar/q01-a.mp3"},
                                {"src": "/media/ai-radar/q01-b.mp3"}]}},
                {"kind": "tuple", "payload": {
                    "prompt": "which sound like ai?", "type": "audio",
                    "track_listen": True,
                    "members": [{"src": "/media/ai-radar/q02-a.mp3"},
                                {"src": "/media/ai-radar/q02-b.mp3"},
                                {"src": "/media/ai-radar/q02-c.mp3"}]}},
                {"kind": "tuple", "payload": {
                    "prompt": "which read like ai?", "type": "text",
                    "members": [{"text": "first reply"},
                                {"text": "second reply"},
                                {"text": "third reply"}]}},
                {"kind": "tuple", "payload": {
                    "prompt": "which look generated?", "type": "image",
                    "members": [{"src": "/media/x/a.jpg"},
                                {"src": "/media/x/b.jpg"}]}},
                {"kind": "tuple", "payload": {
                    "prompt": "untracked audio", "type": "audio",
                    "members": [{"src": "/media/ai-radar/q03-a.mp3"},
                                {"src": "/media/ai-radar/q03-b.mp3"}]}}]})
        self.assertEqual(code, 201, body)
        _, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        for view in ("/s/t-tuple?begin=1", "/s/t-tuple/one"):
            code, body, _ = self.req("GET", view, cookie=cookie)
            self.assertEqual(code, 200)
            self.assertIn('data-side="a"', body)
            self.assertIn('data-side="b"', body)
            self.assertIn('type="checkbox" name="selected" value="a"', body)
            self.assertIn('name="preset" value="neither"', body)
            self.assertIn('name="preset" value="all"', body)
            self.assertIn('name="note"', body)
        code, body, _ = self.req("GET", "/s/t-tuple/list", cookie=cookie)
        # 3-member tuple labels a/b/c; text and image members render
        # through the same kind
        self.assertIn('data-side="c"', body)
        self.assertIn("first reply", body)
        self.assertIn('src="/media/x/a.jpg"', body)
        # selected must name members only, api and form
        self.assertEqual(self.req(
            "POST", "/api/sessions/t-tuple/responses", token="test-agent-token",
            body={"item_id": "t-tuple-1", "value": {"selected": ["z"]}})[0], 400)
        self.assertEqual(self.req(
            "POST", "/api/sessions/t-tuple/responses", token="test-agent-token",
            body={"item_id": "t-tuple-1", "value": {"choice": "a"}})[0], 400)
        self.assertEqual(self.req(
            "POST", "/s/t-tuple/respond", cookie=cookie,
            form="item_id=t-tuple-1&selected=z")[0], 400)
        # empty selection via neither preset: answered, distinct from
        # unanswered; no-js listen absent -> zeros
        self.assertEqual(self.req(
            "POST", "/s/t-tuple/respond", cookie=cookie,
            form="item_id=t-tuple-2&preset=neither&note=none+of+them")[0], 303)
        # js-shaped audio answer with listen totals, junk clamped
        code, body, _ = self.req(
            "POST", "/s/t-tuple/respond", cookie=cookie,
            form="item_id=t-tuple-1&selected=a&selected=b&note=x"
                 "&listen_a_played_s=42.5&listen_a_plays=2&listen_a_max_pos_s=60"
                 "&listen_b_played_s=999999&listen_b_plays=-3&listen_b_max_pos_s=12.25")
        self.assertEqual(code, 303)
        # text tuple subset + image tuple all preset, same kind
        self.assertEqual(self.req(
            "POST", "/s/t-tuple/respond", cookie=cookie,
            form="item_id=t-tuple-3&selected=a&selected=c")[0], 303)
        self.assertEqual(self.req(
            "POST", "/s/t-tuple/respond", cookie=cookie,
            form="item_id=t-tuple-4&preset=all")[0], 303)
        # untracked audio: listen submitted anyway is not stored
        self.assertEqual(self.req(
            "POST", "/s/t-tuple/respond", cookie=cookie,
            form="item_id=t-tuple-5&selected=a&listen_a_played_s=99")[0], 303)
        code, body, _ = self.req("GET", "/api/sessions/t-tuple/results",
                                 token="test-agent-token")
        res = json.loads(body)
        self.assertEqual(res["progress"], {"answered": 5, "total": 5})
        v = [x["value"] for x in res["verdicts"]]
        self.assertEqual(v[0]["selected"], ["a", "b"])   # both
        self.assertEqual(v[0]["listen"]["a"],
                         {"played_s": 42.5, "plays": 2, "max_pos_s": 60.0})
        self.assertEqual(v[0]["listen"]["b"]["played_s"], 86400)  # clamped
        self.assertEqual(v[0]["listen"]["b"]["plays"], 0)         # clamped
        self.assertEqual(v[1]["selected"], [])           # neither, answered
        self.assertEqual(v[1]["listen"]["c"]["played_s"], 0)
        self.assertEqual(v[2], {"selected": ["a", "c"]})  # no listen, text
        self.assertEqual(v[3], {"selected": ["a", "b"]})
        self.assertEqual(v[4], {"selected": ["a"]})  # no listen, untracked
        # re-answer without replaying: listen survives; api smaller
        # listen merges by max, never shrinks
        self.assertEqual(self.req(
            "POST", "/s/t-tuple/respond", cookie=cookie,
            form="item_id=t-tuple-1&selected=a&note=y")[0], 303)
        self.assertEqual(self.req(
            "POST", "/api/sessions/t-tuple/responses", token="test-agent-token",
            body={"item_id": "t-tuple-1", "value": {
                "selected": [],
                "listen": {"a": {"played_s": 50, "plays": 1, "max_pos_s": 55},
                           "b": {"played_s": "junk", "plays": True}}}})[0], 200)
        code, body, _ = self.req("GET", "/api/sessions/t-tuple/results",
                                 token="test-agent-token")
        v1 = json.loads(body)["verdicts"][0]["value"]
        self.assertEqual(v1["selected"], [])
        self.assertEqual(v1["listen"]["a"],
                         {"played_s": 50.0, "plays": 2, "max_pos_s": 60.0})
        self.assertEqual(v1["listen"]["b"]["max_pos_s"], 12.25)
        # saved state: checkbox checked + member marked, not color-only;
        # hidden fields carry listen totals across reloads
        self.req("POST", "/s/t-tuple/respond", cookie=cookie,
                 form="item_id=t-tuple-1&selected=b")
        code, body, _ = self.req("GET", "/s/t-tuple/list", cookie=cookie)
        self.assertIn('class="member sel"', body)
        self.assertRegex(body, r'type="checkbox" name="selected" value="b" checked')
        self.assertIn('name="listen_a_played_s" value="50.0"', body)
        # tracked players show listened time; untracked have no
        # listen fields or tracking attribute at all
        self.assertIn('data-listened-for="a">0:50<', body)
        self.assertEqual(body.count('data-track-listen=1'), 5)  # 2+3 tracked, untracked none
        self.assertNotIn('listen_a_played_s" value="99', body)
        # tracker js present: seek cannot inflate (wall-clock cap)
        self.assertIn("Math.min(delta,wall+0.25)", body)
        self.assertIn("audio[data-side]", body)

    def test_listen_tracking_flush_preserves_answer(self):
        # regression 2026-12-24: oz listened on iphone (waveforms
        # moved) but every saved listen value was zeros. mechanism:
        # HTMLMediaElement is not form-associated, so audio.form is
        # undefined and writeListen() always bailed before touching
        # the hidden fields. tracker must find its form via closest().
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token", body={
            "id": "t-listen", "title": "listen flush", "items": [
                {"kind": "tuple", "payload": {
                    "prompt": "which one sounds like ai?", "type": "audio",
                    "track_listen": True,
                    "members": [{"src": "/media/x/q01-a.mp3"},
                                {"src": "/media/x/q01-b.mp3"}]}},
                {"kind": "tuple", "payload": {
                    "prompt": "which one sounds like ai?", "type": "audio",
                    "track_listen": True,
                    "members": [{"src": "/media/x/q02-a.mp3"},
                                {"src": "/media/x/q02-b.mp3"}]}}]})
        self.assertEqual(code, 201, body)
        _, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        code, body, _ = self.req("GET", "/s/t-listen/list", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertNotIn("a.form", body)
        self.assertIn("closest('form')", body)
        # robust flush hooks: pause/ended save, periodic + hide flush
        self.assertIn("saveListen", body)
        self.assertIn("visibilitychange", body)
        self.assertIn("pagehide", body)
        # listen-only flush before any answer: totals save, but the
        # item is not answered (no fake neither) and one-by-one
        # still presents it
        code, body, _ = self.req(
            "POST", "/s/t-listen/respond", cookie=cookie,
            headers={"x-elicit-ajax": "1"},
            form="item_id=t-listen-1&listen_only=1"
                 "&listen_a_played_s=31.5&listen_a_plays=1&listen_a_max_pos_s=31.5"
                 "&listen_b_played_s=12&listen_b_plays=1&listen_b_max_pos_s=40")
        self.assertEqual(code, 200, body)
        self.assertEqual(json.loads(body)["progress"],
                         {"answered": 0, "total": 2})
        code, body, _ = self.req("GET", "/api/sessions/t-listen/results",
                                 token="test-agent-token")
        res = json.loads(body)
        self.assertEqual(res["progress"], {"answered": 0, "total": 2})
        v = res["verdicts"][0]["value"]
        self.assertNotIn("selected", v)
        self.assertEqual(v["listen"]["a"]["played_s"], 31.5)
        code, body, _ = self.req("GET", "/s/t-listen/one", cookie=cookie)
        self.assertIn('id="t-listen-1"', body)
        # restore on reload: hidden fields seed the tracker, listened
        # time re-renders, furthest marker state seeds from max_pos
        self.assertIn('name="listen_a_played_s" value="31.5"', body)
        self.assertIn('name="listen_b_max_pos_s" value="40.0"', body)
        self.assertIn('data-listened-for="a">0:31<', body)
        self.assertIn("maxPos:num(fd.max_pos_s)", body)
        # answer, then a later listen-only flush (even one carrying
        # stale selected/note fields) preserves selection + note and
        # merges listen by max
        self.assertEqual(self.req(
            "POST", "/s/t-listen/respond", cookie=cookie,
            form="item_id=t-listen-1&selected=b&note=keep+me")[0], 303)
        code, body, _ = self.req(
            "POST", "/s/t-listen/respond", cookie=cookie,
            headers={"x-elicit-ajax": "1"},
            form="item_id=t-listen-1&listen_only=1&selected=a&note=stale"
                 "&listen_a_played_s=20&listen_a_plays=1&listen_a_max_pos_s=20"
                 "&listen_b_played_s=55&listen_b_plays=2&listen_b_max_pos_s=55")
        self.assertEqual(code, 200, body)
        self.assertEqual(json.loads(body)["progress"],
                         {"answered": 1, "total": 2})
        # api listen-only value (no selected) preserves too
        self.assertEqual(self.req(
            "POST", "/api/sessions/t-listen/responses", token="test-agent-token",
            body={"item_id": "t-listen-1", "value": {
                "listen": {"a": {"played_s": 44, "plays": 2,
                                 "max_pos_s": 44}}}})[0], 200)
        code, body, _ = self.req("GET", "/api/sessions/t-listen/results",
                                 token="test-agent-token")
        res = json.loads(body)
        self.assertEqual(res["progress"], {"answered": 1, "total": 2})
        self.assertEqual(res["verdicts"][0]["value"]["selected"], ["b"])
        self.assertEqual(res["verdicts"][0]["note"], "keep me")
        listen = res["verdicts"][0]["value"]["listen"]
        self.assertEqual(listen["a"],
                         {"played_s": 44.0, "plays": 2, "max_pos_s": 44.0})
        self.assertEqual(listen["b"],
                         {"played_s": 55.0, "plays": 2, "max_pos_s": 55.0})

    def test_tuple_waveform_peaks(self):
        # peaks validation: audio only, 2-400 finite numbers
        for bad in ({"prompt": "q", "type": "audio", "members": [
                        {"src": "x", "peaks": [0.5]}, {"src": "y"}]},
                    {"prompt": "q", "type": "audio", "members": [
                        {"src": "x", "peaks": [0.1] * 401}, {"src": "y"}]},
                    {"prompt": "q", "type": "audio", "members": [
                        {"src": "x", "peaks": [0.1, "loud"]}, {"src": "y"}]},
                    {"prompt": "q", "type": "text", "members": [
                        {"text": "x", "peaks": [0.1, 0.2]}, {"text": "y"}]}):
            self.assertEqual(self.req(
                "POST", "/api/sessions", token="test-agent-token",
                body={"id": "t-wave-bad", "title": "x", "items": [
                    {"kind": "tuple", "payload": bad}]})[0], 400, bad)
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token", body={
            "id": "t-wave", "title": "wave", "items": [
                {"kind": "tuple", "payload": {
                    "prompt": "which one sounds like ai?", "type": "audio",
                    "track_listen": True,
                    "members": [
                        {"src": "/media/ai-radar/q01-a.mp3",
                         "peaks": [0.1, 2.5, -1, 0.9]},  # clamped in render
                        {"src": "/media/ai-radar/q01-b.mp3"}]}}]})
        self.assertEqual(code, 201, body)
        _, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        code, body, _ = self.req("GET", "/s/t-wave/list", cookie=cookie)
        self.assertEqual(code, 200)
        # waveform only for the member with peaks; plain player fallback
        self.assertEqual(body.count('class="wave"'), 1)
        self.assertIn('data-wave-for="a"', body)
        self.assertIn('data-peaks="[0.1, 1.0, 0.0, 0.9]"', body)
        self.assertIn('data-time-for="a"', body)
        self.assertIn('role="slider"', body)
        self.assertEqual(body.count("<audio"), 2)
        # progress fill + playhead + seek js present
        self.assertIn("canvas.wave", body)
        self.assertIn("seekTo", body)

    def test_peaks_tool(self):
        import math
        import struct
        import wave
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
        import peaks as peaks_tool
        path = os.path.join(self.tmp, "tone.wav")
        with wave.open(path, "wb") as w:
            w.setnchannels(1)
            w.setsampwidth(2)
            w.setframerate(8000)
            frames = b""
            for i in range(8000):  # 0.5s quiet, 0.5s loud
                amp = 1000 if i < 4000 else 20000
                frames += struct.pack("<h", int(amp * math.sin(i / 10)))
            w.writeframes(frames)
        got = peaks_tool.compute_peaks(path, buckets=10)
        self.assertEqual(len(got), 10)
        self.assertTrue(all(0 <= p <= 1 for p in got))
        self.assertLess(max(got[:5]), 0.2)
        self.assertGreater(min(got[5:]), 0.8)
        self.assertEqual(max(got), 1.0)

    def test_audio_media_gated_and_range(self):
        media = os.path.join(self.tmp, "media", "ai-radar")
        os.makedirs(media, exist_ok=True)
        payload = b"0123456789" * 10  # 100 bytes
        open(os.path.join(media, "q01-a.mp3"), "wb").write(payload)
        open(os.path.join(media, "q01-b.m4a"), "wb").write(payload)
        # unauth audio refused; images keep public behavior
        self.assertEqual(self.req("GET", "/media/ai-radar/q01-a.mp3")[0], 401)
        self.assertEqual(self.req("GET", "/media/ai-radar/q01-b.m4a")[0], 401)
        # agent bearer: full + range shapes
        code, body, headers = self.req("GET", "/media/ai-radar/q01-a.mp3",
                                       token="test-agent-token")
        self.assertEqual((code, len(body)), (200, 100))
        self.assertEqual(headers["content-type"], "audio/mpeg")
        self.assertEqual(headers["accept-ranges"], "bytes")
        self.assertIn("private", headers["cache-control"])
        code, body, headers = self.req(
            "GET", "/media/ai-radar/q01-a.mp3", token="test-agent-token",
            headers={"range": "bytes=10-19"})
        self.assertEqual(code, 206)
        self.assertEqual(body, "0123456789")
        self.assertEqual(headers["content-range"], "bytes 10-19/100")
        self.assertEqual(headers["content-length"], "10")
        code, body, headers = self.req(
            "GET", "/media/ai-radar/q01-a.mp3", token="test-agent-token",
            headers={"range": "bytes=90-"})
        self.assertEqual((code, len(body)), (206, 10))
        self.assertEqual(headers["content-range"], "bytes 90-99/100")
        code, body, headers = self.req(
            "GET", "/media/ai-radar/q01-a.mp3", token="test-agent-token",
            headers={"range": "bytes=-5"})
        self.assertEqual((code, body), (206, "56789"))
        self.assertEqual(headers["content-range"], "bytes 95-99/100")
        # end past eof clamps; unsatisfiable -> 416 with */size
        code, body, headers = self.req(
            "GET", "/media/ai-radar/q01-a.mp3", token="test-agent-token",
            headers={"range": "bytes=95-9999"})
        self.assertEqual((code, len(body)), (206, 5))
        self.assertEqual(headers["content-range"], "bytes 95-99/100")
        code, _, headers = self.req(
            "GET", "/media/ai-radar/q01-a.mp3", token="test-agent-token",
            headers={"range": "bytes=100-"})
        self.assertEqual(code, 416)
        self.assertEqual(headers["content-range"], "bytes */100")
        # oz cookie works too; traversal still refused, even encoded
        _, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        self.assertEqual(self.req("GET", "/media/ai-radar/q01-a.mp3",
                                  cookie=cookie)[0], 200)
        self.assertEqual(self.req("GET", "/media/../t.db",
                                  token="test-agent-token")[0], 404)
        self.assertEqual(self.req("GET", "/media/%2e%2e/t.db",
                                  token="test-agent-token")[0], 404)
        self.assertEqual(self.req("GET", "/media/ai-radar/q01-a.txt",
                                  token="test-agent-token")[0], 404)
        # range math unit-level
        self.assertIsNone(app.parse_range(None, 100))
        self.assertIsNone(app.parse_range("bytes=0-1,5-6", 100))
        self.assertIsNone(app.parse_range("nonsense", 100))
        self.assertEqual(app.parse_range("bytes=-200", 100), (0, 99))
        with self.assertRaises(ValueError):
            app.parse_range("bytes=50-40", 100)
        with self.assertRaises(ValueError):
            app.parse_range("bytes=-0", 100)

    def test_tuple_record_code_engagement(self):
        for bad in ({"prompt": "q", "type": "record",
                     "members": [{"record": {"a": 1}}, {"text": "x"}]},
                    {"prompt": "q", "type": "code",
                     "members": [{"code": "x=1"}, {}]},
                    {"prompt": "q", "type": "code", "track_engagement": "yes",
                     "members": [{"code": "x"}, {"diff": "+y"}]}):
            self.assertEqual(self.req(
                "POST", "/api/sessions", token="test-agent-token",
                body={"id": "t-rc-bad", "title": "x", "items": [
                    {"kind": "tuple", "payload": bad}]})[0], 400, bad)
        long_text = "word " * 200
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token", body={
            "id": "t-rc", "title": "rc", "items": [
                {"kind": "tuple", "payload": {
                    "prompt": "which record is real?", "type": "record",
                    "track_engagement": True,
                    "members": [{"record": {"name": "alpha", "score": 3,
                                            "meta": {"src": "x"}}},
                                {"record": {"name": "beta", "score": 9}}]}},
                {"kind": "tuple", "payload": {
                    "prompt": "which diff is safe?", "type": "code",
                    "members": [{"diff": "-old\n+new", "path": "a.py"},
                                {"code": "x = 1", "lang": "python"}]}},
                {"kind": "tuple", "payload": {
                    "prompt": "which reads human?", "type": "text",
                    "track_engagement": True,
                    "members": [{"text": long_text}, {"text": "short"}]}}]})
        self.assertEqual(code, 201, body)
        _, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        code, body, _ = self.req("GET", "/s/t-rc/list", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn("<dt>name</dt><dd>alpha</dd>", body)
        self.assertIn("expand meta", body)
        self.assertIn('<span class="del">-old</span>', body)
        self.assertIn('<span class="add">+new</span>', body)
        self.assertIn("expand full text", body)
        self.assertIn('data-engage="a"', body)
        self.assertIn('data-viewed-for="a">0:00<', body)
        # engagement stored clamped, merged by max, stripped when untracked
        self.assertEqual(self.req(
            "POST", "/s/t-rc/respond", cookie=cookie,
            form="item_id=t-rc-1&selected=a&engage_a_dwell_s=12.5"
                 "&engage_a_expands=2&engage_a_max_frac=1.7"
                 "&engage_b_dwell_s=-5")[0], 303)
        self.assertEqual(self.req(
            "POST", "/api/sessions/t-rc/responses", token="test-agent-token",
            body={"item_id": "t-rc-1", "value": {
                "selected": ["b"],
                "engagement": {"a": {"dwell_s": 3, "expands": 5,
                                     "max_frac": 0.5}}}})[0], 200)
        self.assertEqual(self.req(
            "POST", "/api/sessions/t-rc/responses", token="test-agent-token",
            body={"item_id": "t-rc-2", "value": {
                "selected": ["a"],
                "engagement": {"a": {"dwell_s": 99}}}})[0], 200)
        code, body, _ = self.req("GET", "/api/sessions/t-rc/results",
                                 token="test-agent-token")
        v = [x["value"] for x in json.loads(body)["verdicts"]]
        self.assertEqual(v[0]["engagement"]["a"],
                         {"dwell_s": 12.5, "expands": 5, "max_frac": 1.0})
        self.assertEqual(v[0]["engagement"]["b"]["dwell_s"], 0)
        self.assertNotIn("engagement", v[1])

    def test_front_matter_once(self):
        # welcome once, then question screens never replicate the
        # explanation: purpose/decision live in welcome + collapsed
        # about + session list only.
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token",
            body={"id": "t-front", "title": "front session",
                  "purpose": "why this exists",
                  "decision_rule": "majority rules",
                  "items": [{"id": "t-front-1", "kind": "verdict",
                             "payload": {"prompt": "ok?",
                                         "options": ["yes", "no"]}}]})
        self.assertEqual(code, 201, body)
        _, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers["set-cookie"].split(";")[0]
        code, body, _ = self.req("GET", "/s/t-front", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn("why this exists", body)
        self.assertIn('href="/s/t-front?begin=1"', body)
        self.assertNotIn('name="choice"', body)
        code, body, headers = self.req(
            "GET", "/s/t-front?begin=1", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn('name="choice"', body)
        self.assertIn("elicit_seen_t-front=1",
                      str(headers.get_all("set-cookie")))
        # explanation only inside collapsed about, no heading block
        self.assertNotIn("<h1>", body)
        about = body.split('<details class="about">')[1].split("</details>")[0]
        self.assertIn("why this exists", about)
        self.assertEqual(body.count("why this exists"), 1)
        # seen cookie: straight to questions, no welcome again
        code, body, _ = self.req(
            "GET", "/s/t-front",
            cookie=cookie + "; elicit_seen_t-front=1")
        self.assertIn('name="choice"', body)
        self.assertNotIn('class="welcome"', body)
        # list view: same rule
        code, body, _ = self.req("GET", "/s/t-front/list", cookie=cookie)
        self.assertNotIn("<h1>", body)
        self.assertEqual(body.count("why this exists"), 1)

    def test_ansi_verdict_keyboard(self):
        # ansi/mirc burst rendered as appeared, blind binary, a/c keys
        code, body, _ = self.req("POST", "/api/sessions", token="test-agent-token",
            body={"id": "t-ansi", "title": "ansi", "items": [{
                "id": "t-ansi-1", "kind": "verdict",
                "payload": {"prompt": "art or chat?",
                            "options": ["art", "chat"],
                            "keys": {"art": "a", "chat": "c"},
                            "context": "#tcpdirect <nick> 2026-12-27",
                            "ansi_lines": ["\x0376,30\u258d \x02bold\x0f plain",
                                           "\x1b[31mred\x1b[0m <script>"]}}]})
        self.assertEqual(code, 201, body)
        code, _, headers = self.req("POST", "/login", form="passcode=test-pass")
        cookie = headers.get("set-cookie", "").split(";")[0]
        code, body, _ = self.req("GET", "/s/t-ansi?begin=1", cookie=cookie)
        self.assertEqual(code, 200)
        self.assertIn('class="ansi"', body)
        self.assertIn("#ff9c9c", body)  # extended mirc 76 fg
        self.assertIn("background:#747400", body)  # extended 30 bg
        self.assertIn("font-weight:bold", body)
        self.assertIn('data-key="a"', body)
        self.assertIn('data-key="c"', body)
        self.assertIn("#tcpdirect &lt;nick&gt;", body)
        self.assertNotIn("<script>", body.split('class="ansi"')[1].split("</pre>")[0])
        self.assertNotIn("\x03", body)
        # bad ansi_lines refused
        code, _, _ = self.req("POST", "/api/sessions", token="test-agent-token",
            body={"id": "t-ansi-bad", "title": "x", "items": [{
                "kind": "verdict", "payload": {"ansi_lines": "nope"}}]})
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()
