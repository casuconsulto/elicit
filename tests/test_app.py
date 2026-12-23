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

    def req(self, method, path, body=None, token=None, cookie=None, form=None):
        data = None
        headers = {}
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
        code, body, _ = self.req("GET", "/s/t1", cookie=cookie)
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
        code, body, _ = self.req("GET", "/s/t1", cookie=cookie)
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
        code, body, _ = self.req("GET", "/s/t-sel", cookie=cookie)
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
        code, body, _ = self.req("GET", "/s/t1", cookie=cookie)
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
        code, body, _ = self.req("GET", "/s/t1", cookie=cookie)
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


if __name__ == "__main__":
    unittest.main()
