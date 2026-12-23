#!/usr/bin/env python3
"""agent cli: create a session from json, check results.
token: ~/.config/elicit/agent-token (never printed).
usage: elicit.py create session.json | results <id> | list"""
import json, os, sys, urllib.request
BASE = (os.environ.get("ELICIT_URL") or os.environ.get("RATIFY_URL")
        or "https://elicit.casuconsulto.click")
_tok = os.path.expanduser("~/.config/elicit/agent-token")
if not os.path.isfile(_tok):
    _tok = os.path.expanduser("~/.config/ratify/agent-token")
TOKEN = open(_tok).read().strip()
def call(method, path, body=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"authorization": f"Bearer {TOKEN}",
                 "content-type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return json.load(r)
if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "create":
        s = call("POST", "/api/sessions", json.load(open(sys.argv[2])))
        print(f"{BASE}/s/{s['id']}")
    elif cmd == "results":
        print(json.dumps(call("GET", f"/api/sessions/{sys.argv[2]}/results"), indent=1))
    elif cmd == "list":
        print(json.dumps(call("GET", "/api/sessions"), indent=1))
