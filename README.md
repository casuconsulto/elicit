# ratify

one place for oz feedback. an agent creates a session of items (pairs to
choose between, verdicts, ratings, notes, images); oz taps answers in a
mobile ui; every answer saves live to the box. oz says "done", the agent
reads results from the api. no export-by-hand, no one-off judge pages.

live (dev): https://ratify.dev.casuconsulto.click/ — log in with the casu
passcode, pick a session, tap. list view or one-by-one. "i'm done" button
at the bottom when finished. answers save as you tap; stopping halfway is
fine, progress is kept.

## for agents

create a session (token in `~/.config/ratify/agent-token`, never printed):

```sh
python3 tools/ratify.py create session.json   # prints the session url
python3 tools/ratify.py results <session-id>  # after oz says done
python3 tools/ratify.py list
```

session json:

```json
{"id": "markus-ab", "title": "markus mirror — blind a/b",
 "purpose": "which reply sounds more like markus?",
 "created_by": "tacitus", "decision_rule": "8+/12 one side = flip signal",
 "items": [{"kind": "pairwise",
            "payload": {"prompt": "who are you?", "a": "...", "b": "..."}}]}
```

item kinds: `pairwise` {prompt,a,b}, `verdict`/`choice`/`image-verdict`
{prompt, options[], subject?, image_url?}, `rating` {prompt,min,max},
`note` {prompt}. payload fields beyond those round-trip untouched.
sealed data (a/b mappings, model names) never goes in — keep it with the
creating agent and join on item_id when reading results.

api: `POST /api/sessions`, `GET /api/sessions`,
`GET /api/sessions/<id>`, `GET /api/sessions/<id>/results`,
`POST /api/sessions/<id>/responses`, `POST /api/sessions/<id>/done|close|reopen`.
bearer agent token, or oz session cookie. full spec: `docs/spec.md`.

## run / deploy

stdlib python3, sqlite (wal) beside the service, outside the deploy dist
so redeploys never wipe answers.

```sh
python3 server/app.py --root . --port 8127 --db /tmp/ratify.db
python3 -m unittest discover tests
```

deploys go through the casu driver (`ratify` registry entry, dev channel).
prod flip is oz's call.

## jargon

- session: one batch of questions with a decision rule.
- item: one question. response: oz's saved answer to it.
