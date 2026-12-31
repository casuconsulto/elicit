# elicit

structured elicitation: one place to ask oz things and get answers back.
an agent creates a session of items (pairs to choose between, verdicts,
ratings, notes, images); oz taps answers in a mobile ui; every answer
saves live to the box. oz says "done", the agent reads results from the
api. no export-by-hand, no one-off judge pages. ratification — oz
approving or rejecting a proposal — is one session type among several.

live: https://elicit.casuconsulto.click/ — log in via unified
auth (auth.casuconsulto.click), pick a session, tap. one item at a time by default (list view linked), phone-sized answer buttons, shortcut keys on desktop. "i'm done"
button at the bottom when finished. answers save as you tap; stopping
halfway is fine, progress is kept. dev instance (same code, separate
data): https://elicit.dev.casuconsulto.click/.

## for agents

create a session (token in `~/.config/elicit/agent-token`, never printed):

```sh
bun tools/elicit.js create session.json   # prints the session url
bun tools/elicit.js results <session-id>  # after oz says done
bun tools/elicit.js list
```

`ELICIT_URL` overrides the base (default canonical; point it at the dev
host for test sessions so they never mix with real ones).

session json:

```json
{"id": "markus-ab", "title": "markus mirror — blind a/b",
 "purpose": "which reply sounds more like markus?",
 "created_by": "tacitus", "decision_rule": "8+/12 one side = flip signal",
 "items": [{"kind": "pairwise",
            "payload": {"prompt": "who are you?", "a": "...", "b": "..."}}]}
```

item kinds:

- `pairwise` {prompt, a, b}
- `verdict` / `choice` / `image-verdict` {prompt, options[], subject?,
  image_url?, images[] (member grid)}
- `rating` {prompt, min, max}
- `note` {prompt}
- any verdict can carry `ansi_lines[]` (irc burst lines, mirc/ansi codes rendered as appeared in a black monospace block), `context` (channel/nick/time line), and `keys` {option: single char} for keyboard labeling — `s` skips, `u` goes back, answering advances to the next unanswered item; one-by-one view reloads to the next
- `tuple` {prompt, type, members[]} — a generalized x-tuple of one
  data type (`audio`/`image`/`text`/`record`/`code`; members
  {src|text|record|code|diff, label?, alt?, lang?, path?}, labels
  default a/b/c/… by position, no other labeling). the answer is
  subset selection — which members match the prompt — saved as
  `value.selected` (empty list = neither, a real answer; all members
  = both/all), plus a note.

tuple extras, all opt-in per item:

- audio tuples can carry listen tracking with payload
  `track_listen: true` (absent/false tracks nothing; listened time is
  shown in the player ui when on): per-member played
  seconds/plays/furthest position, saved as
  `value.listen.<label>.{played_s,plays,max_pos_s}`. totals flush on
  pause/ended, every 15s while playing, and page hide — no answer
  re-tap needed; a flush before answering saves totals without
  counting as answered, and never overwrites selection or note.
- audio members may carry `peaks` (normalized amplitudes,
  `tools/peaks.js <file>` computes them): the player renders a
  waveform that fills along progress with a playhead,
  furthest-listened tick, and time readout; tap seeks. no peaks =
  plain player.
- any tuple can carry general engagement tracking with payload
  `track_engagement: true`: per-member dwell/expands/max visible
  fraction saved as `value.engagement.<label>`, shown in ui, server
  clamps/merges.
- record members render key/value rows (nested expands); code members
  render code or diff (+/- in text); long text heads + expands.

payload fields beyond those round-trip untouched. sealed data (a/b
mappings, model names) never goes in — keep it with the creating
agent and join on item_id when reading results.

api: `POST /api/sessions`, `GET /api/sessions`,
`GET /api/sessions/<id>`, `GET /api/sessions/<id>/results`,
`POST /api/sessions/<id>/responses`, `POST /api/sessions/<id>/done|close|reopen`.
bearer agent token, or oz session cookie. full spec: `docs/spec.md`.
item images can live on the box under `media/` beside the db
(outside the deploy dist, never in git) and are served at `/media/…`
(image types only, traversal refused; memes, no separate gate).
audio under `/media/…` (mp3/m4a/ogg) is gated behind the oz session
cookie or agent bearer and served with http range support — private
test material, never public.
agents can also reach it through casu-mcp (`elicit_*` tools at
mcp.casuconsulto.click/elicit), which holds the token server-side.

## run / deploy

javascript (bun, stdlib only, bun:sqlite wal) beside the service,
outside the deploy dist so redeploys never wipe answers. ported
from python 2026-12-31 (oz python->js port); python in git history
is the rollback. prod environment resident; dev environment is an
on-demand tenant (systemd socket-activated, idle-evicted after
600s), same ec2 host, separate db/dir — environments are logical
separation, placement independent of environment.

```sh
bun server/app.js --root . --port 8127 --db /tmp/elicit.db
bun test tests/
```

human login is unified auth (oidc client `elicit` at
auth.casuconsulto.click; scopes `elicit:sessions:read/answer`;
env `AUTH_CLIENT_ELICIT_SECRET` + `ELICIT_AGENT_TOKEN`).

deploys go through the casu driver (`elicit` registry entry): dev
channel for the dev instance, service channel for canonical. elicit
was formerly called ratify; the old ratify.dev host redirects to
canonical, and `RATIFY_*` env names still read as fallbacks while
consumers finish renaming.

## jargon

- session: one batch of questions with a decision rule.
- item: one question. response: oz's saved answer to it.

## glossary

| term | meaning |
|---|---|
| casu | the org's infrastructure/registry tool |
| casuconsulto | the org that owns these projects (and its domain) |
| canonical | the public production hostname/address |
