# elicit — structured elicitation for oz

renamed from ratify 2026-12-22 (oz: "call it elicit"): structured
elicitation is the system; ratification is one session type.

provenance: oz, 2026-12-22 21:46 cst: "we build a lot of things like this
where you want to get reinforcement from me to figure out which way to do a
thing or you're trying to get feedback... formalize the system for doing
this with any general data, use the EC2 box, have an API for doing this work
and submit live results to it, then i can just tell you okay i'm done and
you can check it."

replaces the recurring one-off surfaces (markus a/b judge, the old
ratify.html,
groups.html, hn calibration, corrections) that each reinvented verdict
capture, broke in the ios file viewer when js-rendered (static-first
lesson, same night), and ended in export-json-by-hand.

## shape

an agent creates a **session** of items over the api. oz opens the session
in the ui, taps verdicts; every response saves live to sqlite on the box.
oz says "done" in chat; the agent GETs results. no files change hands.

## data model

- session: id (slug), title, purpose, created_by, decision_rule
  (free text, e.g. "8+/12 one side = flip signal"), status
  open|done|closed, created_at, updated_at.
- item: id, session_id, position, kind, payload (json, general data).
  kinds: pairwise {prompt, a, b, a_label?, b_label?},
  verdict {prompt, subject?, options[] default right/wrong/other},
  choice {prompt, options[]}, rating {prompt, min, max},
  note {prompt}, image-verdict {prompt, image_url?|images[] grid, options[]},
  tuple {prompt, type: audio|image|text|record|code, members: [{label?, src|text|record|code|diff, alt?, lang?, path?, peaks?}]}
  — generalized x-tuple of one data type (oz dec 24: generalize the
  tuple, add audio as a supported type; a future type is a new member
  renderer, not a new kind). labels default a/b/c/… by position, no
  other labeling unless the payload labels members. answer is subset
  selection: which members match the prompt property. for a 2-member
  tuple that is exactly a, b, neither (empty), both (all) —
  neither/both are valid perception data even when the sealed truth
  is one of each.
  payload is opaque beyond the fields the renderer reads; unknown fields
  round-trip. sealed data (a/b mappings, model names) never enters the
  service — it stays with the creating agent.
- response: item_id (unique — re-answering replaces), value (json:
  {choice} | {rating} | {note} combos), note, created_at, updated_at.
  tuple value: {selected: [labels]} (empty = neither, distinct from
  unanswered; server validates labels against members). audio tuples
  may opt in to per-member engagement with payload track_listen: true
  (absent/false = no listen fields tracked or submitted; listened
  time shown in the player ui when on, never invisible):
  listen:{<label>:{played_s,plays,
  max_pos_s}} — played seconds accumulate actual playback in the
  browser (seeking cannot inflate them), totals carry across page
  loads via hidden fields seeded from the prior answer, and the
  server clamps and merges (per-field max) so re-answering without
  replaying never loses listen data. totals also flush on their
  own (pause/ended, 15s periodic while playing, visibility/page
  hide) as listen-only saves: server merges totals, preserves any
  selection/note exactly, and a pre-answer flush does not count as
  answered (progress/one-by-one key on selected/choice/rating
  presence). seeded totals restore listened time + furthest
  marker on reload. no-js answers store zero listen. any tuple may opt in to general engagement with payload
  track_engagement: true: engagement:{<label>:{dwell_s,expands,
  max_frac}}, shown in ui, server clamps/merges by max; absent/false
  tracks nothing. record = key/value rows, nested expands; code =
  code/diff pre block, +/- in text never color alone; long text
  head + expand. every type has a text fallback rendering.
  pattern-grid/theme/video named debt (specs/elicit.md inventory).
  audio members may carry peaks (2-400 normalized amplitudes,
  tools/peaks.js computes them via ffmpeg): waveform bars fill/darken
  along progress with a playhead marker, furthest-listened tick
  (tracked items), and time readout — opacity/marker/numbers, never
  color alone; tap/click or arrow keys seek. no peaks = plain
  player fallback.
  partial saves are the norm; progress = answered/total.

## api (bearer agent token, or oz session cookie)

- POST /api/sessions {id?, title, purpose, created_by, decision_rule,
  items:[{kind, payload}]} -> 201 session
- GET /api/sessions -> list with progress
- GET /api/sessions/<id> -> session + items + responses
- GET /api/sessions/<id>/results -> compact verdicts + counts by value
- POST /api/sessions/<id>/responses {item_id, value, note?}
- POST /api/sessions/<id>/done | /close | /reopen
- GET /healthz (unauth, minimal)

## ui (oz, unified-auth session)

server-rendered, static-first: every page works with zero javascript
(plain forms); js only enhances (in-place save, progress). lowercase,
mobile-first, sticky progress, large tap targets, labels never color-only.
session list -> list view (all items) or one-by-one (next unanswered).
"i'm done" button sets status done. theme/palette selector (hub rule).

## auth

- oz ui writes: unified auth oidc-lite code+PKCE (client `elicit`,
  scopes elicit:sessions:read/answer) -> opaque server-side property
  session, `__Host-elicit_session` cookie (HttpOnly, Secure,
  SameSite=Lax, 24h). passcode door removed in unified-auth slice 2.
- agent api: bearer token from ~/.config/elicit/agent-token, assembled
  into the box .env by the driver (env_files), never in git/chat/logs.
- media: images under /media/… ungated (memes, oz dec 22); audio
  (mp3/m4a/ogg) gated behind oz session cookie or agent bearer, http
  range (206/content-range) for ios safari, private cache only —
  copyrighted/private test audio is never public. traversal refused
  for both.
- fails closed: unconfigured auth = 503, never a placeholder secret.

## storage / deploy

per-service sqlite, typed tables, wal, one db on the box outside the
deploy dist so redeploys never wipe responses. javascript/bun
(server/app.js + server/oidc.js; ported from python 2026-12-31,
byte-parity differential vs the python service on the same db).
canonical elicit.casuconsulto.click (service channel, unit elicit
resident, db /srv/projects/elicit/elicit.db) + dev
elicit.dev.casuconsulto.click (dev channel, unit dev-elicit
socket-activated on-demand tenant, idle exit 600s, own db; same ec2
host — environments are logical separation, placement independent
of environment). preview is static assets only (no process).
ratify.dev redirects to canonical. env: ELICIT_SECRET /
ELICIT_AGENT_TOKEN / ELICIT_CHANNEL (RATIFY_* read as fallback during
the rename). static fallback: session export json via results endpoint.

## migration path

- markus a/b: 12 pairwise items, a/b labels only, mapping sealed outside.
- ratification/groups: image-verdict items reference images by url;
  sampled member thumbs ship to `media/` beside the db on the box
  (outside dist, never in git) and serve at `/media/…` — oz dec 22:
  "dude it's a bunch of memes", no separate gate. first pool+sampler
  session: tools/groups_session.js materializes groups-families-1
  (96 largest families, stratified by kind) from families.json.
  refresh mode (`--prior <session-export.json> --session-id ID`)
  carries the prior session's unanswered items (rebuilt from the
  current pool, verbatim if the family left it) plus a new stratified
  tranche excluding every prior family — answered verdicts are never
  re-asked, and no answer is ever filled in agent-side.
  groups-families-2 (107 = 11 carried + 96 fresh) is the first.
