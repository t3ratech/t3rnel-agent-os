# Builder brief: AI key router, call record and control pages

Everything needed to build this part of T3rnel is in this file and this repository.

## Goal

A user with several keys for a provider adds them once. T3rnel uses one that works, moves to the next when one runs out,
records every attempt, and shows it all on a page where it can be changed. Other programs on the same computer can use the
same keys through T3rnel. Adding a key never needs a rebuild or a restart.

## Rules

- Rust. No new language or runtime.
- A key value never appears in a page, API reply, log, record, error or `Debug` output.
- Prompts and replies are never stored in the call record.
- Recording must never slow or fail a call.
- An agent can never change keys or switch off a guard.
- Defaults: switching on, no limits.

## Contracts

### Key names

```
<BASE>                 first key, for example GEMINI_API_KEY
<BASE>_<n>             n >= 2, no leading zero; gaps allowed; no upper limit
<BASE>_ACCOUNT         label for the first key
<BASE>_<n>_ACCOUNT     label for key n
```

`<BASE>` is the provider's `api_key_env` in the model catalogue. Sources are the encrypted store and the environment. The
store wins when a name is in both. Equal values under two names count as one key. Only providers marked `rotates` in the
catalogue are pooled.

### Key states

`untested`, `working`, `quota_used` (with `resets_at`), `rejected`, `off`. States come from real calls and survive a restart.
A key unused for 24 hours gets one smallest-possible test call. A rejected key is not retried until its value changes or
the user asks.
Several providers can share a key name. A state belongs to the provider that caused it, never to the others.

### Routing

1. Take the provider's keys that are enabled, allowed for the caller, and neither rejected nor used up, in the user's order.
2. Rate limit or used-up quota: store the reset time, take the next key. If the provider asks for less than 5 seconds, wait.
3. Rejected key: mark it, notify once, take the next key.
4. Invalid request: fail at once. Do not try other keys.
5. No key left: follow the caller's switch mode.
6. Nothing left: the error names each key tried and the earliest reset.

One router carries every request. There is no second retry or backup mechanism above or below it.

| Switch mode | Meaning |
|---|---|
| `any_model` (default) | May move to another model in the caller's chain |
| `same_model` | May change key and provider. A reply from a different model is a failure |
| `fixed` | One key and model. Fail rather than switch |

Always, whatever the mode:

- Moving from a free key to a paid or unknown one needs the user's permission, once per provider.
- A private caller is not switched to a provider that stores prompts or whose policy is unknown, unless the user allowed
  that pair. The plugin field `model_class = "no-retention"` means the same thing.

### Call record: one row per attempt

`id, request_id, attempt, ts, caller_kind, caller_id, provider, key_name, requested_model, model, served_model, kind,
status, input_tokens, output_tokens, cost_usd, latency_ms, error_class`

`status`: `ok`, `rate_limited`, `rejected_key`, `invalid_request`, `overloaded`, `timeout`, `error`, `skipped`, `blocked`.
Unknown numbers are `NULL`, never 0. Rows are kept 90 days, then summed by day.

### Routes

| Route | Purpose |
|---|---|
| `GET /api/llm/calls`, `GET /api/llm/usage` | Records and sums |
| `GET /api/llm/keys`, `PATCH /api/llm/keys/{name}` | List and change settings |
| `PUT /api/llm/keys/{name}/value`, `DELETE /api/llm/keys/{name}` | Add or replace (write only), remove |
| `POST /api/llm/keys/{name}/test` | One small real call |
| `GET /api/llm/callers`, `PUT /api/llm/callers/{kind}/{id}`, `POST /api/llm/callers/{kind}/{id}/token` | Caller settings; token shown once, stored as a hash |
| `POST /llm/v1/chat/completions`, `GET /llm/v1/models` | OpenAI-format address for local programs |
| `GET /api/services`, `POST /api/services/{id}/{start,stop,restart}` | Service control |
| `GET /api/changes`, `POST /api/changes/{id}/undo` | History and undo |

`/v1/chat/completions` keeps its present meaning: it talks to an agent by name.

## Tasks

| ID | Task | Done when |
|---|---|---|
| AO-1 | Replace `static/logo.png` and `static/favicon.ico` with the project's mark, readable in light and dark | Both load in a browser in both themes |
| AO-2 | `llm_calls` table, bounded queue and single writer in `t3rnel-memory`; recording in `FallbackDriver` and the single-driver path; read routes | A forced fallback gives one row per attempt under one `request_id`; a full queue drops and counts instead of blocking |
| AO-3 | Router crate with no database, file or daemon access; keys, state and clock are passed in | Every rule above has a test with a scripted provider |
| AO-4 | Key pool: both sources, change detection, stored state, routes, `t3rnel keys` command | On a running scratch daemon, a third key is added and answers the next call |
| AO-5 | Every AI call goes through the router: agents, plugins, embeddings, speech, images, media, search. Remove `select_profile`, `advance_profile`, `[auth_profiles]` and `disable_fallback` after importing existing settings | No provider call is made outside the router; old configuration still starts |
| AO-6 | Local AI address with a token per caller | A standard OpenAI client streams a reply; a revoked token is refused; non-local `Host` and `Origin` are refused |
| AO-7 | Service control limited to configured name patterns (default `t3rnel-*`). Guarded services need the name typed. The daemon accepts "start again in n minutes", held by a timer outside the daemon | A scratch unit stops and starts; the timer restarts a stopped daemon; an agent token is refused on guards |
| AO-8 | Pages: Needs attention, Models & keys, Services, Work, History with undo | Every control is used in a real browser, by keyboard as well, and undo restores the earlier value |

Build order: AO-1, AO-2, AO-3, AO-4, AO-5, AO-6, AO-7, AO-8.

## Checks

Build, test and lint the workspace with warnings as errors. For each new route, start a scratch daemon with its own home and
port, call the route with real data, and read back what was written. Plant a recognisable fake key value and search pages,
logs, replies and the database for it: there must be no match.

## Report

Files changed, commands and results, checks passed and failed, and anything needed from outside this repository.
