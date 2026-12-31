# PRRover

[![CI](https://github.com/SamuelOshin/code_reviewer_agent_a2a/actions/workflows/ci.yml/badge.svg)](https://github.com/SamuelOshin/code_reviewer_agent_a2a/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

An AI code review agent for GitHub Pull Requests. It combines regex rules with LLM
analysis to report security, performance and best-practice findings, and it fails
closed: a review that did not fully run never says "approve".

It is a FastAPI service with a JSON-RPC 2.0 endpoint, an A2A v1.0 task endpoint using `a2a-sdk` v1.0 types,
and a GitHub webhook. The LLM layer is provider agnostic: provider and model are
configuration, not code.

> **Status:** this project is being rebuilt as an AI engineering portfolio piece. The
> [project tracker](docs/PROJECT_TRACKER.md) holds the plan and what is verified.
> Live GitHub Action inline reviews (`P2-03`, with structured output and diff chunking)
> ran on PR #28 on 2026-12-08; the automated test suite mocks LLM and GitHub calls.

## What it does

| Feature | Where |
|---|---|
| Parses PR diffs per file and hunk | `app/utils/diff_parser.py`, `tests/test_diff_parser.py` |
| Rule-based security checks (SQL injection, hardcoded secrets, unsafe deserialization, command injection, XSS, path traversal, weak crypto, insecure random, missing auth check, debug mode), with CWE ids | `app/utils/security_rules.py`, `tests/test_security_rules.py` |
| Rule-based performance checks (N+1 queries, nested loops, blocking I/O, string concatenation, missing index, and others) | `app/utils/performance_rules.py`, `tests/test_performance_rules.py` |
| LLM analysis in five roles: security, performance, best practices, summary, and an optional finding verifier (read-only PR code tools, off by default) | `app/services/llm_service.py`, `app/services/review_tools.py`, `app/llm/types.py`, `tests/test_llm_summary.py`, `tests/test_p303_tools_and_verifier.py` |
| Provider-agnostic model layer on Pydantic AI: Google, OpenAI, Anthropic and any OpenAI-compatible server; per-role models; ordered fallback models | `app/llm/`, `tests/test_llm_contract.py` |
| Risk level and approval recommendation | `app/services/code_analyzer.py`, `tests/test_code_analyzer.py` |
| Fail-closed results (see below) | `tests/test_fail_closed.py` |
| JSON-RPC 2.0 at `/rpc` with `SendMessage` (A2A v1.0), `message/send` (A2A v0.3 compatibility), `analyze_pr`, `introspect`, batch support | `app/main.py`, `app/routes/jsonrpc.py`, `tests/test_jsonrpc.py` |
| `POST /a2a/tasks`: A2A v1.0 `SendMessage`, A2A v0.3 `message/send`, or `{"message": "<text containing a PR URL>"}` | `app/routes/a2a_tasks.py`, `app/models/a2a.py`, `tests/test_a2a_protocol.py`, `tests/test_p202_a2a_sdk.py` |
| GitHub webhook: HMAC-verified `pull_request` events (opened, synchronize, reopened) get one summary comment on the PR (capped at 60,000 characters), or a line-anchored inline PR review when `GITHUB_WEBHOOK_INLINE_COMMENTS=true` | `app/routes/webhooks.py`, `tests/test_webhooks.py` |
| Inline PR review & GitHub Action: line-anchored PR review comments (`DiffLineIndex`), body fallback for unplaced/capped findings, CLI runner (`python -m app.cli.review_pr`), composite `action.yml`, and `.github/workflows/pr-review.yml` | `app/services/pr_review_poster.py`, `app/cli/review_pr.py`, `action.yml`, `tests/test_p203_inline_review.py` |
| Optional push of the result to a caller-supplied URL (allowlisted, https, public addresses only) | `app/core/push_url.py`, `tests/test_security_p107.py` |
| Safe errors: clients get a generic message plus an error id; raw model output is never logged. Logs and raised errors carry only the exception type (or the HTTP status for GitHub errors) and an error id, never exception text or tracebacks | `app/core/errors.py`, `tests/test_safe_logging.py`, `tests/test_safe_logging_p117.py` |

## Fail-closed reviews

Every result carries a `status`:

- `complete`: every step ran on the whole diff.
- `incomplete`: an LLM step failed, returned unusable output, or saw only part of the diff.
- `failed`: no LLM findings step succeeded; only rule-based findings are reported.

An `incomplete` or `failed` review gets the recommendation `incomplete` and **never
approves**. Rule findings are kept when an LLM call fails. The LLM reviews the whole
diff in chunks of up to `LLM_MAX_DIFF_CHARS` characters (default 24,000; split by file,
then by hunk, prioritized source/config first before `tests/`/`evals/` and docs), up to
`LLM_MAX_DIFF_CHUNKS` chunks (default 8). Each chunk costs three model calls and is
annotated with `[L<num>]` new-file line numbers to improve inline anchoring. A longer
diff is reviewed up to the cap and marked incomplete: the result sets `diff_truncated`
and reports how many characters and files the LLM did not cover (the rules still
cover the whole diff). A chunk that fails keeps the findings from the other chunks
and marks the review incomplete. Chunks run in bounded concurrent batches of
`LLM_CHUNK_CONCURRENCY` (default 2); after `LLM_REVIEW_BUDGET_SECONDS` (default 150)
no new batch starts and the rest is reported as not reviewed. LLM findings below
`LLM_MIN_SEVERITY` (default `low`, dropping `info` noise) are filtered out while rule
findings stay unfiltered. Each chunk is reviewed on its own, so the model can't see
code that sits in another chunk.
Malformed or truncated model output is never read as "no issues". Raw model output is
never logged. Tests: `tests/test_fail_closed.py`, `tests/test_p207_diff_chunking.py`.

The status and reasons appear in the PR comment (`app/utils/formatters.py`) and in the
A2A report text. The `analyze_pr` RPC result carries them as `analysis_status` and
`incomplete_reasons`, plus `llm_models_by_role` (the model configured for each role).
Tests: `tests/test_p115_followups.py`.

## Quick start

Needs Python 3.11+, [uv](https://docs.astral.sh/uv/), a GitHub token with read access
to the PRs you review, and a key for one LLM provider.

```bash
git clone https://github.com/SamuelOshin/code_reviewer_agent_a2a.git
cd code_reviewer_agent_a2a
uv sync
cp .env.example .env     # then edit .env (see Configuration)
uv run uvicorn app.main:app --reload --port 8000
```

Startup refuses to run without valid `GITHUB_TOKEN`, `GITHUB_WEBHOOK_SECRET` and
`API_KEY`, so edit `.env` first. Generate values with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"   # API_KEY
python -c "import secrets; print(secrets.token_hex(32))"       # GITHUB_WEBHOOK_SECRET
```

### Docker

```bash
cp .env.example .env     # edit it first
docker compose up --build
```

The image installs from `uv.lock`, runs as a non-root user, and has a healthcheck on
`/health`. Set `HOST_PORT` in `.env` if port 8000 is taken.

## Configuration

All settings are environment variables (or `.env`). [`.env.example`](.env.example) and
[`app/core/config.py`](app/core/config.py) are the source of truth.

| Variable | Required | Meaning |
|---|---|---|
| `GITHUB_TOKEN` | yes | Token used to read PRs and post comments/reviews |
| `GITHUB_WEBHOOK_SECRET` | yes | HMAC secret for `/webhooks/github`. At least 32 characters; startup fails if shorter, empty or still the `.env.example` placeholder |
| `GITHUB_REVIEW_EVENT_MODE` | no | Inline PR review event mode: `comment` (default, safe for Actions/self-PRs) or `verdict` (`APPROVE` / `REQUEST_CHANGES`; incomplete/failed reviews never approve) |
| `GITHUB_REVIEW_MAX_INLINE_COMMENTS` | no | Maximum inline review threads posted per PR review (0-100, default 30); excess or unplaced findings go in the review body |
| `GITHUB_WEBHOOK_INLINE_COMMENTS` | no | Set to `true` to post inline PR review comments from `/webhooks/github` instead of one summary comment (default `false`) |
| `API_KEY` | yes | Bearer key for `/rpc` and `/a2a/*`. At least 32 characters; startup fails if shorter or still the placeholder |
| `LLM_MODEL` | yes in practice | `<provider>:<model-id>`; providers `google`, `openai`, `anthropic`, `openai-compatible`. A value without a provider prefix is rejected with an explanatory error |
| `LLM_MODEL_SECURITY`, `_PERFORMANCE`, `_BEST_PRACTICES`, `_SUMMARY`, `_VERIFIER` | no | Per-role model; empty uses `LLM_MODEL` |
| `LLM_ENABLE_CODE_TOOLS` | no | Default `false`. Lets specialists and the verifier call bounded read-only tools (`list_pr_files`, `read_file_snippet`, `search_pr_diff`); needs a model with tool support |
| `LLM_ENABLE_VERIFIER` | no | Default `false`. Runs a verifier pass that drops LLM findings disproven by the code; rule findings are never dropped, and a verifier error keeps all findings and marks the review incomplete |
| `LLM_MAX_TOOL_CALLS` | no | Default `6`. Tool-call budget per agent run |
| `LLM_FALLBACK_MODELS` | no | Comma-separated models tried in order when a call fails |
| `LLM_STRUCTURED_OUTPUT_MODE` | no | Structured findings mode: `auto` (default), `native`, `tool` or `prompted` |
| `LLM_TEMPERATURE`, `LLM_MAX_TOKENS`, `LLM_MAX_RETRIES`, `LLM_TIMEOUT_SECONDS` | no | Defaults 0.3, 4000, 2, 120 |
| `GOOGLE_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` | per provider | Only for the providers your models use |
| `OPENAI_COMPATIBLE_BASE_URL`, `OPENAI_COMPATIBLE_API_KEY` | for `openai-compatible` | Local models or gateways |
| `PUSH_URL_ALLOWED_HOSTS` | no | Comma-separated bare hostnames allowed to receive push notifications. Empty (default) disables them |
| `PUSH_URL_ALLOWED_PORTS` | no | Extra ports push URLs may use, comma-separated. Empty (default) allows only 443 |
| `A2A_BLOCKING_TIMEOUT_SECONDS` | no | Longest a blocking `message/send` may run, default 300, max 3600. On timeout it returns JSON-RPC error `-32004`. Must be above `LLM_REVIEW_BUDGET_SECONDS`, or startup fails |
| `LLM_MAX_DIFF_CHARS` | no | Maximum raw diff characters per LLM chunk, 1,000-100,000, default 24,000 |
| `LLM_MAX_DIFF_CHUNKS` | no | Most diff chunks the LLM reviews per PR, 1-50, default 8. Each chunk costs three model calls |
| `LLM_CHUNK_CONCURRENCY` | no | Maximum diff chunks reviewed concurrently per batch, 1-8, default 2 |
| `LLM_MIN_SEVERITY` | no | Minimum severity kept for LLM findings (`info`, `low`, `medium`, `high`, `critical`), default `low` (drops `info` noise; rule findings are unfiltered) |
| `LLM_REVIEW_BUDGET_SECONDS` | no | Seconds after which no new diff chunk starts, default 150, max 3600. Must be below `A2A_BLOCKING_TIMEOUT_SECONDS`; leave room for the last chunk's calls and the summary (on a slow model they can still run past the blocking timeout). Applies to webhook reviews too |
| `CORS_ALLOWED_ORIGINS` | no | Comma-separated `scheme://host[:port]`, lowercased. Empty sends no CORS headers; `*` is refused |
| `JSONRPC_MAX_BATCH_SIZE` | no | Most calls per JSON-RPC batch, 1-100, default 10 |
| `PUBLIC_BASE_URL` | no | Optional external `scheme://host[:port]` advertised in agent card interfaces behind a reverse proxy |
| `LANGFUSE_ENABLED` | no | Default `false`. Sends review traces to Langfuse; needs the two keys below and `uv sync --extra tracing` (see [Tracing](#tracing)) |
| `LANGFUSE_PUBLIC_KEY`, `LANGFUSE_SECRET_KEY`, `LANGFUSE_BASE_URL` | for tracing | Project keys, and the URL of its region (default EU, `https://cloud.langfuse.com`) or your own server |
| `LANGFUSE_CAPTURE_CONTENT` | no | Default `false`. Also sends prompts, which contain the PR's code, and model output |
| `ENVIRONMENT`, `PORT`, `LOG_LEVEL`, `LOG_FORMAT`, `HOST_PORT` | no | See `.env.example` |

Switching provider is a configuration change only, for example
`LLM_MODEL=anthropic:claude-sonnet-5-5` plus `ANTHROPIC_API_KEY`. The model IDs in
`.env.example` are examples; the default there is provisional.

### Tracing

Optional and off by default. With `LANGFUSE_ENABLED=true`, each review becomes one
[Langfuse](https://langfuse.com) trace holding its model requests and tool calls, with
tokens, cost and timings. By default a trace carries metadata only: repository, PR
number, status, verdict, finding counts, tool names and model names. Set
`LANGFUSE_CAPTURE_CONTENT=true` to add prompts and model output; that sends the PR's code
to Langfuse, so don't use it on a private repository without its owner's consent.

The server and the CLI runner support it. The Docker image and the GitHub Action don't
install the package. Tests: `tests/test_p305_tracing.py`.

## API

| Endpoint | Method | Auth | Description |
|---|---|---|---|
| `/rpc` | POST | Bearer `API_KEY` | JSON-RPC 2.0: `SendMessage` (A2A v1.0), `message/send` (A2A v0.3), `analyze_pr`, `introspect` |
| `/a2a/tasks` | POST | Bearer `API_KEY` | A2A task endpoint (`SendMessage` v1.0 and `message/send` v0.3) |
| `/webhooks/github` | POST | HMAC signature | GitHub `pull_request` events |
| `/.well-known/agent-card.json` | GET | none | A2A v1.0 agent card (declares `bearerAuth` HTTP security scheme) |
| `/.well-known/agent.json` | GET | none | Agent card alias for A2A v0.3 clients |
| `/health`, `/ready`, `/live` | GET | none | Health, readiness, liveness |
| `/docs` | GET | none | Interactive docs, `ENVIRONMENT=development` only |

Without `Authorization: Bearer $API_KEY`, `/rpc` and `/a2a/*` return 401. A batch larger
than `JSONRPC_MAX_BATCH_SIZE`, or an empty batch, is rejected with "Invalid Request".

```bash
export API_KEY=...   # the value from your .env

curl -X POST http://localhost:8000/rpc \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"analyze_pr","params":{"pr_url":"https://github.com/OWNER/REPO/pull/1"}}'

curl -X POST http://localhost:8000/a2a/tasks \
  -H "Authorization: Bearer $API_KEY" -H "Content-Type: application/json" \
  -d '{"message":"Review https://github.com/OWNER/REPO/pull/1"}'
```

`SendMessage` (A2A v1.0, returning a `SendMessageResponse` with `Task` or `Message` and
`TASK_STATE_*` states) and `message/send` (A2A v0.3 compatibility) share the same
validation, blocking, timeout, batch, notification, and push-notification guards.
Without a push configuration, both return a finished task (blocking is the default;
v1.0 sets `"returnImmediately": true` + `taskPushNotificationConfig`, while v0.3 sets
`"blocking": false` + `pushNotificationConfig`). With non-blocking push configured,
it returns at once and pushes the result to that URL. The URL must be `https`, its host must be in
`PUSH_URL_ALLOWED_HOSTS`, its port 443 or one in `PUSH_URL_ALLOWED_PORTS`, and it must
resolve to public addresses only. A blocking call that runs longer than
`A2A_BLOCKING_TIMEOUT_SECONDS` returns error `-32004`. A JSON-RPC batch runs its calls
concurrently, at most 5 at a time across the whole process (all batches share one
limit). Each batch call waits at most `A2A_BLOCKING_TIMEOUT_SECONDS` for a slot; if none
is free it returns `-32004` for that call without running it. A call that gets a slot then
runs under the same timeout, so a batch finishes within about twice the timeout. Single
requests are not queued behind this limit. Every response carries `"id"`, `null` when the request's id was `null` or could not be
read: a string or integer is echoed, an integral float such as `1.0` as `1`, and a `true`
or `false` id is an Invalid Request (`-32600`) with `"id": null`. A request with no `id`
member at all is a JSON-RPC notification: the method runs, but the server sends no
reply (HTTP 204, no body), not even for an error such as an unknown method. In a batch,
notifications are left out of the response array, a batch of only notifications gets 204,
and a notification that gets no slot within the timeout is dropped without running. A
call whose result only comes back in the reply can't be a notification: `analyze_pr` and
a blocking `message/send` (anything but a false-like `"blocking"` such as `false` with a
`pushNotificationConfig`) without an `id` get an Invalid Request (`-32600`, `"id": null`)
before any review runs. A request that cannot be read as a request (no `"jsonrpc": "2.0"`,
no method, not an object, or a body such as `42` or `"x"`) is always answered with an
Invalid Request and `"id": null` (or its id, if readable), also in a busy batch: such a
call is answered before it waits for a slot. A `message/send` with an `id` whose `configuration` is
present and neither an object nor `null` (for example `"x"`, `0`, `""` or `[]`) gets Invalid
params (`-32602`); without an `id` it counts as blocking and gets `-32600`. A `message`
that is not an object gets `-32602` too (with an `id`; without one, the same rules apply),
and so do wrong types inside it: `parts` not an array, a part not an object, a text
part's `text` not a string, or a `messageId`, `taskId` or `contextId` that is not a
string (a null `taskId` or `contextId` counts as unset). A data part's `data` may be any
JSON value; only an array is read as conversation history. An unknown method name is echoed in the
`-32601` reply cut to 100 characters, and client method names, message or task ids, PR
URLs and the owner and repo taken from them are logged escaped and capped the same way. `"id": null` is not a
notification and gets a reply. `/a2a/tasks` follows the same rule. A success response
always has `result` (`null` when the method returned nothing) and no `error`; an error
response has `error` and no `result`. If the push to your webhook answers 413 or 429,
the service makes one more post with a short "could not deliver the result" message
(state `failed`, same task id) and an error id. For any other error status (5xx, 3xx, 4xx)
or an unreachable webhook it posts nothing more, because the webhook may already have
stored the result and a `failed` post would overwrite it. This server keeps no task store
(there is no `tasks/get`), so in those cases your client gets no error from us, and no
result unless the webhook stored it before failing. The failure is only in our log, with an
error id: `Not pushing an error after webhook status <n>`, or `Not pushing an error to an
unreachable webhook` when the webhook could not be reached. Make the webhook return 2xx once it has the result. A review that fails because GitHub could not be reached or the
PR could not be read says so, as fixed text plus an error id, never the exception text.
A model failure, including a rate limit or output validation error, does not fail the
task: it shows in the review as a failed analysis step (for example "Security analysis
failed (LLMOutputError)."). Findings calls use schema-enforced Report models through the
model layer (with native schema, tool calling, or prompted fallback), failing closed if
unparseable and preserving valid items if partial. When the model was rate-limited, the
step says so instead: "the model was rate-limited; wait a few minutes and run the review
again." If every analysis step failed that way, the review status is `failed` and the
summary starts by saying the model was rate-limited. PR URLs
in message text are accepted as `http://` or `https://`, with `github.com` and `/pull/` in
any case (and without a scheme), and are rewritten to `https://github.com/.../pull/N`; PR number 0 is
rejected. On timeout, a GitHub request that has already started
cannot be stopped: it finishes in a worker thread (bounded by a 15 s socket timeout, at
most 3 retries and a 30 s cap on rate-limit waits) and its result is discarded; queued
GitHub calls are skipped.

### GitHub webhook

In the repository's Settings, Webhooks: payload URL `https://<your-host>/webhooks/github`,
content type `application/json`, the secret equal to `GITHUB_WEBHOOK_SECRET`, event "Pull
requests". Requests without a valid `X-Hub-Signature-256` are rejected, and a malformed
`X-GitHub-Delivery` header (not 1 to 64 of letters, digits, `.`, `_`, `-`) gets 400, as
does a signed request with no `X-GitHub-Event` header, a `pull_request` that is not an
object, or a PR number that is not an integer. A delivery is ignored if its delivery id or
the SHA-256 of its signed body was seen in the last hour (in memory, per process, bounded
in size), so GitHub redeliveries and a captured body resent with a new id do not post
twice. If no comment was posted (the analysis raised, or the comment could not be posted),
the id and body are forgotten, so a manual "Redeliver" runs it again, up to 3 runs per
body within an hour of its first failure (then it is ignored as a duplicate). A payload
rejected with 400 is released without using up those runs. Once a comment is posted,
including a failed or incomplete result, the delivery stays claimed for up to an hour: a
review that failed because the model was unavailable cannot be redelivered in that time.
Push a new commit or restart the service to retry.

### GitHub Action & CLI inline reviews

Run PRRover in GitHub Actions with `action.yml` (and the example workflow `.github/workflows/pr-review.yml`) or locally via the CLI:

```bash
uv run python -m app.cli.review_pr --pr-url https://github.com/OWNER/REPO/pull/1 --dry-run
```

Findings on lines present in the PR diff hunks are anchored as inline review comments (multiple findings on the same line are coalesced into one thread). Findings without a diff-hunk anchor or beyond `GITHUB_REVIEW_MAX_INLINE_COMMENTS` are placed in the review body. If GitHub rejects `APPROVE`/`REQUEST_CHANGES` (403/422) or inline line positions (422), `GitHubMCPService.post_pr_review` falls back to a `COMMENT` review and a body-only review containing all findings so nothing is dropped.

## Security notes

- `/rpc` and `/a2a/*` use a constant-time Bearer check (`app/core/auth.py`).
- The webhook secret is mandatory; unsigned events cannot make the bot comment.
- Push URLs are allowlisted and checked against private addresses, including IPv4
  addresses embedded in IPv6 (mapped, compatible, NAT64 and 6to4) forms, and rejects
  site-local (`fec0::/10`) and Teredo (`2001::/32`) addresses (SSRF guard). A known
  limit: DNS can change between the check and the connection; the allowlist is the main
  control.
- Webhook replay protection keys on both the delivery id and the signed body's hash, so
  a captured body resent with a new id is also ignored. It is in memory and per process:
  a restart, or a second replica, forgets it, and a replay after the one-hour window
  is processed again. A delivery whose analysis fails before any comment is posted is
  released so a manual "Redeliver" can retry, but each body gets at most 3 runs within
  an hour of its first failure; after that, resends are ignored. The window is fixed,
  not sliding, so up to 5 runs can land in about an hour across two windows. The cache
  keeps up to 8192 entries per store, so past 8192 distinct deliveries or failing bodies
  within the hour the oldest entry is dropped early: that body can be replayed, or gets a
  fresh retry budget (a shared store would remove that limit; it is not built).
- PyGithub (`github`), `urllib3`, the Anthropic SDK (`anthropic`), `google_genai` and
  `google` (google-auth) log
  at INFO or higher even when `LOG_LEVEL=DEBUG`, so rate-limit response text, request
  details and prompts are not printed by them. Other libraries may still log at DEBUG,
  so don't run production at `LOG_LEVEL=DEBUG`.
- This repo is public. Put secrets only in `.env`, which is not committed.

## Evals

`evals/` measures review quality, cost and latency on 30 synthetic cases: 18 seeded
bugs (security, performance and best practice, in Python, JavaScript, TypeScript, Java
and Go), 9 clean changes (including known rule false-positive traps), one large change
with its bug past the first 8,000 characters, and 2 prompt-injection attempts. Each
case goes through the app's own review pipeline; only GitHub is replaced by the case
files. Run from the repository root:

```bash
uv run python -m evals.run --mode rules                  # rule checks only, no model, free
uv run python -m evals.run --mode fake                   # scripted model, tests the harness, free
uv run python -m evals.run --mode llm                    # your configured model, costs money
uv run python -m evals.run --mode llm --model <provider>:<model-id> --out evals/results/a.json
uv run python -m evals.run --mode llm --trace            # also record the run in Langfuse
uv run python -m evals.run --compare evals/results/a.json evals/results/b.json
uv run python -m evals.run --from-cases evals/results/a.cases.jsonl   # a stopped run
```

- `llm` mode uses `LLM_MODEL` and the per-role settings from the environment or `.env`,
  with that provider's key. `--model` applies one model to every role and drops per-role
  and fallback models; `--role-model security=<provider>:<model-id>` sets one role. It
  makes about three calls per diff chunk plus one summary per case (just over 120 for
  the whole set, before retries). `--case <id>` runs a single case for a cheap check.
- Each run writes a JSON report and a Markdown summary (default `evals/results/`).
  Every case is also saved to `<out>.cases.jsonl` as it finishes; the file is removed
  when the run completes. Ctrl-C writes a report of the finished cases, marked partial.
  After a crash, `--from-cases` builds it. The case in progress is lost.
- `--trace` (with `--extra tracing` and the `LANGFUSE_*` keys) records the run as a
  Langfuse experiment: one trace per case with its scores, plus the run's totals, so
  models can be compared side by side. The harness still does the scoring. The cases are
  synthetic, so prompts and model output are always included, and
  `LANGFUSE_ENABLED` is not needed. A run stops before any model call if Langfuse can't
  be reached.
- Measured: precision and recall (overall and per category), false-positive rate on
  clean changes, verdict accuracy (a seeded critical bug must not be approved, a clean
  change must not be rejected), incomplete and failed reviews (counted separately, never
  as passes), and tokens, cost and latency per case and in total, as the model layer
  reports them.
- A finding matches a labelled bug when the category and file are the same, the line is
  within 2 lines of the label (`--line-tolerance`) and, where the label lists keywords,
  one appears in the title, description or CWE id as a whole word or phrase, ignoring
  case ("sql" does not match "NoSQL"). A finding without a line matches only through a
  keyword, and such matches are counted separately. Matching is one to one; every other
  finding is a false positive, including a repeat report and a real problem the case
  does not label.
- Duplicates: the review posts a bug twice when the rules and the model title it
  differently. The strict precision and pass numbers count the second report as a false
  positive. A second set leaves it out, but only when it also matches the same label and
  its line is within the tolerance of the matched finding's line. A different finding
  nearby stays a false positive, unless its text hits one of that label's keywords.
- Severity does not weigh the scores. False positives of high or critical severity are
  also reported on their own: overall, per category, and as a clean-case rate.
- Runs with a model also report what it adds: recall and passes from its findings alone
  (no verdict, which comes from the combined findings), and the combined review minus a
  rules-only review of the same cases.
- Cost is unknown when a model's price is unknown. A failed call reports no tokens or
  cost although it may be billed, so a run with failed calls shows both as a lower bound
  (`≥`), and `--compare` warns about it.
- The full rules are in `evals/scoring.py`, the case format in `evals/dataset.py`.
- Limits: the set is small and synthetic, each case has few labels, and one run of a
  model is one sample. Treat small differences as noise.

### Rules baseline

Rule checks alone, from [`evals/baselines/rules.md`](evals/baselines/rules.md) (30
cases, dataset `112765e7041fdf33`, 2026-11-25):

| Measure | Rules only |
|---|---|
| Precision | 64.3% (9 of 14 findings; no duplicates) |
| Recall | 42.9% (9 of 21 labelled bugs) |
| Clean changes with a false positive | 3 of 9 |
| Clean changes with a high or critical false positive | 2 of 9 |
| High or critical false positives, all cases | 4 of 5 |
| Verdict constraints met | 13 of 18 |
| Cases passed | 15 of 30 |

The rules find no seeded best-practice bug (they have no such checks), miss both
injection cases and the late bug in the large change, and reject a documentation change
that only mentions `eval()` and `yaml.load`. No LLM results are published yet.

## Development

```bash
uv sync --all-extras                   # includes tracing, as CI does
uv run pytest                          # tests (LLM, GitHub and push calls are mocked)
uv run pytest --cov=app                # with coverage
uv run ruff check .                    # lint
```

CI (`.github/workflows/ci.yml`) runs ruff, pytest with coverage and `pip-audit`.

```
app/
  cli/        CLI runner for GitHub Actions and local PR inline reviews
  core/       settings, auth, push URL guard, safe errors, logging
  llm/        provider-agnostic model layer (the only place provider SDKs are used)
  models/     JSON-RPC, A2A, GitHub and analysis models
  routes/     rpc, a2a tasks, webhooks, health
  services/   analyzer, GitHub client, LLM prompts and structured findings, message handler
  utils/      diff parser, security and performance rules, formatters
config/       agent card and LLM prompts
evals/        eval harness: cases, scorer, runner and baselines
tests/
```

## Known gaps and planned work

Not built yet; see the [tracker](docs/PROJECT_TRACKER.md):

- Prompt-injection defences (`P2-06`).
- Published LLM precision and recall and evals in CI (`P3-02`), an MCP server,
  prompt caching, persisted runs and model routing (Phase 3).
- Not tested yet: the `/webhooks/github` path against real GitHub, and the
  push-notification path against a real receiver. Real reviews ran via `/rpc` on two
  providers (Google, and OpenRouter through `openai-compatible`) on 2026-11-15, and via
  the GitHub Action (`action.yml` / `.github/workflows/pr-review.yml`) posting inline PR
  review comments on PR #28 (`openai-compatible:anthropic/claude-haiku-5-5`) on 2026-12-08.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Samuel Oshin.
