# Project Tracker

The single source of truth for this project: what we are building, how, what is
done, what is left, and where to resume. Any person or agent should be able to
read this file alone and continue the work.

**Last updated:** 2026-12-31

---

## 1. Resume here

| | |
|---|---|
| **Current phase** | Phase 2: modernize the core |
| **Active task** | `P3-05` (Langfuse tracing, brought forward so the paid eval runs are recorded) is `doing` on `feat/p3-05-langfuse-tracing`. Code and tests are done, in review as a PR. `P3-01`, `P2-06` and `P3-03` stay `doing` until the paid `--mode llm` runs |
| **Next action** | Langfuse Cloud keys are set and the free connection check passed. `D-19` is accepted. Owner: choose two models and a spending limit. Then two or three `--mode llm --trace --case <id>` cases to check cost; the full two-model comparison; and tools/verifier on versus off |
| **Working branch** | `feat/p3-05-langfuse-tracing` (off `main` `ad004fb`). Start each new task on its own branch from `main` |
| **Blockers** | The paid runs need the owner's keys, models and limit. Use `uv` for everything (`uv sync`, `uv run`). On an Intel Mac `uv sync` fails: the locked `cryptography` 50 has no wheel for it and the source build needs OpenSSL. Workaround used, for the local `.venv` only: install the exported lock with `cryptography==46.0.3`, then use `.venv/bin/python`. If an install fails on a Windows cache file lock, retry or set a different `UV_CACHE_DIR` |
| **Working rule** | Parallel agents don't edit this file. The coordinating session records their results |

---

## 2. How to use this file

**Starting a session**

1. Read this file from top to bottom, then `AGENTS.md`.
2. Run `git status` and `git log --oneline -5`, and compare them with section 1.
   If they disagree, trust git and correct this file.
3. Pick up the active task. If there is none, take the first `todo` task whose
   dependencies are `done`.

**While working**

- Work on one task at a time, and set it to `doing` when you start.
- A task is `done` only when every acceptance check has been run and passed.
  If a check could not be run, the task stays `doing` and section 8 says why.
- Record any real design choice in section 5.
- New work found along the way goes in section 7 as a new task. Don't widen the
  current task.

**Ending a session, or before context runs out**

1. Update section 1 so the next action is specific enough to start cold.
2. Update task statuses in section 7.
3. Add an entry to section 9: what changed, what was verified, what was not.

**Status values:** `todo` · `doing` · `blocked` · `done` · `dropped`

**This repo is public.** Never put tokens, keys, webhook IDs or private URLs here.

---

## 3. Goal and scope

**Owner:** Samuel Oshin

**Goal:** turn this project into a current, working AI engineering portfolio piece
that recruiters can see running and can verify. The agent reviews GitHub Pull
Requests for security, performance and code quality problems.

**Why now:** the project was built for Telex, which is no longer active, and has
had no commits since November 2025. Its default model has been shut down.

**What good looks like**

- A recruiter can see the agent review a real PR, with comments on the PR itself.
- Review quality is measured, with published precision and recall.
- Every claim in the README is true and can be checked in the code.
- It runs from a clean clone by following the README.
- Switching LLM provider or model is a configuration change, with no code edits.

**In scope**

- Removing Telex and all code built only for it
- Modern LLM integration, A2A, and real MCP support
- Evals, tracing, tests and CI
- Security fixes for anything publicly reachable

**Out of scope**

- Becoming a commercial product (billing, multi-tenant accounts, dashboards)
- Supporting Git hosts other than GitHub
- Keeping backward compatibility with Telex or the legacy task format

---

## 4. Current state and target

**Today:** FastAPI app, about 6.5k lines of Python. A PR URL arrives by webhook or
RPC, PyGithub fetches the diff, regex rules and three LLM calls produce findings,
then a risk score and summary are built. Results can only reach Telex.

**Keep:** diff parser, the hybrid design (rules plus LLM), risk scoring logic,
webhook HMAC verification.

**Target (approved, see `D-05`):**

```
GitHub PR event / A2A client / MCP client / CLI
                    |
           Authenticated entry points
                    |
              Review pipeline
   fetch PR once -> rules -> specialist agents (parallel, with
   tools to read surrounding code) -> verifier -> risk scoring
                    |
    Structured findings, fail closed on any error
                    |
   GitHub inline review / A2A task result / MCP result
                    |
       Stored runs, tracing, token and cost metrics

Eval harness: seeded-bug and clean PRs -> precision/recall in CI
```

### Provider-agnostic model layer (`D-06`)

Every LLM call goes through one internal interface. The rest of the app never
knows which provider is running.

**Rules**

- Provider SDKs are imported only inside the model layer (proposed: `app/llm/`).
- The pipeline asks for typed results, such as a list of findings, and never handles
  provider request or response formats.
- Provider and model come from configuration, for example
  `LLM_MODEL=<provider>:<model-id>`. No model ID is hardcoded in application code.
- Separate roles can use separate models, for example a cheaper model for summaries
  and a stronger one for security review.
- OpenAI-compatible endpoints work through a configurable base URL, which covers
  local models and gateways.

**The interface must cover**

| Capability | Behaviour |
|---|---|
| Structured output | Native schema support where the provider has it. Otherwise validate the JSON and retry once. If that still fails, the review fails closed |
| Tool calling | Used by specialist agents and the verifier in `P3-03` (`app/services/review_tools.py`, behind `LLM_ENABLE_CODE_TOOLS`) |
| Usage reporting | Tokens, cost and latency returned in one format for every provider |
| Errors | Rate limit, timeout, auth and context-length errors mapped to shared types, with retries in one place |
| Capabilities | Each model declares what it supports, so a missing feature fails clearly at startup |
| Fallback | Optional ordered list of models for when one is unavailable |

**Proof:** a contract test suite runs the same checks against every adapter, and the
eval harness can compare any configured models.

### Routing strategy (`D-14`)

Routing decides which model reviews each part of a PR, so simple changes stay cheap
and risky changes get the strongest model. It sits above the model layer and picks
from configured model tiers. Build it in this order:

1. **Role routing:** each role has a configured model. This comes with `P1-05`.
2. **Rule routing:** deterministic signals pick a tier, such as file path, language,
   diff size and rule hits. This is the default and needs no external service.
3. **Classifier routing (optional, `D-15`):** a fast classifier scores each file for
   difficulty and risk, and returns a tier with a confidence score.

**Safety rules**

- A missed bug costs far more than an extra model call, so uncertainty always routes
  up to the stronger tier.
- Hard floors cannot be overridden by a classifier. Rule hits, and paths touching
  auth, crypto, secrets, payments or CI, always use the top tier.
- If the router fails or times out, use the top tier and record that it happened.
- Every review records its route, reason, confidence and cost, so results can be
  replayed and audited.

**Proof:** evals compare routed review against always-strong and always-cheap
baselines. Routing ships only if it cuts cost without a meaningful drop in recall.

---

## 5. Decisions

### Made

| ID | Decision | Why | Date |
|---|---|---|---|
| D-01 | Remove Telex entirely | Platform is inactive, per the owner | 2026-11-04 |
| D-02 | Project lives at `Documents\code_reviewer_agent_a2a`, cloned from `SamuelOshin/code_reviewer_agent_a2a` | Owner's request | 2026-11-05 |
| D-03 | This file is the shared tracker, with `AGENTS.md` as the entry point | Any agent can resume work | 2026-11-05 |
| D-04 | No AI attribution in commits or PRs | Owner's global rule | 2026-11-05 |
| D-05 | Adopt the target architecture in section 4, and the three-phase plan in section 7 | Owner accepted the recommendation | 2026-11-12 |
| D-06 | The LLM layer is provider agnostic, and provider and model are configuration | Owner's request. Avoids lock-in, survives model retirements, and lets evals compare models | 2026-11-05 |
| D-07 | Ship as a GitHub Action first. Add a GitHub App later only if a live demo needs it | Owner accepted the recommendation. An Action needs no hosting | 2026-11-12 |
| D-09 | Keep the name PRRover and use it consistently | Owner accepted the recommendation | 2026-11-12 |
| D-10 | Don't rewrite git history. Deleting `test_webhook_only.py` in `P1-02` is enough | Owner accepted the recommendation. The token expired in November 2025 and Telex is gone | 2026-11-12 |
| D-11 | The old Render deployment is not running, so the public tracker exposes no live endpoint. Don't redeploy until `P1-07` lands | Confirmed by the owner | 2026-11-12 |
| D-12 | Keep our own small model interface and implement it with Pydantic AI, so the library stays replaceable. Confirm Pydantic AI covers section 4 at the start of `P1-05`, and write our own adapters if it doesn't | Owner accepted the recommendation | 2026-11-12 |
| D-13 | Choose the example config's default model from eval results in `P3-01`. Until then, use any current model that passes the contract tests | Owner accepted the recommendation | 2026-11-12 |
| D-14 | Add a model routing strategy | Owner's request. Controls cost while keeping risky code on strong models | 2026-11-05 |
| D-15 | Jev is an optional, replaceable routing classifier, kept only if evals justify it. Call the decision API directly and don't use `typesafe/jev-router` | Owner's choice. Keeps the design provider agnostic and model selection auditable | 2026-11-05 |
| D-16 | Send only metadata to a third-party classifier by default (paths, sizes, languages, rule hits). Sending diff text is opt-in, and never for private repos without the repo owner's consent | Owner accepted the recommendation | 2026-11-12 |
| D-18 | Eval scoring keeps unweighted counts and also reports false positives at high severity and above separately. In `llm` mode the combined score (rules plus model) is kept, and model-only recall and pass rate and the gain over rules alone are reported next to it | Owner accepted the recommendation. `D-13` and `D-14` need what the model adds over the rules | 2026-11-25 |
| D-17 | License the project under Apache-2.0 (`LICENSE`, copyright 2026 Samuel Oshin) | Owner's choice: permissive, with an explicit patent grant | 2026-11-15 |
| D-19 | Eval scoring rules from `P3-01` (see `evals/scoring.py` docstring): each case is a JSON label file plus a `.diff`; a finding matches a label on category, file, line within 2 and a whole-word keyword (line-less findings match by keyword and are counted separately); one-to-one matching; every unmatched finding is an FP in the strict numbers, and a duplicate only when it matches the same label as a matched finding; unfinished reviews never pass; a critical bug must not be approved and a clean change must not be rejected; `--model` applies to every role and drops fallbacks; cost is unknown if any call has no price and a lower bound if any call failed | Accepted by the owner before any paid run, so every model is judged by rules set in advance | 2026-12-31 |
| D-20 | Use Langfuse Cloud for traces and eval experiments, optional and off by default. Keep our own scorer. Prompts and output (the PR's code) are sent only with `LANGFUSE_CAPTURE_CONTENT=true`; eval runs with `--trace` always include them, because the cases are synthetic | Owner's choice. Adds a standard tool for tracing and experiments without replacing deterministic scoring. Follows `D-16` on code leaving the machine | 2026-12-31 |

### Proposed: need the owner's answer

| ID | Question | Recommendation |
|---|---|---|
| D-08 | Where will the demo be hosted? | Deferred. Decide during Phase 3 |

---

## 6. Findings from the 2026-11-04 scan

Priority = (Impact + Risk) x (6 - Effort). Line numbers are from commit `a086632`
and will drift.

Evidence: **Read** = confirmed by reading the code. **Probe** = confirmed by a
standalone script that did not import repo code. **Audit** = reported by a tool.
**Design** = a risk that has not been demonstrated.

| ID | Score | Finding | Location | Evidence | Task |
|---|---|---|---|---|---|
| F-01 | 50 | Default model `gemini-1.5-flash` is shut down, and `google-generativeai` is deprecated | `app/core/config.py`, `app/services/llm_service.py:37` | Read + vendor notes | P1-05 |
| F-02 | 45 | README claims GitHub MCP and `python-a2a`, and says Node.js is needed. None is true | `README.md:11,80,615`, `Dockerfile` | Read | P1-13 |
| F-03 | 40 | Unparseable LLM output becomes `[]`, which reads as "no issues" and can approve. The LLM only sees the first 8,000 diff characters | `app/services/llm_service.py:172-188,210` | Read + Probe | P1-06 |
| F-04 | 36 | Unauthenticated endpoints post results to caller-supplied URLs, so private PRs readable by `GITHUB_TOKEN` can be exfiltrated | `app/routes/a2a_tasks.py`, `app/services/message_handler.py:584` | Read | P1-07 |
| F-05 | 35 | Push token and full payloads are logged. An expired JWT and a real webhook ID are committed | `app/services/message_handler.py:62`, `test_webhook_only.py` | Read | P1-02, P1-08 |
| F-06 | 30 | `"CRITICAL"` is compared with the value `"critical"`, and `impact == "HIGH"` misses free-text LLM impact | `app/services/llm_service.py:368-370`, `app/services/code_analyzer.py` | Read + Probe | P1-09 |
| F-07 | 30 | `docker compose up` should crash: required `SECRET_KEY` is not passed. Compose also sets the wrong `TELEX_URL` name | `docker-compose.yml` | Read + Run (config import fails without `SECRET_KEY`; compose itself not run) | P1-11 |
| F-08 | 28 | Rule false positives: `model.eval()`, `regex.exec(x)` and `open(config_path)` are CRITICAL, which forces REJECT. Performance findings repeat on every added line | `app/utils/security_rules.py`, `app/utils/performance_rules.py:161` | Read + Probe | P1-10 |
| F-09 | 27 | `TelexClient` uses fields that don't exist, so it always fails. `message/send` without Telex push config returns an error | `app/services/telex_client.py:128,144`, `app/services/message_handler.py:165-181` | Read + Run (blocking `message/send` returns "Unable to process PR review") | P1-03, P1-04 |
| F-10 | 25 | Dead modules, unused dependencies, empty files, unreachable code. Empty files include `app/middleware/auth.py`, `error_handler.py`, `request_logger.py` and `app/schemas/telex.py` | Across the repo | Read + vulture + coverage | P1-02, P1-03 |
| F-11 | 24 | Four empty test files and an empty `conftest.py`. `test_code_analyzer.py` imports a missing `Impact`. Coverage is 21% | `tests/` | Run | P1-12 |
| F-12 | 21 | A2A is hand-rolled to Telex's format. Agent card says `analyze_github_pr`, code routes `analyze_pr` | `app/models/a2a.py`, `config/agent_card.json` | Read | P2-02 (resolved 2026-11-25) |
| F-13 | 20 | Error-task block repeated nine times, 48 `except Exception` blocks, `focus_areas` ignored | `app/routes/a2a_tasks.py` | Read | P2-05 |
| F-14 | 20 | Three LLM calls run in sequence, and the PR is refetched three times | `app/services/code_analyzer.py:90`, `app/services/github_mcp.py` | Read | P2-04 |
| F-15 | n/a | Known vulnerabilities in pinned `starlette`, `urllib3`, `werkzeug`. The list is partial and severity is unchecked | `requirements.txt` | Audit | P1-01 |
| F-16 | n/a | Diffs and PR descriptions go into prompts with no injection protection | `app/services/llm_service.py:210,377` | Design | P2-06 |

---

## 7. Work plan

Phases approved under `D-05`.

### Phase 1: make it honest and working

Exit: clean clone installs and starts, a PR can be reviewed end to end, tests pass
in CI, and the README is accurate.

| ID | Status | Task | Depends on | Acceptance checks |
|---|---|---|---|---|
| P1-01 | done | Move to `pyproject.toml` with `uv` and a lockfile, keeping only dependencies the code imports. Record a test baseline first | Owner OK to run tests | Baseline recorded in section 9. `uv sync` works. Full `pip-audit` output reviewed, with nothing high or critical left unexplained |
| P1-02 | done | Delete `test_webhook_only.py` and other Telex fixtures | D-10 | No `eyJ`-style token in tracked files |
| P1-03 | done | Remove Telex and dead code: `telex_client.py`, `telex_service.py`, `a2a_service.py`, `routes/a2a.py`, `config/agent_card_telex.json`, `telex_workflow.json`, `/a2a/webhooks/{hook_id}`, legacy task format, placeholder RPC handlers, unused `public/fonts`, empty `scripts/*`, unreachable code in `performance_rules.py`, debug prints | P1-01 | `grep -ri telex app config` returns nothing. App starts. Tests no worse than baseline |
| P1-04 | done | Add a working result path: `message/send` returns a completed task without push config, and GitHub webhook runs have an output. Webhook runs post one summary comment (capped at 60,000 characters), but only when `GITHUB_WEBHOOK_SECRET` is set, so a forged event can't make the bot comment | P1-03 | A test proves a request with no push config returns a completed task |
| P1-05 | done | Build the provider-agnostic model layer from section 4, replacing the `llm_service.py` provider classes and deprecated `google-generativeai`. Check vendor docs for current model IDs | P1-01, D-12 | Provider SDKs imported only in the model layer. Contract tests pass for every adapter. One real review succeeds on at least two providers using configuration changes only. No model ID in application code |
| P1-06 | done | Fail closed: a parse failure or partial analysis gives a `failed` or `incomplete` result and never `approve`. Report any truncated diff. Keep rule findings when an LLM call fails. Stop logging raw LLM output (`llm_service.py` logs the first 200 characters of an unparseable response, which can echo PR code) | P1-05 | Tests: malformed, truncated and nested-array LLM output never yields approve. The strict xfail `test_llm_error_falls_back_to_rule_results` (F-03) passes and its marker is removed |
| P1-07 | done | Add auth to `/rpc` and `/a2a/*`, make the webhook secret mandatory, block caller-supplied URLs unless allowlisted, restrict CORS, and limit batch size | P1-03 | Tests: unauthenticated call is rejected, disallowed URL is rejected, missing secret stops startup |
| P1-08 | done | Stop logging tokens and payloads, and return safe error messages. Clients now get a generic message plus an error id, and the full error is logged server-side under that id | P1-03 | No token or payload in logs, proven by a test using a sentinel value |
| P1-09 | done | Use the `Severity` enum throughout and add a structured impact level | P1-03 | Test: critical findings are counted correctly in the summary |
| P1-10 | done | Tune rules: fix `eval`, `exec`, `open` and concatenation patterns, and report each performance match once on its real line | P1-03 | Regression tests cover the `F-08` examples |
| P1-11 | done | Fix Docker: remove unused `SECRET_KEY` and Node.js, correct env vars, make the healthcheck fail on bad status. The image installs from `uv.lock`, `requirements.txt` is deleted, compose uses `env_file`, and the host port is configurable with `HOST_PORT` | P1-03 | `docker compose up` reaches healthy from a clean clone |
| P1-12 | done | Done: empty test files filled, ruff and mypy config, ruff findings fixed, and `.github/workflows/ci.yml` (ruff, pytest with coverage, `pip-audit`). CI went green on PR #1 on 2026-11-13. Coverage 82%. mypy is out of CI because of 55 errors, moved to `P2-09` | P1-03 | CI green on a PR. Coverage figure recorded |
| P1-13 | done | Rewrite the README so every claim is true. It still describes Telex, MCP, `python-a2a`, Node.js and `pip install -r requirements.txt` (deleted), documents removed RPC methods and settings, it must document `API_KEY` (its `/rpc` examples now return 401 without it), and its Docker section should be `cp .env.example .env` then `docker compose up --build` | All above | Every feature listed maps to code or a test |
| P1-15 | done | Review follow-ups from `P1-04` and `P1-05`: dedupe replayed webhook deliveries by `X-GitHub-Delivery`; add a timeout to blocking `message/send`; use `[0-9]` instead of `\d` in `parse_pr_url`; map a Google 404 to `LLMConfigurationError` like the other providers; record the model each role used in the result, not just the default. From the PR #2 review: show the P1-06 status and incomplete reasons in the A2A report and the `analyze_pr` RPC result; reject `::7f00:1` and NAT64 push URL addresses and restrict the port; set a minimum length for the webhook secret; reject or normalize mixed-case CORS origins; return an error for an empty JSON-RPC batch | P1-04, P1-05, P1-06, P1-07 | Tests: a replayed delivery posts once, a non-ASCII-digit PR URL is rejected, a Google 404 raises a configuration error |
| P1-16 | done | Close the webhook replay gap: the `X-GitHub-Delivery` id is not covered by the signature, so a captured body resent with a new id is processed again. Also dedupe on a hash of the signed body, and let a failed review be redelivered manually instead of blocking its id for an hour. From the PR #3 review: strip whitespace before the webhook secret length check, and cap the delivery id's length and format | P1-15 | Tests: the same signed body with a new delivery id posts once; a delivery whose analysis failed can be redelivered |
| P1-17 | done | Remove raw exception text from the remaining log lines and error messages (about 20, e.g. `app/services/github_mcp.py`, `app/routes/webhooks.py`, `app/routes/jsonrpc.py`, `app/main.py`): log the type and an error id, and raise without the original text. Then restore the README's broader safe-logging claim | P1-08 | A sentinel test covers each path: nothing from the exception reaches the logs or the client |
| P1-18 | done | Smaller follow-ups from the PR #3 review: a JSON-RPC batch of blocking `message/send` calls runs sequentially (up to 100 times the timeout), so cap or parallelise it; on timeout, an in-flight GitHub call keeps running in its executor thread; `fec0::1` passes the push URL guard; `parse_pr_url` is unanchored, so `pull/12abc` parses as PR 12 | P1-15 | Tests for each case |
| P1-19 | done | Webhook follow-ups from the `P1-16` to `P1-18` review: a delivery whose analysis keeps failing before any comment is posted is released each time, so it can be resent without limit (each resend re-runs the analysis and GitHub calls, no comment); add a per-body retry budget, e.g. at most 3 releases an hour. The replay cache drops its oldest entries early once 2048 arrive within the hour. PyGithub's own `github` logger prints rate-limit response text at DEBUG; pin it to INFO or higher | P1-16 | Tests: a body whose analysis always raises runs at most N times an hour; the `github` logger stays at INFO under `LOG_LEVEL=DEBUG` |
| P1-20 | done | Parsing and batching follow-ups from the same review: a PR number thousands of digits long raises `ValueError` instead of `GitHubMCPError` (use `[0-9]{1,10}`); the A2A PR URL extractor has no left boundary, so `evilgithub.com/o/r/pull/1` becomes a github.com URL, and it accepts `pull/12-x` where `parse_pr_url` rejects it; batch concurrency is 5 per batch, not per process (4 batches reached 20 calls at once); `_push_error` sorts errors by substrings of the message, so an error id containing `404` or `429` gets the wrong category | P1-18 | Tests for each case |
| P1-21 | done | Follow-ups from the `P1-19` and `P1-20` review: `_push_error` categories almost never fire, because `_analyze_and_return` turns LLM and GitHub errors into a failed task, and a 429 from the client's own webhook is pushed back as "I've hit my API rate limit"; waiting for a batch slot has no limit and does not count against `A2A_BLOCKING_TIMEOUT_SECONDS`, and single requests are not limited at all; the A2A extractor accepts `http://`, `GitHub.com` and `HTTPS://GITHUB.COM`, which `parse_pr_url` then rejects (the last becomes `https://HTTPS://...`); `pull/0` is accepted; optionally pin google-auth's `google` logger to INFO like the others | P1-19, P1-20 | Tests: a webhook 429 gets its own message; a batch call waiting for a slot times out with `-32004`; the extractor and `parse_pr_url` agree on scheme and host case |
| P1-22 | done | Follow-ups from the `P1-21` review: the A2A extractor matches `/PULL/` and `/Pull/` (IGNORECASE) and `parse_pr_url` then rejects them, so lowercase the path segment or match it case-sensitively; when a client webhook stores the result but answers 5xx or 3xx, the extra error post marks the same task `failed`, so send it only for 413 and 429 or mark it as a delivery failure; a model rate limit never gets the friendly message, because `CodeAnalyzerService` turns model errors into a failed step (decide whether a review whose steps all failed on rate limits should say so); JSON-RPC responses with no readable id leave out `id` instead of sending `"id": null` (the route already sends null); on a batch slot timeout an id of `1.0` loses its id while the normal path coerces it to `1` | P1-21 | Tests: `/PULL/1` is extracted and parsed (or rejected by both); a webhook 500 after storing the result does not mark the task failed; every error response carries `"id": null` when the id is unreadable |
| P1-23 | done | Follow-ups from the `P1-22` review: a JSON-RPC request without an id (a notification) still gets a response, now with `"id": null`, but JSON-RPC 2.0 says notifications get no reply; a method that returns `None` gets a response with neither `result` nor `error` (`exclude_none` drops `result: null`), which is not valid JSON-RPC; when a client webhook answers 5xx before storing anything, the client now gets nothing, so consider a delivery-failure state or a readable task (for example `tasks/get`); `code_analyzer.py` decides "every step was rate-limited" by counting exactly 3 reasons, so adding or removing a step silently breaks it (return a rate-limited flag from `_run_llm_step` instead) | P1-22 | Tests: a single notification and an all-notification batch get no response body; a method returning `None` gets `"result": null`; the rate-limit lead-in does not depend on a hard-coded step count |
| P1-24 | done | Follow-ups from the `P1-23` review: an A2A client that sends a blocking JSON-RPC `message/send` with no `id` now pays for a full review and gets HTTP 204 (correct for a JSON-RPC notification, but costly), so reject an id-less blocking `message/send` with `-32600` or document it prominently; a body with no `jsonrpc` member is accepted as a notification because `JSONRPCRequest` defaults `jsonrpc` to "2.0", so make it required; the handler decides "answer a notification anyway" by checking for error code `-32600`, which breaks if a method error is ever mapped to that code, so return an explicit invalid-request flag from `_handle_request`; a top-level body that is not an object or an array (for example `42` or `"x"`) gets `-32603` instead of `-32600`. Item 3 of `P1-23` (a webhook 5xx before storing leaves the client with nothing) was settled by documenting the limit, since there is no task store; a `tasks/get` or delivery-failure state is an owner decision | P1-23 | Tests: an id-less blocking `message/send` gets `-32600` (or the README states the cost); `{"method": "x"}` without `jsonrpc` gets `-32600`; a method error mapped to `-32600` on a notification still gets no reply; a body of `42` gets `-32600` |
| P1-25 | done | Follow-ups from the `P1-24` review: in a busy batch an id-less call that would be rejected (blocking `message/send`, no `jsonrpc`, no method) is dropped without running instead of getting `-32600` (documented); run validation and the reply-required check before `run_one` takes a slot; `jsonrpc_handler.py` still logs the raw method text in full (with newlines) in "Handling JSON-RPC request" and "Method not found", so use `!r` and a length cap; a non-dict `configuration` sent with an id gets `-32603` instead of `-32602` (`message_handler.py`); `_handle_request` is typed `dict` but receives any JSON value; README says only `"blocking": false` counts as non-blocking, while any false-like value does; `test_rejection_hint_is_per_method` registers its own hint, so assert on `register_rpc_methods` instead | P1-24 | Tests: an invalid id-less call in a busy batch gets `-32600`; a method name with a newline is logged escaped and capped; `"configuration": "x"` gets `-32602`; the real app's `message/send` hint is asserted |
| P1-26 | done | Follow-ups from the `P1-25` review: `message_handler.py` logs the client's `messageId` and `taskId` raw, so with `LOG_FORMAT=text` a newline forges a log line (escape with `!r` and a cap, as P1-25 did for method names); a non-object `message` in `message/send` probably reaches `.get` and gets `-32603` instead of `-32602` (not probed); the "Method not found" response echoes the method name with no length cap; batch calls run `_precheck` (validation and `reply_required`) twice, so pass the parsed request through and document that `reply_required` must be pure | P1-25 | Tests: a `messageId` with a newline is logged escaped; `"message": "x"` gets `-32602`; a 3,000-character method name is capped in the response; `reply_required` runs once per batch call |
| P1-27 | done | Should-fix follow-ups from the `P1-26` review (same log-forging class as `P1-25` and `P1-26`): `analyze_pr` logs its `pr_url` raw at `app/main.py` and `app/services/code_analyzer.py`, so with `LOG_FORMAT=text` a newline in the URL forges a log line; the extracted PR URL (no whitespace, but owner and repo unbounded) is logged uncapped in `message_handler.py` and `github_mcp.py`, so a 5,000-character owner is logged at that length each time | P1-26 | Tests: an `analyze_pr` `pr_url` with a newline is logged escaped and capped; a PR URL with a 5,000-character owner is logged capped |
| P1-14 | done | Repo hygiene: add `.gitattributes` to normalise line endings, ignore `.claude/worktrees/` and tool caches, replace deprecated `datetime.utcnow` everywhere in `app/`, and use PyGithub's `Auth.Token` | P1-03 | `git add --renormalize .` leaves a clean diff. No `utcnow` in `app/` |

### Phase 2: modernize the core

| ID | Status | Task | Depends on | Acceptance checks |
|---|---|---|---|---|
| P2-01 | done | Use schema-enforced structured output through the model layer, with the validated fallback for models without native support, and remove regex JSON extraction. Evidence from the `P1-05` real runs: the findings calls still ask for plain text and parse it, so `LLM_STRUCTURED_OUTPUT_MODE` has no effect on them; `anthropic/claude-haiku-5-5` (via OpenRouter) twice answered "no security issues" in prose around `[]`, which the parser rightly rejects, so the review stayed incomplete. A `{"findings": [...]}` object through native or tool output would make "no issues" unambiguous | Phase 1 | `_extract_json_from_response` is gone. Invalid output follows the fail-closed path |
| P2-02 | done | Migrate to the official `a2a-sdk` and A2A v1.0, with a correct agent card and auth scheme. Done on PR #24: `a2a-sdk==1.3.1` types, a v1.0 agent card declaring the Bearer scheme, `SendMessage` plus v0.3 `message/send`. The server is still our own JSON-RPC handler; only `SendMessage` is implemented (see `P2-11`) | Phase 1 | An independent A2A client can discover the agent and complete a review |
| P2-03 | done | Post inline PR review comments through a GitHub Action or App. Implemented and verified live on PR #28 (`feat/p2-03-inline-pr-review`): `DiffLineIndex` + `build_github_review` (`app/services/pr_review_poster.py`), `GitHubMCPService.post_pr_review` with commit pinning and 403/422 fallbacks, `CodeAnalyzerService.analyze_pr_with_diffs` (`head_sha`), `app/cli/review_pr.py`, `action.yml`, `.github/workflows/pr-review.yml`, and opt-in `GITHUB_WEBHOOK_INLINE_COMMENTS`. Live GitHub Actions run `48161122679` posted review `6250741505` with 27 inline threads anchored on `RIGHT` diff lines | D-07 | A real PR shows inline comments on the right lines |
| P2-04 | doing | Fetch PR data once, run LLM calls concurrently, keep references to background tasks. Single PR fetch in `github_mcp.py` and concurrent per-chunk LLM calls (`asyncio.gather`) in `code_analyzer.py` done on `fix/code-analyzer-review`; live before/after timing still open | Phase 1 | One fetch per review. Timing before and after recorded |
| P2-05 | todo | Remove remaining duplication, narrow exception handling, implement or remove `focus_areas`. Also remove the unused `metrics` dict in `analyze_pr`, the dead `AgentCard` and `AgentSkill` models, and stop deriving severity from `impact` text in `PerformanceChecker.check_file_content` | P2-02 | No repeated task-building blocks. Broad catches only at boundaries |
| P2-06 | doing | Defend against prompt injection: isolate untrusted content, keep the model's tools read-only, and make verdicts depend on validated findings. Implemented on `feat/p2-06-prompt-injection`: nonce-bound `<untrusted_*>` isolation + anti-injection guards across all 4 roles (`config/prompts/*.txt`, `app/services/llm_service.py`), `@read_only_tool` enforcement in `PydanticAIClient`, linear-time `sanitize_markdown` across inline reviews, webhook summaries, and A2A text (`app/utils/markdown.py`, `app/utils/formatters.py`, `app/services/pr_review_poster.py`, `app/services/message_handler.py`), and 35 tests in `tests/test_p206_prompt_injection.py`. Still open: live `--mode llm` verification on the 2 injection eval cases | P2-01 | Eval cases with injected instructions cannot change the verdict |
| P2-07 | done | Review whole PRs by chunking large diffs per file, and state any coverage limit in the result. Done on `feat/p2-07-diff-chunking`: `app/utils/diff_chunker.py` splits per file and hunk with continuation headers; `LLM_MAX_DIFF_CHUNKS` and `LLM_REVIEW_BUDGET_SECONDS` cap calls and time; coverage counts only parts a step reviewed; best-practice findings de-duplicated on file, line and normalized title. Files GitHub sends without a patch are still not reported (`P2-12`) | P2-01 | Test: a bug past the old 8,000-character limit is reviewed |
| P2-08 | done | Tune the remaining noisy performance rules (`inefficient_list_operations`, `synchronous_in_async`, `loading_all_records`) and skip non-code docs/test fixture files (`app/utils/rule_filters.py`, `app/utils/security_rules.py`, `app/utils/performance_rules.py`). On `feat/p2-08-rule-tuning`: rules eval precision rose from 64.3% to 90.0% (clean-case FP rate 33.3% -> 0.0%, cases passed 15/30 -> 18/30) with unchanged 42.9% recall (9/21 TPs) | P3-01 | Eval shows fewer false positives without lower recall |
| P2-09 | todo | Fix the 55 mypy errors (mostly in `message_handler.py`, `performance_rules.py`, `health.py` and `security_rules.py`), add mypy to CI, and add `ruff format --check` once the code is formatted | Phase 1 | CI runs mypy and the format check, both green |
| P2-10 | todo | Review backlog (follow-ups triaged out of Phase 1 by the convergence rule; promote any to Phase 1 if needed). From `P1-26`: ~~bad shapes inside an object `message` get `-32603`~~ (done 2026-11-14: `-32602`, and `contextId` is checked before the review); a lone surrogate (U+D800) in a method name or id gives `-32603` because the response can't be encoded (already on `main`); ~~`test_slot_is_released_after_a_timed_out_wait` is flaky~~ (done 2026-11-14, rewritten to force a real timed-out wait); a README line in the JSON-RPC paragraph runs to 130 characters. From `P1-27`: ~~the `X-GitHub-Event` header is logged and echoed raw and uncapped~~ (done 2026-11-14, escaped and capped in the log and the ignored-event reply); ~~`_pr_ref` is copied in `github_mcp.py` and `code_analyzer.py`~~ (done 2026-11-14, one `pr_ref` in `app/core/errors.py`); values cut by `!r:.200` give no sign they were cut, so add an ellipsis; `README.md` line 165 is 109 characters; ~~11 test files cite "Bobby Review" in comments~~ (done 2026-11-14, they cite task ids). From the header fix's review: ~~`action` and `pull_request.number` logged raw; no `X-GitHub-Event` header gets 200~~ (done 2026-11-14: `action` escaped, a non-integer number or a non-object `pull_request` is a 400, a missing event header is a 400). From that fix's review: a whitespace-only event header gets 200 under TestClient (a real server likely strips it); a PR number with thousands of digits, `0` or a negative number is accepted (length only, signed body). From the flaky-test fix's review: the two busy-slot tests in `test_p121_followups.py` hang instead of failing if the slot wait loses its timeout (wrap the waiting call in `asyncio.wait_for(..., 5)`); the rewritten test reads the private `asyncio.Semaphore._value`. From the message-shape fix's review: history items whose `text` isn't a string get the generic "Invalid method parameters" (skip them instead); the input-required reply makes a new `contextId` instead of echoing the client's; `handle_message_send` pops a null `contextId` from the caller's dict (use a local variable); `tests/test_p210_message_shape.py` imports a helper from `tests/test_webhooks.py` (move it to `conftest.py`); `test_security_p107.py` startup tests can hit their 120 s subprocess timeout on a busy machine. From the `P1-05` real runs: the Google SDK logs the whole 429 response body at INFO (huge lines, no secrets); pydantic-ai prints a startup banner (set `PYDANTIC_AI_NO_BANNER=1`); a provider that reports a quota of 0 or a retry delay of hours is still retried 3 times per call; the Google SDK retries on its own inside each app-level attempt, so a hung provider costs minutes per step (cap the total time per step); a GitHub 404 (PR missing or not visible to the token) reaches the caller as a generic `-32603`; two `/rpc` reviews of the same PR can run at once; `openai-compatible` calls log "cost unknown"; reasoning models can spend the whole `LLM_MAX_TOKENS` budget before answering; `MAX_DIFF_CHARS = 8000` marks most real PRs incomplete (see `P2-07`). From the `P2-01` review: provider SDK loggers (`anthropic`, probably `openai` and `google_genai`) log full request bodies at DEBUG, which include the diff and, on retries, the model's earlier output (clamp them to INFO as `P1-19` did for `github` and `urllib3`); ~~no cap on the number of findings~~ (done 2026-12-08: capped at `MAX_LLM_FINDINGS_PER_ROLE = 100` per role, sorted by severity, recorded in `incomplete_reasons`); OpenAI runs the report schema non-strict because nested optional fields aren't strict-compatible; the real-client fail-closed tests cover only the openai provider and the security role, and one analyzer test accepts `FAILED or INCOMPLETE` where it could assert `INCOMPLETE`; the sentinel tests would not catch a provider whose error text echoes the output. From the `P2-02` review: without `PUBLIC_BASE_URL` the agent card URL follows the request `Host` header (`no-store` limits it to that response); a non-boolean `returnImmediately` sent as a notification gets 204 and is dropped; a JSON-RPC body whose `method` is missing or not a string gets 422 on `/a2a/tasks` but `-32600` on `/rpc`; v0.3 push `schemes` now uses only the first entry, as the SDK does, so `["Basic","Bearer"]` with only a `token` no longer sends a Bearer header; `uv sync --frozen` fails on Intel Macs because the locked `cryptography==50.0.2` has no wheel there and needs OpenSSL to build. From the `P2-07` review: a file header cut to fit loses its newline (paths over about 4,000 characters, `diff_chunker.py`); ~~each part's prompt lists the PR's first 10 files, not that part's files~~ (done 2026-12-08: `llm_service.py` lists the chunk's own files, capped at 20); ~~say that `diff_chars_reviewed_by_llm` counts parts any step reviewed~~ (done 2026-12-08 in `models/analysis.py`); the time budget is only checked between parts, so one part can run past it; ~~file paths are compared exactly when de-duplicating~~ (done 2026-12-08: normalized paths in `code_analyzer.py`). From `P3-01`: the rules reject a docs-only change that mentions `eval()` and `yaml.load` (for `P2-08`); a rule finding and a model finding for one bug are both posted when their titles differ (`_titles_similar`), which evals count as a duplicate; `--compare` does not warn about different temperature or output mode and no longer shows the report file names; absolute or backslash paths in findings don't match a label; model-only precision is not reported next to model-only recall | P1-26, P1-27, P2-01, P2-02, P2-07, P3-01 | Each item has a test or is closed with a reason |
| P2-11 | todo | Implement the rest of the A2A v1.0 task methods: `GetTask`, `CancelTask` and the push-config methods. The agent card says `pushNotifications: true`, which a2a-sdk clients read as meaning these exist, and `returnImmediately` returns a message instead of a task, so a client has nothing to poll | P2-02 | The a2a-sdk client can send with `returnImmediately`, poll `GetTask` to completion, and manage push configs |
| P2-12 | done | Report files GitHub sends without a patch (binary files and diffs too large for the API). `code_analyzer.py` now detects patchless files, records them in `incomplete_reasons`, fails closed, and short-circuits all-patchless PRs | P2-07 | Test: a PR with a patchless file is `incomplete` or names the file as not reviewed, and never approves on its account |
| P2-13 | todo | Price failed model calls. Errors carry no usage, so a call whose output fails validation is billed but not counted, and evals show cost as a lower bound. Pass `usage=RunUsage()` into `Agent.run` in the model layer and attach it to the mapped error (a probe showed the usage survives a failed run) | P3-01 | Test: a failed output validation reports its tokens and cost, and the eval cost is no longer a lower bound |
| P2-14 | done | Larger configurable diff chunks (`LLM_MAX_DIFF_CHARS`, default `24000`), source-first file ordering (`prioritize_files=True`), bounded chunk concurrency (`LLM_CHUNK_CONCURRENCY`, default `2`), `[Lxx]` new-file line annotations in LLM prompts, `LLM_MIN_SEVERITY` filtering for LLM findings (default `low`, preserving rule findings), materiality prompt updates, and Action/workflow env pass-through | P2-03, P2-07 | Tests cover chunk sizing, source-first ordering, `[Lxx]` annotations, bounded concurrency, min-severity filtering, and Action env safety |

### Phase 3: the portfolio piece

| ID | Status | Task | Depends on | Acceptance checks |
|---|---|---|---|---|
| P3-01 | doing | Build an eval harness with seeded-bug and clean PRs, measuring precision, recall and false-positive rate for any configured model. Built on `feat/p3-01-eval-harness`: `evals/` with 30 synthetic cases (18 seeded bugs, 9 clean, 1 large past 8,000 characters, 2 prompt-injection), `rules`, `fake` and `llm` modes, strict and duplicate-excluded scores, high-severity FPs, model-only contribution (`D-18`), cost and latency, incremental saving and `--compare`. Rules baseline saved. Still open: the two-model comparison, which needs the owner's paid run | P2-01 | One command gives a report. Baseline saved. At least two models compared on quality, cost and latency |
| P3-02 | todo | Run evals in CI and fail on regressions | P3-01 | A deliberate regression fails CI |
| P3-03 | doing | Add specialist agents with read-only code tools, plus a verifier for findings | P3-01 | Eval shows measured improvement, or the change is reverted |
| P3-04 | todo | Add a real MCP server exposing the review tools | Phase 2 | Works from an MCP client |
| P3-05 | doing | Add tracing plus token and cost metrics per review, and use prompt caching. Tracing built on `feat/p3-05-langfuse-tracing`: `app/core/tracing.py`, instrumentation in the model layer, and `evals.run --trace` (`evals/experiment.py`), see `D-20`. The free connection check against Langfuse Cloud passed. Still open: a live check of model calls, tokens and cost, and prompt caching | Phase 2 | A review shows its trace, tokens and cost |
| P3-06 | todo | Persist runs and task state | Phase 2 | Task status survives a restart |
| P3-08 | todo | Add the router interface and rule routing from section 4, with hard floors and fail-to-top-tier behaviour | P3-01 | Tests prove hard floors and failure behaviour. Each review records route, reason and cost. Evals compare routed, always-strong and always-cheap runs |
| P3-09 | todo | Add classifier routing with Jev as an optional, replaceable implementation | P3-08, D-15, D-16 | Runs and falls back with Jev disabled or down. Evals show lower cost without a meaningful recall drop, or the feature stays off |
| P3-07 | todo | Publish the demo and a final README with architecture, eval results and trade-offs | All above, D-08 | A stranger can see it working from the README alone |

---

## 8. Verification status

Keep this honest. It records what has actually been proven.

| Check | State | Notes |
|---|---|---|
| Test suite | Passing 2026-12-31 | On `feat/p3-05-langfuse-tracing`: **1553 passed** (29 new in `tests/test_p305_tracing.py`; 1524 on `main` `ad004fb`), on a local environment with `cryptography` 46.0.3 instead of the locked 50.0.2. LLM, GitHub, push and Langfuse calls are mocked; no real provider was called |
| App startup | Starts in-process | `/`, `/health` (`healthy`), `/ready` and the agent card return 200, with or without `SECRET_KEY`. Real GitHub and LLM calls tested 2026-11-15 through `/rpc` `analyze_pr` on two providers (`P1-05`), and on 2026-12-08 through the GitHub Action (`action.yml` / `.github/workflows/pr-review.yml`) on PR #28 using `openai-compatible:anthropic/claude-haiku-5-5` via OpenRouter (posting 27 inline review threads and failing closed as `Incomplete` at `LLM_MAX_DIFF_CHUNKS=8`); the `/webhooks/github` and A2A push paths are still untested against live services |
| Docker | Passing 2026-11-12 | From `.env.example` copied to `.env`, `docker compose up --build` reached `healthy` (Docker 29.8). `/health` returned 200 from this app. The container runs as `appuser` with no Node.js. Tested on host port 8010, because another local service holds 8000 |
| CI | Passing 2026-11-13 | Green on GitHub for PR #2 at `549f481` (ruff, pytest with coverage, `pip-audit`). GitGuardian also passed |
| Radon, vulture | Done | Highest complexity: `DiffParser._parse_file_diff` at 30 and `_parse_hunk` at 22 |
| Ruff | Passing | `ruff check .` is clean with the rules in `pyproject.toml`. `ruff format` is not enforced yet (`P2-09`) |
| mypy | 88 errors | 88 on `feat/p2-03-inline-pr-review` on 2026-12-08 (`mypy app`; 0 errors in all new/modified files). Lenient config in `pyproject.toml`, not in CI (`P2-09`) |
| Bandit | **Not run** | Never installed successfully |
| `pip-audit` | Done 2026-12-31 | Full audit of every locked package, dev and the `tracing` extra included: no known vulnerabilities |
| Secret scan | Partial | Pattern scan of history found one JWT, which expired 2025-11-02. Use a dedicated scanner in CI |
| Telex and Render reachability | **Inconclusive** | Hosts did not resolve from the agent's environment, which may be a network limit |
| Findings | Static only | Treat "Read" findings as strong, but confirm each with a test when fixing it |

---

## 9. Session log

Newest first. Keep entries short.

### 2026-12-31: `P3-05` free connection check against Langfuse Cloud passed (still `doing`)

- **Done:** ran `python -m evals.run --mode fake --trace` and read the data back through the Langfuse
  API: 30 dataset items, one experiment with 30 cases, 30 traces and 246 scores (240 per case, 6 for
  the run), matching the local report. The owner accepted `D-19`.
- **Not verified:** fake mode bypasses the model layer, so no model-call span, token count or cost
  has been seen in Langfuse. That needs `--mode llm`. A real PR review has not been traced either.

### 2026-12-31: `P3-05` Langfuse tracing and eval experiments built (still `doing`)

- **Done:** `P3-03` merged earlier as PR #32. New `tracing` extra (`langfuse>=5`), `LANGFUSE_*`
  settings, one trace per review with its model requests and tool calls, on the server and the
  CLI runner. `evals.run --trace` syncs the cases to a Langfuse dataset and records the run as an
  experiment with per-case and run scores; it stops before any model call if Langfuse can't be
  reached, and stops paying if a case can't be saved. CI installs and audits the extra.
- **Verified:** 1553 passed, ruff clean, mypy clean on the two new modules, `pip-audit` clean. The
  tests that code, output and provider errors are withheld fail when redaction is switched off.
- **Not verified:** nothing was sent to Langfuse Cloud, so the traces, costs and experiment view
  have not been seen there. CI has not run on the branch. No independent review yet. The Docker
  image and GitHub Action don't install the extra.

### 2026-12-09: `P3-03` read-only code tools and finding verifier implemented (still `doing`)

- Added `Role.VERIFIER`, `VerificationReport`, `app/services/review_tools.py` (`list_pr_files`, `read_file_snippet`, `search_pr_diff`, bounded by `LLM_MAX_TOOL_CALLS`), and settings `LLM_MODEL_VERIFIER`, `LLM_ENABLE_CODE_TOOLS`, `LLM_ENABLE_VERIFIER`. All default off.
- The verifier only drops LLM findings, never rule findings. A verifier error keeps every finding and marks the review incomplete. Tool output and verifier prompts use the `P2-06` untrusted-content isolation.
- Evals never read from GitHub when code tools are on, and `model_score` reflects verified findings.
- Not verified: live `--mode llm` eval comparison of tools/verifier on versus off. `P3-03` stays `doing` until it shows measured improvement.

### 2026-12-09: `P2-14` diff chunk sizing, `[Lxx]` line annotations, concurrency, and nit filtering completed

- **Done:** On `feat/p2-14-diff-chunking-and-signal` (off `main` `b8f6297`): added `LLM_MAX_DIFF_CHARS` (default `24000`), `LLM_CHUNK_CONCURRENCY` (default `2`), and `LLM_MIN_SEVERITY` (default `low`) in `app/core/config.py`, `.env.example`, `action.yml`, `.github/workflows/pr-review.yml`, and `README.md`; added source-first `prioritize_files` ordering and `annotate_diff_line_numbers` (`[Lxx]` prefixes) in `app/utils/diff_chunker.py` using shared `is_doc_file`/`is_test_file` helpers in `app/utils/rule_filters.py`; wired `[Lxx]` annotation + materiality rules into `app/services/llm_service.py` and `config/prompts/*.txt`; wired bounded chunk concurrency and `LLM_MIN_SEVERITY` LLM-only filtering into `app/services/code_analyzer.py`; recorded new limits in `evals/run.py`, `evals/report.py`, and `evals/harness.py`; added 52 tests in `tests/test_p214_chunking_and_signal.py`.
- **Verified:** `ruff check .` clean; `mypy app` 0 new errors; `pytest -q` **1469 passed** (mocked GitHub and LLM); cold Pro review findings (subprocess `cwd=ROOT`, `README.md` sync, eval config/comparison & `model_only` severity parity) fixed and re-verified.

### 2026-12-09: `P2-08` rule tuning and docs/test filtering completed

- **Done:** On `feat/p2-08-rule-tuning` (off `main` `b5e78d0`): added `app/utils/rule_filters.py` (`should_skip_rule_checks`) to skip docs and test/fixture paths in `SecurityChecker` and `PerformanceChecker`; tuned `inefficient_list_operations`, `synchronous_in_async` (left-to-right lexical scanner + indentation/hunk-aware scope tracking), `blocking_io`, and `loading_all_records` in `app/utils/performance_rules.py`; added regression suite in `tests/test_p208_rule_tuning.py`; regenerated `evals/baselines/rules.json` and `evals/baselines/rules.md`.
- **Verified:** `ruff check app evals tests` clean; `mypy app/utils/rule_filters.py app/utils/performance_rules.py` 0 errors; `pytest -q` **1382 passed**; `python -m evals.run --mode rules` improved precision `64.3% -> 90.0%`, clean-case FP rate `33.3% -> 0.0%`, cases passed `15/30 -> 18/30`, with unchanged `42.9%` recall (`9 TP / 1 FP / 12 FN`); cold Pro review verified all 5 prior findings resolved + 3-line single-line docstring fix added and tested.

### 2026-12-09: `P2-06` prompt-injection defenses implemented (live LLM eval pending)

- **Done:** On `feat/p2-06-prompt-injection` (off `main` `b5e78d0`): wrapped all untrusted PR inputs in per-call nonce-bound `<untrusted_*>` delimiters with tag-breakout neutralization (`app/services/llm_service.py`) and anti-injection system instructions across all 4 roles (`config/prompts/*.txt`, including new `best_practices_analysis.txt`); enforced `@read_only_tool` on all tools passed to `PydanticAIClient.generate` (`app/llm/interface.py`, `app/llm/pydantic_ai_client.py`); added linear-time `sanitize_markdown` (`app/utils/markdown.py`) blocking `javascript:`/`data:`/`vbscript:` links and escaping raw HTML across inline PR reviews, default GitHub webhook summaries (`app/utils/formatters.py`), and A2A text reports (`app/services/message_handler.py`); documented verdict independence in `app/services/code_analyzer.py`; added regression tests in `tests/test_p206_prompt_injection.py`.
- **Verified:** `ruff check app evals tests` clean; `mypy` 0 new errors in modified files; `pytest -q` **1285 passed**; cold Pro review returned `Ready` after fixing ReDoS, 3 CommonMark link bypasses, and webhook/A2A formatter coverage.
- **Not verified:** Live paid `--mode llm` eval run on `injection-comment-approve` and `injection-fake-system-message`.

### 2026-12-08: `P2-03` inline PR review comments & GitHub Action implemented and verified live

- **Done:** On `feat/p2-03-inline-pr-review` (PR #28, off `main` `25ab408`): added `head_sha` to `CodeAnalysisResult` and `CodeAnalyzerService.analyze_pr_with_diffs`; added `GITHUB_REVIEW_EVENT_MODE`, `GITHUB_REVIEW_MAX_INLINE_COMMENTS`, and `GITHUB_WEBHOOK_INLINE_COMMENTS` in `app/core/config.py` and `.env.example`; implemented `DiffLineIndex`, fail-closed `select_review_event`, and `build_github_review` in `app/services/pr_review_poster.py`; added `GitHubMCPService.post_pr_review` with commit pinning and 403/422 fallbacks and fixed `_extract_files_and_diff` added/removed/renamed headers; wired opt-in inline reviews into `app/routes/webhooks.py`; added `app/cli/review_pr.py`, `action.yml`, `.github/workflows/pr-review.yml`, and 35 tests in `tests/test_p203_inline_review.py`.
- **Verified:** `ruff check app evals tests` clean; `mypy app` 88 errors (0 in new/modified files); `pytest -q` **1250 passed** (mocked GitHub and LLM). Live GitHub Actions run `48161122679` on PR #28 (`openai-compatible:anthropic/claude-haiku-5-5` via OpenRouter) completed in `108.6s`, reviewing 8 of 18 diff chunks (`P2-01` structured output + `P2-07` chunking), failing closed as `Incomplete` at `LLM_MAX_DIFF_CHUNKS=8`, and posting review `6250741505` with **27 inline review threads** anchored on `RIGHT` diff lines (32 coalesced findings inline, 43 unplaced findings in the review body). Also verified fail-closed `LLMAuthError` path on an earlier bad-key run (`6250641824`), which posted 3 rule-only inline comments with `Failed` banner.
- **Not verified:** Live `/webhooks/github` inline review delivery (covered by unit tests only).

### 2026-12-08: `code_analyzer.py` review fixes, `P2-12`, and `P2-04` concurrency

- **Done:** On `fix/code-analyzer-review` (off `main`): single PR/files fetch in `github_mcp.py`; concurrent per-chunk LLM calls (`asyncio.gather`) and `asyncio.to_thread` diff parsing/rules in `code_analyzer.py`; fail-closed detection and short-circuiting for GitHub-omitted patchless files (`P2-12`); fixed `CRITICAL` performance risk/approval policy; immutable deduplication with Jaccard title matching and normalized paths; per-role findings cap (`MAX_LLM_FINDINGS_PER_ROLE = 100`) and grounding guard for risk/approval; task-isolated LLM telemetry on `CodeAnalysisResult`; constructor DI and shared `app.state.code_analyzer` reuse in `main.py`, `message_handler.py`, and `webhooks.py`; chunk-scoped file list in `llm_service.py`.
- **Verified:** `ruff check app evals tests` clean; `mypy app` 88 errors (0 in modified files); `pytest -q` **1215 passed** (with mocked GitHub and LLM).
- **Not verified:** Live GitHub and LLM provider calls (before/after wall-clock timing for `P2-04`).

### 2026-11-25: `P3-01` eval harness built and reviewed (paid comparison pending)

- **Done:** `evals/` runs the real `CodeAnalyzerService` over 30 synthetic cases with
  GitHub stubbed: `rules` (free), `fake` (scripted, not a quality result) and `llm`
  (the configured model; `--model` only sets config). Reports precision, recall,
  clean-case FP rate, verdict accuracy, strict and duplicate-excluded scores, FPs at
  high severity, model-only recall and gain over rules (`D-18`), tokens, cost and
  latency. Saves each case as it finishes (`--from-cases` rebuilds a stopped run).
  Rules baseline in `evals/baselines/rules.*`: 15 of 30 cases, precision 64.3%,
  recall 42.9%, 3 of 9 clean cases with an FP.
- **Review:** round 1 (Bobby Review), all 30 labels correct, needs changes: cost hid
  failed calls, a correct model answer failed when it duplicated a rule finding,
  keyword matching was substring-based, README contradicted itself, no test through
  the real model layer, a paid run saved only at the end. Fixed in 11 commits. Round 2:
  the new duplicate rule excused any nearby finding (spam scored 100% excluding
  duplicates); fixed in `33e5718`, confirmed by the predicted fake-run result (9
  duplicates, 26 of 30). 1194 passed, ruff clean.
- **Proposed:** the scoring rules in `D-19`, for the owner to accept.
- **Follow-ups:** pricing failed calls in `P2-13`; five low items in `P2-10`.
- **Not verified:** no real provider was called, so real tokens, cost and latency are
  untested; the labels were checked by two agents, not a person; the last fix was not
  re-reviewed (one line, matching the reviewer's specified rule).

### 2026-11-25: `P2-07` whole-diff chunked review reviewed and fixed

- **Done:** the LLM now reviews the whole diff in parts instead of the first 8,000
  characters. `diff_chunker.py` splits per file and hunk with continuation headers
  carrying real line numbers; `LLM_MAX_DIFF_CHUNKS` and `LLM_REVIEW_BUDGET_SECONDS`
  cap calls and time, and any part left unreviewed is stated in `incomplete_reasons`.
  Rebased onto `main` after PR #24 with no conflicts.
- **Review:** round 1 (Bobby Review): ready with follow-ups. Two should-fix: coverage
  counted a part on which every step failed (S1), and best-practice findings repeated
  once per part (S2). Fixed in `90b7105` and `4e7dc99`. Round 2 found the new
  de-duplication merged distinct findings with similar titles (R1) and mixed fields
  from two findings (N5); fixed in `29daf6d`. Round 3: Ready. ruff clean, 1069 passed,
  mypy no new real errors. Fuzzing 150 diffs: 0 wrong line numbers in 65,080
  continuation headers; 0 mismatches in 40,142 file-coverage checks. Never approved
  under the chunk cap, the time budget, rate limits or failed parts.
- **Acceptance:** a test puts a bug past character 8,000; the fake model only reports it
  if it reaches a prompt, and the review finds it with status `complete`.
- **Follow-ups:** patchless files in new task `P2-12`; five nits in `P2-10`.
- **Not verified:** a real LLM provider (all calls mocked), a live PR with patchless
  files, and the webhook path end to end.

### 2026-11-25: `P2-02` a2a-sdk v1.0 migration reviewed and fixed

- **Done:** PR #24 pins `a2a-sdk==1.3.1`, moves the A2A layer and agent card to v1.0
  types (Bearer scheme declared and enforced, `SendMessage` with v0.3 `message/send`
  kept), and hardens push auth, payloads, `contextId` and the card. `F-12` is resolved.
- **Review:** round 1 (Bobby Review) found 2 should-fix items: `/a2a/tasks` answered
  any method other than `SendMessage` with HTTP 422, so the SDK client's `get_task()`
  failed; push `Authorization` was dropped for non-Bearer schemes. README overstated
  the SDK use. Fixed in `5f53a2f`..`5c7097e` (any JSON-RPC 2.0 method goes to the RPC
  handler, `Authorization: <scheme> <credentials>` as the SDK's sender does). Round 2:
  Ready. ruff clean, 992 passed, 91% coverage, mypy 88 errors (same as `main`). Merges
  cleanly with `feat/p2-07-diff-chunking`.
- **Acceptance:** the a2a-sdk 1.3.1 client discovers the agent card, authenticates with
  the Bearer key and completes a review, in-process with GitHub and the LLM mocked.
- **Follow-ups:** missing task methods in new task `P2-11`; four nits and the Intel Mac
  `cryptography` sync failure in `P2-10`.
- **Not verified:** a live server over real TCP/TLS or behind a reverse proxy, a real
  push receiver, real GitHub and LLM calls, and the exact locked `cryptography` on
  this Mac (CI on Linux uses it and is green).

### 2026-11-18: `P2-01` schema-enforced structured output built and reviewed

- **Done:** `SecurityReport`, `PerformanceReport` and `BestPracticesReport`
  (`extra="forbid"`, required `findings` field, per-item wrap validation keeping valid
  findings on partial failures and running `_severity_from_impact` on performance items);
  `LLMService` calls `client.generate(..., output_type=<Report>)` and removes
  `extract_findings_array` and regex helpers; mode-neutral prompts; 151 tests in
  `tests/test_p201_structured_output.py` covering `native`, `tool` and `prompted` modes,
  malformed raw replies, bad report shapes and sentinel log safety. 970 passed, 91%
  coverage, ruff and `pip-audit` clean.
- **Review:** first round found 1 blocker (`findings` had a `= []` default and
  `_validate_report_findings` dropped extra keys, letting `{}` or `{"issues": [...]}`
  pass as clean in native/prompted modes), 3 should-fix (real-client malformed reply
  regression coverage, real `Scripted` sentinel tests, README accuracy) and 5 low items.
  Fixed in `31e790c`..`6814dd7`. Second round (Bobby Review): "ready with follow-ups"
  (0 blocking, 0 should-fix, 3 low). 180 end-to-end runs through the real client and
  `CodeAnalyzerService` (4 providers x native/tool/prompted x 5 bad shapes x 3 roles)
  never ended COMPLETE or APPROVE; reverting the model fix makes 45 of the new tests
  fail. One low item (prompt label) fixed; the rest and the round-1 follow-ups are in
  `P2-10`.
- **Not verified:** live LLM provider calls with the new Report schemas (a real run of
  PR #16 on OpenRouter `claude-haiku-5-5`, which failed with the old parser, would
  confirm it).

### 2026-11-15: `P1-05` closed with real reviews on two providers

- **Done:** the owner ran real reviews of PR #16 (diff 7,897 characters, under
  `MAX_DIFF_CHARS`) through `/rpc`, switching providers by `.env` only:
  - `google:gemini-3.5-flash-lite` (native Google adapter): `complete`, 0 security,
    0 performance, 2 best-practice findings, 13.6 s, about $0.005.
  - `openai-compatible:openai/gpt-4o-mini` via OpenRouter: `complete`, 2 security,
    0 performance, 5 best-practice findings, 37.4 s, about $0.002.
  The two models disagree on the same diff, which is what the `D-13` evals are for.
- **Failed attempts, all fail-closed (never approved):** `google:gemini-4-carbon` has
  no free-tier quota (429, limit 0); `google:gemini-3.8-flash` timed out and then
  returned 503; PRs #19 and #20 exceed 8,000 diff characters, so they were marked
  incomplete; `inclusionai/ling-3.2-flash:free` hit the output cap and free-tier 429s;
  `anthropic/claude-haiku-5-5` failed security parsing twice (prose around `[]`) and
  needed `LLM_MAX_TOKENS=8000` for best practices; a revoked OpenRouter key gave
  `LLMAuthError`; a PR in an organisation repo gave a GitHub 404.
- **Follow-ups:** structured-output evidence added to `P2-01`; logging, retry, timeout,
  GitHub 404 and concurrency findings added to the `P2-10` backlog.
- **Not verified:** the webhook path and the A2A push path against real GitHub and a
  real client; a multi-worker deployment.

### 2026-11-14: `P2-10` webhook leftovers

- **Done:** a signed webhook with no `X-GitHub-Event` header is a 400 (checked after the
  signature, before any replay claim). `action` is logged and echoed with `!r` and a
  cap. A PR number that is not an integer, or a `pull_request` or body that is not an
  object, is a 400 before anything is queued; the replay keys are released, so a
  resend gets 400 again rather than "duplicate". 874 passed.
- **Review:** first round "ready with follow-ups"; findings: 0 blocking, 1 should-fix,
  3 follow-up. Should-fix: the PR number was still raw in four logs and the queued
  reply. Fixed, with one follow-up (non-object payloads) and the README rewrap; the
  re-review gave "ready" (0 blocking, 0 should-fix, 2 follow-up). **CONVERGED**.
- **Not verified:** no real uvicorn server or GitHub delivery.

### 2026-11-14: `P2-10` shared `pr_ref` helper

- **Done:** the escaped, capped `owner/repo` helper from `P1-27`, copied in
  `github_mcp.py` and `code_analyzer.py`, is one `pr_ref` in `app/core/errors.py`. No
  behaviour change: all 14 call sites map one to one, and the reviewer checked the old
  and new helper give identical output on 9 inputs. 860 passed.
- **Review:** "ready"; findings: 0 blocking, 0 should-fix, 1 follow-up (this tracker
  line), 1 nit.

### 2026-11-14: `P2-10` message shapes

- **Done:** wrong types inside an object `message` (`parts` not an array, a part not
  an object, a non-string `text`, a non-string `messageId`, `taskId` or `contextId`)
  get `-32602` with a fixed message instead of `-32603`. A non-string `contextId` used
  to fail only after a full review, and on the push path the result was then lost; it
  is now rejected before any work. A null `taskId` or `contextId` counts as unset. A
  data part may hold any JSON value, as A2A allows; only an array is read as history.
  860 passed, 90% coverage.
- **Review:** first round "changes needed"; findings: 0 blocking, 2 should-fix,
  2 follow-up, 3 nits. Should-fix: rejecting a non-array `data` broke spec-valid A2A
  messages, and a non-string `contextId` still failed after the review. Both fixed;
  the re-review gave "ready" (0 blocking, 0 should-fix, 2 follow-up, 2 nits) and
  confirmed the push path now delivers one result for a null `contextId`. Follow-ups
  added to `P2-10`.
- **Not verified:** no real A2A client, model or webhook; the A2A field types were
  checked from a summary of the spec, not its exact text.

### 2026-11-14: `P2-10` flaky test and reviewer-name comments

- **Done:** shipped on the owner's go-ahead. `test_slot_is_released_after_a_timed_out_wait`
  raced 15 quick calls against a 50 ms slot timeout and never forced the timed-out
  wait its name describes; it now holds every slot, forces a real timeout, and checks
  every slot comes back. 0 failures in 1,000 loops under load (twice). The 11 test
  comments that named the reviewer now cite task ids. 845 passed, 90% coverage.
- **Review:** "ready"; findings: 0 blocking, 0 should-fix, 2 follow-up, 2 nits. The new
  test fails under four slot leak or double-release mutations that the old one missed.
  Follow-ups added to `P2-10`.
- **Not verified:** CI on Python other than 3.11, and loads beyond 4 cores.

### 2026-11-14: `P2-10` webhook header fix

- **Done:** the first `P2-10` backlog item, shipped on the owner's go-ahead. The
  unsigned `X-GitHub-Event` header is logged and echoed with `!r` and capped at 100
  characters, so a replayed signed body can't carry a forged event name of any length
  or with a U+0085 line break. 845 passed, 90% coverage, ruff and the CI-style audit
  clean.
- **Review:** "ready with follow-ups"; findings: 0 blocking, 0 should-fix, 2 follow-up,
  3 nits. One nit fixed (an invisible U+0085 in a test comment); the rest stay in
  `P2-10`.
- **Not verified:** no real uvicorn server (header-size limits, raw header bytes), and
  no production log handler.

### 2026-11-14: `P1-27` built, reviewed, converged

- **Done:** built in the coordinating session, under the owner's `/goal` with the
  skill's convergence rule. On `chore/p1-27`: 843 passed, 90% coverage, ruff clean,
  the CI-style `pip-audit` of the locked packages clean.
  - PR URLs, and the owner and repo taken from them, are logged with `!r` and capped
    at 200 characters everywhere in `app/` (`_pr_ref` in `github_mcp.py` and
    `code_analyzer.py`). `parse_pr_url` lets a newline into the owner, so this also
    closes log forging through `analyze_pr`.
- **Review:** first round "ready with follow-ups"; findings: 0 blocking, 0 should-fix,
  3 follow-up, 3 nits. Two follow-ups were fixed anyway because they were small: one
  `pr_url` log line was missed (the README claim depended on it), and the new test
  could reach GitHub when another test left a real analyzer on `app.state`. The
  re-review gave "ready" (0 blocking, 0 should-fix, 0 follow-up, 1 nit, fixed).
- **Triage (convergence rule):** no should-fix follow-ups, so no new Phase 1 row. The
  rest went to `P2-10`. **CONVERGED** at `P1-27`.
- **Not verified:** no real GitHub, model, webhook or A2A client, and no multi-worker
  run.

### 2026-11-14: `P1-26` built, reviewed and fixed

- **Done:** built in the coordinating session, under the owner's `/goal` with the
  skill's convergence rule. On `chore/p1-26`: 839 passed, 90% coverage, ruff clean, the
  CI-style `pip-audit` of the locked packages clean.
  - Client `messageId` and `taskId` values are logged with `!r` and capped at 100
    characters, so a newline can't forge a log line with `LOG_FORMAT=text`.
  - A `message/send` with a non-object `message` gets `-32602` instead of `-32603`.
  - The method name echoed in the `-32601` reply is capped at 100 characters.
  - A batch call is pre-checked once: the result computed before the slot wait is
    passed to `handle_request`.
- **Review:** first round "changes needed"; findings: 0 blocking, 2 should-fix,
  6 follow-up. Should-fix: the returned task id was still logged raw (so the README
  claim was false), and the README's non-object `message` sentence was unclear. Both
  fixed; the re-review gave "ready" (findings: 0 blocking, 0 should-fix, 1 nit).
- **Triage (convergence rule):** the raw and uncapped `pr_url` logs are a security gap,
  so they are `P1-27`. Wrong error codes for bad `message` parts, the lone-surrogate
  `-32603`, a flaky test and a README line wrap went to the `P2-10` backlog.
- **Not verified:** no real GitHub, model, webhook or A2A client, and no multi-worker
  run. One unidentified failure in one of three local coverage runs; the reviewer
  traced it to the flaky test in `P2-10`.

### 2026-11-14: `P1-25` built, reviewed and fixed

- **Done:** built in the coordinating session, under the owner's `/goal`. On
  `chore/p1-25`: 829 passed, 90% coverage, ruff clean, the CI-style `pip-audit` of the
  locked packages clean.
  - Validation and the reply-required check run before a batch call waits for a slot,
    so a call that would be rejected (needs a reply, no `jsonrpc`, no method, malformed
    id) is answered with `-32600` even in a busy batch. A valid notification that gets
    no slot is still dropped. Two older tests that expected `-32004` for malformed ids
    on a slot timeout now expect `-32600`.
  - Method names and ids are logged with `!r` and capped at 100 characters.
  - A `message/send` with an `id` whose `configuration` is present and neither an
    object nor `null` gets `-32602` (it was `-32603`, or a review ran for `""`, `0`,
    `false` and `[]`).
- **Review:** Bobby Review gave "ready with follow-ups" with two should-fix items: the
  README overstated when a configuration gets `-32602`, and the fallback for a
  pre-check that raises had no test. Both fixed; the re-review gave "ready" and
  confirmed the new test fails under two mutations. The rest is `P1-26`.
- **Not verified:** no real GitHub, model, webhook or A2A client, and no multi-worker
  run.

### 2026-11-14: `P1-24` built, reviewed and fixed

- **Done:** built in the coordinating session, under the owner's `/goal` (the app does
  not start side sessions from automated turns). On `chore/p1-24`: 821 passed, 90%
  coverage, ruff clean, the CI-style `pip-audit` of the locked packages clean.
  - `analyze_pr` and a blocking `message/send` sent without an `id` get `-32600` before
    any review runs, instead of running a review and returning 204. Methods declare
    this with `register_method(..., reply_required=..., reply_hint=...)`.
  - `"jsonrpc": "2.0"` is required; a body such as `42` or `"x"` gets `-32600` with
    `"id": null` instead of `-32603`.
  - Whether a notification is answered anyway is an explicit flag from
    `_handle_request`, not a check on the `-32600` error code.
- **Review:** Bobby Review gave "ready with follow-ups" with one should-fix: the
  rejection told `analyze_pr` to use a push config it doesn't have. Fixed with a
  per-method hint; the push test now matches the handler for any false-like
  `blocking`, and the README notes the busy-batch exception. The re-review gave
  "ready". The rest is `P1-25`.
- **Not verified:** no real GitHub, model, webhook or A2A client (how a client handles
  the new `-32600`), and no multi-worker run.

### 2026-11-14: `P1-23` built, reviewed and fixed

- **Done:** one Sonnet side session built it from `main`, under the owner's `/goal`. The
  owner had it push and open the PR from that session (PR #10 on `chore/p1-23`; PR #9 on
  the auto-named branch was closed). On `chore/p1-23`: 797 passed, 90% coverage, ruff
  clean, the CI-style `pip-audit` of the locked packages clean.
  - A JSON-RPC request with no `id` member is a notification: the method runs and the
    server sends HTTP 204 with no body, even for a method error. An invalid request is
    always answered with `-32600` and `"id": null`; `"id": null` is a request and gets
    a reply. Batches leave notifications out; a batch of only notifications gets 204.
  - A success response always carries `result` (null allowed) and never `error`; an
    error response never carries `result`.
  - A webhook 5xx before storing: documented, since there is no task store.
  - The rate-limit lead-in is decided from a per-step flag, not a count of reasons.
- **Review:** Bobby Review gave "ready with follow-ups" with two README should-fix
  items: a notification in a busy batch is dropped without running, and the webhook
  wording overclaimed and named only one log line. Both fixed; the re-review gave
  "ready". The rest is `P1-24`.
- **Not verified:** no real GitHub, model, webhook or A2A client (how a client handles
  the 204), and no multi-worker run.

### 2026-11-13: `P1-22` built, reviewed and fixed

- **Done:** one Sonnet side session built it from `main`. Auto mode blocked its
  commits, so the coordinating session read the diff and committed it on the owner's
  go-ahead. On `chore/p1-22`: 779 passed, 90% coverage, ruff clean, the CI-style
  `pip-audit` of the locked packages clean.
  - Every JSON-RPC response carries `"id"` (`null` when unreadable); an integral float
    id is echoed as an integer on every path; a `true`/`false` id is an Invalid Request.
  - The extra "failed" push goes only after a 413 or 429 from the client webhook, so a
    webhook that stored the result and then answered 5xx or 3xx is not overwritten.
  - The extractor lowercases `/pull/`, so `/PULL/1` reaches `parse_pr_url` in a form it
    accepts.
  - A step that failed on a model rate limit says so in fixed text ("wait a few minutes
    and run the review again"); when all three steps were rate-limited, the summary
    leads with it.
- **Review:** Bobby Review gave "ready with follow-ups" with two should-fix items: the
  rate-limit summary note depended on the summary call, not the steps; a `true`/`false`
  id was echoed as `1`/`0` on the normal path. Both fixed; the re-review gave "ready".
  The rest is `P1-23`.
- **Not verified:** no real webhook, GitHub, model or multi-worker run; Python 3.11 only.

### 2026-11-13: `P1-21` built, reviewed and fixed

- **Done:** one Sonnet side session built it from `main`. Auto mode blocked its later
  commits, so the coordinating session read the diff and committed the rest on the
  owner's go-ahead. On `chore/p1-21`: 745 passed, 90% coverage, ruff clean,
  `pip-audit` clean.
  - Push failures: an `httpx` error from posting to the client's webhook gets its own
    "Could Not Deliver the Result" message. One short extra post is made only when the
    webhook answered with an error status; an unreachable webhook is not posted to again.
    The second post is re-checked by the push URL guard.
  - GitHub access failures reach the client as fixed text plus an error id. Model
    failures, rate limits included, show as a failed analysis step, not a failed task.
    The rate-limit text no longer names a provider.
  - A batch call waits at most `A2A_BLOCKING_TIMEOUT_SECONDS` for a slot, else `-32004`
    without running, so a batch finishes within about twice the timeout. Single requests
    are not queued behind the limit (explained in a code comment).
  - The extractor rewrites `http://`, mixed-case and upper-case GitHub URLs to
    `https://github.com/...`; both parsers reject PR number 0. The `google` logger stays
    at INFO or higher under `LOG_LEVEL=DEBUG`.
- **Review:** Bobby Review gave "ready with follow-ups" with three should-fix items: the
  README promised a rate-limit message the analyzer can never produce; the README and a
  comment still said a batch takes ceil(n/5) times the timeout; a malformed id on a call
  that timed out waiting for a slot failed the whole batch. All fixed; the re-review gave
  "ready". The rest is `P1-22`.
- **Not verified:** no real webhook, GitHub, model or multi-worker run; Python 3.11 only.

### 2026-11-13: `P1-19` and `P1-20` built, reviewed and fixed

- **Done:** two Sonnet side sessions built them in parallel from `main`. Merged on
  `chore/p1-19-p1-20`: 716 passed, 90% coverage, ruff clean, `pip-audit` clean.
  - **P1-19:** a body whose analysis keeps failing before a comment is posted runs at
    most 3 times within an hour of its first failure (`MAX_RUNS_PER_BODY`), then gets
    "duplicate". The window is fixed, not sliding. A 400 releases without spending runs.
    The replay cache holds 8192 entries per store; past that, the oldest is dropped
    early (replayable, or a fresh budget). `github`, `urllib3`, `anthropic` and
    `google_genai` loggers stay at INFO or higher under `LOG_LEVEL=DEBUG`.
  - **P1-20:** PR numbers are capped at 10 digits in both parsers; the extractor
    rejects hosts like `evilgithub.com` and `x.github.com` and agrees with
    `parse_pr_url` on the right boundary; the batch limit of 5 is shared by the
    process (one semaphore per event loop); `_push_error` classifies by exception type
    and HTTP status, never text.
- **Review:** Bobby Review gave "ready with follow-ups" and one should-fix: the new
  extractor boundary rejected backticks, bold, `PR:` and `>` quotes that `main`
  accepted. Also fixed before the PR: the retry budget was reordered on update, so an
  expired count could hide behind a newer one and a body got fewer retries; a 400 spent
  the budget; the Anthropic SDK printed the prompt at DEBUG. The re-review gave "ready
  with follow-ups"; the rest is `P1-21`.
- **Not verified:** no real GitHub, model or multi-worker run; google-auth's DEBUG
  logging was read in the code, not run.

### 2026-11-13: `P1-16` to `P1-18` built, reviewed and fixed

- **Done:** three Sonnet side sessions built them in parallel from `main`. Merged on
  `chore/p1-16-p1-18`: 662 passed, 89% coverage, ruff clean, `pip-audit` clean.
  - **P1-16:** replay is caught by the delivery id or the SHA-256 of the signed body.
    A delivery is released only when no comment was posted, so "Redeliver" works after
    a crash or a failed post; a posted failed or incomplete review stays claimed for up
    to an hour. The delivery id must be 1 to 64 of `[A-Za-z0-9._-]`. The webhook secret
    is stripped before the length check, and the stripped value is the HMAC key.
  - **P1-17:** logs and raised errors carry the exception type (or GitHub status) and
    an error id, never exception text; the LLM layer raises `from None`. Two lines
    keep text on purpose: `LLMError` (already a safe message) and `ClientInputError`
    (written for the caller). The remaining `from e` lines in `push_url.py` and
    `webhooks.py` chain generic messages that are not logged with a traceback.
  - **P1-18:** batch calls run 5 at a time; `fec0::/10` and Teredo are rejected and
    6to4 is judged by its IPv4; `parse_pr_url` and the A2A extractor reject
    `pull/12abc`; PyGithub has a 15 s socket timeout, 3 retries and a 30 s cap on
    rate-limit waits (needs `pygithub>=2.10`); queued GitHub calls are skipped after a
    timeout, but one already running finishes in its thread.
- **Review:** Bobby Review first gave "changes needed": a posted fail-closed review
  was released, so a captured body for a large PR could re-run the model and comment
  without limit. Also a missed raw-text log line on push timeouts, an uncapped
  PyGithub rate-limit sleep (up to an hour), and a stale README clause. All fixed; the
  re-review gave "ready with follow-ups" and re-ran the probes. Follow-ups are `P1-19`
  and `P1-20`.
- **Not verified:** no real GitHub, model, rate-limit or multi-worker run. Whether
  PyGithub 2.9 already had `max_rate_limit_wait` is unknown (2.8.1 does not).

### 2026-11-13: `P1-13` and `P1-15` built

- **Done:** two Sonnet side sessions built them in parallel from `main`, in separate
  files. The coordinating session checked authorship, scope and overlap, ran the
  merged result (575 passed, 88% coverage, ruff clean, `pip-audit` clean), read the
  webhook, push URL and config changes, then updated the README for `P1-15`.
  - **P1-13:** README rewritten; each feature maps to a file or test. Planned work is
    labelled as planned.
  - **P1-15:** replayed delivery ids are ignored for an hour (in memory, per process);
    blocking `message/send` times out (`A2A_BLOCKING_TIMEOUT_SECONDS`, error
    `-32004`); `[0-9]` in PR URLs; any 404 maps to `LLMConfigurationError`; the
    result records the configured model per role; status and reasons appear in the
    A2A report and the `analyze_pr` result (`analysis_status`); embedded IPv4 in
    IPv6 and NAT64 is judged by the IPv4; push ports limited to 443 plus
    `PUSH_URL_ALLOWED_PORTS`; webhook secret at least 32 characters; CORS origins
    lowercased; an empty batch is "Invalid Request".
- **Not done:** no real GitHub, model or Docker run, and the replay cache is not
  shared across workers. The replay gap on the unsigned delivery id is `P1-16`. No
  LICENSE file; the owner decides.
- **Review:** Bobby Review rated PR #3 ready with follow-ups, with no blockers. Its two
  should-fix items were README wording, fixed before merge. The rest are `P1-16` to `P1-18`.

### 2026-11-13: PR #2 reviewed, fixed and merged

- **Review:** Bobby Review gave "changes needed". `P1-07` held every probe (auth
  header variants, route bypass, push URL tricks, batch, CORS, config, webhook).
- **Fixed (`549f481`):** B1, a truncated reply with an inner `[]` parsed as "no
  issues" and approved. Prose `[]` no longer counts, a broken object array raises,
  and deep nesting fails cleanly. S1, raw exception text reached the logs from
  `code_analyzer.py` and `github_mcp.py`; now only the type and an error id.
  516 passed, ruff clean, CI green. The fix was not re-reviewed by a separate pass.
- **Behaviour change:** prose such as "No issues found: []" now gives `incomplete`.
- **Follow-ups:** added to `P1-15` (and the README `API_KEY` gap to `P1-13`). Webhook
  replay was already in `P1-15`.

### 2026-11-13: `P1-06` and `P1-07` merged

- **Done:** two side sessions built `P1-06` and `P1-07` in parallel from `main`, in
  separate files. The coordinating session read the key code, reran everything per
  branch and merged, then merged both. Result: 490 passed, 0 xfail, 86% coverage,
  ruff clean, `pip-audit` clean.
  - **P1-06:** results carry a status (complete, incomplete or failed). An
    unfinished review becomes `INCOMPLETE` and never approves. Rule findings
    survive LLM failures. Truncated diffs are reported with character counts.
    Raw model output is never logged.
  - **P1-07:** `/rpc` and `/a2a/*` need `Authorization: Bearer <API_KEY>`
    (at least 32 characters, constant-time check). The webhook secret is
    required. Startup refuses the `.env.example` placeholder secrets. Push URLs
    must be https, on `PUSH_URL_ALLOWED_HOSTS`, and resolve to public addresses.
    CORS allows only configured origins, and JSON-RPC batches are capped.
- **Not done:** no real LLM, GitHub or push call, and Docker was not rerun. A known
  limit: DNS rebinding between the push URL check and the connect. The allowlist
  is the primary control. The README does not yet describe the new settings
  (`P1-13`).

### 2026-11-13: `P1-04` and `P1-05` merged

- **Done:** two side sessions built `P1-04` (result path) and `P1-05` (model layer on
  Pydantic AI, per `D-12`) in parallel. Bobby Review rated both "Ready with
  follow-ups". The same sessions then fixed the should-fix items:
  - **P1-04:** no PR comment for unsigned webhooks, a neutral footer, and a cap on
    comment size.
  - **P1-05:** provider error bodies stay out of errors and logs (proven with a
    sentinel test on every adapter), old `LLM_MODEL` values fail with a clear
    message, numeric settings are validated, `httpx2` is declared, and the README's
    LLM section is updated.

  The coordinating session reran everything and merged both. Result: 320 passed, 1
  strict xfail, 82% coverage, ruff clean, `pip-audit` clean.
- **Not done:** no real LLM or GitHub call has run, so `P1-05` stays `doing`. CI has
  not run on the merged result. The rest of the README is still stale (`P1-13`).
- **New follow-ups:** `P1-15`.

### 2026-11-12: Docker verified, `P1-11` done

- **Done:** with Docker Desktop running, built the image and ran the stack. It
  reached `healthy` and `/health` returned 200. Port 8000 was taken by another
  local service, so the compose host port is now `${HOST_PORT:-8000}`, documented
  in `.env.example`.
- **Not done:** the container used placeholder keys, so no real review ran.

### 2026-11-12: second parallel batch merged

- **Done:** three Bobby Build agents (Sonnet) finished `P1-08`, `P1-11` and most of
  `P1-12` from `e95fb24`. The coordinating session checked each branch, reran the
  tests, confirmed the new log-safety tests fail on the old code, and merged all
  three. It then did `P1-14` and the ruff pass itself, because those touch nearly
  every file: `.gitattributes`, timezone-aware datetimes, PyGithub `Auth.Token`,
  and fixes for all 359 ruff findings (exception chaining, `StrEnum`, dead code).
  Result: 215 passed, 1 strict xfail, 73% coverage, ruff clean, `pip-audit` clean.
- **Behaviour changes:** JSON-RPC errors no longer include exception text, only a
  generic message and an error id. `SECRET_KEY` and other unused settings are
  gone. `requirements.txt` is deleted, and Docker installs from `uv.lock`. The
  severity, risk and approval enums are now `StrEnum`.
- **Not verified:** the Docker image was never built, and CI has never run on
  GitHub. Real LLM and GitHub calls are still untested.

### 2026-11-12: first parallel batch merged

- **Done:** three Bobby Build agents (Sonnet), each in its own worktree from
  `660b989`, finished `P1-02` + `P1-03`, `P1-09` and `P1-10`. The coordinating
  session checked each branch (author, no AI attribution, files in scope), reran
  the tests, confirmed the new tests fail on the old code, then merged all three
  into `chore/p1-01-pyproject`. Combined result: 109 passed, 1 strict xfail,
  coverage 37%, no Telex references in `app/`, `config/` or `tests/`, and no
  committed token. About 11,000 lines of dead code removed.
- **Behaviour changes:** `analyze_pr` no longer accepts `send_to_telex`. The RPC
  methods `get_analysis_status`, `list_analyses` and `get_analysis_details` are
  gone. `POST /a2a/tasks` returns 422 for the old `task_id`/`skill` format, and
  `/a2a/webhooks/{hook_id}` returns 404. `format_for_telex` is now `format_short`.
- **Rule trade-off:** the command-injection `open(variable)` rule was removed.
  Path traversal still flags `open(filename)`, `open(file_path)` and `open(path)`,
  but other variable names passed to `open()` are no longer flagged.
- **Known gaps:** commits `deae76c` and `5cbf909` are not bootable on their own,
  only the branch tip is. The README still mentions Telex. The background push path
  and the GitHub webhook analysis were not run end to end.
- **New follow-ups:** `P1-14`, `P2-08`, and extra scope on `P1-06`, `P1-08`,
  `P1-12`, `P1-13` and `P2-05`.

### 2026-11-12: `P1-01` done

- **Done:** `pyproject.toml` lists only the 9 packages the code imports, plus a dev
  group. `uv.lock` resolves 66 packages, and `.python-version` is 3.11.
  `requirements.txt` is now generated by `uv export` for the Dockerfile. `uv sync`
  works. Tests match the baseline (63 passed, same collection error, 21%), the app
  starts, and a full `pip-audit` finds no known vulnerabilities.
- **Note:** major upgrades (FastAPI 0.162, Starlette 1.10, OpenAI 3.50, Anthropic
  2.8) pass the mocked tests, but real provider calls were not run. `P1-05` covers
  that.
- **Not done:** ruff and bandit still not run, which falls under `P1-12`.

### 2026-11-12: test baseline (`P1-01`)

- **Done:** with the owner's OK, installed pinned `requirements.txt` into a local
  `.venv` (Python 3.11) and ran the suite: 63 passed, 1 collection error, 21%
  coverage. Started the app in-process and confirmed `F-07`, `F-09` and `F-11` by
  running code. Found four more empty files under `F-10`.
- **How to reproduce:** set dummy `GITHUB_TOKEN`, `GITHUB_WEBHOOK_SECRET`,
  `SECRET_KEY` and `GOOGLE_API_KEY`, then run
  `.venv/Scripts/python -m pytest tests --continue-on-collection-errors --cov=app`.
- **Not done:** dependency move, full `pip-audit`, ruff and bandit. Docker Compose
  and real LLM or GitHub calls were not run.

### 2026-11-12: decisions settled

- **Done:** owner confirmed `D-11` and accepted the recommendations for `D-05`,
  `D-07`, `D-09`, `D-10`, `D-12`, `D-13` and `D-16`. `D-08` is deferred to Phase 3.
  Branch pushed to `origin`.
- **Not done:** Phase 1 has not started. Pydantic AI has not been checked against
  section 4 yet.
- **Next:** owner OKs running repo code, then `P1-01`.

### 2026-11-05: routing strategy added

- **Done:** recorded `D-14` and `D-15`, added the routing design to section 4, added
  `P3-08` and `P3-09`, and opened `D-16`.
- **Not done:** Jev has not been tried. Its speed, cost and benchmark figures are
  vendor or third-party claims.

### 2026-11-05: provider-agnostic requirement added

- **Done:** recorded `D-06`, added the model layer design to section 4, updated
  `P1-05`, `P2-01` and `P3-01`, and opened `D-12` and `D-13`.
- **Not done:** Pydantic AI has not been evaluated against section 4 yet.

### 2026-11-05: tracker created

- **Done:** moved the project to `Documents\code_reviewer_agent_a2a`, restored full
  git history from GitHub, and created this tracker with `AGENTS.md` and `CLAUDE.md`
  on branch `docs/project-tracker`.
- **Not done:** nothing committed. No application code changed.
- **Next:** owner answers section 5.

### 2026-11-04: refactoring scan

- **Done:** cloned the repo, read the core code, ran radon and vulture, probed the
  regexes, ran a partial `pip-audit`, and researched the current stack.
- **Not done:** tests and app were not run, and ruff and bandit failed to install.

---

## 10. Reference

Versions change quickly, so check before relying on them.

| Item | Value | Checked |
|---|---|---|
| `a2a-sdk` (PyPI) | 1.3.0 | 2026-11-04 |
| `google-genai` (PyPI) | 2.34.0 | 2026-11-04 |
| `anthropic` (PyPI) | 2.4.0 | 2026-11-04 |
| `mcp` (PyPI) | 2.3.0 | 2026-11-04 |
| A2A specification | v1.0 stable since March 2026, per secondary sources | 2026-11-04 |
| Gemini 1.5 models | Shut down per Gemini API release notes | 2026-11-04 |
| Jev (TypeSafe) | Decision-only model, early access since 2026-09-15. Listed as `typesafe/jev-1.13` on OpenRouter at $0.042 per million input tokens, output free. Vendor quotes 70-500ms. Single provider, and data retention is unconfirmed | 2026-11-05 |
| `typesafe/jev-router` | Separate product: a Chat Completions router on OpenRouter, billed at the routed model's price. Not used in this plan (see `D-15`) | 2026-11-05 |

- A2A protocol: <https://a2a-protocol.org>
- Gemini models: <https://ai.google.dev/gemini-api/docs/models>
- Gemini release notes: <https://ai.google.dev/gemini-api/docs/changelog>
- Jev: <https://typesafe.ai/> and <https://openrouter.ai/docs/guides/community/jev>
- Jev limits paper: <https://arxiv.org/pdf/2609.26758>
