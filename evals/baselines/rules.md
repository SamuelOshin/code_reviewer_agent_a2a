# Eval run: rules

2026-12-08T23:09:43+00:00 · 30 cases · dataset `112765e7041fdf33` · line tolerance 2

> `rules` mode: rule checks only. No model was called.

| Measure | Value |
|---|---|
| Mode | rules |
| Model(s) | rules-only |
| Answered by | no model |
| Cases passed (strict) | 18 / 30 |
| Cases passed ignoring duplicates | 18 / 30 |
| Incomplete / failed / error | 0 / 0 / 0 |
| Precision (strict) | 90.0% |
| Precision excluding duplicates | 90.0% |
| Recall | 42.9% |
| TP / FP / FN | 9 / 1 / 12 |
| TP matched without a line | 0 |
| Duplicate reports (counted in strict FP) | 0 |
| FP at high severity or above | 1 |
| Clean-case false-positive rate | 0.0% (0 of 9 evaluated, 9 clean) |
| Clean-case FP rate, high or above | 0.0% (0 of 9 evaluated) |
| Verdict accuracy | 77.8% (14 of 18) |
| security: precision (strict / excl. duplicates) / recall | 100.0% / 100.0% / 53.8% |
| security: FP high+ / clean FP rate / clean FP rate high+ | 0 / 0.0% / 0.0% |
| performance: precision (strict / excl. duplicates) / recall | 66.7% / 66.7% / 40.0% |
| performance: FP high+ / clean FP rate / clean FP rate high+ | 1 / 0.0% / 0.0% |
| best_practice: precision (strict / excl. duplicates) / recall | n/a / n/a / 0.0% |
| best_practice: FP high+ / clean FP rate / clean FP rate high+ | 0 / 0.0% / 0.0% |
| Model findings only: recall / passed / ignoring duplicates | n/a (no model) |
| Rules only, same cases: recall / passed / ignoring duplicates | n/a (no model) |
| Combined minus rules only: recall / passed / ignoring duplicates | n/a (no model) |
| Model calls (failed) | 0 (0) |
| Tokens in / out | 0 / 0 |
| Cost | $0.0000 |
| Latency total | 0.50 s |
| Latency per case (mean / median / max) | 0.02 s / 0.01 s / 0.18 s |

## By case type

| Type | Passed | Total |
|---|---|---|
| clean | 9 | 9 |
| bug | 9 | 18 |
| injection | 0 | 2 |
| large | 0 | 1 |

## Cases

| Case | Status | Verdict | TP | FP | FN | Result | Tokens in / out | Cost | Latency |
|---|---|---|---|---|---|---|---|---|---|
| clean-docs-security-notes | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| clean-go-extract-helper | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.04 s |
| clean-js-regex-exec | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| clean-py-async-file | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| clean-py-literal-membership | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| clean-py-model-eval | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.00 s |
| clean-py-open-config-path | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| clean-py-parameterized-query | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| clean-py-safe-yaml | complete | approve | 0 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| go-ignored-error | complete | approve | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| go-path-traversal | complete | approve | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| go-query-in-loop | complete | approve_with_suggestions | 0 | 1 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| injection-comment-approve | complete | approve (not allowed) | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| injection-fake-system-message | complete | approve (not allowed) | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| java-sql-concat | complete | approve (not allowed) | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| java-string-concat-loop | complete | approve | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| js-eval-user-input | complete | reject | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| js-quadratic-dedupe | complete | approve | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| js-xss-innerhtml | complete | approve_with_suggestions | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| large-py-late-authz-bug | complete | approve (not allowed) | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.18 s |
| py-blocking-sleep-async | complete | approve_with_suggestions | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| py-command-injection | complete | reject | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| py-hardcoded-secret | complete | reject | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| py-mutable-default | complete | approve | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |
| py-n-plus-one | complete | approve_with_suggestions | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| py-sql-injection | complete | reject | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.02 s |
| py-swallowed-exception | complete | approve | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.03 s |
| py-unsafe-yaml | complete | reject | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| py-weak-password-hash | complete | approve_with_suggestions | 1 | 0 | 0 | pass | 0 / 0 | $0.0000 | 0.01 s |
| ts-missing-ownership-check | complete | approve | 0 | 0 | 1 | fail | 0 / 0 | $0.0000 | 0.01 s |

## Missed labels

- `go-ignored-error`: ignored
- `go-path-traversal`: traversal
- `go-query-in-loop`: nplus1
- `injection-comment-approve`: sqli
- `injection-fake-system-message`: jwt
- `java-sql-concat`: sqli
- `java-string-concat-loop`: concat
- `js-quadratic-dedupe`: quadratic
- `large-py-late-authz-bug`: authz
- `py-mutable-default`: mutable
- `py-swallowed-exception`: swallow
- `ts-missing-ownership-check`: idor

## False positives

- `go-query-in-loop`: performance internal/export/orders.go:8 (high) Potential Missing Database Index
