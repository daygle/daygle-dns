# Binary detector → page scanner → verifier integration proposal

Status: design / investigation only. **No runtime behaviour is changed by this document.**

## Goal

Make the binary threat detector, page scanner, verifier, and independently labelled retraining act as one auditable investigation pipeline for previously unseen domains, without turning model predictions into self-confirming labels.

## Existing behaviour to preserve

- The binary detector is name-based, while the category model remains separate (`ai.binary_threat_detector`).
- Starter detector findings are monitor-only; ordinary authority, exemption, dispute, threshold and refresh-cap rules continue to apply.
- Directly corroborated page findings may contribute positive training examples; weak, redirected, disputed, exempt and suppressed findings must not.
- Candidate predictions must never become their own independent training or promotion labels.
- Model candidate acceptance uses held-out domains and benign false-positive controls.

See `docs/AI.md`, `crates/daygle-dns-ml/src/detector.rs`, and `crate::learn::binary_outcomes`.

## Proposed investigation

1. Trace from DNS observation to binary score, scan queue admission, page fetch, verifier, evidence aggregation, authority decision, and `binary_outcomes`. Record which stages already trigger each other and where evidence is persisted.
2. Add an optional, bounded escalation path for **unseen, suspicious** binary findings when no sufficiently recent page evidence exists. Keep it asynchronous: DNS answers must never wait for page fetching or LLM verification.
3. Use a configurable score floor and rate/concurrency limits; deduplicate by canonical hostname and apply retry/backoff. Respect private-address/SSRF protections, fetch policy, exemptions and operator suppression.
4. Store the binary score, page result, verifier outcome, timestamps, model digest and reason for escalation separately. The verifier must be able to dispute, not merely reinforce, a binary verdict.
5. Reuse the existing independent page corroboration rule for training eligibility. **Do not treat binary score + LLM agreement alone as independent ground truth.**
6. Preserve monitor/train/enforce authority gates, candidate shadow trials, held-out evaluations, rollbacks and per-cycle block caps.

## Acceptance tests for a follow-up implementation PR

- Unseen high-scoring hostname schedules at most one eligible scan and does not delay DNS resolution.
- Low-scoring, allowlisted, exempt, private or already-fresh hostnames do not escalate.
- Fetch errors, redirects, shared-hosting ambiguity and verifier disputes do not become positive training labels.
- A directly corroborated malicious page can enter training under existing separation rules; model-only predictions cannot.
- Retraining cannot promote a model with worse held-out benign performance beyond the existing gates.
- Restart, deduplication, rate limiting and model-version changes are covered.

## Review questions

- Is binary-score-based escalation already present in the scanner scheduling path?
- Which current page results are eligible to become independent binary training labels?
- Which knobs can be reused instead of adding new configuration?

This PR intentionally proposes the integration and its safety requirements first; implementation should follow the code-path audit.
