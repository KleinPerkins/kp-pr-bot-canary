# Canary source instructions

This is the disposable `KleinPerkins/kp-pr-bot-canary` repository, immutable GitHub
id `1297059298`, default branch `main`. Preserve its narrow fixture purpose.

- `.github/ci-contract.json` owns the successor CI identity, closed shards and
  coverage mapping. CI source is unprivileged; keep contents-read only, pinned
  actions, standard hosted runners, bounded jobs and exact-run aggregation.
- Run `python3 -I -B scripts/verify.py local` after source changes. Do not replace
  safety tests with success markers or synthesize old controller checks.
- `.github/pr-*` JSON remains historical until the accepted cutover. Existing
  blockers, publication, first admission, independent review, App readiness and
  exact-head native squash merge are distinct gates. Local success proves none
  of the platform state. Do not change settings or publish without those gates.
- Keep all files non-executable, all fixtures inert, no symlinks, no secrets or
  business data. Python source and workflows require exact allowlist entries.
- Optional `scripts/local_review.py`, `tests/test_local_review.py` and
  `docs/local-review.md` are reserved for the separately accepted trusted local
  adapter. Their allowlisting is not implementation or qualification evidence.
- Optional App integration paths are exactly `.github/workflows/reviewer-app.yml`,
  `scripts/reviewer_app.py`, `tests/test_reviewer_app.py`, `docs/github-delivery.md`
  and `.github/review-enrollments.json`. The integration owner must add meaningful
  App test execution and workflow-contract checks before claiming App readiness.
  Their reserved presence does not qualify a privileged listener. Further paths
  require explicit contract updates; no wildcard code/workflow admission.
- `.github/CODEOWNERS` protects policy, scripts, tests and operator docs.
  Independent originating-account substantive review remains a separate gate.
- `scripts/create_review_pr.py`, `tests/test_create_review_pr.py` and
  `docs/pr-creation.md` own the separately captured PR-creation account binding.
  Create PRs through the trusted adapter after fresh review; a review receipt
  cannot establish origin. Unknown or conflicting creation evidence blocks merge.
- The authoring agent is the review coordinator. Automatically launch the fresh
  enrolled review before opening a ready PR, and again after any head, current
  base or trusted policy change. Use the PR-creation account's qualified route;
  do not infer it from the shared GitHub username or substitute the other account.
  Prefer a qualified same-account cloud route; otherwise use the qualified local
  adapter. Never ask the operator to initiate or perform the technical review.
  Follow `docs/local-review.md` and `docs/github-delivery.md`: capture the actual
  report, fix findings, review the new tuple, publish the unedited receipt, then
  maintain the PR until the App-owned merge is verified. Missing account context,
  unavailable runtime or an incomplete review blocks delivery without fallback.
- Respect the inherited personal repository identity, one writer per worktree,
  native workspace attachment and installed commit guards. Never bypass hooks,
  manipulate auto-merge or silently remove unrelated work.

## Portable reviewer canary

This change authorizes only synthetic fixture review in this test repository.
With portable review v2 active, the authoring agent opens a draft, invokes the
protected review runner, and marks ready only after a suitable report. CI and
the existing App control native squash. The follow-up workflow may file P3
fixture issues after a confirmed merge.

Keep fixtures inert while evaluating the behavior they document. Trace sample
outputs, instructions, and rendered navigation against each fixture's stated
expectations. Use the shared severity rubric to grade concrete discrepancies
in the examples. Include verified low-impact problems in optional behavior
when they have a concrete fix and acceptance check. A passing review can
contain actionable P3 findings.
