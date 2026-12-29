# Upstream import trust boundary

## Read-only discovery and Windows Slim

The only scheduled Portable release check is `upstream-import.yml` at 06:17 UTC on default branch `main`, enabled by repository variable `UPSTREAM_IMPORT_ENABLED=true`. Manual dispatch on main works without that variable. It uses only `contents: read`, no persisted checkout credentials, repository secrets, external dispatch, remote branch, PR creation or release authority. The old `portable.yml` keeps an explicit tag preflight and its Windows PR checks. [Russian instructions](../portable/MANAGED.md#ежедневная-проверка-upstream).

Ubuntu checks all release pages for the highest published numeric beta from `aliasmode/aliasmode`. It validates the release URL and peeled tag through the API and Git, package versions and ancestry. Preserve merge parents when integrating releases. Missing history, a moved baseline, an unrelated release, failed API calls and SHA discrepancies are errors. The fork must preserve beta.82 at `7043b5b81a4ade0e65c1ab478c8fcf4c61a2fea0`. An included release creates no candidate. Manual `check_current` verifies the published version corresponding to main, then bundles main itself under a temporary local ref. No arbitrary ref or SHA input is accepted.

For a new release, the pinned main importer creates Git objects without checking out upstream files. It applies only patches read from the pinned fork base through a temporary index and records SHA-256 hashes. Merge and patch conflicts stop the import. Changes to any .github path, including case variants and deletions, are refused before and after patches. Resolve conflicts and review workflow differences separately. The deterministic import commit has exactly two parents in order, the fork base and upstream tag commit.

Only a Git bundle containing the test ref and reachable history crosses to a separate GitHub-hosted Windows job. Its digest and expected commit are sent independently as job outputs. The consumer verifies the digest, single ref, commit, parents, metadata and workflow diff (or main identity and ancestry for the current check) before checkout. Trusted checks run from a separate checkout at the event SHA. The job verifies tracked bytes throughout installation, tests, build, extraction and smoke. Only this read-only test mode accepts the exact Windows-inactive cases enumerated with reasons in main's `scripts/windows-test-exclusions.json`. Both Windows process scans must pass. Failures, unexpected skips, inconsistent JUnit/log counters or missing scans block the ZIP. Logs, bundle and ZIP are untrusted test evidence. Notification delivery depends on user and repository settings.

## Separate optional PR mode

`upstream-import-pr.yml` is manual only on main. Keep `UPSTREAM_PR_ENABLED` unset. Both it and `UPSTREAM_IMPORT_ENABLED` must be explicitly true to enable the existing PR route. It retains the original write permissions only in its separate publish job. This route is unnecessary for daily Windows checks. On retry the importer recreates an existing branch from its first parent, which must be an ancestor of trusted main. The publisher checks the recreated SHA, both parents, metadata and workflow diff using only Git objects. It pushes a test branch, opens a PR against `upstream-candidate` and dispatches `upstream-candidate-check.yml` on main. It never runs imported code.

The read-only PR validation job checks the exact open same-repository PR and SHA, verifies both parents and metadata and reruns the trusted importer. The isolated Windows job then checks out the exact verified SHA, retaining strict zero-skip requirements. The same Slim checks apply. The guard still runs when a PR base changes to main. No PR is automatically merged.

## Schema 2 relationship

`release-trust/authority.mjs` schema 2 checks provenance for a PR based on `main`. The test-only import PR is not that provenance PR. After its exact-SHA checks and independent review, a separate release PR must be created from the tested import lineage to `main`. The schema 2 `origin.pr`, author, reviewer, lineage, import SHA, upstream SHA, base SHA, and patch hashes describe that final release PR and its ancestry. Because the guard rejects the importer commit as a main PR head, make the separate release branch from the tested import SHA and add a reviewed single-parent release commit on top; the PR then has the import SHA first in lineage and the release SHA last. The final main PR must pass all required review and release checks. The uploaded artifact is only raw, untrusted evidence: a trusted release operator must independently fetch and hash the exact candidate/log bytes, validate the commit lineage and test results, then issue the schema 2 signed build/provenance evidence through the existing release-trust process. The workflow artifact or its self-reported summary is not a schema 2 attestation and grants no signing authority. No schema 2 trust rule or signing key is changed by the import workflow.

## Required repository protection

Before enabling the optional PR route, a repository administrator must create `upstream-candidate` from the intended `main` base and configure repository rulesets outside this repository:

- Protect `main` and `upstream-candidate`; disallow force pushes and deletion, require pull requests and independent review, and do not allow administrator bypass.
- On `main`, require the `upstream-candidate-check / reject-import-pr` status. This trusted-main workflow rejects the reserved import branch and reads commit metadata through the GitHub API to fail a direct schema-1 import commit, even if its branch is renamed.
- Restrict who can merge into `main`; require the full release checks and independent reviewer before the separate release PR can merge.
- Restrict updates to `upstream-candidate` to the intended import/review operators. Keep the PR variable unset until these protections and the branch are verified.

GitHub workflow files cannot install or prove these external rules. If the required `main` ruleset is absent, disabled, or bypassable by an administrator, a maintainer can change a PR base, bypass checks, or merge directly; this repository code alone cannot guarantee that an import never reaches `main`. Keep the PR variable disabled until the administrator has independently verified the live ruleset and branch.

## Limits

The Windows runner is short-lived and receives no project secrets through this workflow, but GitHub-hosted runners still have network access and a scoped read token for checkout/API validation. Candidate build scripts and tests are untrusted and may use public network access or consume runner resources. This workflow does not claim network isolation, protect against a compromised GitHub runner/action, or replace external review and branch rules. For a strict no-egress host, the runner must be supplied and independently operated with network egress denied and no credentials; this workflow does not create that infrastructure.

The current local tests use temporary synthetic Git repositories and inspect workflow source. They do not activate the variable, contact upstream, dispatch Actions, create a PR, or prove that external branch rules are installed.
