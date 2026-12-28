# Upstream import trust boundary

## Flow

The upstream automation stays off until the repository variable `UPSTREAM_IMPORT_ENABLED` is set to the exact string `true`. The scheduled importer uses the workflow definition on `main`, reads the public upstream tag, and creates Git objects without checking out upstream files. It does not execute imported scripts or write the candidate tree into its worktree. Merge conflicts, any failed Git command, workflow changes, and trusted-patch conflicts stop the run.

The importer reads fork patches from the pinned base commit, applies them through a temporary Git index, and records their SHA-256 hashes. The import commit has exactly two parents in order: the pinned fork base and exact upstream tag commit. Its identity and timestamps are deterministic. On retry, the existing branch is only read as a Git object: its first parent must be an ancestor of trusted `main`, and the importer recreates the commit from trusted importer logic. The existing ref succeeds only when the exact recreated SHA matches; any mismatch blocks the run. No retry checks out candidate content. Imports that alter any `.github` path are refused.

The importer job has read-only repository permission and no persisted checkout credential. A separate publish job verifies the bundle, both parent SHAs, metadata, and `.github`-free diff before it can push the import branch and open a PR against `upstream-candidate`. The candidate PR is never opened against `main` and is not automatically merged. A failed workflow gets a readable run summary and the normal failed-run GitHub notification for repository subscribers.

Candidate checks are explicitly dispatched against `main`, so the workflow and orchestration are loaded from trusted `main`. A separate read-only validation job checks the open same-repository PR and its 40-character head SHA, verifies both parents and metadata, requires the base to be a Git commit in trusted `main` history, and reruns the trusted importer against the exact upstream tag. Any difference in the recreated SHA blocks the run. Only then does the disposable Windows job receive the verified SHA and check out that commit. It confirms the source tree is clean after install and tests and checks the exact SHA before and after the managed build. Bun and Rust test logs and the package are uploaded as separate untrusted artifacts with missing files treated as errors. The candidate job has read permissions and does not reference repository secrets, signing material, release credentials, or write tokens. Do not install or sign artifacts from this workflow. The PR guard also runs when a PR is edited, so changing its base to `main` triggers the check.

## Schema 2 relationship

`release-trust/authority.mjs` schema 2 checks provenance for a PR based on `main`. The test-only import PR is not that provenance PR. After its exact-SHA checks and independent review, a separate release PR must be created from the tested import lineage to `main`. The schema 2 `origin.pr`, author, reviewer, lineage, import SHA, upstream SHA, base SHA, and patch hashes describe that final release PR and its ancestry. Because the guard rejects the importer commit as a main PR head, make the separate release branch from the tested import SHA and add a reviewed single-parent release commit on top; the PR then has the import SHA first in lineage and the release SHA last. The final main PR must pass all required review and release checks. The uploaded artifact is only raw, untrusted evidence: a trusted release operator must independently fetch and hash the exact candidate/log bytes, validate the commit lineage and test results, then issue the schema 2 signed build/provenance evidence through the existing release-trust process. The workflow artifact or its self-reported summary is not a schema 2 attestation and grants no signing authority. No schema 2 trust rule or signing key is changed by the import workflow.

## Required repository protection

Before enabling the variable, a repository administrator must create `upstream-candidate` from the intended `main` base and configure repository rulesets outside this repository:

- Protect `main` and `upstream-candidate`; disallow force pushes and deletion, require pull requests and independent review, and do not allow administrator bypass.
- On `main`, require the `upstream-candidate-check / reject-import-pr` status. This trusted-main workflow rejects the reserved import branch and reads commit metadata through the GitHub API to fail a direct schema-1 import commit, even if its branch is renamed.
- Restrict who can merge into `main`; require the full release checks and independent reviewer before the separate release PR can merge.
- Restrict updates to `upstream-candidate` to the intended import/review operators. Keep the import variable unset until these protections and the branch are verified.

GitHub workflow files cannot install or prove these external rules. If the required `main` ruleset is absent, disabled, or bypassable by an administrator, a maintainer can change a PR base, bypass checks, or merge directly; this repository code alone cannot guarantee that an import never reaches `main`. Keep the variable disabled until the administrator has independently verified the live ruleset and branch.

## Limits

The Windows runner is short-lived and receives no project secrets through this workflow, but GitHub-hosted runners still have network access and a scoped read token for checkout/API validation. Candidate build scripts and tests are untrusted and may use public network access or consume runner resources. This workflow does not claim network isolation, protect against a compromised GitHub runner/action, or replace external review and branch rules. For a strict no-egress host, the runner must be supplied and independently operated with network egress denied and no credentials; this workflow does not create that infrastructure.

The current local tests use temporary synthetic Git repositories and inspect workflow source. They do not activate the variable, contact upstream, dispatch Actions, create a PR, or prove that external branch rules are installed.
