# Trusted release tool

This program is deliberately standalone. Before a real signing operation, copy the complete `release-trust` directory to a separately controlled machine or directory outside every candidate checkout. Compare its SHA-256 with the independently approved commit. Do not run this copy from a candidate worktree. Candidate files are opened as data; no candidate script, binary, hook, build step, or workflow is executed here.

The upstream importer is disabled unless repository variable `UPSTREAM_IMPORT_ENABLED` is exactly `true`. Enabling it schedules a source-only merge candidate and PR. The workflow token can publish that candidate branch and PR only. It never has signing keys; imported code is not run in that workflow. Workflow changes in the imported tree block the candidate. A separate `upstream-candidate-check.yml` runs candidate checks with read-only contents permission, no secrets and no persisted checkout credential. The importer does not dispatch the existing release-capable `ci.yml`.

## Local synthetic check

```powershell
$env:PATH = 'C:\Users\PC\.bb\thread-storage\thr_fimi6ixmdm\bun-windows-x64-baseline;' + $env:PATH
bun test .\release-trust\trusted-release.test.ts
```

Tests use artificial bytes and one-time Ed25519 keys created in the OS temp folder. They do not execute the synthetic package.

## Owner-operated release flow

1. Keep `UPSTREAM_IMPORT_ENABLED` unset until the import workflow has been reviewed and the repository's isolated build/test jobs and exact required-check list are configured. The sample importer is not a trusted approval and does not merge its PR.
2. Separately install and pin this tool. On a clean release host, use a read-only `gh` login for the API checks. Configure a reviewed `required-checks.json`; the list must include every required pre-sign check. Then run `node trusted-release.mjs collect <PR> required-checks.json` to inspect GitHub's exact PR head, immutable import metadata at its merge commit, upstream parents and tag object, reviews, changed files, and check runs. The `sign` command collects them again from GitHub immediately before signing.
3. Build/pack the candidate in a disposable isolated worker with no key access. Assemble the existing `portable/update/release.ts` outputs into a new bundle directory with `manifest.json`, the exact package basename from the manifest, signed `revocations.json`, offline `root-keys.json`, `components.json`, and `SHA256SUMS.txt`. Confirm every component's source, version, SHA-256, and redistribution right. Unknown rights block the release.
4. Obtain an owner-signed approval bound to the exact candidate SHA and manifest SHA. Keep the root private key offline. Use separate Ed25519 release and root keys; pin the owner approval public key and root public key out of band. Do not put private keys in GitHub or in an import/build job. The approval JSON has `{approval:{schema:1,candidateSha,manifestSha256,reviewCommitSha,authorized:true},signature:<128 lowercase hex>}`. Its signature covers `aliasmode-portable-owner-approval-v1\0` followed by the exact UTF-8 `JSON.stringify(approval)` bytes.
5. From the separately installed tool, run `node trusted-release.mjs sign <PR> required-checks.json <bundle> <owner-approval.json> <owner-approval-public-key.pem> <release-key.pem> <root-key.pem>`. It fetches fresh authoritative GitHub review/check/parent information and signs only metadata bytes with the client's existing manifest and revocation signature domains. The repository code is never loaded.
6. Freeze the signed directory. Run the full pinned post-sign matrix on that exact directory; record exact manifest/package hashes for each case. Each trusted GitHub check summary must include `release-gate: {"skipped":0,"xfail":0,"xpass":0,"errors":0}` or signing stops. `verify` checks detached signatures, key status, release/revocation identity, and pinned root. `verifySignedMatrix` requires the fixed Windows 10/11, move, removable NTFS, public predecessor, private predecessor, revocation, and archive/license cases and rejects a different SHA or any incomplete result. Include the synthetic signed predecessor outside the public feed.
7. Prepare the exact feed without rebuilding: call exported `prepareFeed(bundle, matrix, newEmptyDirectory)` from a separately installed local harness. It copies only `manifest.json`, `manifest.json.sig`, `revocations.json`, `revocations.json.sig`, and the manifest's exact package filename, then compares their hashes. Publication remains a separate owner action and is disabled in this repository workflow.

The feed names and detached signature domains match `portable/update/feed.ts` and `portable/update/contract.ts`; the pinned root key is an out-of-band client trust anchor, not an update URL. Do not publish `root-keys.json` as a replacement trust anchor through the same feed.

## Current limits

- The import action and local verifier have not been enabled or used against GitHub in this task. Branch protection, exact check names, protected environments, independent reviewer identities, and GitHub token policy still need repository-owner configuration.
- The tool enforces candidate provenance, reviewer/check SHA, clean outer bundle names, component declarations, checksums, and signatures. It does not parse every `.amupkg` entry or independently prove redistribution rights; those require a trusted archive inspector and legal inventory source before real signing.
- Matrix records are exact-hash bound but are not yet authenticated as CI attestations by this tool. A real release must supply records from a separately trusted runner; a locally edited JSON matrix is not acceptable evidence.
- The candidate workflow does not yet emit standardized test-count summaries or signed matrix attestations. Signing therefore fails closed until those reports are added and independently authenticated.
- The release workflow and feed publication are intentionally closed. This code does not publish, access a real key, notify anyone, or claim full Windows 10/11, removable NTFS, or predecessor acceptance.
