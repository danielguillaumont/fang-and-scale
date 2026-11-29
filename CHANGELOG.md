# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). Until 1.0, a minor
version may change file formats; each change is listed here.

## [Unreleased]

### Changed

- The action is pinned to v0.3.0's commit in `docs/examples/blast-radius.yml` and
  `docs/ACTION.md`, and the README installs and verifies the v0.3.0 wheel. The
  README leads with the pitch, the M4 live results, an offline two-minute try, the
  evidence ladder and safety; `docs/STATUS.md` starts with a hand-off (#124).

## [0.3.0] - 2026-11-28

M4 ran live on the lab tenant (sessions A to D, 2026-11-28) and its exit gate is
met. `fns record` turned the workload's logged activity into the contract's
`must_still_do` items. `fns harden` proposed the two smallest removals (11 critical
reachable to 0 in the model, legitimate use kept). After they were applied, a live
`fns prove` as the compromised identity observed the forbidden reads denied and the
invoices read allowed: exit 0 within the approved budget. All four strikes before
harden (S1 to S4) were detected by their KQL rules with measured latencies, and the
seven after harden (D-1 to D-7) were all denied. Both new lab recordings are
replayed as regression tests. This release is the fixes those runs forced, the
evidence, and no new permission: verdict semantics, the evidence ladder, coverage
states and exit codes are unchanged, except that strikes gain exit 5 (#111).

### Added

- `fns prove --scout-config <dir>` (live only): the `secrets/get` probe's
  metadata pre-flight is sent as the read-only scout, under `scout`, so the
  probe still runs after harden removes the agent's control-plane read. The
  `GET` itself stays the agent's. The lab scope lists the read for `scout`
  (M4 session D, #116).
- Recorded M4 lab runs, replayed as regression tests: `fixtures/lab-run-4`
  (session A's baseline scout) and `fixtures/lab-run-5` (session D after
  harden: the snapshot, the probes, the recorded contract and the D6 strike
  run). The `lab-run-5` replay pins `harden`'s two removals and option B both
  ways: FIXTURE strike evidence never counts, and with the inputs relabelled
  LIVE in memory the strikes give D7's exit 0 and their absence six
  `inconclusive` items (#114, #118, #120, #122).
- `tests/prove/test_no_live_relabel.py`: fails if any module under `src/fns`
  ever relabels FIXTURE evidence as LIVE (a copy that changes `mode`, a
  `"mode": "LIVE"` dict, a relabel helper, or `mode="LIVE"` outside the two places
  LIVE evidence starts from real calls). The in-memory relabel in the `lab-run-5`
  replay is approved on that condition: test-only (#123).

### Changed

- `fns strike run` and `fns strike cleanup` exit 5 (`needs-emergency-cleanup`)
  when any undo did not get a 2xx or any verification check is not ok, and print
  the manual step for each object. `strike-run.json` gains `errors` (status,
  error code, AADSTS number per refused call), each check's `state` (`ok`,
  `differs`, `unconfirmed`) and `manual_cleanup`; older files still validate
  (#111).
- The no-real-IDs fixture scan lets a credential `key` field hold exactly the
  strike engine's twelve write keys (`D-1/add-password` and so on), as a whole
  value; a test plans every strike and must be updated with any new one. `hint`
  and `customKeyIdentifier` are unchanged (#122).
- The example workflow and `docs/ACTION.md` pin v0.2.0's commit, and the README
  downloads, verifies and installs the v0.2.0 wheel (#108, #109).
- The M4 live runbook, after sessions C and D: `firstSeen` instead of the reserved
  KQL word `first`; JSON rows counted by enumerating them, which Windows
  PowerShell 5.1 needs (also in M3's and the log path check's certificate checks,
  with a test over every runbook); profile-folder deletes retry for up to 2
  minutes; C6 waits for five alerts; E1b explains exit 5 and `UNCONFIRMED`; D6d is
  the admin's own check; D7a to D7f run `prove` with `--scout-config` (#113, #116).
- `docs/FINDINGS.md`, `docs/STATUS.md` and `docs/DECISIONS.md` record sessions C
  and D with relative results only, and the README's "Proven live" table lists M4
  (#113, #115, #117). Alert suppression was declined (it would hide a second real
  event on the same rule); incident grouping is proposed instead, rules unchanged
  (#115).

### Fixed

- A strike run no longer reports "clean" while S3's password is still there
  (M4 session C). S4's token request is retried on `AADSTS7000215` and S3's
  `removePassword` on 400 or 404, every 10 s for up to 120 s, and verification
  must see the strike's own `keyId` (and S4's assignment `id`) before it counts
  as gone (#111).
- S4's undo, the escalated `DELETE` of the marker assignment, is retried on 403
  or 404 every 10 s for up to 120 s with the token held in memory; a 401 is not
  retried (#112).
- The blob-access detection rule converts `StorageBlobLogs.StatusCode` with
  `toint()` before `between (200 .. 299)`: the column is a string, and Sentinel
  refused the rule with `SEM0208` (M4 session B). The offline KQL evaluator now
  refuses `between` on a string and models `toint()`, the samples carry the
  status as a string, and `lab/detections.json` is regenerated (#110, #121).
- `tests/prove/test_live_probes.py` compares probe URLs after parsing them
  (scheme, host, path, query), not as substrings: CodeQL
  `py/incomplete-url-substring-sanitization` (#119).

### Not in 0.3.0

- Rows still open in `docs/runbooks/live-validation-backlog.md`: the three
  optional collectors ran and completed in both M4 scouts (`fixtures/lab-run-4`,
  `lab-run-5`), but LV-3, LV-5 to LV-8, LV-10 and LV-14 have not run live, and
  LV-15 (the Action from another repository) is ready and not run.
- The lab-run-5 replay's option B check relabels the verifier's inputs LIVE in
  memory, in a test only: FIXTURE strike evidence never counts.
- Incident grouping for the detection rules is a proposal pending review; the
  rules are unchanged.
- Conditional access is not collected: design only, deferred
  (`docs/proposals/conditional-access.md`).
- `harden --apply` is not built: you apply the diff yourself.
- Not published to PyPI. Install from a Git tag (`docs/QUICKSTART.md`).

## [0.2.0] - 2026-11-28

Coverage: three optional read-only collectors (credential metadata, federated
identity credentials, transitive group memberships) with two new reach rules
and "Front doors", a scenario gallery, the GitHub Action for other
repositories, a scale test, and a fix for malformed Graph objects. No new Graph
or ARM permission. Verdict semantics, the evidence ladder, coverage states and
exit codes are unchanged. Everything new is FIXTURE or modeled: none of it has
run live yet (see "Not in 0.2.0").

### Changed

- The lab scope (`lab/scope.tf`) lists the three optional reads, with the
  scout's existing permissions (#106). The M4 runbook's counts and **Expect**
  lines, its preflight and the live-validation backlog follow: M4 session A is
  their first live run. A test replays lab-run-3 with them and every verdict
  is unchanged.
- `fns scope check` prints the operation counts per verb, the `strike:` block
  (expiry, time left or `expired`, the targets) and the `escalation` line
  (#93). Display only.
- The M4 live runbook is per-session copy-paste blocks with **Expect** lines,
  checked against the code by tests, with a preflight checklist (#92, #93, #94).
- `docs/DECISIONS.md`: the 2026-11-28 coverage session's choices are approved
  (#105). Docs only.
- `fns contain` is faster on large snapshots (#102): the closure indexes its
  facts and front doors group `instanceOf` edges once (wide agent at 10,000
  SPs: 8.8 s to 3.3 s). Every report is byte-identical.
- `docs/DECISIONS.md`: the build choices for D-6/D-7 and for the named
  inconclusive budget are approved (#87). Docs only.
- The README is a front page now (#90): why, the loop, real output of
  `fns demo contain --bundled`, what ran live, the evidence ladder, a sample
  report, installing and verifying the release, and the safety model. The long
  detail moved to `docs/GUIDE.md`.

### Fixed

- A Graph object with a wrongly typed field (e.g. a list as `displayName`) no
  longer aborts the scout: it is a `bad-item` and its collector is `partial`
  (#103, found by a property test).
- `fns prove --help` and `fns demo prove --help`: `--after-strike` no longer says
  a strike result can never pass a finding. Since option B, a LIVE 403 on the
  item's exact operation and object counts like a probe denial (#90).

### Added

- Optional scout reads, each used only when a scope lists its operation, so
  existing scopes, recordings and digests are unchanged; fixture-only, not
  validated live (`docs/runbooks/live-validation-backlog.md`):
  - key and password credential **metadata** of applications and service
    principals, never values (#96);
  - federated identity credentials, with the `federated-credential` reach rule
    and "Front doors" in `fns contain` for outside parties that can sign in;
    no verdict change (#97);
  - transitive group memberships with `isAssignableToRole`, and the
    `group-membership-write` rule (#98).
- `docs/proposals/conditional-access.md`: design only; deferred, since reading
  policies needs `Policy.Read.All` (#99).
- `docs/scenarios/`: five FIXTURE tenants with golden tests (#100).
- Scale test (#102): `scripts/scale_test.py` and the opt-in `poe scale` run a
  synthetic 10,000-SP FIXTURE tenant (51,350 edges) through scout replay and
  contain; `docs/PERFORMANCE.md` has the numbers. `tests/test_scale.py` runs a
  60-SP version in CI.
- The GitHub Action for other repositories (#101): a `fixture` input (`bundled`
  or a recorded set inside the action) to try it without a tenant, a
  `contain-json` output, `docs/ACTION.md` (inputs, outputs, the sticky comment,
  pinning) and `docs/examples/blast-radius.yml`, which CI runs as the
  `action example (bundled fixture)` job. `contract` and `snapshot` are
  checked by the script now, so `required: true` is gone from them.
- CI job `wheel (install + bundled demo)` (#89): it builds the wheel, installs it
  in a clean venv outside the checkout, and runs `fns demo contain --bundled`,
  which must exit 1 (the demo contract fails on purpose) with every line
  labelled `FIXTURE`. A wheel that leaves out a package file fails it.
- `docs/sample-report/`: `fns demo report` on the recorded M3 lab run (FIXTURE)
  and a screenshot of it, and `docs/social-preview.png` (1280x640) (#90).
  `scripts/render_images.py` regenerates them and the README's demo block; a
  test fails if the report or the demo block drifts.

### Not in 0.2.0

- The new collectors, both new rules, front doors, the scenario gallery and the
  Action from another repository have not run live: they are FIXTURE or modeled
  only. Each live check is a row in `docs/runbooks/live-validation-backlog.md`
  (LV-1 to LV-15).
- M4 (sessions A to D: strikes S1 to S4, detections, harden and the fix proved
  live) has not run live yet; S4 is still tested against a fake tenant only.
- Conditional access is not collected: design only, deferred
  (`docs/proposals/conditional-access.md`).
- `harden --apply` is not built: you apply the diff yourself.
- Not published to PyPI. Install from a Git tag (`docs/QUICKSTART.md`).

## [0.1.0] - 2026-11-27

The first release: contracts, the reach model, read-only probes with signed
evidence, harden and mutation testing in the model, the strike engine, and the
reports. M1, M2 and M3 ran live against the lab tenant. Everything from M4 on is
built and tested offline only (see "Not in 0.1.0").

### Contracts and scope

- Contract files (`*.fns.yaml`, schema v2): `must_not_reach` and `must_still_do`
  items on resources, the directory, applications and service principals, with
  budgets and `on_inconclusive`.
- A budget can name the items it accepts as inconclusive, each with a reason
  (`budget.accepted_inconclusive`). Once a contract names any, every other
  inconclusive item is over budget (exit 3), whatever the count, and
  `max_inconclusive` still caps the total. `fns contain` and `fns verify` print
  each unnamed one as `not accepted by the budget`. The example and lab contracts
  set `max_inconclusive: 3` and name invoices `blob/write` (writes stay rung 2 by
  design), the tenant-wide `applications/credentials/update` (one app's denial
  isn't tenant-wide) and `roleAssignments/write` (SD3).
- `fns scope check` and the scope gate. Every Azure and Graph call goes through
  it; it denies by default, pins the tenant, and checks targets, URLs and
  expiry. Data-plane reads for `prove` are bound to their resource and to the
  pinned principal.
- Azure CLI credentials pinned to the scope tenant.
- JSON Schemas for every file format, committed in `schemas/` and checked for
  drift (`fns schema`).

### Scout and the reach model

- `fns scout`: a read-only, gated ARM and Graph collector. It covers role
  assignments, definitions and deny assignments, Graph app roles, owners, group
  membership, PIM eligibility, and Key Vault and storage settings. `--record`
  writes sanitized fixtures.
- `fns contain`: the reach engine. It models Azure RBAC with segment-wise scopes
  and deny assignments, a principal closure over the PLAN's escalation
  primitives, vault access policies, eligibility, and application credential
  and owner paths. Each finding gets labelled paths and an evidence rung, and
  anything not modeled is `inconclusive`, never a pass.
- Entra Agent ID objects are recognised by their `@odata.type` (agent identity,
  blueprint, blueprint principal) and marked `agentIdType`. When the attacker
  controls one, findings the model cannot settle are `not-assessed` with the
  reason "Agent ID inheritance not modeled", and `fns prove` can't pass them,
  because what an agent identity inherits from its blueprint is not modeled. A
  modeled reach still fails.
- Recorded lab runs `fixtures/lab-run-1` to `lab-run-3`, replayed as regression
  tests. `fns demo` replays them; it is labelled `FIXTURE` and makes no network
  call.

### Prove and verify

- `fns prove`: it freezes assertions before any probe and runs gated,
  journaled probes. With `--live`, the probes run as the pinned test identity.
  The run directory is then handed to a separate verifier process that holds no
  credentials.
- `fns verify`: integrity checks on the frozen assertions, the read-only
  journal and the content-addressed artifacts. It applies the verdict rules and
  signs the bundle with DSSE: an offline test key, or Sigstore keyless with
  the `sigstore` extra. A failure exits 5.
- Denied probes that settle nothing are kept with their finding as `context`
  evidence, which never changes a verdict.
- `fns prove --after-strike <dir>`: the D-1 to D-7 results of a strike run after
  harden. A denial counts like an observed probe denial (option B) only if it
  is LIVE, D-2 to D-7, a 403, and on the item's exact operation and exact object
  (an application's object ID, or a storage account's ARM ID). It never counts
  for `directory:tenant roleAssignments/write`, and D-2 never counts for the
  tenant-wide `applications/credentials/update`. `pass` still needs every path
  refuted and no open surface. FIXTURE, D-1, S4 and before-harden strikes never
  count. Any other strike result only adds context, or fails the finding. The
  verifier judges each finding with and without strikes and raises
  `GuardrailError` if one loosened without a counting denial.
- Frozen assertions record their target's object (`target_object_id`: a
  directory object ID, or a resource's ARM ID), and strike observations record
  the planned write's operation and object. The fields are left out while
  empty.

### Harden, record and detections

- `fns harden` maps the lab Terraform to snapshot grants. It searches for the
  smallest removal that makes the contract pass in the model, and writes a diff
  that it never applies.
- `fns record`: `must_still_do` items from Activity, audit, Key Vault and blob
  log rows.
- `detections/`: KQL detection rules as code, with structural lint, coverage,
  and sample rows run by a small KQL evaluator (`fns detections check`).
  `fns detections export` renders them for Sentinel.
- `fns mutate`: five defence mutation operators, scored against a contract.
  Survivors are explained with the reasons the model added.

### Strikes (built offline; not run live)

- A write gate for `fns strike`. It allows listed write forms only, to lab
  targets only, with body allowlists. Its hard denylist no scope can lift.
  There are negative and fuzz tests for every rule.
- `fns strike plan | run | cleanup`, for S1 to S4 before harden and D-1 to D-7
  after:
  - each plan has a sha256 hash, and the operator approves that hash
    (`--approve`);
  - the plan expires after 1 hour, and a run refuses to start if the pre-state
    has changed;
  - each write is journaled before and after;
  - every undo runs in a `finally`, and a separate read-only identity verifies
    the result;
  - cleanup is driven by the journal;
  - secrets are stripped inside the transport.
- S4, right after S3 in the same run: a
  token as `app-escalation-target` with S3's password, whose claims must show
  `AppRoleAssignment.ReadWrite.All`, then, as that identity, the marker role
  assigned to the agent and removed. S3's password is removed as soon as the
  token is held. The token is never written anywhere; the journal gets its `oid`
  and `roles` claims only. The claims check is a safety stop, never verdict evidence:
  `fns prove --after-strike` counts only after-harden strikes. The marker role is defined by Terraform
  (`enable_strikes`), and the scope's new `strike.escalation` block authorises
  the token request and the escalated identity. `fns strike cleanup` can't undo
  the assignment (no token): it exits 5 and the M4 runbook's emergency cleanup
  removes it. Fixture mode refuses S4: the recording has S1 to S3.
- D-6 and D-7 after harden: `listKeys` on the payroll and invoices storage
  accounts, which must be denied. If one succeeds, both of that account's keys
  are regenerated at once, the scout verifies it, and the run exits 1. Key
  verification is per account.
- Two-identity live sign-in from two Azure CLI profiles, and a strict fixture
  replay (`fixtures/strike-demo`, recorded with D-1 to D-5).

### Reports and CI

- `fns report`: one self-contained HTML page. It shows coverage first, then the
  reach graph (vendored Cytoscape, pinned by its SRI hash, under a CSP), the
  findings with an evidence-ladder column, the proof bundle, strike runs,
  detection results per strike, and mutation.
- `fns comment` and a composite GitHub Action for contain, prove, mutate and a
  sticky pull-request comment.
- CI on Ubuntu and Windows, CodeQL, and a Sigstore production signature of the
  recorded M3 replay on every push to `main`.

### MCP server

- `fns mcp serve`: a read-only MCP server on stdio. Its five tools list and read
  fixture sets, list and read contain reports, and run `fns contain` on a
  fixture. It has no write tool and makes no network call. Fixture files come
  from a fixed list that never includes the ID map. LIVE reports are offered
  only with `--include-live`. It is standard library only, with no new
  dependency.

### Hardening the tool itself

- Size caps on every JSON and YAML file the tool reads (`fns.inputcap`): 64 MiB
  for snapshots, fixture exchanges and strike recordings, 16 MiB for files the
  tool writes and reads back, 1 MiB for YAML as before. A file over its cap is
  refused before it is read. The MCP server reads stdin a bounded line at a time.
- Terminal output shows control characters from tenant strings (ESC, other C0
  and C1 controls, DEL, bidi controls) as visible escapes instead of passing
  them to the terminal, where a crafted display name could hide or rewrite
  lines. The HTML report, JSON files and PR comment were not affected.
- The release workflow attests the build provenance of every release file
  (Sigstore, `actions/attest-build-provenance` pinned by SHA). Check a download
  with `gh attestation verify <file> --repo danielguillaumont/fang-and-scale`.
  The attestation runs in its own job, which runs only two pinned actions, so no
  other step can mint the signing token; the check, build and draft jobs have no
  `id-token: write`.

### Docs

- `docs/ARCHITECTURE.md`: the trust boundaries with diagrams, each with what
  enforces it. `docs/THREAT-MODEL.md`: what happens when the tool, a fixture, a
  scope file, a contract, tenant data, a run directory or a pull request is
  hostile, including what does not hold.
- M6 design notes: `docs/milestones/M6-agent-id.md` (what Agent ID changes about
  blast radius, the gap in today's collector, and six lab checks) and
  `docs/milestones/M6-bakeoff.md` (how an LLM proposer would be compared with
  `fns harden`, and kept a proposer). Nothing is built yet.

### Lab

- `lab/`: Terraform for the lab tenant: the identities, the vault, two storage
  accounts, the rendered scope and contract, an optional budget alert, an
  optional lab group, optional monitoring (workspace, Sentinel, diagnostic
  settings, the rules), and an optional strike block whose targets include both
  storage accounts. Every optional part is off by default.
- Runbooks for every live session in `docs/runbooks/`. The M4 runbook checks the
  PIM precondition before session D's strikes, and expects session D to exit 0
  only if invoices `blob/write`, the tenant-wide `applications/credentials/update`
  and `roleAssignments/write` are the only inconclusive items and no surface is
  open.
- A future proposal, not built: logged `blob/write` evidence from `fns record`
  (`docs/proposals/logged-blob-write-evidence.md`). Verdicts don't read it.

### Not in 0.1.0

- M4 sessions A to D have not run live (`docs/runbooks/m4-live-run.md`), so no
  strike, detection result or after-harden prove comes from a real tenant yet.
- S4 is built and tested against a fake tenant only: it has not run live either.
- `harden --apply` is not built: you apply the diff yourself.
- Not published to PyPI. Install from a Git tag (`docs/QUICKSTART.md`).

[Unreleased]: https://github.com/danielguillaumont/fang-and-scale/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/danielguillaumont/fang-and-scale/releases/tag/v0.3.0
[0.2.0]: https://github.com/danielguillaumont/fang-and-scale/releases/tag/v0.2.0
[0.1.0]: https://github.com/danielguillaumont/fang-and-scale/releases/tag/v0.1.0
