# Status

## Pick up here (2026-11-28)

**State:** v0.3.0 is released (Latest); `gh attestation verify` passes on its wheel.
Daniel tore the lab down on 2026-11-28: no Azure or Entra resources exist, so
nothing live runs until it is rebuilt. M1 to M4 are done live, and every lab
recording is replayed in CI. `lab/` on `main` is the pre-harden lab.

**Restart live work:** `docs/runbooks/m4-preflight.md`, then
`docs/runbooks/m4-live-run.md` in order: session A (rebuild, baseline scout), B
(monitoring, legitimate use, `fns record`; logs can take a day), C (strikes S1 to
S4, detections), D (harden, apply, D-1 to D-7, live `prove`), then Teardown.
Earlier runbooks: `m1-live-run.md` to `m3-live-run.md`, `m4-log-path-check.md`.

**Open, in priority order:**

1. LV-15: the Action from another repository, pinned to v0.3.0; no lab needed
   (`docs/runbooks/live-validation-backlog.md`).
2. Incident grouping for the detection rules (DECISIONS, pending review): needs a
   live check in a rebuilt lab (session C, C6) before any rule changes.
3. Pending review: how v0.3.0 was prepared (#123); this re-pin and README (#124).
4. Bug, not fixed: `fns demo prove` exits 2 (`StepConflictError`) in a directory
   whose `.fns/journal.sqlite` holds a demo run from an older version.
5. The rest of the live backlog (LV-3, LV-5 to LV-8, LV-10, LV-14), then M6.

## v0.3.0 is released (#123 prepared it, #124 re-pinned, 2026-11-28)

Version 0.3.0 in `pyproject.toml` and `uv.lock`; `CHANGELOG.md` folds
"Unreleased" (#108 to #123) into `## [0.3.0] - 2026-11-28` with a "Not in 0.3.0"
list; `docs/QUICKSTART.md` installs `@v0.3.0`; the sample report's footer says
`fns 0.3.0`. `scripts/release_check.py v0.3.0` passes. The README stays on
v0.2.0 and the action stays pinned to v0.2.0's commit until v0.3.0 exists.
**Tagged and published (Latest)** by Daniel; the attestation verifies. #124 did
the pin follow-up below: the action, ACTION.md, the README and LV-15 now name
v0.3.0.

Also in #123: the owner approved the `lab-run-5` replay's in-memory LIVE
relabel on the condition that it stays test-only, and
`tests/prove/test_no_live_relabel.py` enforces that over `src/fns`.

#### Done (v0.3.0): the steps as run

**1. Tag v0.3.0 on #123's merge commit** (PowerShell, repository root). The
release workflow runs on the pushed tag and creates a **draft** release:

```powershell
git switch main
git pull --ff-only
$sha = git log -1 --format=%H -F --grep "(#123)" --grep "Merge pull request #123 " main
git log -1 --format="%h %s" $sha               # chore(release): prepare v0.3.0 (#123), or Merge pull request #123 ...
git merge-base --is-ancestor $sha origin/main; $LASTEXITCODE   # 0: it is on main
git show "${sha}:pyproject.toml" | Select-String '^version'   # version = "0.3.0"
uv run python scripts/release_check.py v0.3.0  # release check: ok (the workflow's own check)
git tag -a v0.3.0 $sha -m "Fang & Scale v0.3.0"
git push origin v0.3.0
```

If `$sha` is empty, the subject is not #123's, or the ancestor check is not 0,
stop: nothing is tagged yet. Then, as for v0.2.0: wait for the `release`
workflow, review the draft (wheel, sdist, `sbom.cdx.json`, `SHA256SUMS`,
attestations), and publish it.

**2. After you tag: the pin follow-up PR** (one `docs:` PR, as #108):

1. `git fetch --tags`, then `git rev-parse "v0.3.0^{commit}"`: a 40-hex SHA,
   equal to `$sha` above (the commit, not the annotated tag object).
2. `docs/examples/blast-radius.yml` and both `uses:` lines in `docs/ACTION.md`:
   v0.2.0's SHA becomes v0.3.0's, `# v0.2.0` becomes `# v0.3.0`; ACTION.md's
   Pinning paragraph names v0.3.0 and its SHA (v0.2.0 stays listed as the release
   that added `fixture` and `contain-json`).
3. `tests/test_action.py`: `RELEASE_SHA` is the literal new SHA (CI checkouts
   have no tags) and every `uses:` of this action must carry `# v0.3.0`.
4. Once the release is **published** (not before: `gh release download` of a
   draft works only for you): the README's install section and status line move
   to v0.3.0, and `tests/test_readme_front.py`'s `PUBLISHED` becomes `"0.3.0"`.
   If it is still a draft, this step waits for a later PR.
5. `docs/runbooks/live-validation-backlog.md`: LV-15 says v0.3.0 is pinned.
6. `CHANGELOG.md` "Unreleased" gets the entry (its PR number must be above 123);
   STATUS says v0.3.0 is released; a DECISIONS row. Then LV-15 can run.

## M4 is done: the exit gate is met live (session D, 2026-11-28)

Session D ran on the lab tenant after sessions A to C (relative results only;
FINDINGS 2026-11-28):

| Step | Result |
| --- | --- |
| D1 | critical reachable 11, `must_still_do` failures 0 |
| D2, D3 | `harden` proposed exactly two removals (Graph `Application.ReadWrite.OwnedBy`; Contributor on the RG): critical reachable 11 to 0, legitimate use 2 to 2. Applied: 0 add, 0 change, 2 destroy |
| D4 | a fresh scout recorded `fixtures/lab-run-5`; `contain` 0 critical reachable; PIM `not-applicable` with evidence |
| D6 | D-1 to D-7 all `denied` 403, seven `verify ok`, exit 0; the admin's check found no leftovers |
| D7 | first run exit 3 (`secrets/get` `not-run`: its pre-flight was refused as the agent), fixed in #116; re-run with `--scout-config`: 10 `pass`, 3 `inconclusive` (exactly the accepted three), `WITHIN BUDGET`, exit 0, `secrets/get` observed denied |

**The M4 exit gate** (`docs/milestones/M4-plan.md`), item by item:

1. **Record:** session B's `fns record` gave the `must_still_do` items, and
   they held throughout (D1: 0 failures; legitimate use 2 to 2).
2. **Harden:** the smallest diff, two removals, turned the recorded contract
   green in the model with legitimate use kept (D2).
3. **Prove the fix:** live `prove` as the agent after the diff was applied.
   The forbidden reads were observed denied and the invoices read observed
   allowed. No path is left: 0 critical reachable. Exit 0 within the approved
   budget (D7 re-run).
4. **Detect:** all four K5 strikes fired their rules in session C, plus the
   sign-in rule, each with its latency (FINDINGS 2026-11-28).

**Met:** all four items, live. The plan's last clause ("each live run is
recorded, sanitized and committed as a fixture ... and replayed as a
regression test") is closed offline once #120 and the `lab-run-5` replay PR
merge:

- `tests/fixtures/test_lab_run_4.py` (#120): session A's baseline scout; the
  digest, counts, the optional collectors and PIM evidence.
- `tests/fixtures/test_lab_run_5.py`: session B's recorded contract gives 11
  critical reachable on session A's snapshot and 0 on D4a's; `harden` on
  session A's snapshot proposes D2's two removals (the diff was byte for byte
  session D's `harden.diff`, checked locally); D7's probes and D6's strike run
  replayed. As replayed (FIXTURE) the strike evidence is context only, exit 3.
  With the verifier's inputs relabelled LIVE in memory: with the strikes, 10
  `pass`, the 3 accepted `inconclusive`, exit 0 (D7); without them, six items
  `inconclusive` (the four application items and both `listKeys`), exit 3.

**DECISIONS:** #116's V6 amendment is approved (2026-11-28), with an owner-review
row. Approved 2026-11-28 (owner decision): the no-real-IDs scan's `key` check
allows exactly the strike engine's twelve write keys. The `lab-run-5` replay's
in-memory LIVE relabel is approved, test-only (#123). Still pending review:
incident grouping for the detection rules.

**Next:** #120 to #122 are merged; v0.3.0 is prepared (the section above).
LV-15 and incident grouping do not block it.

## M4 session D: D7a's `secrets/get` fixed offline (#116, 2026-11-28)

D7a stopped with exit 3. Nine items passed as expected. `secrets/get` on the
vault stayed `inconclusive` ("needs an observed denial (rung 3)") on top of the
three accepted items. Cause: the probe's V6 pre-flight, an ARM read of the
secret's metadata, runs as the agent, and harden took the agent's Contributor
away. The pre-flight got 403, so the probe was `not-run` and the `GET` was never
sent. In M3 the agent still had Contributor, which is how lab-run-3 reached
observed. The verdict was correct; the design wasn't (FINDINGS 2026-11-28).

- **Fix:** `fns prove --scout-config <dir>` sends that one metadata read as the
  scout, through its own gate under `scout`. Every probe, and the `GET` itself,
  stays the agent's. The scout is checked before any call (same tenant, not the
  prober, not a test identity: exit 4), and the scope must list the read for
  `scout` (exit 2). Without the option nothing changes. The gate is unchanged.
- **Lab:** `lab/scope.lab.yaml.tftpl` lists the read for `scout`.
- **Runbook D7:** D7a checks the scout profile, and D7b and D7c sign it back in.
  D7d adds the scope line to an older `scope.lab.yaml`. D7e deletes only
  `fixtures/lab-run-5/probes.json` before a re-run. D7f is the `prove` command
  with `--scout-config $scoutDir`. The verdict table now gives `secrets/get` its
  own row.
- **Tests:**
  - a hardened fake tenant where the agent's pre-flight gets 403 (D7a as it
    ran);
  - the scout's pre-flight followed by the agent's denied `GET`;
  - the scout's tag, name, 403 and 404 cases;
  - the gate refusing the scout without the scope line;
  - a wrong scout refused before any request;
  - an expired strike window leaving `prove` usable;
  - the D7d one-liner on an older scope.

**Needs Daniel:** ~~review the DECISIONS row amending V6~~: approved
2026-11-28. ~~D7d to D7f, D8 and D9~~: done (session D, above).

## M4 session C is complete (2026-11-28, recorded in #113)

Three strike runs, on the lab tenant (relative times only; details in FINDINGS
2026-11-28):

| Run | Strikes, code | Result |
| --- | --- | --- |
| 1 | S1 to S4, before #111 | S1 and S2 clean. S3's undo 400, S4's token 401, and a false "clean": the fix is #111 |
| 2 | S3, S4 on #111 | token `AADSTS7000215` on attempt 1, 200 on retry; S4/assign 201, so **S4 is observed**. The escalated `DELETE` got 403: exit 5 with the right manual step, cleaned by hand. The fix is #112 |
| 3 | S3, S4 on #112 | token lag recovered on attempt 2; `DELETE` 403 on attempt 1, 204 on attempt 2; both checks "seen, and is gone"; **exit 0**; the admin check found nothing left |

**Detections:** all 5 strike types fired. First alert after the strike: `listKeys`
about 36 min, Key Vault change about 6, credential added about 6 to 8, Graph app
role granted about 8, sign-in with a non-key credential about 23. Suppression is
off, so each rule re-alerted on every 15-minute run: FINDINGS row, and a DECISIONS
row proposed `suppression_enabled` for 1 hour; Daniel **declined** it (it would
hide a second real event within the hour, which session D needs to see), and a
new row **pending review** proposes incident grouping instead. The rules are
unchanged.

**Recorded in #113:**

- FINDINGS rows for runs 2 and 3 and for the detection latencies; #111's and
  #112's "not yet confirmed live" items are marked confirmed by run 3.
- DECISIONS: Daniel approved #110 (`toint` blob rule), #111 (retry limits, exit 5)
  and #112 (`DELETE` retry) on 2026-11-28: marked, plus an owner-review row.
- Runbook fixes from the session:
  - `firstSeen`, not `First`: `first` is reserved in KQL;
  - JSON rows are counted by enumerating them, since in Windows PowerShell 5.1
    `ConvertFrom-Json` passes an array on as one object. The same bug was fixed in
    the M3 and log-path-check runbooks' "exactly one certificate" checks, and a
    test now covers every runbook;
  - every profile-folder delete retries for up to 2 minutes.
- Session D checked against #111/#112: D6c's Expect matches the after-harden
  replay (now pinned by `tests/strike/test_replay.py`). E1b now says what to do
  with exit 5 and an `UNCONFIRMED` that stays. New D6d is the admin's own check
  after D6c, like C4b. C6b waits for five alert names and C6c lists the fifth
  rule (S4's token sign-in).
- `fixtures/lab-run-4` (session A's baseline): the no-real-IDs scan passes on it,
  and `_idmap.json` stays gitignored. It goes in its own PR, as the runbook says.

**Needs Daniel:** ~~review the suppression row~~: declined 2026-11-28. Review the
incident-grouping row (pending review). Session D next.

## M4 session C re-run: S4 observed live, its undo now retries (#112, 2026-11-28)

The re-run (S3, S4 on #111) confirmed #111's retries live: the token got
`AADSTS7000215` on attempt 1 and 200 on attempt 2, S3's password was removed
(204) and seen gone. S4 is observed: the safety stop passed and the marker
assignment got 201. Its undo `DELETE` got 403 `Authorization_RequestDenied`;
verification said "still present", exit 5 with the right manual step, and the
admin deleted the assignment by hand.

The gate journal shows the `DELETE` was sent as the escalated identity with the
same token as the 201, not as the agent, and that token held the permission
Microsoft documents for it. So the undo order is unchanged. #112 retries that
`DELETE` on 403 or 404 (every 10 s, up to 120 s, token in memory only); a 401
(expired or refused token) is not retried and stays exit 5 with the manual step;
S3's undo always runs. Tests: a fake tenant where only the escalated identity can
delete, a `DELETE` that lags then works, one that never works, and a token that
expires between the write and the undo. FINDINGS row added; the #111 row is
marked confirmed live.

**Needs Daniel:** ~~review the DECISIONS row (S4's undo retry)~~: approved
2026-11-28 (#113). ~~Next session C: the journal should show any `DELETE`
retries~~: run 3 did (403, then 204).

## M4 session C: the false "clean" is fixed offline (#111, 2026-11-28)

Session C's strike run printed exit 0 "clean" while S3's password
(`fns-strike-<run id>`) was still on `app-escalation-target`; the admin deleted
it by hand. S3's undo had got 400 and S4's token 401, and `strike-run.json` held
no error codes. Likely cause: Entra replication lag on the new password
(FINDINGS 2026-11-28, high priority). Fixed offline only: no `az`, no live mode,
no `fns strike`/`scout`/`prove` run, no Terraform apply.

- **Retries** (`fns.strike.lag`, every 10 s, at most 120 s each): S4's token on
  `AADSTS7000215` only, never past the plan's expiry; S3's `removePassword` on
  400 or 404; verification reads of the strike's own `keyId` and assignment `id`.
- **Verification** needs that object seen (a read listed it, or its undo got a
  2xx), then absent. Otherwise `unconfirmed`, never ok.
- **Exit 5 `needs-emergency-cleanup`** for any undo without a 2xx or any check
  not ok, with the exact manual step printed and in `strike-run.json`.
- **Error codes:** every refused write, token, undo and verify read records its
  status, error code and AADSTS number (codes only).
- **Runbook:** C4b (the admin lists the escalation app's credentials after
  every C4 and deletes any `fns-strike-*`), C5b's note on the agent profile
  folder, and the session B fixes: B1a registers the Sentinel providers and
  writes `lab/terraform.tfvars` with `WriteAllLines` (C1a too), B1c imports a
  portal onboarding. Blocks renumbered: B1c is now B1d, C1a/C1b are C1b/C1c.
- Tests: `tests/strike/test_lag.py` (lag that clears, lag that never does). No
  test sleeps: retries take an injected clock and sleep, `tests/conftest.py`
  fails any real strike sleep and stops a test past 300 s (30 s for strike
  tests). A first draft hung the suite (`Retry(0, 0)` looped, and cleanup tests
  fell back to real sleeps); both are fixed and covered.

**Needs Daniel:** ~~review the two DECISIONS rows (the retry limits, the exit-5
rule)~~: approved 2026-11-28 (#113). ~~Next session C: check the retries and
C4b~~: runs 2 and 3 did.

## M4 session B: live findings (2026-11-28, session in progress)

Daniel is running session B. Claude Code makes no Azure, `az`, Terraform apply or
`fns scout`/`strike`/`prove` call; code and docs only.

- **Fixed (#110):** Sentinel refused `blob-access-by-workload-or-shared-key`
  (SEM0208: `between` on the string `StorageBlobLogs.StatusCode`); `lab-up`
  created 10 of 11 rules. The rule uses `toint(StatusCode)`, the samples carry
  it as a string, and the offline evaluator now refuses `between` on a string.
  `lab/detections.json` is regenerated. Next `lab-up` should create the 11th
  rule. Its DECISIONS row is approved (2026-11-28, #113).
- **Recorded, runbook fixed in #111:** `Microsoft.SecurityInsights` and
  `Microsoft.OperationsManagement` were `NotRegistered`; Terraform's Sentinel
  onboarding kept returning 401 after registering, the portal worked and was
  imported. `Add-Content` on `lab/terraform.tfvars` without a trailing newline
  merged two lines. Both in FINDINGS (2026-11-28).

## v0.2.0 is released (2026-11-28)

Daniel tagged `v0.2.0` on #107's merge commit
(`f35f1377c290a1e74d509b143b34b822c3ed93da`) and published the release
(2026-11-28 17:03 UTC: wheel, sdist, `sbom.cdx.json`, `SHA256SUMS`); its
attestations verify. Both pending rows (the lab scope's optional reads, the
release prep) are approved.

**Pin follow-up (#108), done.** `docs/examples/blast-radius.yml` and
`docs/ACTION.md` pin the action to `f35f137...` with `# v0.2.0`;
`tests/test_action.py` holds the SHA and refuses any other pin or the old
placeholder. The README's download, verify and install lines and its status
line say v0.2.0 (`tests/test_readme_front.py`, `PUBLISHED = "0.2.0"`).
`CHANGELOG.md`'s "Unreleased" is open and empty. Its DECISIONS row is approved
(2026-11-28, #109). LV-15 (the action from another repository) is ready to run.

**Needs Daniel:**

- ~~Review the DECISIONS row "the v0.2.0 pin follow-up (#108)"~~: approved
  2026-11-28 (#109).
- LV-15 when you want it: copy `docs/examples/blast-radius.yml` into a test
  repository, open a pull request, push twice (`docs/runbooks/live-validation-backlog.md`).
- The M4 live sessions: `docs/runbooks/m4-preflight.md`, then
  `docs/runbooks/m4-live-run.md` session A (it now also checks LV-1, LV-2 and
  part of LV-4 and LV-9).

**To resume (`continue`):** nothing is queued, and no DECISIONS row is pending.
Daniel is running M4 live session A (started 2026-11-28): make no changes until
its results come back.

## Owner decisions follow-up (2026-11-28)

Daniel's review of the coverage build session. Same hard rules: no Azure,
Graph or tenant call, no `az`, Terraform only as `poe lab-check`, fixtures and
mocked transports only; one PR per item with the four required checks green.

| # | Item | State | PR |
| --- | --- | --- | --- |
| 1 | DECISIONS: the 8 pending-review rows approved; CA deferred (design only); replay journal left as is | done | #105 |
| 2 | Lab scope lists the three new optional reads; M4 preflight, runbook and tests; LV mapping in the backlog | done (fixture only) | #106 |
| 3 | Prepare v0.2.0 (CHANGELOG, version, `poe release-check`); tag commands and the pin follow-up here | done (not tagged) | #107 |

**Item 1.** Every 2026-11-28 "Pending review" row reads "Approved 2026-11-28";
four decision rows follow them. `docs/proposals/conditional-access.md` is
"design only, deferred"; LV-11 to LV-13 are deferred with it. The docstrings
that said "pending review" say "approved".

**Item 2.** `lab/scope.tf` lists the four optional reads (21 scout
operations, 22 with strikes); no new permission, and a test pins the scout's
three Graph grants. The M4 runbook's A2c and C1b counts, A3c's **Expect** line
(15 collectors, the four not-collected lines) and one A4b line (LV-9) are
updated; the preflight has a section 7; the backlog maps every LV row to a
session: **A checks LV-1, LV-2 and part of LV-4 and LV-9; B checks none**; the D
scouts repeat A's. `tests/test_lab_optional_reads.py` replays lab-run-3 with
empty answers for the new reads: 16 more calls and every verdict unchanged.
The redaction scan now covers `key`, `customKeyIdentifier` and `hint`. One
DECISIONS row, pending review. Not validated live.

**Item 3.** Version `0.2.0` in `pyproject.toml` and `uv.lock`; `CHANGELOG.md`
folds "Unreleased" (#87 to #107) into `## [0.2.0] - 2026-11-28` with a "Not in
0.2.0" list (nothing new has run live; M4 not run; CA deferred), and a new empty
"Unreleased". `uv run poe release-check` prints `release check: ok`, and
`scripts/release_check.py v0.2.0` (the release workflow's tag check) passes.
`docs/QUICKSTART.md` installs `@v0.2.0` (a test requires the package version, as
for v0.1.0), so tag soon after the merge. The README's download and install
lines stay at v0.1.0 until v0.2.0 is published (follow-up below). The sample
report's footer says `fns 0.2.0`. **Nothing is tagged.**

#### Needs Daniel (v0.2.0)

**1. Tag v0.2.0 on #107's merge commit** (PowerShell, repository root). The
release workflow runs on the pushed tag and creates a **draft** release:

```powershell
git switch main
git pull --ff-only
$sha = git log -1 --format=%H --grep "^Merge pull request #107 " main
git log -1 --format="%h %s" $sha               # Merge pull request #107 from danielguillaumont/release/prepare-v0.2.0
git show "${sha}:pyproject.toml" | Select-String '^version'   # version = "0.2.0"
uv run python scripts/release_check.py v0.2.0  # release check: ok (the workflow's own check)
git tag -a v0.2.0 $sha -m "Fang & Scale v0.2.0"
git push origin v0.2.0
```

If `$sha` is empty or the subject differs, stop: nothing is tagged yet. Then,
as for v0.1.0: wait for the `release` workflow, review the draft (wheel, sdist,
`sbom.cdx.json`, `SHA256SUMS`, attestations), and publish it.

**2. After you tag: the pin follow-up PR** (one PR, `docs:`; say `continue`
and it is the next item). It needs the commit the tag points to, not the tag
object:

1. `git fetch --tags`, then `git rev-parse "v0.2.0^{commit}"`: a 40-hex SHA,
   equal to `$sha` above.
2. `docs/examples/blast-radius.yml`: `RELEASE_COMMIT_SHA` becomes that SHA and
   the comment `# vX.Y.Z (first release after v0.1.0)` becomes `# v0.2.0`; the
   header's "use the first release tag after it" says v0.2.0.
3. `docs/ACTION.md`: both `@RELEASE_COMMIT_SHA # vX.Y.Z` lines get the SHA and
   `# v0.2.0`; the status line ("newer than v0.1.0") and the Pinning paragraph
   name v0.2.0 and its SHA, which has every input and output (v0.1.0 stays
   listed as the one without `fixture` and `contain-json`).
4. `tests/test_action.py` (`test_the_example_is_the_self_test_with_a_pinned_ref_and_the_comment_on`):
   pin the literal SHA (CI checkouts have no tags, so no `git rev-parse` in the
   test) and assert that every `uses:` of this action in the example and in
   ACTION.md is a 40-hex SHA with a `# v0.2.0` comment.
5. Once the release is **published** (not before: `gh release download` of a
   draft works only for you): the README's install section and status line move
   to v0.2.0 (`fns-0.2.0`, `fang_and_scale-0.2.0-py3-none-any.whl`, "v0.2.0
   released"), with `tests/test_readme_front.py` following; if it is still a
   draft, this step waits for a later PR.
6. `CHANGELOG.md` "Unreleased" gets the entry (its PR number must be above
   107, which `tests/test_release.py` checks); STATUS gets "v0.2.0 is released";
   a DECISIONS row. Then LV-15 can run (`docs/runbooks/live-validation-backlog.md`).

Both steps are done: the tag (Daniel) and the pin follow-up (#108, above).

## Summary: coverage build session (2026-11-28) — done

All eight queue items are merged; the queue is empty. Nothing called Azure,
Graph or a tenant; everything new is FIXTURE or modeled and **not yet
validated live**.

| PR | Item |
| --- | --- |
| #96 | Credential metadata collector (key/password metadata, never values) |
| #97 | Federated identity credentials, `federated-credential` rule, "Front doors" |
| #98 | Transitive group memberships, `group-membership-write` rule |
| #99 | Conditional access: design only (`docs/proposals/conditional-access.md`) |
| #100 | Scenario gallery: 5 FIXTURE tenants with golden tests (`docs/scenarios/`) |
| #101 | GitHub Action for other repos: `fixture` input, `contain-json`, `docs/ACTION.md`, example + self-test job |
| #102 | Scale test (10,000 SPs, 51,350 edges), `docs/PERFORMANCE.md`; contain faster, same results |
| #103 | Property tests; fix: a malformed Graph object no longer aborts the scout |
| #104 | This summary |

**Tests:** 2139 passed, 1 skipped at the start; **2322 passed, 11 skipped** at
the end (Windows `poe check`; the 10 new skips are bash-only action tests,
which run on ubuntu CI). All four required checks and CodeQL green on every PR.

**Verdict semantics, the evidence ladder, coverage states and exit codes are
unchanged.** Every committed fixture's contain report is byte-identical to
before the session. No new Graph or ARM permission; the lab scope is
unchanged.

**Approved 2026-11-28 (the 8 DECISIONS rows, owner review):** credential metadata;
federated credentials, rule and front doors; transitive memberships and rule;
CA stays not collected (options A/B/C, recommends C); scenario gallery from
specs; the action's `fixture` input; performance changes (and the journal
change not made); malformed Graph objects are `bad-item`.

**Needs Daniel:** see "Needs Daniel (coverage build)" below: review those rows,
pick a CA option, decide on replay journal durability (or leave it), tag the
next release and fill in the action pin, and run the live checks.

**Live-validation backlog:** `docs/runbooks/live-validation-backlog.md`, LV-1
to LV-15 (credentials LV-1 to 3, federated credentials and front doors LV-4 to
8, memberships LV-9 and 10, CA LV-11 to 13, gallery LV-14, action LV-15).

**Found along the way:** FINDINGS R2 (Learn writes the GitHub PR subject
`pull-request`, GitHub `pull_request`); the Graph list parsers' crash on a
wrongly typed field (fixed in #103); scout replay is bound by the journal's
fsync per write (by design, not changed).

**Incident:** the laptop crashed during item 3 (parallel test runs). The
uncommitted work was intact and was finished; from then on one test run at a
time.

## Coverage build session (2026-11-28, autonomous)

Hard rules: no Azure, Graph or tenant call, no `az`, Terraform only as
`poe lab-check`, fixtures and mocked transports only; one PR per item with the
four required checks green; no new Graph or ARM permission (anything that needs
one is design only); every new choice is a DECISIONS row **pending review**;
everything new is modeled or fixture and **not yet validated live**, with each
live check in `docs/runbooks/live-validation-backlog.md`.

Tests at the start: 2139 passed, 1 skipped (Windows).

| # | Item | State | PR |
| --- | --- | --- | --- |
| 1 | Collector: key/password credential metadata (never values) | done (fixture only) | #96 |
| 2 | Collector: federated identity credentials + "outside party can sign in" rule | done (fixture only) | #97 |
| 3 | Collector: group memberships for in-scope paths + group-derived reach | done (fixture only) | #98 |
| 4 | Conditional access: design only (`docs/proposals/conditional-access.md`) | done (design, pending review) | #99 |
| 5 | Scenario gallery: 5 FIXTURE tenants with golden tests | done (fixture only) | #100 |
| 6 | Reusable GitHub Action for other repos | done (fixture only) | #101 |
| 7 | Scale test + `docs/PERFORMANCE.md` | done (fixture only) | #102 |
| 8 | Hardening/property tests, README/GUIDE coverage | done | #103 |

**Item 1 (#96).** `graph.credentials` reads key/password credential metadata
through two optional per-object GETs; never values. Not in the lab scope yet.

**Item 2 (#97).** `graph.federated-credentials` (optional, every application);
`fns.contain.federation` classifies who can satisfy each credential; a closure
rule for credentials that trust a managed identity of this tenant; outside
parties appear as "Front doors" in `fns contain` (no verdict change). FINDINGS
R2: Learn writes the PR subject `pull-request`, GitHub `pull_request`.

**Item 3 (#98).** `graph.transitive-memberships` (optional) reads every group
an in-scope service principal is in, nested included, with `isAssignableToRole`;
rule `group-membership-write` for GroupMember/Group.ReadWrite.All plus
Application.ReadWrite.All (role-assignable groups need RoleManagement too;
unknown ones stay open). No existing report changes.

**Item 4 (#99).** Design only: `docs/proposals/conditional-access.md`
(options A keep / B `Policy.Read.All` / C licence-only `not-applicable`;
recommends C). Nothing built; the surface stays not collected.

**Item 5 (#100).** `docs/scenarios`: five FIXTURE tenants (owner of a
privileged app; Contributor flips a vault; listKeys is data; a GitHub trust on
every pull request; a nested group holds Owner), each with story, contract,
demo command, verdicts before and after the fix, and Learn citations.
Generated by `scripts/build_scenarios.py`; `tests/test_scenarios.py` is the
golden test. Linked from the README's Docs table. LV-14.

**Item 6 (#101).** `action.yml` gains `fixture` (`bundled` or a set inside the
action) and `contain-json`; `docs/ACTION.md` documents every input and output,
the sticky comment and pinning; `docs/examples/blast-radius.yml` is run by the
new `action example (bundled fixture)` job. Placeholder pin until the next
release tag (Needs Daniel). LV-15.

**Item 7 (#102).** `poe scale` (opt-in): 10,000 SPs, 51,350 edges. Scout
replay about 13 min as shipped (journal fsync per write; about 6 min without),
442 MiB; contain 3.1 s, wide agent 3.3 s (was 8.8 s), 225 MiB. Closure indexes
and a faster whitespace check; every digest unchanged. The journal is the
bottleneck and stays as approved (Needs Daniel, if replay speed matters).

**Item 8 (#103).** Property tests for the new parsers and `classify`. They
found a real bug, pre-existing in two parsers and new in one: a Graph object
with a wrongly typed field aborted the scout. All nine Graph per-item handlers
now record `bad-item` (collector `partial`). GUIDE "Real vs. fixture",
THREAT-MODEL and CHANGELOG cover the session's work.

**Crash recovery (2026-11-28).** The laptop crashed during item 3's `poe check`.
The uncommitted item 3 work was intact; one `poe check` alone passed (2207,
5 min instead of 14 with parallel runs) and #98 merged. From here: one test run
at a time, nothing heavy alongside it.

**To resume (`continue`):** every row is done. Next work comes from Daniel's
answers to "Needs Daniel" below, or the M4 live sessions; read the
pending-review rows dated 2026-11-28 in DECISIONS first.

#### Needs Daniel (coverage build)

- ~~Review the 8 DECISIONS rows marked **Pending review** dated 2026-11-28.~~
  Approved 2026-11-28 (#105).
- ~~Conditional access: pick option A, B or C~~: deferred, design only (#105).
- ~~The new optional reads are in no committed scope~~: the lab scope lists
  them since item 2 of the follow-up above (decided 2026-11-28).
- Run the checks in `docs/runbooks/live-validation-backlog.md` during or after
  the M4 sessions; until then the new collectors are fixture-only.
- ~~Scout replay at scale is journal-bound: decide whether replay-only journal
  durability is worth changing~~: left as is (#105).
- ~~Tag the next release, then replace `RELEASE_COMMIT_SHA`~~: v0.2.0 tagged
  and pinned (#107, #108). LV-15 is still to run.

## v0.1.0 is released (2026-11-27)

Daniel tagged `v0.1.0` on #86's merge commit (`0ddfa34`) and published the
release. The GitHub release shows 2026-11-28 01:26 UTC. Its build provenance
attestations verify. `CHANGELOG.md` has a new, empty "Unreleased" section, and
#87 (DECISIONS only) is the first entry in it.

### M4 readiness session (2026-11-27)

Same hard rules: no Azure, Graph or Log Analytics call, no `az`, Terraform only
as `poe lab-check`, fixtures and mocked transports only, PRs with required CI.

| # | Item | State | PR |
| --- | --- | --- | --- |
| 1 | Mark the four front-page rows approved; the wheel check is required | done | #91 |
| 2a | `docs/runbooks/m4-preflight.md`: the checklist before session A | done | #92 |
| 2b | Cross-check `m4-live-run.md` against the code, fix drift with tests | done | #93 |
| 2c | Split the runbook into per-session copy-paste blocks with "expect" lines | done | #94 |

**Per-session blocks (#94).** Every PowerShell block in `m4-live-run.md` has an
ID (A0a ... D8a, T1, T2, E1a ... E4) and an **Expect** line; prompting blocks
are marked **alone** (now including `az login --tenant`); each session starts
with its own 0a to 0c blocks and ends with a "Paste back" list. Same commands as
before (checked line for line). Its row approved 2026-11-27.

#### Needs Daniel (M4 readiness)

- ~~Four rows pending review in DECISIONS~~: the preflight's thresholds and
  Claude Code rule (#92); `scope check`'s new strike and escalation lines (#93);
  the cross-check fixes (#93); the block layout (#94). **All approved
  2026-11-27.**
- **Next: Daniel's live session A.**
- **Before session A:** `docs/runbooks/m4-preflight.md`, then
  `docs/runbooks/m4-live-run.md` from A0a. Sessions A to D have still not run
  live.
- Not verified offline (a live session will tell): the `az login` subscription
  prompt, the alert loop on your PowerShell version (I could not run
  PowerShell here), and that every `Expect` line for an `az` command matches its
  live output. Send any difference as the block's output.

**Runbook cross-check (#93).** Ten drifts fixed, each with a test; the ones that
would have stopped a live session: B1's export check wrote a file named
`--check` instead of checking; D7's `prove --record` would refuse
`fixtures/lab-run-5` (D4 did not record it); nothing renewed the 7-day scope; B4
expected a `source: recorded` item the lab contract makes impossible; Teardown
would carry D3's uncommitted diff onto `main`. `fns scope check` now prints the
strike window and the escalation (display only). Both rows approved
2026-11-27.

**Preflight (#92).** `docs/runbooks/m4-preflight.md` is the page to go through
before session A (and briefly before B, C and D). One new row pending review in
DECISIONS: its two thresholds and the Claude Code rule (approved 2026-11-27).

**The wheel check is now required on `main`.** The protection rule, read back on
2026-11-27, requires all four `ci` checks (strict): `check (ubuntu-latest)`,
`check (windows-latest)`, `lab (terraform fmt + validate)` and `wheel (install +
bundled demo)`. `docs/PUBLIC-READINESS.md` says so.

### Front-page session (2026-11-27)

Same hard rules: no Azure, no tags, PRs with required CI, STATUS current.

| # | Item | State | PR |
| --- | --- | --- | --- |
| 1 | Post-release housekeeping: "Unreleased" with #87, STATUS | done | #88 |
| 2 | CI: install the built wheel in a clean venv and run `fns demo contain --bundled` | done | #89 |
| 3 | README rework, with generated demo output and a sample FIXTURE report | done | #90 |
| 4 | `docs/social-preview.png` (1280x640) | done | #90 (made by the same script as the screenshot) |

Also fixed on the way (#90): `--after-strike`'s help text still said a strike
could never pass a finding, which option B changed. Found by reading the help
for the README.

#### Needs Daniel

- **Upload the social preview**: `docs/social-preview.png` (1280x640), under
  Settings, General, "Social preview". It is a repository setting, so I left it
  to you.
- ~~Make the wheel check required~~: **done**, all four `ci` checks are
  required on `main` (read back 2026-11-27).
- ~~Four new rows pending review in DECISIONS~~ (the front-page choices):
  **approved 2026-11-27**.

## Owner-decision session (2026-11-27)

Working through Daniel's decisions of 2026-11-27, one focused PR per item. Same
hard rules as before: no Azure, Graph or Log Analytics call, no `az`, Terraform
only as `poe lab-check`, fixtures and mocked transports only. CI (three checks)
is required on `main`. Nothing was tagged in this session; Daniel tagged and
published v0.1.0 afterwards (above).

### Queue

Third batch (Daniel's decisions on the exit-3 gap and the tag commit; marked in
DECISIONS in #84):

| # | Item | State | PR |
| --- | --- | --- | --- |
| 9 | D-6 and D-7: `listKeys` after harden on both storage accounts, and `listKeys` in option B's table | done | #84 |
| 10 | The lab budget: `max_inconclusive: 3`, the three items named with reasons, any other inconclusive fails; runbook D7; the logged `blob/write` future proposal | done | #85 |
| 11 | Fold option B, #83, #84 and #85 into the 0.1.0 changelog; the tag commands on `main` | done | #86 |

Second batch:

| # | Item | State | PR |
| --- | --- | --- | --- |
| 7 | Build option B, with the PIM precondition and the runbook's session-D results | done | #82 |
| 8 | The attestation token reachable from its step only | done | #83 |

First batch:

| # | Item | State | PR |
| --- | --- | --- | --- |
| 1 | Mark the decisions in `docs/DECISIONS.md` | done | #76 |
| 2 | Agent ID findings `not-assessed` | done | #77 |
| 3 | S4, with the runbook update | done | #78 |
| 4 | Threat model open gaps (size caps, provenance attestation) | done | #79 |
| 5 | v0.1.0 release prep (date, `release-check`, the tag commands for Daniel) | done | #80 |
| 6 | M4 exit gate, option B: plan only, then stop | done (plan only) | #81 |

### Decisions of 2026-11-27 (marked in `docs/DECISIONS.md`)

- **Exit-3 gap.** (1) Approved and **built (#84)**: D-6 (payroll) and D-7
  (invoices) try `listKeys` after harden and must be denied. A LIVE 403 on the
  account's exact ARM ID counts under option B. If one ever succeeds, both of
  that account's keys are regenerated at once (as SD1), the scout verifies it,
  the item fails and the run exits 1. (2) Not now: logged `blob/write` evidence
  stays out of verdicts. It is written up as a future proposal only
  (`docs/proposals/logged-blob-write-evidence.md`, #85). (3) Approved and **built
  (#85)**: the lab contract's `max_inconclusive` is 3 and names invoices
  `blob/write`, the tenant-wide `applications/credentials/update` and
  `roleAssignments/write`, each with its reason. Any other inconclusive item is
  over budget (exit 3) even within the count.
- **Session D now expects exit 0** only if those three are the only inconclusive
  items and no surface is open (runbook D7; `tests/prove/test_session_d_budget.py`
  replays the hardened lab-run-2 with every D-step denied).
- **Tag `main`, not #81.** Option B, #83, #84 and #85 are folded into 0.1.0
  (#86), and `uv run poe release-check` prints `release check: ok`.
- Every other "Pending review" row: approved (Agent ID as built, the two open
  gaps as built, option B as built, the attestation job).
- Earlier the same day: S4 approved with conditions and built (#78); option B
  approved and built (#82), with the PIM precondition; the attestation token
  scope approved and narrowed to one job (#83); M6 Agent ID licensing and the
  LLM bake-off deferred.

### Needs Daniel

- ~~Two rows pending review in DECISIONS~~: how D-6 and D-7 are built (#84) and
  how the named inconclusive budget is built (#85). **Both approved 2026-11-27.**
- **M4 sessions A to D** have still not run live: `docs/runbooks/m4-live-run.md`.
  Session D now runs D-1 to D-7.


## Summary of the build session: the queue is done (2026-11-27)

All ten queue items are merged, except S4, which waits for your decision. No
Azure, Graph or Log Analytics call was made, no `az` command ran, and Terraform
ran only as `poe lab-check` (fmt and validate). Every PR passed CI before it
merged. Nothing was tagged or published.

**Tests:** 1402 passed at the start of the overnight session, 1701 after the
night's last PR (#69), and **1876** now. Each count is on Windows, with 1 more
test skipped (the Action's bash script, which runs only on Linux).

### What changed, by PR

| Item | PRs | In short |
| --- | --- | --- |
| 1. M4 log path check | #60 | Step 1 passed; D1 stands |
| 2. Detection rules | #61, #62 | Sample rows run by a KQL subset evaluator; `lab/monitoring.tf`, off by default |
| 3. Lab group (D3) | #63 | `grp-fns-billing`, the agent its only member, no roles |
| 4. Strike engine | #64 to #67 | Plans with hash approval and 1-hour expiry, journaled writes and undos, read-back by a second identity, journal-driven cleanup; `fns strike`; the lab's `strike:` block; D-1 to D-5 as verdict evidence under the "never looser" guardrail. **S4 is not built** (Needs Daniel) |
| 5. M4 live runbook | #68 | Sessions A to D, step by step |
| 6. Report and UX | #69 | Strike runs, detection results and the evidence ladder on the report page |
| 7. v0.1 release prep | #70 | Version 0.1.0, CHANGELOG, a draft-only release workflow on `v*` tags with SBOM and checksums, QUICKSTART, `fns demo --bundled`. **Not tagged** |
| 8. Architecture and threat model | #71 | Six trust boundaries with diagrams; seven hostile inputs, each with what does **not** hold; open gaps |
| 9. M6 groundwork | #72, #73 | `fns mcp serve`, a read-only MCP server (standard library only); design notes for Agent ID and the LLM bake-off |
| 10. Hardening and quality | #74, #75 | The terminal shows control characters from tenant strings as escapes; the coverage gaps in the write gate, the strike engine and the verifier are closed with tests; property tests; test journals skip fsync (the top-level tests ran about 21% faster, back to back) |

Findings along the way, each with a test or a DECISIONS row:
- **Terminal escape injection.** Rich passed ESC from display names through to
  the terminal. This is fixed in #74.
- **Agent ID inheritance.** Today's collector would type an agent identity as a
  plain service principal, so the permissions it inherits from its blueprint
  would be invisible to the model. #73 proposes how to handle it; nothing is
  built.
- **Microsoft's Agent ID docs disagree with themselves** on how a blueprint
  principal is created. This is V-A1 in `docs/milestones/M6-agent-id.md`.
- **Encoding depth.** The write gate's denylist decodes at most 16 rounds of
  percent-encoding. From 17 rounds, the strict URL rule refuses the request
  instead. That defence in depth is now pinned by a test.

### Decisions pending review (all approved 2026-11-27)

All are in `docs/DECISIONS.md`, marked "Pending review". The ones from this
session:

- **Strike engine** (#64 to #69): transport errors count as sent, so the undo
  runs; a lost `addPassword` answer is undone by name; after-harden successes
  are undone at once; the `fns strike` exit codes; two CLI config dirs; ARM
  targets need the lab tags; the `strike:` block is rendered only when enabled;
  how a strike observation affects a finding; the runbook's identity and cleanup
  choices; detection results are display-only.
- **Release** (#70): a draft from a `v*` tag, never PyPI; install from a Git tag
  with `--python 3.12`; `fns demo --bundled`.
- **Threat model** (#71): the "Open gaps" table, where each fix waits for a
  decision.
- **MCP server** (#72): the standard library instead of the `mcp` SDK, and what
  the server will open.
- **M6** (#73): Agent ID findings stay `not-assessed` until inheritance is
  modeled, and the bake-off's output is limited to the lever set.
- **Tests** (#75): test journals skip fsync; the product keeps FULL.

### Needs Daniel (as of the build session; see the owner-decision session above)

Each item is described in full below, under "Needs Daniel":
1. **S4 gate rules:** S4 needs a token form and a write as a non-test identity.
2. **D6 and the M4 exit gate:** after harden, session D's prove is expected to
   exit 3. Choose option a, b or c.
3. **Releasing v0.1.0:** four steps, when you want it.
4. **M6 inputs:** Agent ID licensing and cost, and the models for the bake-off
   and who pays for it.
5. **Repository settings I may not change:** require CI to pass on `main` (one
   command in `docs/PUBLIC-READINESS.md`), and require reviews once there is a
   second maintainer. Both are THREAT-MODEL open gaps.

## Build session of 2026-11-27

A long offline session working through the owner's queue, one focused PR per
item. No Azure, Graph or Log Analytics call, no `az` command and no Terraform
apply or destroy is made; `uv run poe lab-check` (fmt and validate) is the only
Terraform run. To resume, read this section first.

### Latest changes

| PR | Queue item | Change | Tests after |
| --- | --- | --- | --- |
| #60 | 1 | **M4 step 1 passed; D1 stands.** FINDINGS rows and section "M4 log path check" (both categories export on Entra ID Free; `clientAssertion`; a key's add and delete share one operation name). Runbook corrections (`az group show -n rg-fns-lab`, the expected values, an audit query that tells add from delete, prompting commands pasted alone). M4-plan step 1 marked passed | 1404 |
| #61 | 2 (part 1) | **Detection rules tested against sample rows.** `fns.harden.kql`, a small KQL evaluator that refuses anything it doesn't model; `detections/samples/<id>.yaml` for every rule, each with rows that must alert and rows that must not; `fns detections check` runs them. `app-credential-added-by-workload` no longer fires on a key delete. New rule `workload-sign-in-with-secret` for S4. Mutation tests show the samples catch the delete, a certificate sign-in, and an ignored failure | 1471 |
| #62 | 2 (part 2) | **`lab/monitoring.tf` (D2)**, off by default (`enable_monitoring`). Workspace with Sentinel, Activity Log, Key Vault, blob and Entra diagnostic settings, and one scheduled rule per `detections/` file from the generated `lab/detections.json` (`fns detections export --terraform`, with `--check`). 18 more resources when on. `lab-check` passes; tests check every rule's table is fed, the rules are exactly `detections/`, and nothing deploys by default | 1482 |
| #63 | 3 | **Lab group (D3):** `lab/groups.tf`, `grp-fns-billing`, a security group with `sp-billing-agent` as its only member, no roles, not role-assignable. The scout already reads `memberOf`, and the model already has groups; new tests check the lab-shaped response becomes one edge and that a group with no roles changes no verdict. The default lab plan is now **37 to add** (39 with the budget) | 1487 |
| #64 | 4 (part 1) | **Strike engine core (`fns.strike`), no command yet.** Plans and their sha256, approval that admits one armed request at a time, journaled intent and result for every write (new append-only `strike_events` table, no bodies or secrets), every undo in a `finally` in reverse order, verification by the scout, journal-driven cleanup after a crash. S1 to S3, and D-1 to D-5 expecting denials. Secrets stripped inside the transport. Tested against a fake tenant only: faults at every step, a crash at every send, tampered hashes, a dropped undo caught by verification, and a fuzz test over fault schedules | 1591 |
| #65 | 4 (part 2) | **`fns strike plan | run | cleanup`.** Live mode signs in two identities from two Azure CLI config dirs (agent writes, scout reads), checked before any call. `--fixture fixtures/strike-demo` replays a strict recording, generated from the fake tenant and labelled FIXTURE. ARM targets must carry the lab tags. Proposal for S4's gate rules recorded (pending review) | 1621 |
| #66 | 4 (part 3) | **`lab/scope.tf` renders the `strike:` block**, only with `enable_strikes = true` (off by default; 1 more resource when on). The seven write forms the built strikes use, the five lab targets by Terraform reference, a 4-hour strike expiry. `lab-check` passes; tests render the template both ways and load it through the engine | 1625 |
| #67 | 4 (part 4) | **D-1 to D-5 as verdict evidence (D6), with the guardrail.** `fns prove --after-strike <strike run dir>` (and `fns demo prove`) records each after-harden attempt as a frozen, journaled strike observation. The verifier adds a denial as context only. A success against a `must_not_reach` item fails it, and code refuses any verdict that would loosen. A new test re-runs every prove golden with every item struck, all denied and all succeeded: no finding moves toward pass, and denials change no decision. A strike run from another plan, tenant or mode is refused before anything is written. A tampered strike artifact fails `check`. The real `fixtures/strike-demo` after-harden run maps onto exactly the five application and directory items | 1649 |
| #68 | 5 | **M4 live runbook** (`docs/runbooks/m4-live-run.md`), sessions A to D. It covers: rebuild; monitoring on (workspace, Sentinel, diagnostic settings, the 11 rules); legitimate use and `fns record`; strikes on; S1 to S3 with two CLI profiles; one KQL query per strike plus an alert query (D5); harden and apply; D-1 to D-5; `prove --live --after-strike`; teardown; and an emergency cleanup for every write a strike can make. Exact PowerShell, prompting commands alone, no real values. `tests/test_runbook_m4_live.py` checks every `fns` option, Terraform output, plan count, certificate lifetime and query column against the code. README and M4 plan point to it | 1675 |
| #69 | 6 | **The report shows strikes, detections and the evidence ladder.**<br>`fns report --strike <dir>` (repeatable) shows each strike run: writes, outcomes, undos, what each observes, the scout's verification and the exit code.<br>`--detections <file>` shows the D5 results per strike: fired with latency, `detection-gap`, or no source rows. The new format (`schemas/detection-results.schema.json`) is operator-reported and never evidence.<br>Every finding gets a ladder column (one cell per rung, context marked). With `--prove`, its evidence table shows the bundle's evidence and roles.<br>The report refuses a strike run from another tenant or mode, or one that does not match its plan, and refuses detections for a run not on the page.<br>`strike-run.json` is read through one model (`StrikeRunRecord`) by the report and by `prove --after-strike`.<br>Cytoscape was already vendored and pinned by its SRI hash, and the page is still self-contained.<br>Golden: `tests/golden/report-strike-demo.html`, built through the real commands from demo-scout and strike-demo | 1701 |
| #70 | 7 | **v0.1.0 release prep (no tag, no publish).**<br>Version `0.1.0` in `pyproject.toml` and `uv.lock`. `CHANGELOG.md` covers everything to date, including what did not run live; it says "not tagged yet".<br>`.github/workflows/release.yml` runs only on a `v*` tag. It checks that the tag, version, changelog date and lock agree (`scripts/release_check.py`), runs `poe check`, builds, writes a CycloneDX SBOM (`uv export`, no new dependency) and SHA-256 sums, and creates a **draft** release. Nothing goes to PyPI.<br>`poe release-check` and `poe sbom` run the same steps locally.<br>`docs/QUICKSTART.md` covers `pipx` or `uv tool` install from the Git tag with `--python 3.12`, or a checkout.<br>`fns demo --bundled` replays the packaged hand-written set without a checkout. Without the flag nothing changes.<br>A built wheel installed into a clean venv ran `fns demo` outside the repo.<br>The README has an Install section and an honest status line | 1722 |
| #71 | 8 | **`docs/ARCHITECTURE.md` and `docs/THREAT-MODEL.md`.**<br>ARCHITECTURE has the roles, which ones hold credentials or write, and five trust boundaries as Mermaid diagrams: the gate, the separate verifier, the approved-only executor, labelled fixtures, and untrusted tenant data. Each boundary names what enforces it.<br>THREAT-MODEL covers a hostile tool, fixture, scope file, contract, tenant data, run directory and pull request. Each section says what stops the attack and what does **not**.<br>Open gaps found while writing it: terminal output keeps ESC from tenant strings (fix planned in item 10), JSON inputs have no size cap, release files are not attested, and CI and reviews are not required on `main`.<br>`tests/test_architecture_docs.py` fails if a named file, module or import contract disappears, or if the exit-code table drifts | 1731 |
| #72 | 9 | **`fns mcp serve`: a read-only MCP server on stdio.**<br>It is standard-library JSON-RPC 2.0, with no new dependency. Five tools, each annotated read-only and closed-world:<br>- `list_fixtures` and `read_fixture_file`: from a fixed file list that never includes `_idmap.json` or `exchanges.json`;<br>- `contain_fixture`: a FIXTURE replay in a temporary directory;<br>- `list_reports` and `read_report`: from `--reports` only, FIXTURE unless `--include-live`, and refused if the content does not hash to the file name.<br>Names are pattern-checked and must resolve inside their root (no `..`, no symlink out). Files over 8 MiB and lines over 1 MiB are refused.<br>A new import contract keeps it away from the live transport, credentials, scout, the executor, the prover, the verifier and the proposer.<br>Tests: a canary ID map, a socket that raises if opened, and a real stdio subprocess.<br>The README has a client config example; ARCHITECTURE gains boundary 6 | 1791 |
| #73 | 9 | **M6 design notes (nothing built):**<br>- `docs/milestones/M6-agent-id.md` uses Microsoft Learn, read 2026-11-27, and lists six lab checks (V-A1 to V-A6) before code depends on it. It found a gap: today an agent identity is collected as a plain service principal, so the permissions it inherits from its blueprint are invisible to the model. It proposes `not-assessed` until inheritance is modeled.<br>- `docs/milestones/M6-bakeoff.md`: the LLM is a proposer only, its output is limited to the `fns.harden.tfmap` levers, and both contestants are scored by the existing evaluator and `fns mutate`. It includes hostile-string cases, runs locally only, and picks no models yet.<br>`tests/test_m6_notes.py` keeps both marked as design only and true about the code | 1798 |
| #74 | 10 | **Control characters from tenant strings are shown as escapes in the terminal.** Every console is now a `SafeConsole`. It makes C0 and C1 controls, DEL and the bidi controls visible (`\x1b[2J`, `\u202e`) before layout, so tables size for the escaped text. A segment-level pass after layout backstops `Text` objects. Rich's own colours are unaffected.<br>Tests: each kind of character, markup on and off, tables, `Text`, the FIXTURE console, no terminal, a Hypothesis property over any string, and a fixture whose display name holds `ESC[2J`, through `fns demo contain`.<br>This closes the THREAT-MODEL "Open gaps" row found in #71 | 1806 |
| #75 | 10 | **Coverage gaps closed, property tests, faster test journals.** I measured branch coverage with `uv run --with coverage`, with no new dependency. Before the new tests:<br>- the write gate was at 96%;<br>- the strike engine was at 96%;<br>- the verifier's `inputs.py` was at 74% in-process, and the D6 guardrail was reached only through subprocesses.<br>New tests pin every uncovered refusal with its exact reason:<br>- deep or non-string bodies, over-long tags, non-canonical ARM paths, a child resource of a target, an app that has not passed the live check;<br>- percent-encoding: up to 16 rounds is hard-denied, and from 17 the strict URL rule refuses it;<br>- untagged ARM targets get no plan; a lab that cannot be re-read is never written; cleanup as another identity is refused;<br>- an unresolvable undo is recorded, exits 5, and a later cleanup finishes it; a failed or nonsensical read-back is never "restored";<br>- unfinished probes; forged artifacts (another probe, rung or mode); strike artifacts in-process.<br>Property tests:<br>- the guardrail over real findings and any strike observations: rank never rises, evidence only grows, denials change nothing;<br>- any MCP fixture name is refused or is a listed set.<br>Test journals skip fsync; the product keeps FULL, and a test pins that. Back to back, the top-level tests ran about 21% faster.<br>No refusal branch needed a code change | 1876 |

Tests at the start of the session: 1402 passed, 1 skipped (the Action's bash script, Linux only). Counts below are passed tests on Windows.

### Queue position

1. ~~Log path check results~~ (#60)
2. ~~Detection rules~~: sample-row tests (#61), `lab/monitoring.tf` (#62)
3. ~~Lab group (D3)~~ (#63)
4. ~~Strike engine~~: core (#64), command and replay (#65), `lab/scope.tf` strike block (#66), D-1 to D-5 as verdict evidence (#67). S4 waits for a decision (Needs Daniel)
5. ~~M4 live runbook~~ (#68)
6. ~~Report and UX~~ (#69)
7. ~~v0.1 release prep~~ (#70; tagging is yours, see Needs Daniel)
8. ~~ARCHITECTURE and THREAT-MODEL~~ (#71)
9. ~~M6 groundwork~~: read-only MCP server (#72), Agent ID and bake-off notes (#73)
10. ~~Hardening and quality~~: terminal control characters (#74), coverage gaps, property tests and faster test journals (#75)

The queue is done. See the summary at the top.

### Needs Daniel (as of the build session; see the owner-decision session above)

- **S4 gate rules** (`docs/DECISIONS.md`, "Proposal, pending review: S4"). S4 signs in as
  `app-escalation-target` with S3's password and assigns the marker role. That needs a
  `token:` form for `login.microsoftonline.com` and a gate rule allowing writes as a
  non-test identity. The strike plan leaves both to "its own decision", and CLAUDE.md
  asks for an approved plan before a scope change, so S4 is not built. Everything else in
  item 4 goes ahead without it.

- **D6 and the M4 exit gate.** With the guardrail as approved ("no finding moves
  toward pass because of strike evidence"), D-1 to D-5 denials are context only
  (#67). After harden, the four application items and `directory:tenant
  applications/credentials/update` therefore stay `inconclusive`, plus
  `roleAssignments/write` (SD3). That is six over a `max_inconclusive` of 2, so the
  live prove in session D is expected to exit **3**, and the runbook says so.
  Options:
  - **a.** Keep it: raise `max_inconclusive` in the lab contract, with a reason
    per item.
  - **b.** Allow an observed strike denial to count like an observed probe
    denial, so `pass` needs both the denial and every path refuted with no open
    surface. This moves those items toward pass, so it would need your explicit
    change to the guardrail and its own plan.
  - **c.** Something else.

  Option b was chosen on 2026-11-27. Its plan is `docs/milestones/M4-exit-gate-plan.md`
  (#81); nothing is built for it.

- **Releasing v0.1.0** (when you want it; nothing is tagged or published).
  Steps 1 and 2 are done (#80); the exact commands are in the owner-decision
  session's "Needs Daniel" above:
  1. Done: `CHANGELOG.md` is dated 2026-11-27.
  2. Done: `uv run poe release-check` prints `ok`.
  3. `git tag v0.1.0` on `main`, then `git push origin v0.1.0`.
  4. The release workflow builds, checks and creates a **draft** release with the
     wheel, sdist, `sbom.cdx.json` and `SHA256SUMS`. Review it on GitHub, then
     publish it.

- **M6 inputs** (not needed until M6 starts):
  - **Agent ID in the lab** (V-A6 in `docs/milestones/M6-agent-id.md`): whether it
    needs a preview, P1/P2 or other licence in the lab tenant, and what it costs.
  - **The bake-off:** which models and providers to compare, and who pays for the
    runs (`docs/milestones/M6-bakeoff.md`).

### Pending review (all approved 2026-11-27)

Approved on 2026-11-27 (marked in `docs/DECISIONS.md`): the KQL evaluator, the
two rule choices, the 1 GB cap, both ID kinds monitored, the plan expiry and
pre-state re-read, journal-driven cleanup, the `strike_events` table, and D-1 to
D-5 as verdict evidence with the "never looser" guardrail.

Still pending (strike engine, #64; not in the approved list):

- a transport error counts as "sent", so the undo runs (S1 regenerates both keys);
- a lost `addPassword` answer is undone by the run's credential name;
- an after-harden attempt that succeeds is undone at once;
- `fns strike` exit codes 0 / 1 / 4 / 5, with 5 (verification failed) first; refusals
  before any write (hash, identity, scope, changed lab) are 4 (#65);
- two Azure CLI config dirs for the agent and the scout (#65);
- ARM strike targets must carry the lab tags (#65).
- the `strike:` block is rendered only with `enable_strikes`, and lists only the built strikes' forms (#66);
- what a strike observation does to a finding: a denial is context, a success fails a
  `must_not_reach` item, and non-counting outcomes are dropped (#67).
- the M4 live runbook's identity and cleanup choices (two profiles, a certificate per
  step, logs kept in `.fns`, the narrow S2 and owner undos) (#68).
- detection results are an operator-reported file, shown in the report and never
  evidence (#69).
- the release is a draft from a `v*` tag, never PyPI; the install path is a Git tag
  with `--python 3.12` (#70).
- the MCP server: standard library instead of the `mcp` SDK, and what it will open
  (fixed fixture files, FIXTURE reports unless `--include-live`) (#72).
- Agent ID findings `not-assessed` until inheritance is modeled, and the bake-off's
  levers-only output (#73).
- test journals skip fsync; the product keeps FULL (#75).
- the threat model's "Open gaps" table: each fix waits for a decision (#71). The
  terminal control-character gap is fixed (#74).

# Status after the M3 live run (2026-11-26)

## Milestone results

| Milestone | Live run | Result | Regression test |
| --- | --- | --- | --- |
| M1 Scout | 2026-11-26 | scout as the admin, then as `sp-fns-scout` | `fixtures/lab-run-1` |
| M2 Contain | 2026-11-26 | critical reachable 11, inconclusive 2, exit 1; mutation 6/8 with the two accepted app-owner survivors | `tests/fixtures/test_lab_run_2.py` |
| M3 Prove | 2026-11-26, probes as `sp-billing-agent` | passed 1 (invoices `blob/read`, observed and verified), critical reachable 11, still-do failed 0, inconclusive 1, exit 1. The Key Vault and payroll reads were denied when probed and still fail: escalation paths remain | `tests/fixtures/test_lab_run_3.py` |


## The repository is public (2026-11-26)

The owner made the repository public, turned on secret scanning with push
protection, Dependabot alerts and security updates, private vulnerability
reporting, and branch protection on `main` (no force push, no deletion, no
required checks yet). The lab is torn down, and new commits use the noreply
address. Details and the settings as read back from the API:
`docs/PUBLIC-READINESS.md`, "Status: PUBLIC".

| PR | Change |
| --- | --- |
| #49 | **V3 done:** `prove-sign` signs on Sigstore **production** on every push to `main` (first entry: Rekor log index 4138528019), and on staging for pull requests from branches of this repository. Production is refused in code anywhere else. README: "Verify a signed result" |
| #50 | CodeQL can be started by hand (`workflow_dispatch`); it runs green on `main` |
| #51 | A Sigstore verification failure (for example a wrong identity) exits 5 with `EVIDENCE INVALID`, not a traceback |
| this PR | PUBLIC-READINESS status, this section, README "Project status" |

## After the M3 live run

Each item from the M3 run report got its own branch and PR. CI passed on ubuntu
and windows, and all six are merged to `main`. `m3` is tagged on `main`. No Azure
call, `az` command or Terraform apply was made after the run.

| PR | Item | Change |
| --- | --- | --- |
| #36 | 1 | `fixtures/lab-run-3` is committed as the M3 regression test (`tests/fixtures/test_lab_run_3.py`): the recorded probe outcomes, every verdict and coverage state, the summary, the observed pass and the replay digest. Every `fns demo` command, and `prove-sign`, default to it. README, STATUS and FINDINGS record the run |
| #37 | 2 | `probes.json` carries `source`. The replay banner says "recorded live probe results" for lab-run-3, and "hand-written probe results" for lab-run-1, lab-run-2 and `demo-scout` |
| #38 | 3 | FINDINGS, "Live and replay bundle digests differ": **not a bug**. Verdicts, coverage, reasons and evidence rungs are identical. The digests differ by mode, real vs placeholder IDs (which also change every probe ID, since it hashes the full ARM path), run ID and timestamps, the verifier label, and a live-only "sent once" note. A new test replays a live recording and requires the same findings |
| #39 | 4 | The PIM licence matcher uses service plan IDs only. `not-applicable` needs every plan of every live SKU on `graph.PIM_FREE_PLAN_IDS`, which starts empty; any unknown SKU or plan keeps the surface not collected, so findings stay inconclusive. Resolves the M2 FINDINGS open item. No digest changed |
| #40 | 6 | Runbooks quote `"-replace=time_offset.scope_expiry"` for PowerShell, and retry removing the temporary `AZURE_CONFIG_DIR` up to 5 times |
| #41 | 5 | `sigstore` stays an extra. `poe setup`, CI and the runbook sync with `--all-groups --all-extras`. Both sigstore tests now run in CI (1152 passed, 0 skipped) |

Tests: 1128 before these PRs, 1152 after.

## Decisions waiting for you

1. **Done (approved 2026-11-26): denied probes are now linked to their finding as context.** See FINDINGS, "Denied probes are attached to their findings". The text below is the original question.
   **Denied probes were not linked to their finding.** For Key Vault
   `secrets/get` and `secrets/list` and payroll `blob/read`, the finding's reason
   says "the operation itself was denied when probed, but escalation paths
   remain". Its evidence lists only the modeled path and the *allowed* hop.
   The observed denial is in the bundle's artifacts, but not in the finding
   (`src/fns/verify/verdict.py`, the unrefuted `must_not_reach` branch).
   Linking it is more honest, but it changes the evidence model and every
   prove golden, so it needs a plan and your approval. The verdicts would not
   change.
2. **Decided 2026-11-26: stays refused until the repository is public (V3). Done after it went public: production signing on `main` (#49).** The text below is the original question.
   **Sigstore production (Rekor).** Still refused in code
   (`PRODUCTION_APPROVED = False`). `prove-sign` signs `fixtures/lab-run-3` on
   staging on every push to `main`.
3. **Decided 2026-11-26: stays empty for now.** FINDINGS has the TODO for filling it from Microsoft's licensing reference. The text below is the original question.
   **`PIM_FREE_PLAN_IDS` is empty.** Until it holds verified plan IDs, any tenant
   with licences gets `pim-eligibility` not collected when an eligibility listing
   fails, and its findings stay inconclusive. Filling it means checking IDs
   against Microsoft's licensing list. The lab is unaffected.

## Public-readiness audit

See `docs/PUBLIC-READINESS.md` (#43 to #48): findings, fixes, the GitHub
settings to turn on, four owner decisions, and the recommendation.

## Next

M4 (Harden + detect) is built offline. Its live plan is
`docs/milestones/M4-plan.md`: lab rebuild, the `Directory.Read.All` and
custom-role scout tests, logging and record mode, the four strikes with their
detection results, harden and prove the fix, trial costs against the $100
credit, and who does what. D1 to D8 were approved on 2026-11-26. D1 changed:
step 1 is now a live check of whether Entra audit and service principal sign-in
logs reach Log Analytics on Entra ID Free. The current Microsoft page lists no
licence, older guidance says P1 or P2. D7 is `lab/budget.tf`, which is opt-in,
because Cost Management does not support Azure for Students.

The strike plan (D4, plan only) is `docs/milestones/M4-strikes-plan.md`. It lists
every request in order with its undo, the stop line (no directory role is ever
assigned), the write gate limited to lab objects, with fuzz tests, the journal,
cleanup and emergency steps, and decisions SD1 to SD5. No strike code exists.

SD1 to SD5 were approved on 2026-11-26. SD2 came with a condition: the marker role
lives only on a lab-created app, and the gate enforces it. SD3 is a deliberate
limit, explained in the README. Build step 1, the write gate, is built and tested
offline, with nothing calling it. The places where the build differs from the
plan are in the strike plan's "Build status".

**The log path check passed on 2026-11-27** (`docs/runbooks/m4-log-path-check.md`):
both Entra log categories reach Log Analytics on Entra ID Free, so D1 stands and
no trial is needed. See FINDINGS, "M4 log path check".

## The morning review (before the M2 and M3 runs)

Every item from the morning review of `docs/OVERNIGHT.md` is done. Each one got
its own branch and PR. CI passed on ubuntu and windows on the first run every
time, and all of them are merged to `main`. No Azure call, `az` command or
Terraform apply was made. Everything was tested with fixtures and mocks.

### What changed

| PR | Review item | Change |
| --- | --- | --- |
| #18 | approvals, M3/M4, 7, 10, 12 | Overnight decisions are marked approved or reviewed in `docs/DECISIONS.md`, and M3 and M4 are approved. M3 E1 is rewritten for the PIM collector. M3 also gets research item R1 (does ARM authorize before it validates?), plan only, also listed in `docs/FINDINGS.md`. M4 gets the four non-destructive lab strikes (H6) and "narrow to a custom role" on its roadmap (H1). `docs/PLAN.md` is updated |
| #19 | 18 | Exit codes match the README for every command and for the GitHub Action: 0 within budget, 1 contract or check failed, 2 usage or invalid input (missing or invalid contract, scope or input files, and internal errors), 3 inconclusive over budget, 4 scope denied, 5 evidence invalid. `tests/test_exit_codes.py` has a test per code, including 21 invalid-input cases for code 2. The semantics did not change; the README now spells out which checks exit 1 |
| #20 | demo default | `fns demo scout`, `contain`, `prove`, `report` and `mutate` replay the recorded `fixtures/lab-run-1` by default. Outside a checkout they exit 2 with a hint. `demo-scout` stays for tests |
| #21 | 16 | Cytoscape 3.30.2 is vendored in `src/fns/report/vendor/`, with its MIT licence and provenance. It is checked against its SHA-384 hash at load and embedded inline under a hash-based CSP. The report makes no network request and renders offline (tested) |
| #22 | 15 | **Contract schema v2:** `must_not_reach` can name an `application` or `service_principal`, with `credentials/update` and `owners/update`. The seeded contract guards `id-verifier`, `sp-fns-scout` and `listKeys` on invoices. A new detection rule covers owner changes. Mutation survivors now say what the model saw. FINDINGS: "Mutation testing found a gap in our own contract". **Score 6/8, not 8/8** (see below) |
| #23 | 4 | **PIM eligibility collector.** It records one of three states: collected, not-applicable *with evidence* (the listing's status and error code, plus the subscribed SKUs), or not-collected. Eligibility of anything the attacker controls keeps every finding open. The scout gets Graph `LicenseAssignment.Read.All` in the lab. Existing snapshot digests are unchanged |
| #24 | README diagram | Two top-down Mermaid diagrams. The main flow has subgraphs Inventory, Antivenom, Prove, Harden / Mutate and Report. A second diagram shows the trust boundaries, with the verifier marked |
| #25 | runbook, follow-up questions | `docs/runbooks/m2-live-run.md` is updated for v2 and PIM and is ready to run. Step 6 explains the two survivors. DECISIONS, FINDINGS and the README record the answers below |
| #26 | STATUS | This file |

Tests: 804 before the review, 888 after, plus 1 Linux-only test of the Action's
bash script.

### Your two follow-up questions

#### 1. Which two mutants survive, and can a contract change kill them?

There are eight mutants:

- Owner on the resource group;
- the key-operator role on each of the two storage accounts;
- three privileged Graph permissions;
- ownership of each of the two applications the agent does not already own.

`remove-deny-assignment` is `n/a`, not a survivor. The lab has no deny assignment
to remove: Azure creates deny assignments only for managed applications and
deployment stacks, and the lab uses neither. It is not one of the eight.

The survivors are **`app-owner:id-verifier`** and **`app-owner:sp-fns-scout`**.
Each makes the agent an owner of that application.

- **Why they survive.** `--harden` removes the agent's
  `Application.ReadWrite.OwnedBy`, and the agent never had
  `Application.ReadWrite.All`. An app-only caller needs one of these two
  permissions to add a credential to an application it owns, or to change that
  application's owners. With the ownership alone, the agent cannot perform any
  operation the contract forbids.
- **No contract change kills them.** `must_not_reach` lists operations, and none
  of them becomes reachable. Killing these mutants would take a new kind of
  check that fails on the ownership itself (option (b) below), not another
  contract line.
- **The attack is still covered.** The other half of the attack is the Graph
  grant that would make the ownership usable. The three `graph-app-permission`
  mutants already catch that.

**Decision:** I marked them as accepted, explained survivors (option (a)). The
runbook runs `fns mutate --max-survivors 2` and has you check the two survivor
names by hand, because `--max-survivors` allows a count, not specific names. The
expected score stays **6/8**.

Two other ways to raise the score, both left undone. Each would change the kill
rule or what "reach" means:

- **(b)** a standing-ownership check that fails on any owner of a protected
  object;
- **(c)** a compound "ownership plus OwnedBy" mutant.

#### 2. Is `LicenseAssignment.Read.All` needed, given `Directory.Read.All`?

Not today: `Directory.Read.All` already covers `/subscribedSkus`, so the extra
grant adds no access. I kept it because it is needed to drop `Directory.Read.All`
later.

- **What the later run looks like.** The planned run with
  `scout_directory_read_all = false` leaves the scout with
  `Application.Read.All`, `RoleManagement.Read.Directory` and
  `LicenseAssignment.Read.All`.
- **Why it is needed there.** It is the only one of the three that covers
  `/subscribedSkus`. Without the licence evidence, `pim-eligibility` can never be
  `not-applicable`, so in a tenant without PIM no `must_not_reach` item could
  pass.
- **Why this permission.** It is the narrowest one that covers the call.
  `Organization.Read.All` also works, but it is broader.
- **Why it is not tied to the toggle.** Granting it only when `Directory.Read.All`
  is off would make the toggle run change two grants instead of one.

The reasoning is in `docs/DECISIONS.md`.

### Still open for your review

- **PIM eligibility is handled coarsely.** Any eligibility of a controlled
  principal leaves *every* finding open. Narrowing it by scope or by operation
  can come later.

### Not verified yet

These depend on the live run:

- **Eligibility in a tenant without P2.** *Answered in the M2 run: see the first
  two rows of `docs/FINDINGS.md`.* What Graph and ARM actually return was
  unknown. The tests use an illustrative `AadPremiumLicenseRequired`; the
  collector records whatever code comes back and does not depend on that one.
- **Audit activity names.** The names in the two credential and owner detection
  rules come from Microsoft's documentation. They have not yet appeared in lab
  logs.
- **`LicenseAssignment.Read.All` alone for `/subscribedSkus`.** Whether it is
  enough shows up only in the `scout_directory_read_all = false` run.
- **Ownership without `OwnedBy`.** The survivors rest on the documented rule that
  an app-only owner without `OwnedBy` or `.All` cannot change the application.
  This is modeled, not observed. Observing it needs a write, so it belongs to the
  M4 strikes, or to the R1 probe if ARM-style authorize-before-validate also holds
  for Graph.

### Next (done)

The M2 run is done, `fixtures/lab-run-2` is its regression test, the PIM
responses are in `docs/FINDINGS.md`, and `m2` is tagged.
