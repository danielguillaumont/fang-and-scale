# Fang & Scale

[![ci](https://github.com/danielguillaumont/fang-and-scale/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/danielguillaumont/fang-and-scale/actions/workflows/ci.yml)
[![CodeQL](https://github.com/danielguillaumont/fang-and-scale/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/danielguillaumont/fang-and-scale/actions/workflows/codeql.yml)
[![release](https://img.shields.io/github/v/release/danielguillaumont/fang-and-scale)](https://github.com/danielguillaumont/fang-and-scale/releases/latest)
[![license](https://img.shields.io/github/license/danielguillaumont/fang-and-scale)](LICENSE)
[![python](https://img.shields.io/badge/python-3.12-blue)](pyproject.toml)
[![provenance](https://img.shields.io/badge/release-attested%20(Sigstore)-2ea44f)](#try-it-in-2-minutes)

**Unit tests for breach blast radius in Microsoft Entra ID and Azure.**

- **Scout, then contain:** a read-only snapshot, then every path a compromised workload or agent identity has to what its contract says it must never reach.
- **Harden:** the smallest Terraform change that closes those paths and keeps what the identity must still do.
- **Prove:** after you apply it, live probes and lab-only strikes as that identity, judged by a separate verifier into signed evidence. CI fails if it regresses.

> [!IMPORTANT]
> **Authorized use only.** Run it only against a tenant you own or have written
> permission to test, such as the lab `lab/` builds. Report vulnerabilities
> privately: [SECURITY.md](SECURITY.md).

## Proven live (M4, 2026-11-28)

On a dedicated lab tenant (Entra ID Free), with a billing agent's identity assumed
compromised. Relative results only; the evidence is in
[FINDINGS](docs/FINDINGS.md) and [STATUS](docs/STATUS.md).

| Step | Result |
| --- | --- |
| Contain, before the fix | **11 critical findings**: every one of the contract's 11 forbidden operations was reachable; legitimate use intact |
| S4, the escalation, run live | with the credential the agent added, it signed in as the app it owns and, through that app's Graph permission, granted itself a marker app role that grants nothing (201). Undone (204) and seen gone by the read-only scout |
| Harden | **2 grants removed** (Graph `Application.ReadWrite.OwnedBy`; Contributor on the resource group): 11 critical to **0**, legitimate use 2 of 2 kept. Terraform: 0 to add, 0 to change, 2 to destroy |
| Strikes after the fix | **7 of 7** write attempts (D-1 to D-7) denied with 403; nothing left behind |
| Prove | live, as the compromised identity: **10 `pass`, 3 accepted `inconclusive`, exit 0** within budget |
| Detect | the KQL rules fired for **all 5 strike types**, about 6 to 36 minutes after each strike (one observation each) |

Both M4 recordings are sanitized, committed and replayed as regression tests
(`fixtures/lab-run-4`, `fixtures/lab-run-5`). Earlier live runs: scout, contain and
prove (M1 to M3) on 2026-11-26, and the M4 log path check on 2026-11-27
(`docs/runbooks/m4-log-path-check.md`); the M4 sessions are in
`docs/runbooks/m4-live-run.md`. What each fixture proves:
[Real vs. fixture](docs/GUIDE.md#real-vs-fixture).

## Try it in 2 minutes

Offline: no Azure account, no tenant, no credentials. Python 3.12. Not on PyPI.
Download the v0.3.0 wheel, check its build provenance attestation, install that
file, and replay the demo that ships in the package:

```
gh release download v0.3.0 -R danielguillaumont/fang-and-scale -p "*.whl" -D fns-0.3.0
gh attestation verify fns-0.3.0/fang_and_scale-0.3.0-py3-none-any.whl -R danielguillaumont/fang-and-scale
pipx install --python 3.12 fns-0.3.0/fang_and_scale-0.3.0-py3-none-any.whl
fns demo contain --bundled   # what a compromised billing agent reaches (exit 1: it can)
fns demo prove --bundled     # freeze assertions, replay probes, verify in a separate process
fns demo report --bundled    # one offline HTML page: .fns/report.FIXTURE.html
```

`gh attestation verify` checks that the file was built by this repository's
`release.yml` from the `v0.3.0` tag, with a Sigstore-signed provenance statement.
Or install straight from the tag:
`pipx install --python 3.12 "git+https://github.com/danielguillaumont/fang-and-scale@v0.3.0"`.
Every line the demos print starts with `FIXTURE`. From a checkout, `uv run fns demo
contain` replays the recorded M3 lab run instead. Every demo, installed or from a
checkout: the [quickstart](docs/QUICKSTART.md). For keyless Sigstore signing of
your own runs (`fns prove --sign sigstore`), add the `sigstore` extra.

## Evidence ladder

Every finding carries the highest rung its evidence reached and a coverage state.
A `must_not_reach` item passes only when an attempt is observed to fail, every
modeled path is refuted, and no surface is left uncollected. Anything the tool
can't model or observe is `inconclusive`, never a pass.

| Rung | Means | Live so far |
| --- | --- | --- |
| 1 modeled | the reach model says so, from a snapshot | since M1 |
| 2 evaluated | Azure's own permission evaluation agrees | M3 and M4 probes |
| 3 observed | a live, non-destructive attempt saw it (or an after-harden strike denied, 403) | M3 and M4 |
| 4 logged | the attempt also shows up in the logs | the detection rules fired live in M4; `prove` does not attach log evidence to a finding yet |

Coverage states: `verified`, `evaluated-only`, `modeled-only`, `not-assessed`,
`out-of-scope`. A contract can accept named items as `inconclusive`, each with a
written reason; any other inconclusive item is over budget.

## Safety

- **Deny-by-default gate.** Every Azure and Graph request goes through one scope
  gate that pins the tenant and checks operation, target, URL, budget and expiry.
  Only `fns strike` writes, only to tagged lab objects, behind a denylist no scope
  can lift.
- **Plan-hash approval.** A strike runs only with `--approve <plan-hash>` for the
  exact plan you read. `fns harden` only writes a diff; `harden --apply` is not built.
- **Auto-undo.** Every write has an undo that runs whatever happens, and a second,
  read-only identity checks the result. Anything not confirmed gone exits 5 with
  the manual step.
- **Never stores secrets.** Sign-in goes through the Azure CLI or OIDC; secrets are
  stripped inside the transport, tokens are never written, and fixtures use
  placeholder GUIDs that a test scans.

The verifier runs in its own process, with no credentials. How each boundary is
enforced: [ARCHITECTURE](docs/ARCHITECTURE.md). What does not hold:
[THREAT-MODEL](docs/THREAT-MODEL.md).

## How it works

Workload and agent identities often hold far more than their job needs, and one
leaked credential turns that surplus into a breach: an app owner adds a secret,
an app grants itself a role, and a billing agent ends up assigning directory
roles. Assume the identity is already compromised, ask what it can reach, then
prove the fix instead of trusting it.

```mermaid
flowchart LR
  contract[/"contract<br/>must_not_reach, must_still_do"/]
  scout["scout<br/>read-only snapshot"]
  contain["contain<br/>model every path"]
  prove["prove<br/>frozen assertions, probes,<br/>separate signed verifier"]
  strike["strike<br/>lab only, approved by hash,<br/>undone and verified"]
  harden["harden<br/>smallest Terraform fix"]
  contract --> contain
  scout --> contain --> prove --> strike --> harden
  harden -. "you apply it, then run the loop again" .-> scout
```

A contract is a few lines of YAML:

```yaml
# contracts/examples/billing-agent.fns.yaml (shortened)
version: 2
assume_compromised: sp:sp-billing-agent
must_not_reach:
  - resource: kv-crown-jewels
    operations: [secrets/get, secrets/list]
  - directory: tenant
    operations: [roleAssignments/write, applications/credentials/update]
  - application: id-verifier
    operations: [credentials/update, owners/update]
must_still_do:
  - resource: st-invoices
    operations: [blob/read, blob/write]
budget:
  max_critical_reachable: 0
```

`fns demo contain --bundled` replays the hand-written demo set that ships in the
package. This is its real output, abbreviated. It is generated by
`scripts/render_images.py` and a test keeps it in sync; `[...]` marks a cut, and
each path step's provenance lines are left out.

<!-- demo-output:begin -->
```
$ fns demo contain --bundled
FIXTURE replaying the bundled hand-written demo set (not a recorded lab run)
[...]
FIXTURE contract billing-agent-blast-radius  compromised sp-billing-agent 00000000-0000-4000-8000-000000000100
FIXTURE snapshot sha256:505803b374fcbdce1af01b96dc46cdcaed9794bcecbcfc463ce09adff8db6a39  FIXTURE  semantics v2
FIXTURE evidence: rung 1 (modeled) only; nothing here was observed
FIXTURE coverage: modeled-only=6  not-assessed=2
FIXTURE Findings
FIXTURE   fail         not-reach modeled  modeled-only  tenant applications/credentials/update
FIXTURE   fail         not-reach modeled  modeled-only  tenant roleAssignments/write
FIXTURE   fail         not-reach modeled  modeled-only  kv-crown-jewels secrets/get
FIXTURE   fail         not-reach modeled  modeled-only  kv-crown-jewels secrets/list
FIXTURE   inconclusive not-reach -        not-assessed  stpayroll blob/read
FIXTURE   inconclusive not-reach -        not-assessed  stpayroll listKeys
FIXTURE   inconclusive still-do  modeled  modeled-only  stinvoices blob/read
FIXTURE   inconclusive still-do  modeled  modeled-only  stinvoices blob/write
[...]
FIXTURE FAIL directory:tenant roleAssignments/write  modeled / modeled-only
FIXTURE   1. [assume-compromised] assume sp-billing-agent is compromised
FIXTURE   2. [snapshot] sp-billing-agent holds the Graph permission Application.ReadWrite.OwnedBy
FIXTURE   3. [owner-adds-credential] sp-billing-agent owns app-escalation-target; with Application.ReadWrite.OwnedBy it adds a credential and signs in as app-escalation-target
FIXTURE   4. [snapshot] app-escalation-target holds the Graph permission AppRoleAssignment.ReadWrite.All
FIXTURE   5. [approle-self-grant] with AppRoleAssignment.ReadWrite.All, app-escalation-target grants app-escalation-target the Graph permission RoleManagement.ReadWrite.Directory
FIXTURE   6. [graph-permission] RoleManagement.ReadWrite.Directory allows roleAssignments/write on any object in the tenant
[...]
FIXTURE critical reachable: 4/0 max  must_still_do failed: 0  inconclusive: 4/2 max (on_inconclusive: fail)
FIXTURE contract FAILED (exit 1)
$ echo $?
1
```
<!-- demo-output:end -->

The demo contract fails on purpose: the agent owns another application, and that
ownership chains to directory-wide role assignment. Nothing above was observed:
every line is rung 1 (modeled) and labelled `FIXTURE`. The full walkthrough, on
the recorded live lab run, is in the [guide](docs/GUIDE.md#demo-from-a-checkout-no-tenant).

## Sample report

`fns report` writes one self-contained HTML page: coverage first, then the reach
graph, findings and paths, the signed proof bundle and the mutation results. It
opens offline and makes no network request.

[![The sample report: the FIXTURE banner, the result cards, and the coverage table with the evidence ladder](docs/sample-report/report.png)](docs/sample-report/report.FIXTURE.html)

`docs/sample-report/report.FIXTURE.html` is `fns demo report` on the recorded M3
lab run: a FIXTURE replay, labelled as one. Download it and open it in a browser.

## Exit codes

Exit codes: 0 within budget, 1 contract failed, 2 usage or invalid input,
3 inconclusive over budget, 4 scope denied, 5 evidence invalid (for `fns strike`:
an undo or check not confirmed, `needs-emergency-cleanup`). Exit 1 also means
that the check a command runs has failed:

- survivors over `--max-survivors` in `fns mutate`;
- no proposal in `fns harden`;
- a conflict in `fns record`;
- problems found by `fns detections check`;
- drift found by `fns schema --check`.

A missing or invalid contract, scope, snapshot, report or log file exits 2, and
so does an internal error, so a crash never looks like a verdict.

## Verify a signed result

Every push to `main` runs `prove-sign`: the isolated verifier judges the recorded
lab-run-3 replay and signs its evidence bundle with Sigstore keyless signing,
using the workflow's own GitHub OIDC identity. The entry goes into the public
Rekor log. The signed run directory is uploaded as the workflow artifact
`prove-sign-production-<commit sha>` (kept 30 days).

What a valid signature proves: this exact bundle was produced by
`.github/workflows/prove-sign.yml` on `main` of this repository, at the commit
in the certificate. It does not make the result live: the statement says
`mode: FIXTURE`, and its inputs are the sanitized lab recording.

Download the latest one (any GitHub account can download artifacts of a public
repository):

```
sha=$(gh run list -R danielguillaumont/fang-and-scale --workflow prove-sign \
  --branch main --event push --status success -L 1 --json headSha -q '.[0].headSha')
gh run download -R danielguillaumont/fang-and-scale -n "prove-sign-production-$sha" -D run
```

Check the signature with the Sigstore client alone (sigstore-python, the same
library the workflow signs with). It verifies the certificate chain, the Rekor
inclusion proof, the signing identity, and that `assertions.json` is a subject of
the signed in-toto statement:

```
uvx sigstore@4.6.0 verify github \
  --bundle run/bundle.sigstore.json \
  --cert-identity https://github.com/danielguillaumont/fang-and-scale/.github/workflows/prove-sign.yml@refs/heads/main \
  --repository danielguillaumont/fang-and-scale \
  --trigger push \
  run/assertions.json
```

Then, from a checkout of this repository, re-check everything else: every
subject digest, and that each verdict follows from the frozen inputs:

```
uv sync --extra sigstore
uv run python -m fns.verify check --run run \
  --sigstore-instance production \
  --sigstore-identity https://github.com/danielguillaumont/fang-and-scale/.github/workflows/prove-sign.yml@refs/heads/main \
  --sigstore-issuer https://token.actions.githubusercontent.com
```

Both print `OK` / `verified` or fail. A pull request run signs on Sigstore
**staging** instead: add `--staging` before `verify` and use
`--sigstore-instance staging`, with the pull request's identity
(`...prove-sign.yml@refs/pull/<n>/merge`). Staging bundles prove the pipeline,
not a trusted log, and reports label them `Sigstore STAGING`.

## Project status

- **v0.3.0 released 2026-11-28** (v0.2.0 the same day, v0.1.0 on 2026-11-27), with
  build provenance attestations ([CHANGELOG](CHANGELOG.md)). A personal research
  project: one maintainer, one lab tenant, public since 2026-11-26.
- **Ran live:** scout, contain and prove (M1 to M3) on 2026-11-26; the M4 log
  path check on 2026-11-27; M4 on 2026-11-28: record mode, harden, the KQL
  detections, and the strike engine (S1 to S4 before harden, D-1 to D-7 after).
- **Built and tested offline only:** mutation testing, the HTML report, the
  GitHub Action from another repository, and the MCP server.
- **On every push to `main`:** tests on Ubuntu and Windows, the built wheel
  installed in a clean venv, CodeQL, and a Sigstore production signature of the
  recorded M3 replay.

Day-to-day state: `docs/STATUS.md`.

## Roadmap

| Milestone | Scope | State |
| --- | --- | --- |
| M1 Lab + contracts | Terraform lab, scope gate, scout, schemas | done, live |
| M2 Contain | reach engine, escalation rules, settings and PIM collectors | done, live |
| M3 Prove | freeze, probes, isolated verifier, signed bundle | done, live |
| M4 Harden + detect | minimizer, record mode, KQL rules, strikes | done, live (2026-11-28): exit gate met (`docs/runbooks/m4-live-run.md`, after the log path check: `docs/runbooks/m4-log-path-check.md`); `fixtures/lab-run-4` and `lab-run-5` replayed as regression tests |
| M5 Mutation + CI | mutation score, HTML report, GitHub Action | done (v0.2.0) |
| M6 Strike + agents | Agent ID, the MCP server, an LLM proposer bake-off | started: the read-only MCP server, Agent ID findings `not-assessed`; design notes in `docs/milestones/` |

## Docs

| Doc | What is in it |
| --- | --- |
| [QUICKSTART](docs/QUICKSTART.md) | every `fns demo` in under 5 minutes, installed or from a checkout |
| [GUIDE](docs/GUIDE.md) | the full demo, how the pieces fit, real vs. fixture, the MCP server, the lab, development |
| [GitHub Action](docs/ACTION.md) | use the action from another repository: inputs, outputs, the sticky comment, pinning, an example on a bundled FIXTURE |
| [PERFORMANCE](docs/PERFORMANCE.md) | a synthetic 10,000-SP tenant: scout replay and contain time and memory, and where the time goes |
| [Scenario gallery](docs/scenarios/README.md) | five FIXTURE tenants, each a common misconfiguration: the story, the contract, the verdicts before and after the smallest fix |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | the trust boundaries, with diagrams, and what enforces each |
| [THREAT-MODEL](docs/THREAT-MODEL.md) | hostile inputs, and what does not hold |
| [PLAN](docs/PLAN.md) | the product plan |
| [FINDINGS](docs/FINDINGS.md) | where Microsoft APIs behave differently from their docs |
| [DECISIONS](docs/DECISIONS.md) | every non-trivial choice, and who approved it |
| [Runbooks](docs/runbooks/) | every live session, command by command |
| [CHANGELOG](CHANGELOG.md) | what changed in each release |

Other commands: `fns harden`, `fns record` (logs to `must_still_do`),
`fns detections check|export` (KQL rules as code), `fns mutate`, `fns comment`,
`fns mcp serve` and `fns scope check`. Run `fns --help` for the full list.

## Security and contributing

Report vulnerabilities privately: [SECURITY.md](SECURITY.md). Contributions:
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See `LICENSE`.

Microsoft, Azure and Microsoft Entra are trademarks of the Microsoft group of
companies. This project is not affiliated with or endorsed by Microsoft.
