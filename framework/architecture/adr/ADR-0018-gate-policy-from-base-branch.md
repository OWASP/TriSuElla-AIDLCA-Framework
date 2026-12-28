# ADR-0018: On pull requests, the gate policy comes from the base branch

- **Decision status:** Proposed (2026-12-13)
- **Implementation status:** Tested on local branch `arch/v3.6-robustness` (patch 0019), not merged
- **Threat model:** TM-09 (a pull request can weaken its own gate); backlog B-22

## Context
The gate reads two policy files: `trisuella.config.yaml` (blocking severities, approved suppliers) and `trisuella.waivers.json` (time-boxed exceptions, ADR-0010 amendment 1). On `pull_request`, GitHub checks out the pull request's own tree, so a pull request could add a waiver for its own finding, or change the config, and pass the gate in the same change. CODEOWNERS (patch 0009) helps only when code-owner review is required, which a single-maintainer project cannot turn on.

## Problem
How does the gate judge a pull request by the policy that is already approved, not by the policy the pull request proposes?

## Alternatives
1. **CODEOWNERS only.** Cheap, but not enforced with one maintainer. Rejected as the only control.
2. **`pull_request_target`.** Runs the base branch's workflow with a write token. Checking out and running pull-request code in that context is the known "pwn request" pattern, and the repository's own CI runs the scanner from the pull request's tree. Rejected.
3. **Read policy files from a separate checkout of the base commit.** The scanned tree stays the pull request; only the two policy files come from the base. Chosen.
4. **Organization ruleset "require workflows to pass".** Runs a workflow from a central repository that the pull request cannot edit. The strongest option, but it needs org admin rights and GitHub Enterprise or Team features. Recommended as a later step, not required.

## Decision
1. `audit`, `shadow` and `oss` accept `--policy-dir DIR`. Config and waivers are read only from `DIR`. The scanned tree's copies are ignored, and the run prints a notice when they differ ("takes effect only after it is merged").
2. If `--policy-dir` is given and is not a directory, the command exits 2 and scans nothing (fail-closed; no fallback to the pull request's policy).
3. A base branch without the files means defaults: no waivers, CRITICAL and HIGH block.
4. Both gate workflows (the repository's own and the template) check out only the policy files at `github.event.pull_request.base.sha` into `.trisuella-policy` with `persist-credentials: false`, and pass `--policy-dir .trisuella-policy` on pull requests. Pushes use the tree itself, which is the merged policy.
5. The AI-BoM still comes from the scanned tree. It is an inventory, not a policy: a pull request that adds a model should declare it in the same change. Its review relies on CODEOWNERS.
6. OCSF events carry the digest of the policy actually applied (the base branch's).

## Security
- Closes: a pull request waiving its own finding, and a pull request loosening `blocking_severities` or the supplier list.
- **Residual risk:** a pull request can still edit the workflow file itself, because `pull_request` runs the pull request's workflow. Mitigations: make the gate a required status check, CODEOWNERS on `.github/workflows/`, review workflow changes, and later alternative 4.
- The repository's own CI runs the scanner from the pull request's tree, so a pull request can change the scanner it is judged by. Downstream repositories avoid this with the pinned `.trisuella` checkout. For this repository, review of `solution/cli/` changes is the control.

## Performance
One extra sparse checkout of two or three files: a few seconds.

## Complexity
Low: one flag, one helper, one workflow step. Five tests cover it, plus a test that every gate command in both workflows passes the policy flag.

## Dependencies and risks
- Branch protection with the gate as a required check is a maintainer setting; this ADR cannot enforce it.
- Merge queues and `push` to protected branches use the merged tree, which is correct.

## Migration
Downstream repositories that copied the old template add the policy checkout step and `$POLICY_ARGS`. No change to the waiver or config formats.
