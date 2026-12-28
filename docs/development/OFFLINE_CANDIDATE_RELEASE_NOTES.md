# Offline distribution candidate release notes

Candidate for Windows x64; not a final public release.

## Changes
- Writable deployment-aware plugin registry; persistent portable data.
- Temporary hosted demo warning, missing draft recovery and same-request registration proof.
- One-click bundled Windows runtime, graceful stop, duplicate-instance guard and persistent user data.
- Automated Windows packaging and complete browser CI coverage.

## Evidence
- Local regression: 79 tests passed.
- Windows runner: regression, package build, extracted runtime smoke, occupied port, duplicate startup, parser registration and restart persistence passed.
- Ubuntu browser runner: full dashboard/onboarding workflow at desktop and mobile widths passed, no page errors or failed requests.
- [Candidate ZIP artifact run](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/actions/runs/52355820250)
- [Draft PR #3](https://github.com/Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework/pull/3)

## Before final publication
Perform Windows clean-machine physical air-gap test and manual browser auto-launch/stop test; secure preview authentication, verify hosted workflow end to end; approve repository integration, merge and release publication. Confirm distribution licensing and hash-lock transitive dependencies. Hosted state is not guaranteed across requests or cold starts.
