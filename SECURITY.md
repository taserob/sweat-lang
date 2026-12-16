# Reporting a security issue

[@taserob](https://github.com/taserob) is the sole maintainer and handles
security reports for the current Sweat developer preview.

Email [security@tase.tech](mailto:security@tase.tech) privately. Keep
technical details out of public issues and discussions. Omit credentials,
private keys, production records and personal data.

In private, include the compiler version, source revision, host and target,
build flags, the expected behavior and a minimal example using synthetic
data. Include the diagnostic or stack trace after removing sensitive data.
The maintainer will investigate, coordinate a fix and agree on disclosure
with the reporter. There is no guaranteed response time or backport policy.

## Preview scope

- Test on the latest preview revision. Older snapshots may have known bugs.
- Review the pinned executable seed and its source revision before
  building. A matching rebuild verifies reproducibility under that seed.
- Build trusted projects on an isolated development machine. Do not run
  unfamiliar projects or their tests with privileged credentials.
- Apply byte limits and deadlines independently. Cancellation is cooperative.
  Treat a compiler panic, unexpected termination, resource leak or incorrect
  result from safe code as a bug.
- The race detector and memory sanitizer cover the executions they observe.
  The preview has no independent security certification. Use synthetic data
  for evaluation and keep critical workloads on established systems.
