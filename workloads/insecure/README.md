# ⚠️ Intentionally insecure manifests

Nothing in this directory should ever reach a cluster. These manifests are
**negative test fixtures**: the CI gate proves the policy layers *reject* them
(see `tests/kyverno/kyverno-test.yaml` and the `security-gate` workflow, which
runs the policy tools against this directory and fails the build if they
*pass*).

Every violation is annotated inline. Read them side-by-side with
[`workloads/hardened/`](../hardened/) — the diff between the two files *is*
the curriculum.
