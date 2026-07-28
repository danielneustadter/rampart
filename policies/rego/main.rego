# Shared helpers for the Rego policy set (evaluated by conftest).
#
# WHY TWO POLICY ENGINES? Kyverno's YAML patterns are readable and cover 90%
# of cases, but some checks are awkward to express declaratively — "the
# capabilities.drop LIST must CONTAIN the string ALL" is clumsy as a pattern
# and one line of Rego. Real platform teams usually run one engine plus a
# linter; this repo runs both so you can compare the same intent in each
# language (see policies/kyverno/ for the pattern style).
#
# conftest evaluates every YAML document against every rule in this package;
# rules guard themselves by `input.kind`, so a Namespace doc sails past
# Deployment rules. `deny` and `warn` are conftest's magic rule names:
# deny → exit non-zero, warn → report but succeed.
package main

import rego.v1

# pod_spec resolves to the PodSpec regardless of whether the document is a
# bare Pod or a workload controller wrapping a pod template. Incremental
# definitions like this are Rego's polymorphism: whichever body matches, wins;
# if none match, pod_spec is undefined and every rule using it no-ops.
pod_spec := input.spec.template.spec if {
	input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"}
}

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

# All containers, init or otherwise — a partial set built from two bodies.
containers contains c if some c in pod_spec.containers

containers contains c if some c in pod_spec.initContainers

# Kinds our metadata rules (labels, namespace) apply to.
workload_or_service := input.kind in {"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service"}
