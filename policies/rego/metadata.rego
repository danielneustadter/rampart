# Governance checks: identity labels and namespace placement.
#
# These look cosmetic next to "no privileged containers", but at fleet scale
# they ARE security controls: incident response starts with "what is this
# pod and who owns it", and cost/audit tooling keys off the recommended
# app.kubernetes.io/* labels. An unlabeled workload in the default namespace
# is unattributable, unquota'd, and outside Pod Security enforcement.
package main

import rego.v1

deny contains msg if {
	workload_or_service
	not input.metadata.labels["app.kubernetes.io/name"]
	msg := sprintf(
		"%s %q must carry the app.kubernetes.io/name label (Kubernetes recommended labels)",
		[input.kind, input.metadata.name],
	)
}

deny contains msg if {
	workload_or_service
	ns := object.get(input.metadata, "namespace", "default")
	ns == "default"
	msg := sprintf(
		"%s %q must not run in the default namespace (no PSA enforcement, no quotas, shared blast radius)",
		[input.kind, input.metadata.name],
	)
}

# warn, not deny: pods that legitimately talk to the API server need the
# token. The warning forces the author to say so on purpose — either
# automountServiceAccountToken: false, or a conscious decision to keep it.
warn contains msg if {
	pod_spec
	not pod_spec.automountServiceAccountToken == false
	msg := sprintf(
		"%s %q auto-mounts a ServiceAccount API token; set automountServiceAccountToken: false unless the pod calls the Kubernetes API",
		[input.kind, input.metadata.name],
	)
}
