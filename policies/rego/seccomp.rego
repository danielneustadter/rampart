# Require the RuntimeDefault seccomp profile at the pod level.
#
# Seccomp filters which syscalls the kernel will even accept from the
# container. RuntimeDefault (containerd/CRI-O's curated profile) blocks the
# exotic ones — kexec_load, mount, ptrace, ... — that almost no app needs
# but many kernel exploits do. It's the cheapest kernel-attack-surface
# reduction in Kubernetes, and required by the "restricted" Pod Security
# Standard. Unconfined (the historical default!) means every syscall is on
# the table.
package main

import rego.v1

deny contains msg if {
	profile := object.get(pod_spec, ["securityContext", "seccompProfile", "type"], "Unconfined")
	profile != "RuntimeDefault"
	msg := sprintf(
		"%s %q must set pod-level securityContext.seccompProfile.type: RuntimeDefault (found %q)",
		[input.kind, input.metadata.name, profile],
	)
}
