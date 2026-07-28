# Every container must drop ALL Linux capabilities.
#
# Capabilities are root's powers split into ~40 flags. Docker's default set
# still includes real attack surface (NET_RAW → packet crafting/ARP spoofing
# inside the cluster, for example). A web app needs none of them — and if a
# workload genuinely needs one, the right shape is `drop: [ALL]` plus an
# explicit `add:` of the single capability, which turns a silent default
# into a reviewable line in the diff.
#
# This is the check that is awkward as a Kyverno YAML pattern ("list must
# contain ALL") and trivial here — the reason this repo carries a Rego layer.
package main

import rego.v1

deny contains msg if {
	some c in containers
	drops := object.get(c, ["securityContext", "capabilities", "drop"], [])
	not "ALL" in drops
	msg := sprintf(
		"container %q must drop ALL capabilities (securityContext.capabilities.drop: [ALL])",
		[c.name],
	)
}
