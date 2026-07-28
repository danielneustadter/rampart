# Deny NodePort services.
#
# NodePort binds the port on EVERY node's interface, bypassing the ingress
# controller and everything layered on it (TLS, authn, WAF, rate limits).
# Exposure should be an explicit Ingress/Gateway decision. LoadBalancer is
# also externally reachable but at least passes through cloud-controller
# configuration; NodePort is the one that appears by accident in tutorials
# and then ships.
package main

import rego.v1

deny contains msg if {
	input.kind == "Service"
	input.spec.type == "NodePort"
	msg := sprintf(
		"Service %q is type NodePort, which exposes a port on every node and bypasses the ingress layer; use ClusterIP + Ingress",
		[input.metadata.name],
	)
}
