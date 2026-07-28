# Unit tests for the Rego policies — run with:  conftest verify -p policies/rego
#
# Same philosophy as tests/kyverno/kyverno-test.yaml: every rule gets a
# violating input (rule must fire) and a compliant input (rule must stay
# quiet). The `with input as ...` idiom evaluates a rule against a synthetic
# document, so tests need no fixture files. Rules named test_* are what
# `conftest verify` / `opa test` discover.
package main

import rego.v1

# --- shared synthetic documents -------------------------------------------

good_deployment := {
	"kind": "Deployment",
	"metadata": {
		"name": "good",
		"namespace": "rampart-demo",
		"labels": {"app.kubernetes.io/name": "good"},
	},
	"spec": {"template": {"spec": {
		"automountServiceAccountToken": false,
		"securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
		"containers": [{
			"name": "web",
			"image": "nginx:1.27-alpine",
			"securityContext": {"capabilities": {"drop": ["ALL"]}},
		}],
	}}},
}

bad_deployment := {
	"kind": "Deployment",
	"metadata": {"name": "bad", "labels": {"app": "bad"}},
	"spec": {"template": {"spec": {"containers": [{
		"name": "web",
		"image": "nginx:latest",
	}]}}},
}

# --- capabilities.rego -----------------------------------------------------

test_capabilities_fires_when_all_not_dropped if {
	some msg in deny with input as bad_deployment
	contains(msg, "drop ALL capabilities")
}

test_capabilities_quiet_when_all_dropped if {
	# `with` attaches to an expression, not to an `every` quantifier — so
	# bind the rule's result set first, then quantify over it.
	msgs := deny with input as good_deployment
	every msg in msgs { not contains(msg, "capabilities") }
}

# --- seccomp.rego ----------------------------------------------------------

test_seccomp_fires_when_missing if {
	some msg in deny with input as bad_deployment
	contains(msg, "seccompProfile")
}

test_seccomp_quiet_for_runtime_default if {
	msgs := deny with input as good_deployment
	every msg in msgs { not contains(msg, "seccompProfile") }
}

# --- metadata.rego: labels -------------------------------------------------

test_labels_fire_when_recommended_label_missing if {
	some msg in deny with input as bad_deployment
	contains(msg, "app.kubernetes.io/name")
}

test_labels_quiet_when_present if {
	msgs := deny with input as good_deployment
	every msg in msgs { not contains(msg, "app.kubernetes.io/name") }
}

# --- metadata.rego: namespace ----------------------------------------------

test_namespace_fires_for_default if {
	some msg in deny with input as bad_deployment
	contains(msg, "default namespace")
}

test_namespace_quiet_when_set if {
	msgs := deny with input as good_deployment
	every msg in msgs { not contains(msg, "default namespace") }
}

# --- metadata.rego: token automount (warn) ---------------------------------

test_automount_warns_when_unset if {
	some msg in warn with input as bad_deployment
	contains(msg, "automountServiceAccountToken")
}

test_automount_quiet_when_disabled if {
	count(warn) == 0 with input as good_deployment
}

# --- service.rego ----------------------------------------------------------

test_nodeport_denied if {
	some msg in deny with input as {
		"kind": "Service",
		"metadata": {"name": "np", "labels": {"app.kubernetes.io/name": "np"}, "namespace": "x"},
		"spec": {"type": "NodePort"},
	}
	contains(msg, "NodePort")
}

test_clusterip_allowed if {
	count(deny) == 0 with input as {
		"kind": "Service",
		"metadata": {"name": "ok", "labels": {"app.kubernetes.io/name": "ok"}, "namespace": "x"},
		"spec": {"type": "ClusterIP"},
	}
}

# --- guard behavior: non-workload docs pass everything ---------------------

test_namespace_kind_ignored if {
	count(deny) == 0 with input as {
		"kind": "Namespace",
		"metadata": {"name": "anything"},
	}
}
