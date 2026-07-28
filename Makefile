# Local entry points. Only `make gate` (Python + pyyaml) works with zero
# extra tooling — everything else expects the corresponding CLI on PATH
# (CI installs pinned versions; see .github/workflows/security-gate.yml).
.PHONY: gate gate-insecure kyverno conftest lint schema all

# The from-scratch engine — start here.
gate:
	python scripts/gate.py workloads/hardened --html reports/hardened.html

gate-insecure:
	python scripts/gate.py workloads/insecure --expect-fail --html reports/insecure.html

# Kyverno: policy unit tests, then enforce against the hardened fixture.
kyverno:
	kyverno test tests/kyverno
	kyverno apply policies/kyverno --resource workloads/hardened/deployment.yaml

# OPA/Rego: unit tests, then evaluate the hardened fixture.
conftest:
	conftest verify --policy policies/rego
	conftest test --policy policies/rego workloads/hardened/

lint:
	kube-linter lint workloads/hardened --config .kube-linter.yaml

schema:
	kubeconform -strict -summary workloads/hardened workloads/insecure

all: schema lint kyverno conftest gate gate-insecure
