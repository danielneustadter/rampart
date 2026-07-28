# ⛨ rampart

**Policy-as-code security gating for Kubernetes — the DevSecOps layer between
your manifests and your cluster, with the lid off.**

[![security-gate](https://github.com/danielneustadter/rampart/actions/workflows/security-gate.yml/badge.svg)](https://github.com/danielneustadter/rampart/actions/workflows/security-gate.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Most Kubernetes security content tells you *what* the rules are. This repo is
built to teach *how the rules are enforced*: the same hardening intent is
expressed in **four different policy technologies** — Kyverno YAML patterns,
OPA/Rego, an off-the-shelf linter, and a **from-scratch policy engine in ~500
lines of readable Python** — all wired into a CI pipeline that acts as an
admission gate. Two workload fixtures anchor everything: one hardened
deployment that must pass every layer, and one deliberately insecure
deployment that every layer must catch.

![rampart gate report](docs/img/gate-report.png)

Nothing here requires a cluster, Docker, or any installed tooling beyond
Python — the full toolchain runs in CI, and the from-scratch engine runs
anywhere.

---

## The idea in one diagram

```mermaid
flowchart LR
    dev([manifest change]) --> pr[pull request]
    pr --> gate{{"⛨ security-gate (CI)"}}
    gate --> schema["schema\nkubeconform"]
    gate --> lint["lint\nkube-linter"]
    gate --> kyv["policy\nkyverno CLI"]
    gate --> rego["policy\nconftest / OPA"]
    gate --> trivy["scan\ntrivy misconfig"]
    gate --> eng["engine\nscripts/gate.py"]
    schema --> verdict{verdict}
    lint --> verdict
    kyv --> verdict
    rego --> verdict
    trivy --> verdict
    eng --> verdict
    verdict -->|"✓ all layers pass"| merge([merge / deploy])
    verdict -->|"✗ any layer fails"| blocked([blocked with findings])
```

In a live cluster the same policies run **again** at admission time (Kyverno's
webhook rejects violating API requests). Shift-left in CI catches problems
when they're a red ✗ on a PR; the admission webhook is the backstop for
anything that sneaks around CI (`kubectl apply` from a laptop). Same policy
files, two enforcement points — that's the core DevSecOps pattern this repo
demonstrates.

## The six layers

| Layer | Tool | The question it answers |
|---|---|---|
| Schema | [kubeconform](https://github.com/yannh/kubeconform) | Is this valid Kubernetes YAML at all? (`-strict` catches typo'd fields a cluster would silently ignore) |
| Lint | [kube-linter](https://github.com/stackrox/kube-linter) | Does it follow workload best practice? (dangling services, missing anti-affinity, …) |
| Policy | [Kyverno](https://kyverno.io) | Does it satisfy *our* rules, written as declarative YAML patterns? |
| Policy | [OPA / conftest](https://www.conftest.dev) | Same intent in Rego — for checks that are awkward as patterns |
| Scan | [Trivy](https://github.com/aquasecurity/trivy) | Does an independent, vendor-maintained ruleset agree with ours? |
| Engine | [`scripts/gate.py`](scripts/gate.py) | How does any of this actually work inside? |

Redundancy is the point: layers overlap on purpose (defense in depth), and
each catches things the others can't express.

## Repo tour

```
rampart/
├── workloads/
│   ├── hardened/        # the "known good" fixture — passes every gate,
│   │                    #   and doubles as a copy-paste hardening reference
│   └── insecure/        # ⚠ deliberately bad — the gates MUST reject it
├── policies/
│   ├── kyverno/         # 7 ClusterPolicies; each file is a syntax lesson
│   └── rego/            # OPA policies + unit tests (conftest verify)
├── tests/kyverno/       # kyverno CLI tests: hardened=pass, insecure=fail
├── scripts/gate.py      # the from-scratch policy engine (start reading here)
├── .github/workflows/   # the security-gate pipeline (6 parallel jobs)
└── .kube-linter.yaml    # linter config, with the trade-offs annotated
```

**The two fixtures are the curriculum.** Open
[`workloads/hardened/deployment.yaml`](workloads/hardened/deployment.yaml) and
[`workloads/insecure/deployment.yaml`](workloads/insecure/deployment.yaml)
side by side — every field that differs is annotated with what it defends
against:

| Insecure fixture does… | Why it's dangerous | Caught by |
|---|---|---|
| `privileged: true` | disables *all* container isolation — root on the node | Kyverno · Trivy · gate.py |
| `hostNetwork` / `hostPID` | sniff node traffic, reach cloud metadata creds, ptrace the kubelet | Kyverno · Trivy · gate.py |
| mounts `/var/run/docker.sock` | anyone in the container can start a privileged container on the host | Trivy · gate.py |
| `image: nginx:latest` + untagged `redis` | registry decides what runs, not git; no rollback, no audit trail | Kyverno · kube-linter · gate.py |
| no `resources` | invisible to the scheduler; can OOM the whole node | Kyverno · kube-linter · gate.py |
| no probes | traffic routed to hung processes forever | Kyverno · gate.py |
| runs as root, writable rootfs, all caps | escapes land privileged; malware can persist | Kyverno · Rego · Trivy · gate.py |
| default namespace, ad-hoc labels | no PSA enforcement, no quotas, unattributable during incidents | Rego · gate.py |
| `NodePort` service | opens a port on every node, bypassing ingress/TLS/auth | Rego · gate.py |
| auto-mounted API token | lateral-movement credential in a pod that never calls the API | Rego · gate.py |

## The from-scratch engine

Production policy engines are black boxes while you're learning.
[`scripts/gate.py`](scripts/gate.py) is the same idea with the lid off — load
YAML, walk documents, evaluate rules, render a report — in dependency-light
Python (stdlib + pyyaml). Fifteen rules, each ~10 lines with its rationale
attached:

```python
@rule("RMP-001", "No privileged containers", "CRITICAL", POD_KINDS,
      "privileged: true disables every container isolation mechanism — all "
      "capabilities, all host devices, no seccomp. It is root on the node.")
def check_privileged(doc):
    return [
        f"container '{c.get('name')}' sets securityContext.privileged: true"
        for c in containers(pod_spec(doc))
        if sctx(c).get("privileged") is True
    ]
```

```bash
python scripts/gate.py workloads/hardened                 # must pass
python scripts/gate.py workloads/insecure --expect-fail   # must fail — and that's the test
python scripts/gate.py workloads/hardened --html report.html --json report.json
```

![gate.py terminal output](docs/img/gate-terminal.png)

`--expect-fail` is worth internalizing: the insecure fixture *failing* is a
**test of the gate itself**. A policy set that can no longer reject known-bad
input is broken in the worst way — silently. CI runs this inversion for all
three policy layers (grep the workflow for "Tripwire").

## Same rule, three languages

One hardening intent — *"containers must drop all Linux capabilities"* —
expressed three ways, so you can compare ergonomics:

**Kyverno pattern** (declarative YAML — readable, but list-membership is
awkward, which is why this rule lives in Rego in this repo):
see [`policies/kyverno/`](policies/kyverno/) for the seven checks patterns
*are* good at, each annotated as a syntax lesson (conditional anchors
`=(key)`, wildcards `?*`, negation `!*:latest`, numeric operators `>0`).

**Rego** ([`policies/rego/capabilities.rego`](policies/rego/capabilities.rego)):

```rego
deny contains msg if {
    some c in containers
    drops := object.get(c, ["securityContext", "capabilities", "drop"], [])
    not "ALL" in drops
    msg := sprintf("container %q must drop ALL capabilities ...", [c.name])
}
```

**Python** ([`scripts/gate.py`](scripts/gate.py), rule `RMP-005`) — shown above.

Both policy layers have **unit tests with negative cases**
([`tests/kyverno/kyverno-test.yaml`](tests/kyverno/kyverno-test.yaml),
[`policies/rego/main_test.rego`](policies/rego/main_test.rego)). Policy
without tests is vibes with a webhook.

## The CI gate

![security-gate pipeline](docs/img/actions-run.png)

Six jobs fan out in parallel, and a `gate-verdict` job fans them back in
(fails if any layer failed, writes a summary table). Details worth stealing
for your own pipelines, all annotated in
[`security-gate.yml`](.github/workflows/security-gate.yml):

- **Every tool version is pinned** — `latest` in CI is the same reproducibility
  bug as `:latest` in an image.
- **Tripwire steps** assert the insecure fixture still fails each layer.
- **A weekly scheduled run** catches drift: scanner rulesets evolve, so
  manifests that passed in January can fail in June without a single commit.
- **`permissions: contents: read`** — the workflow token itself follows least
  privilege.
- Trivy enforces `HIGH,CRITICAL` and reports the rest — the **ratchet
  pattern**: enforce the top severities now, tighten over time, never loosen.

## Running it yourself

```bash
git clone https://github.com/danielneustadter/rampart && cd rampart
pip install pyyaml
python scripts/gate.py workloads/hardened          # zero other tooling needed
```

With the real tools installed (`brew install kyverno conftest kube-linter
kubeconform` or see pinned download URLs in the workflow):

```bash
make all
```

## Suggested reading order

1. [`workloads/insecure/deployment.yaml`](workloads/insecure/deployment.yaml) — the anti-patterns, annotated
2. [`workloads/hardened/deployment.yaml`](workloads/hardened/deployment.yaml) — the same app done right
3. [`scripts/gate.py`](scripts/gate.py) — how a policy engine works inside
4. [`policies/kyverno/disallow-privileged.yaml`](policies/kyverno/disallow-privileged.yaml) → the other six, in any order — pattern syntax lessons
5. [`policies/rego/main.rego`](policies/rego/main.rego) + [`capabilities.rego`](policies/rego/capabilities.rego) — where Rego earns its keep
6. [`tests/kyverno/kyverno-test.yaml`](tests/kyverno/kyverno-test.yaml) — testing the tests
7. [`.github/workflows/security-gate.yml`](.github/workflows/security-gate.yml) — assembling the gate

## Design notes & honest trade-offs

- **Why both Kyverno *and* OPA?** Real platform teams usually pick one.
  Running both here is pedagogical — the comparison teaches more than either
  alone. If you're choosing: Kyverno for K8s-only shops that want YAML;
  OPA/Rego when policies must span beyond Kubernetes (Terraform, APIs, CI).
- **CPU limits are enforced here but genuinely debated.** Limits throttle
  rather than kill, and aggressive CPU limits cause mysterious tail latency.
  Many serious shops set memory limits + CPU *requests* only. The policy's
  real job is forcing that conversation into review instead of incidents.
- **Enforce vs Audit:** every Kyverno policy here is `Enforce` because the
  fixtures are already compliant. Rolling policies onto an *existing* cluster,
  you start in `Audit`, burn down the PolicyReport, then flip — flipping
  enforce on day one mostly teaches people to hate the platform team.
- **What this repo deliberately leaves out** (each is the natural next rung):
  image *vulnerability* scanning and SBOMs (see my
  [skyhook](https://github.com/danielneustadter/skyhook) repo for that
  pipeline), digest pinning + signature verification (Kyverno `verifyImages`
  with Sigstore), runtime detection (Falco), and GitOps delivery (Argo CD +
  this same gate as a pre-sync hook).

## License

[MIT](LICENSE) — take the policies, the engine, any of it.
