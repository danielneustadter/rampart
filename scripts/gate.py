#!/usr/bin/env python3
"""rampart gate — a from-scratch Kubernetes policy engine you can read.

Kyverno and OPA are the tools you'd run in production, but they are also
black boxes while you're learning. This file is the same idea with the lid
off: load YAML manifests, walk each document, evaluate a list of rules,
render a report. Every production policy engine is this loop with more
features. Read the rules top to bottom and you have read a working
Kubernetes hardening checklist.

Usage:
    python scripts/gate.py workloads/hardened
    python scripts/gate.py workloads/insecure --expect-fail
    python scripts/gate.py workloads/hardened --html report.html --json report.json

Requires: Python 3.10+ and pyyaml. Nothing else — no cluster, no Docker.

Exit codes:
    0  gate passed (or, with --expect-fail, the target failed as expected)
    1  gate failed (or, with --expect-fail, the target unexpectedly passed)
    2  usage / IO error
"""

from __future__ import annotations

import argparse
import datetime as _dt
import html
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("gate.py needs pyyaml:  pip install pyyaml")

# --------------------------------------------------------------------------
# Severity model. The gate fails on any finding at or above --fail-on;
# production gates typically enforce CRITICAL/HIGH and report the rest,
# tightening over time (the "ratchet" pattern — see README).
# --------------------------------------------------------------------------
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet"}


def pod_spec(doc: dict):
    """Return the PodSpec of a document, wherever the API shape hides it.

    Same trick as the incremental `pod_spec` definitions in
    policies/rego/main.rego — one accessor so every rule can be written
    against a plain PodSpec.
    """
    kind = doc.get("kind")
    if kind == "Pod":
        return doc.get("spec") or {}
    if kind in WORKLOAD_KINDS:
        return ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
    if kind == "CronJob":
        return (
            ((((doc.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {})
             .get("template") or {})
        ).get("spec") or {}
    return None


def containers(spec: dict) -> list[dict]:
    """All containers, init containers included — they run with the same
    isolation (or lack of it) as the main ones and are routinely forgotten."""
    return list(spec.get("containers") or []) + list(spec.get("initContainers") or [])


def sctx(c: dict) -> dict:
    return c.get("securityContext") or {}


# --------------------------------------------------------------------------
# The rule set. A rule is: metadata + a check function that receives one
# YAML document and returns a list of finding messages (empty = pass).
# `applies` keeps Service-only rules away from Deployments and vice versa —
# the same guarding you saw via `input.kind` in the Rego layer.
# --------------------------------------------------------------------------
@dataclass
class Rule:
    id: str
    title: str
    severity: str
    rationale: str
    kinds: set  # kinds this rule evaluates; others are "not applicable"
    check: object = field(repr=False, default=None)


RULES: list[Rule] = []


def rule(id: str, title: str, severity: str, kinds: set, rationale: str):
    """Decorator that registers a check function as a Rule."""
    def wrap(fn):
        RULES.append(Rule(id, title, severity, rationale, kinds, fn))
        return fn
    return wrap


POD_KINDS = WORKLOAD_KINDS | {"Pod", "CronJob"}


@rule("RMP-001", "No privileged containers", "CRITICAL", POD_KINDS,
      "privileged: true disables every container isolation mechanism — all "
      "capabilities, all host devices, no seccomp. It is root on the node.")
def check_privileged(doc):
    return [
        f"container '{c.get('name')}' sets securityContext.privileged: true"
        for c in containers(pod_spec(doc))
        if sctx(c).get("privileged") is True
    ]


@rule("RMP-002", "Containers run as non-root", "HIGH", POD_KINDS,
      "Most images default to uid 0. runAsNonRoot: true makes the kubelet "
      "refuse to start a root container, so escapes land unprivileged.")
def check_nonroot(doc):
    spec = pod_spec(doc)
    pod_default = (spec.get("securityContext") or {}).get("runAsNonRoot")
    out = []
    for c in containers(spec):
        effective = sctx(c).get("runAsNonRoot", pod_default)
        if effective is not True:
            out.append(f"container '{c.get('name')}' does not require runAsNonRoot")
    return out


@rule("RMP-003", "No privilege escalation", "HIGH", POD_KINDS,
      "allowPrivilegeEscalation: false blocks setuid binaries and cap-gaining "
      "execs — the no_new_privs kernel flag. Required by restricted PSS.")
def check_priv_escalation(doc):
    return [
        f"container '{c.get('name')}' must set allowPrivilegeEscalation: false"
        for c in containers(pod_spec(doc))
        if sctx(c).get("allowPrivilegeEscalation") is not False
    ]


@rule("RMP-004", "Read-only root filesystem", "MEDIUM", POD_KINDS,
      "An immutable root filesystem means attackers cannot drop tools or "
      "persist; writable paths become explicit, reviewable volume mounts.")
def check_ro_rootfs(doc):
    return [
        f"container '{c.get('name')}' must set readOnlyRootFilesystem: true"
        for c in containers(pod_spec(doc))
        if sctx(c).get("readOnlyRootFilesystem") is not True
    ]


@rule("RMP-005", "All capabilities dropped", "MEDIUM", POD_KINDS,
      "Docker's default capability set still carries attack surface "
      "(NET_RAW → packet spoofing). Start from zero; add back on purpose.")
def check_capabilities(doc):
    out = []
    for c in containers(pod_spec(doc)):
        drops = (sctx(c).get("capabilities") or {}).get("drop") or []
        if "ALL" not in drops:
            out.append(f"container '{c.get('name')}' must drop ALL capabilities")
        added = (sctx(c).get("capabilities") or {}).get("add") or []
        if added:
            out.append(
                f"container '{c.get('name')}' adds capabilities {added} — "
                "each one should be a reviewed exception")
    return out


@rule("RMP-006", "Seccomp RuntimeDefault", "MEDIUM", POD_KINDS,
      "RuntimeDefault filters ~44 exotic syscalls most kernel exploits rely "
      "on. Unconfined — the historical default — allows every syscall.")
def check_seccomp(doc):
    spec = pod_spec(doc)
    pod_type = ((spec.get("securityContext") or {}).get("seccompProfile") or {}).get("type")
    out = []
    for c in containers(spec):
        ctype = (sctx(c).get("seccompProfile") or {}).get("type", pod_type)
        if ctype not in ("RuntimeDefault", "Localhost"):
            out.append(f"container '{c.get('name')}' has no seccomp profile "
                       "(set pod-level seccompProfile.type: RuntimeDefault)")
    return out


@rule("RMP-007", "Image tags pinned (no :latest)", "HIGH", POD_KINDS,
      "A mutable image reference means the registry decides what runs, not "
      "git. Pin a tag (or better, a digest) so deploys are reproducible.")
def check_image_tags(doc):
    out = []
    for c in containers(pod_spec(doc)):
        image = c.get("image") or ""
        # Split off a possible registry:port before looking for the tag.
        tail = image.rsplit("/", 1)[-1]
        if "@sha256:" in image:
            continue  # digest-pinned: the gold standard
        if ":" not in tail:
            out.append(f"container '{c.get('name')}' image '{image}' has no tag "
                       "(implicitly :latest)")
        elif tail.endswith(":latest"):
            out.append(f"container '{c.get('name')}' image '{image}' uses :latest")
    return out


@rule("RMP-008", "Resource requests and limits", "MEDIUM", POD_KINDS,
      "Requests make scheduling honest; the memory limit keeps one workload "
      "from OOMing the node. (CPU limits are debated — see README.)")
def check_resources(doc):
    out = []
    for c in containers(pod_spec(doc)):
        res = c.get("resources") or {}
        req, lim = res.get("requests") or {}, res.get("limits") or {}
        missing = [what for what, ok in [
            ("requests.cpu", req.get("cpu")),
            ("requests.memory", req.get("memory")),
            ("limits.memory", lim.get("memory")),
        ] if not ok]
        if missing:
            out.append(f"container '{c.get('name')}' missing {', '.join(missing)}")
    return out


@rule("RMP-009", "Liveness and readiness probes", "LOW", POD_KINDS,
      "Without probes, Kubernetes routes traffic to hung processes and never "
      "restarts them. Availability is part of the security story.")
def check_probes(doc):
    out = []
    for c in containers(pod_spec(doc)):
        if not c.get("livenessProbe"):
            out.append(f"container '{c.get('name')}' has no livenessProbe")
        if not c.get("readinessProbe"):
            out.append(f"container '{c.get('name')}' has no readinessProbe")
    return out


@rule("RMP-010", "No host namespaces", "CRITICAL", POD_KINDS,
      "hostNetwork/hostPID/hostIPC dissolve the container/node boundary: "
      "sniff node traffic, reach cloud metadata, ptrace the kubelet.")
def check_host_namespaces(doc):
    spec = pod_spec(doc)
    return [f"pod spec sets {fld}: true"
            for fld in ("hostNetwork", "hostPID", "hostIPC") if spec.get(fld)]


@rule("RMP-011", "No hostPath volumes", "HIGH", POD_KINDS,
      "hostPath hands the pod a piece of the node's filesystem. The classic "
      "worst case — mounting the container runtime socket — is node takeover.")
def check_hostpath(doc):
    out = []
    for v in pod_spec(doc).get("volumes") or []:
        if "hostPath" in v:
            path = (v.get("hostPath") or {}).get("path", "?")
            hint = " (container runtime socket = instant node takeover)" \
                if "docker.sock" in path or "containerd.sock" in path else ""
            out.append(f"volume '{v.get('name')}' mounts hostPath '{path}'{hint}")
    return out


@rule("RMP-012", "Not in the default namespace", "LOW",
      POD_KINDS | {"Service", "ConfigMap", "Secret"},
      "The default namespace has no Pod Security enforcement, no quotas, and "
      "no ownership story. Everything gets an explicit home.")
def check_namespace(doc):
    if (doc.get("metadata") or {}).get("namespace", "default") == "default":
        return ["resource has no namespace (lands in 'default')"]
    return []


@rule("RMP-013", "Recommended identity labels", "LOW", POD_KINDS | {"Service"},
      "app.kubernetes.io/name is how humans and tooling answer 'what IS this "
      "pod' during an incident. Unlabeled workloads are unattributable.")
def check_labels(doc):
    labels = (doc.get("metadata") or {}).get("labels") or {}
    if "app.kubernetes.io/name" not in labels:
        return ["missing label app.kubernetes.io/name"]
    return []


@rule("RMP-014", "No NodePort services", "MEDIUM", {"Service"},
      "NodePort opens the port on every node, bypassing ingress, TLS, auth "
      "and WAF. Exposure should be an explicit Ingress/Gateway decision.")
def check_nodeport(doc):
    if (doc.get("spec") or {}).get("type") == "NodePort":
        return [f"Service is type NodePort (port "
                f"{(doc.get('spec') or {}).get('ports', [{}])[0].get('nodePort', '?')})"]
    return []


@rule("RMP-015", "API token not auto-mounted", "MEDIUM", POD_KINDS,
      "Most pods never call the Kubernetes API, yet by default each carries "
      "an API credential — a lateral-movement gift after any code execution.")
def check_automount(doc):
    if pod_spec(doc).get("automountServiceAccountToken") is not False:
        return ["pod spec does not set automountServiceAccountToken: false"]
    return []


# --------------------------------------------------------------------------
# Engine: load documents, evaluate applicable rules, collect results.
# --------------------------------------------------------------------------
@dataclass
class CheckResult:
    resource: str
    rule: Rule
    findings: list


def load_documents(target: Path) -> list[tuple[str, dict]]:
    docs = []
    files = sorted(target.rglob("*.yaml")) + sorted(target.rglob("*.yml"))
    for f in files:
        for doc in yaml.safe_load_all(f.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind"):
                meta = doc.get("metadata") or {}
                label = f"{doc['kind']}/{meta.get('name', '?')}"
                if meta.get("namespace"):
                    label += f" ({meta['namespace']})"
                docs.append((label, doc))
    return docs


def evaluate(docs) -> list[CheckResult]:
    results = []
    for label, doc in docs:
        for r in RULES:
            if doc.get("kind") in r.kinds:
                results.append(CheckResult(label, r, r.check(doc)))
    return results


# --------------------------------------------------------------------------
# Renderers: console (ANSI), JSON, HTML.
# --------------------------------------------------------------------------
class C:
    """ANSI helpers; os.system('') coaxes the Windows console into VT mode."""
    on = sys.stdout.isatty() or os.environ.get("FORCE_COLOR")
    G, R, Y, B, DIM, BOLD, END = (
        ("\033[32m", "\033[31m", "\033[33m", "\033[36m", "\033[2m", "\033[1m", "\033[0m")
        if (sys.stdout.isatty() or os.environ.get("FORCE_COLOR")) else ("",) * 7)


SEV_COLOR = {"CRITICAL": C.R, "HIGH": C.R, "MEDIUM": C.Y, "LOW": C.B}


def render_console(target, results, verdict, expect_fail):
    os.system("")  # enable ANSI on Windows terminals
    print(f"\n{C.BOLD}RAMPART SECURITY GATE{C.END}  {C.DIM}target:{C.END} {target}")
    print(f"{C.DIM}{'─' * 64}{C.END}")
    for resource in dict.fromkeys(r.resource for r in results):
        print(f"\n  {C.BOLD}{resource}{C.END}")
        for r in [x for x in results if x.resource == resource]:
            if r.findings:
                tag = f"{C.R}✗ FAIL{C.END}"
            else:
                tag = f"{C.G}✓ PASS{C.END}"
            sev = f"{SEV_COLOR[r.rule.severity]}{r.rule.severity:<8}{C.END}"
            print(f"    {tag}  {C.DIM}{r.rule.id}{C.END}  {sev} {r.rule.title}")
            for f in r.findings:
                print(f"           {C.DIM}└─{C.END} {f}")
    failed = [r for r in results if r.findings]
    print(f"\n{C.DIM}{'─' * 64}{C.END}")
    print(f"  {len(results)} checks on {len(set(r.resource for r in results))} resources"
          f" — {C.G}{len(results) - len(failed)} passed{C.END},"
          f" {C.R if failed else C.G}{len(failed)} failed{C.END}")
    color = C.G if verdict == "PASS" else C.R
    note = "  (expected — negative fixture)" if expect_fail and failed else ""
    print(f"  {C.BOLD}VERDICT: {color}{verdict}{C.END}{note}\n")


def render_json(target, results, verdict):
    return json.dumps({
        "target": str(target),
        "generated": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        "verdict": verdict,
        "summary": {
            "checks": len(results),
            "passed": sum(1 for r in results if not r.findings),
            "failed": sum(1 for r in results if r.findings),
        },
        "results": [{
            "resource": r.resource, "rule": r.rule.id, "title": r.rule.title,
            "severity": r.rule.severity,
            "status": "fail" if r.findings else "pass",
            "findings": r.findings,
        } for r in results],
    }, indent=2)


def render_html(target, results, verdict):
    """Self-contained dark-theme HTML report — the artifact CI uploads."""
    failed = [r for r in results if r.findings]
    sev_counts = {s: sum(1 for r in failed if r.rule.severity == s)
                  for s in reversed(SEVERITIES)}
    sev_chip = {"CRITICAL": "#f85149", "HIGH": "#f0883e",
                "MEDIUM": "#d29922", "LOW": "#58a6ff"}
    ok = verdict == "PASS"
    rows = []
    for resource in dict.fromkeys(r.resource for r in results):
        rows.append(f'<tr class="res"><td colspan="4">{html.escape(resource)}</td></tr>')
        for r in [x for x in results if x.resource == resource]:
            status = ('<span class="fail">✗ FAIL</span>' if r.findings
                      else '<span class="pass">✓ PASS</span>')
            detail = "".join(
                f'<div class="finding">└ {html.escape(f)}</div>' for f in r.findings)
            if r.findings:
                detail += (f'<div class="why"><b>Why it matters:</b> '
                           f'{html.escape(r.rule.rationale)}</div>')
            rows.append(
                f'<tr><td>{status}</td><td class="mono">{r.rule.id}</td>'
                f'<td><span class="chip" style="background:{sev_chip[r.rule.severity]}22;'
                f'color:{sev_chip[r.rule.severity]}">{r.rule.severity}</span></td>'
                f'<td>{html.escape(r.rule.title)}{detail}</td></tr>')
    stats = "".join(
        f'<div class="card"><div class="num" style="color:{sev_chip[s]}">{n}</div>'
        f'<div class="lbl">{s.title()}</div></div>'
        for s, n in sev_counts.items())
    when = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>rampart gate — {html.escape(str(target))}</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; margin: 0; }}
  body {{ background:#0d1117; color:#e6edf3; font:15px/1.5 'Segoe UI',system-ui,sans-serif; padding:40px; }}
  .wrap {{ max-width: 980px; margin: 0 auto; }}
  header {{ display:flex; align-items:center; gap:16px; margin-bottom:6px; }}
  h1 {{ font-size:24px; letter-spacing:.5px; }}
  h1 .brand {{ color:#58a6ff; }}
  .verdict {{ font-weight:700; padding:6px 18px; border-radius:20px; font-size:15px;
    background:{'#238636' if ok else '#da3633'}22; color:{'#3fb950' if ok else '#f85149'};
    border:1px solid {'#3fb950' if ok else '#f85149'}; }}
  .sub {{ color:#8b949e; margin-bottom:28px; }} .sub code {{ color:#e6edf3; }}
  .cards {{ display:flex; gap:14px; margin-bottom:30px; flex-wrap:wrap; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:10px;
    padding:14px 22px; min-width:110px; text-align:center; }}
  .num {{ font-size:28px; font-weight:700; }} .lbl {{ color:#8b949e; font-size:12px;
    text-transform:uppercase; letter-spacing:1px; }}
  table {{ width:100%; border-collapse:collapse; background:#161b22;
    border:1px solid #30363d; border-radius:10px; overflow:hidden; }}
  td {{ padding:9px 14px; border-top:1px solid #21262d; vertical-align:top; }}
  tr.res td {{ background:#1c2129; font-weight:700; color:#79c0ff; padding-top:12px; }}
  .pass {{ color:#3fb950; font-weight:600; white-space:nowrap; }}
  .fail {{ color:#f85149; font-weight:600; white-space:nowrap; }}
  .mono {{ font-family:Consolas,monospace; color:#8b949e; white-space:nowrap; }}
  .chip {{ padding:2px 10px; border-radius:12px; font-size:12px; font-weight:600; }}
  .finding {{ color:#ffa198; font-size:13.5px; margin-top:4px; font-family:Consolas,monospace; }}
  .why {{ color:#8b949e; font-size:13px; margin-top:6px; border-left:3px solid #30363d; padding-left:10px; }}
  footer {{ color:#484f58; margin-top:26px; font-size:13px; }}
</style></head><body><div class="wrap">
<header><h1><span class="brand">⛨ rampart</span> security gate</h1>
<span class="verdict">{'✓ GATE PASSED' if ok else '✗ GATE FAILED'}</span></header>
<div class="sub">target <code>{html.escape(str(target))}</code> · {len(results)} checks on
{len(set(r.resource for r in results))} resources · generated {when}</div>
<div class="cards">
  <div class="card"><div class="num">{len(results)}</div><div class="lbl">Checks</div></div>
  <div class="card"><div class="num" style="color:#3fb950">{len(results) - len(failed)}</div><div class="lbl">Passed</div></div>
  <div class="card"><div class="num" style="color:{'#f85149' if failed else '#3fb950'}">{len(failed)}</div><div class="lbl">Failed</div></div>
  {stats}
</div>
<table>{''.join(rows)}</table>
<footer>rampart · policy-as-code security gate for Kubernetes ·
github.com/danielneustadter/rampart</footer>
</div></body></html>"""


# --------------------------------------------------------------------------
def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("target", help="directory of Kubernetes YAML manifests")
    p.add_argument("--fail-on", choices=[s.lower() for s in SEVERITIES],
                   default="low", help="minimum severity that fails the gate "
                   "(default: low = any finding fails)")
    p.add_argument("--expect-fail", action="store_true",
                   help="invert the verdict: succeed only if the gate FAILS "
                   "(for negative fixtures like workloads/insecure)")
    p.add_argument("--html", metavar="FILE", help="write an HTML report")
    p.add_argument("--json", metavar="FILE", help="write a JSON report")
    args = p.parse_args(argv)

    target = Path(args.target)
    if not target.is_dir():
        print(f"error: {target} is not a directory", file=sys.stderr)
        return 2
    docs = load_documents(target)
    if not docs:
        print(f"error: no Kubernetes YAML documents under {target}", file=sys.stderr)
        return 2

    results = evaluate(docs)
    threshold = SEVERITIES.index(args.fail_on.upper())
    gate_failed = any(
        r.findings and SEVERITIES.index(r.rule.severity) >= threshold
        for r in results)
    verdict = "FAIL" if gate_failed else "PASS"

    render_console(target, results, verdict, args.expect_fail)
    if args.json:
        Path(args.json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json).write_text(render_json(target, results, verdict),
                                   encoding="utf-8")
    if args.html:
        Path(args.html).parent.mkdir(parents=True, exist_ok=True)
        Path(args.html).write_text(render_html(target, results, verdict),
                                   encoding="utf-8")

    if args.expect_fail:
        # Negative-fixture mode: a passing insecure manifest means the gate
        # itself is broken — that is the failure we surface.
        return 0 if gate_failed else 1
    return 1 if gate_failed else 0


if __name__ == "__main__":
    sys.exit(main())
