#!/usr/bin/env python3
"""Print OLM ClusterRoles that still aggregate mutating access to operators
affected by CVE-2026-133354.

OLMv0 labels ClusterRoles aggregate-to-admin and aggregate-to-edit for every
CRD an operator owns. Namespace edit or admin then inherits those permissions.
That is the path for:

- OpenShift Virtualization SSP (CVE-2026-123146, rejected and tracked as
  CVE-2026-133354): ssp.kubevirt.io
- Cluster Observability Operator (CVE-2026-132151): perses.dev and
  observability.openshift.io
- RHACS (CVE-2026-127925): platform.stackrox.io, which also makes the
  operator refuse to reconcile a new Central
"""

import json
import subprocess
import sys

AGGREGATE_LABELS = (
    "rbac.authorization.k8s.io/aggregate-to-admin",
    "rbac.authorization.k8s.io/aggregate-to-edit",
)
MUTATING_VERBS = {"create", "update", "patch", "delete", "*"}
UNSAFE_GROUPS = {
    "platform.stackrox.io",
    "ssp.kubevirt.io",
    "perses.dev",
    "observability.openshift.io",
}


def _aggregated(labels):
    return any(labels.get(label) == "true" for label in AGGREGATE_LABELS)


def _exposes_group(rule):
    groups = set(rule.get("apiGroups") or [])
    if not groups & UNSAFE_GROUPS:
        return False
    verbs = set(rule.get("verbs") or [])
    if not verbs & MUTATING_VERBS:
        return False
    resources = [name for name in (rule.get("resources") or []) if "/" not in name]
    return bool(resources)


def unsafe_names(items):
    names = []
    for role in items:
        metadata = role.get("metadata") or {}
        labels = metadata.get("labels") or {}
        if not _aggregated(labels):
            continue
        if not any(_exposes_group(rule) for rule in role.get("rules") or []):
            continue
        name = metadata.get("name")
        if name:
            names.append(name)
    return names


def labels_to_clear(items):
    pairs = []
    wanted = set(unsafe_names(items))
    for role in items:
        metadata = role.get("metadata") or {}
        name = metadata.get("name")
        if name not in wanted:
            continue
        labels = metadata.get("labels") or {}
        for label in AGGREGATE_LABELS:
            if labels.get(label) == "true":
                pairs.append((name, label))
    return pairs


def load_items():
    raw = subprocess.check_output(
        ["oc", "get", "clusterroles", "-l", "olm.managed=true", "-o", "json"],
        stderr=subprocess.PIPE,
    )
    return json.loads(raw).get("items") or []


def clear_labels(items):
    for name, label in labels_to_clear(items):
        result = subprocess.run(
            ["oc", "label", "clusterrole", name, f"{label}-", "--overwrite"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            continue
        combined = f"{result.stderr or ''}{result.stdout or ''}"
        if "not found" in combined:
            continue
        sys.stderr.write(combined or f"oc label failed for {name}\n")
        sys.exit(result.returncode or 1)


def main():
    items = load_items()
    if "--clear" in sys.argv[1:]:
        clear_labels(items)
        return
    for name in unsafe_names(items):
        print(name)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as exc:
        err = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        sys.stderr.write(err or "oc get clusterroles failed\n")
        sys.exit(exc.returncode or 1)
