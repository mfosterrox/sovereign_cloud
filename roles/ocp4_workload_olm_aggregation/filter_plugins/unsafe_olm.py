"""Find OLM ClusterRoles that still aggregate mutating access for CVE-2026-133354.

The deployer authenticates the kubernetes.core modules directly. This filter
runs on that result so the role does not call oc, which has no kubeconfig there.
"""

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


def _exposes_group(rule):
    groups = set(rule.get("apiGroups") or [])
    if not groups & UNSAFE_GROUPS:
        return False
    verbs = set(rule.get("verbs") or [])
    if not verbs & MUTATING_VERBS:
        return False
    resources = [name for name in (rule.get("resources") or []) if "/" not in name]
    return bool(resources)


def unsafe_olm_role_labels(items):
    """Return name/label pairs to remove from aggregated SSP, COO, and RHACS roles."""
    if not items:
        return []
    pairs = []
    for role in items:
        metadata = role.get("metadata") or {}
        labels = metadata.get("labels") or {}
        present = [label for label in AGGREGATE_LABELS if labels.get(label) == "true"]
        if not present:
            continue
        if not any(_exposes_group(rule) for rule in role.get("rules") or []):
            continue
        name = metadata.get("name")
        if not name:
            continue
        for label in present:
            pairs.append({"name": name, "label": label})
    return pairs


class FilterModule:
    def filters(self):
        return {"unsafe_olm_role_labels": unsafe_olm_role_labels}
