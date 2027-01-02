"""The CI gates: which changes count as a failure, and why."""

from collections.abc import Callable

from sbom_diff_lib.compare import Counts
from sbom_diff_lib.types import Components, Json, Pairs
from sbom_diff_lib.versions import semver_jump


def _relicensed(license_changes: Pairs) -> Pairs:
    """The changes that start from a stated licence.

    From none to one is the SBOM learning a licence, as when an npm lockfile entry
    gains its "license" field on the next update. The package was not relicensed,
    so no gate fails on it; the report still lists it, and the deny list still
    checks the licence it turned out to have.
    """
    return {k: (o, n) for k, (o, n) in license_changes.items() if o["licenses"]}


def _threshold_failures(totals: Counts, license_changes: Pairs, policy: Json) -> list[str]:
    """The count gates, in the order the report lists them."""
    fails: list[str] = []
    max_added = policy.get("max_added")
    if max_added is not None and totals.added > max_added:
        fails.append(f"{totals.added} components added, over the limit of {max_added}")

    max_transitive = policy.get("max_added_transitive")
    if max_transitive is not None and totals.added_transitive > max_transitive:
        fails.append(f"{totals.added_transitive} transitive components added, over the limit of {max_transitive}")

    if policy.get("fail_on_downgrade") and totals.downgrades:
        fails.append(
            f"{totals.downgrades} component(s) downgraded — usually a lockfile conflict resolved the wrong way"
        )
    relicensed = _relicensed(license_changes)
    if policy.get("fail_on_license_change") and relicensed:
        fails.append(f"{len(relicensed)} licence change(s)")
    return fails


def _denied_license_hits(added: Components, license_changes: Pairs, deny_licenses: list[str]) -> list[str]:
    """ "name (licence)" for every denied licence the change introduces, sorted.

    Checked on what the change *introduces*: components added, and the new side
    of a licence that changed under a dependency already there.
    """
    denied = {lic.lower() for lic in deny_licenses or []}
    if not denied:
        return []
    candidates = list(added.values()) + [n for _o, n in license_changes.values()]
    return sorted({f"{c['name']} ({lic})" for c in candidates for lic in c["licenses"] if lic.lower() in denied})


def policy_failures(added: Components, license_changes: Pairs, totals: Counts, policy: Json) -> list[str]:
    """Reasons the check should fail. Empty means pass.

    Every threshold is opt-in: a dependency review that fails by default is a
    dependency review that gets disabled by default.
    """
    fails = _threshold_failures(totals, license_changes, policy)
    # A policy with no deny list denies nothing; the helper takes the list
    # itself rather than the absence of one.
    hits = _denied_license_hits(added, license_changes, policy.get("deny_licenses") or [])
    if hits:
        fails.append(f"denied licence(s): {', '.join(hits)}")
    return fails


def fail_on_verdict(
    fail_on: str, added: Components, removed: Components, changed: Pairs, license_changes: Pairs
) -> bool:
    """True when --fail-on's chosen class of change is present."""
    verdict = _FAIL_ON.get(fail_on)
    return verdict(added, removed, changed, license_changes) if verdict else False


# One predicate per --fail-on choice, all taking (added, removed, changed, license_changes).
_FAIL_ON: dict[str, Callable[[Components, Components, Pairs, Pairs], bool]] = {
    "any": lambda added, removed, changed, _lic: bool(added or removed or changed),
    "major": lambda _a, _r, changed, _lic: any(
        semver_jump(o["version"], n["version"]) == "major" for o, n in changed.values()
    ),
    "license": lambda _a, _r, _c, license_changes: bool(_relicensed(license_changes)),
}
