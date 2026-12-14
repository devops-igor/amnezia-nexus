"""The published drop-reason enumeration, read from the panel source that owns it.

``internal/vpn/diagnostics_history.go`` declares ``knownDropReasonKeys``, the keys
``cloneReasonRates`` guarantees are present in ``drop_categories.reason_rates``.
Go's ``TestKnownDropReasonKeysMatchesDropReasonTotals`` pins that list to the keys
``dropReasonTotals`` actually publishes. Reading the list from there keeps the E2E
expectation derived from the emission site, so a reason added to the panel cannot
leave the expectation stale.
"""

import re
from pathlib import Path

DIAGNOSTICS_HISTORY_SOURCE = (
    Path(__file__).resolve().parents[2] / "internal" / "vpn" / "diagnostics_history.go"
)


def published_loss_reasons(source: Path = DIAGNOSTICS_HISTORY_SOURCE) -> set:
    """Return the drop-reason keys the status API publishes in ``reason_rates``.

    ``client_stale_ownership`` is one of them: a packet whose authorization stamp
    was no longer the address's current ownership incarnation when admission read
    it (issue #408) — real measured client loss, documented on
    ``DropCategoryBreakdown`` in ``internal/vpn/diagnostics.go``.
    """
    match = re.search(r"var knownDropReasonKeys = \[\]string\{(.*?)\n\}", source.read_text(), re.S)
    if match is None:
        raise RuntimeError(f"knownDropReasonKeys not found in {source}")
    keys = set(re.findall(r'"([a-z0-9_]+)"', match.group(1)))
    if not keys:
        raise RuntimeError(f"knownDropReasonKeys in {source} parsed to an empty set")
    return keys
