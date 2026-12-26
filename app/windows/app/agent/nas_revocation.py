"""Reconcile only previously managed keys from trusted exports."""


def scope(managed, current, desired, authoritative, previous):
    missing = (set(managed) & set(current)) - set(desired) if authoritative else set()
    counts = {key: min(2, previous.get(key, 0) + 1) for key in missing}
    # A completely empty export can affect every managed peer. Confirm it twice.
    threshold = 2 if not desired else 1
    return counts, {key for key, count in counts.items() if count >= threshold}
