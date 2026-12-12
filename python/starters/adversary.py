def adversary(oracle) -> int:
    """Return the candidate index, 0 or 1, that sent the sensitive request."""
    view = oracle.view(None)
    # TODO: inspect only the selected operator-log projection.
    _ = view
    return 0

