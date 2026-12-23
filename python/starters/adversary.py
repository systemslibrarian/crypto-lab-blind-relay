def adversary(oracle) -> int:
    view = oracle.view(None)  # one call per game; view is a dictionary
    print(view["candidates"])  # each candidate: index and client_ip
    print(view["relay_view"])  # the relay's records: client_ip, size, at_ms
    print(view["gateway_view"])  # the gateway's records: request, size, at_ms
    # TODO: find the candidate that sent the "sensitive" request
    # and return its index, 0 or 1.
    return 0
