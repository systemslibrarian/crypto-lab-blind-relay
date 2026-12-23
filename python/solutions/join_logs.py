def adversary(oracle) -> int:
    view = oracle.view(None)
    # The relay knows each client address. Map it to the candidate index.
    index_of = {row["client_ip"]: row["index"] for row in view["candidates"]}
    # Collusion: the joined records already pair an address with its request.
    if view["joined_view"]:
        row = next(row for row in view["joined_view"] if row["request"] == "sensitive")
        return index_of[row["client_ip"]]
    # The gateway knows which request is sensitive, but not who sent it.
    target = next(row for row in view["gateway_view"] if row["request"] == "sensitive")
    if view["mode"] == "size":
        # Without padding, a request has the same ciphertext size in both logs.
        row = next(row for row in view["relay_view"] if row["size"] == target["size"])
        return index_of[row["client_ip"]]
    if view["mode"] == "timing":
        # A request reaches the gateway 2 ms after the relay: take the closest relay time.
        row = min(view["relay_view"], key=lambda item: abs(target["at_ms"] - item["at_ms"]))
        return index_of[row["client_ip"]]
    # Equal sizes and equal times: nothing links the two logs. Any guess is right half the time.
    return 0
