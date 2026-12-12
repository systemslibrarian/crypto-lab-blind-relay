def adversary(oracle) -> int:
    view = oracle.view(None)
    candidates = {row["client_ip"]: row["index"] for row in view["candidates"]}
    if view["joined_view"]:
        row = next(row for row in view["joined_view"] if row["request"] == "sensitive")
        return candidates[row["client_ip"]]
    target = next(row for row in view["gateway_view"] if row["request"] == "sensitive")
    if view["mode"] == "size":
        row = next(row for row in view["relay_view"] if row["size"] == target["size"])
        return candidates[row["client_ip"]]
    if view["mode"] == "timing":
        row = min(view["relay_view"], key=lambda item: abs(target["at_ms"] - item["at_ms"]))
        return candidates[row["client_ip"]]
    return 0

