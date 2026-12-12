"""Shared server filters for the Studio UI and command line."""

import re

from proton.vpn.session.servers.types import ServerFeatureEnum


FEATURES = {flag.name.lower().replace("_", "-"): flag for flag in ServerFeatureEnum}
SERVER_TYPES = ("normal", *FEATURES)


def country_codes(values: list[str] | None) -> list[str]:
    codes = []
    for value in values or []:
        for code in re.split(r"[,;\s]+", value.strip()):
            if not code:
                continue
            if not re.fullmatch("[A-Za-z]{2}", code):
                raise ValueError("Use two-letter country codes such as NL or SE.")
            if code.upper() not in codes:
                codes.append(code.upper())
    return codes


def matches_types(features: set[ServerFeatureEnum], types: list[str]) -> bool:
    """Type choices are alternatives. Explicit feature requirements are cumulative."""
    if not types:
        return True
    if "normal" in types and not features.intersection({FEATURES["secure-core"], FEATURES["tor"]}):
        return True
    return any(FEATURES.get(name) in features for name in types)
