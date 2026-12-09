#!/usr/bin/env python3
"""Refresh the vendored disposable-domain list used by auth.signup_guard.

Downloads the blocklist of the disposable-email-domains project (CC0) and
rewrites src/flyfun_common/auth/domain_lists/disposable_email_domains.txt. Run before
a release and commit the result. Refuses to write if the download looks wrong
(too short, unexpected characters, or a mainstream domain in it).
"""

from __future__ import annotations

import re
import sys
import urllib.request
from pathlib import Path

URL = (
    "https://raw.githubusercontent.com/disposable-email-domains/"
    "disposable-email-domains/main/disposable_email_blocklist.conf"
)
DATA = Path(__file__).resolve().parents[1] / "src/flyfun_common/auth/domain_lists"
TARGET = DATA / "disposable_email_domains.txt"
STANDARD = DATA / "standard_email_domains.txt"
_DOMAIN = re.compile(r"^[a-z0-9.-]+\.[a-z0-9-]+$")


def main() -> int:
    with urllib.request.urlopen(URL, timeout=30) as resp:
        text = resp.read().decode("utf-8")
    domains = sorted({d.strip().lower() for d in text.splitlines() if d.strip()})
    bad = [d for d in domains if not _DOMAIN.match(d)]
    if len(domains) < 1000 or bad:
        print(f"refusing: {len(domains)} domains, {len(bad)} malformed {bad[:5]}")
        return 1
    standard = {
        line.split("#", 1)[0].strip()
        for line in STANDARD.read_text().splitlines()
    } - {""}
    clash = standard.intersection(domains)
    if clash:
        print(f"refusing: standard domains in the blocklist: {sorted(clash)}")
        return 1
    old = set(TARGET.read_text().split()) if TARGET.exists() else set()
    TARGET.write_text("\n".join(domains) + "\n")
    print(f"{len(domains)} domains (+{len(set(domains) - old)} / -{len(old - set(domains))})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
