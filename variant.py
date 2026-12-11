#!/usr/bin/env python3
"""WIC2005 mid-semester test: your personal API settings.

    python3 variant.py <your full matric number>

Prints the values YOUR API must use: student id, site code, VLAN range, the five seed devices,
the two seed VLANs and your login. Everyone's values are different, and the lecturer's grader
works them out from your matric number in exactly the same way.

You may import this file in your own server:

    from variant import variant
    v = variant(os.environ["STUDENT_MATRIC"])

Keep your matric number out of public places (a public GitHub repo, for example): put it in an
environment variable on your host instead. Uses only the Python standard library.
"""
import hashlib
import json
import re
import sys

SITES = ["KUL", "PEN", "JHB", "KCH", "BKI", "IPH", "MKZ", "KTN", "KBR", "SBN",
         "AOR", "KUA", "SDK", "MYY", "TWU", "BTU", "LGK", "PJY", "SHA", "KLG"]
ROLES = ["core", "distribution", "access", "edge", "wireless"]
# name suffix, role, model: the five seed devices every API starts with
SEED = [
    ("core-rt01", "core", "Cisco C8300"),
    ("dist-sw01", "distribution", "Cisco C9300"),
    ("acc-sw01", "access", "Cisco C9200"),
    ("acc-sw02", "access", "Cisco C9200"),
    ("edge-fw01", "edge", "Fortinet FG-100F"),
]


def normalise(matric):
    return matric.strip().upper()


def last4(matric):
    digits = re.sub(r"\D", "", matric)
    if len(digits) < 4:
        raise ValueError(f"matric number {matric!r} needs at least 4 digits")
    return digits[-4:]


def proof(matric, nonce):
    """What GET /api/v1/proof?nonce=<nonce> must return in its "proof" field."""
    return hashlib.sha256(f"{normalise(matric)}:{nonce}".encode()).hexdigest()


def variant(matric):
    m = normalise(matric)
    sid = last4(m)
    h = hashlib.sha256(f"WIC2005-MT:{m}".encode()).hexdigest()
    site = SITES[int(h[4:6], 16) % len(SITES)]
    lo = 100 + (int(h[0:4], 16) % 70) * 50
    o2, o3 = int(sid[2:]), int(h[6:8], 16) % 250 + 1
    prefix = site.lower()
    devices = [
        {"name": f"{prefix}-{suffix}", "role": role, "ip": f"10.{o2}.{o3}.{10 + i}", "model": model}
        for i, (suffix, role, model) in enumerate(SEED)
    ]
    return {
        "student": sid,
        "course": "WIC2005",
        "site": site,
        "vlan_range": [lo, lo + 49],
        "devices": devices,
        "vlans": [{"id": lo, "name": "mgmt"}, {"id": lo + 10, "name": "users"}],
        "username": f"netops-{sid}",
        "password": hashlib.sha256(f"WIC2005-MT-pw:{m}".encode()).hexdigest()[:12],
    }


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.split("\n\n")[1])
    print(json.dumps(variant(sys.argv[1]), indent=2))


if __name__ == "__main__":
    main()
