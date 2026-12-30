"""Small domain helpers (no network, no public-suffix download)."""
from __future__ import annotations
import ipaddress
import re

# Common two-part public suffixes relevant to Australian mail.
TWO_PART_SUFFIXES = {
    "com.au", "net.au", "org.au", "gov.au", "edu.au", "co.nz", "com.br",
    "co.uk", "org.uk", "com.sg", "co.in",
}

LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def domain_of_address(address: str) -> str:
    address = (address or "").strip().strip("<>").lower()
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[1].strip().strip(">").strip(".")


def registrable_domain(host: str) -> str:
    host = (host or "").strip().lower().strip(".")
    if not host or is_ip_literal(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def subdomain_of(host: str) -> str:
    host = (host or "").strip().lower().strip(".")
    reg = registrable_domain(host)
    if host == reg or not host.endswith(reg):
        return ""
    return host[: -(len(reg) + 1)]


def tld_of(host: str) -> str:
    host = (host or "").strip().lower().strip(".")
    return host.rsplit(".", 1)[-1] if "." in host else ""


def is_ip_literal(host: str) -> bool:
    host = (host or "").strip().strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def normalise_for_brand_match(text: str) -> str:
    """Lowercase, undo common digit-for-letter swaps, drop punctuation."""
    return re.sub(r"[^a-z0-9]", "", (text or "").lower().translate(LEET))


def defang(url: str) -> str:
    """Make a URL safe to paste into tickets/chat: hxxp + [.]."""
    out = re.sub(r"^https", "hxxps", url, flags=re.I)
    out = re.sub(r"^http", "hxxp", out, flags=re.I)
    return out.replace(".", "[.]")
