"""IOC helpers: refang, classify and deduplicate indicators."""
import ipaddress
import re

HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$", re.I)


def refang(value: str) -> str:
    """Turn defanged indicators (hxxp://evil[.]com) back into normal form."""
    v = value.strip()
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    return v.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":").replace("[at]", "@")


def classify(value: str) -> str:
    """Return ip | private_ip | url | md5 | sha1 | sha256 | domain | unknown."""
    v = refang(value)
    try:
        ip = ipaddress.ip_address(v)
        return "ip" if ip.is_global else "private_ip"
    except ValueError:
        pass
    if re.match(r"^https?://", v, re.I):
        return "url"
    if re.fullmatch(r"[a-fA-F0-9]+", v) and len(v) in HASH_LEN:
        return HASH_LEN[len(v)]
    if DOMAIN_RE.match(v):
        return "domain"
    return "unknown"


def load_iocs(lines):
    """Yield (clean_value, type) for each non-empty, non-comment line, without duplicates."""
    seen = set()
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        v = refang(line)
        if v.lower() in seen:
            continue
        seen.add(v.lower())
        yield v, classify(v)
