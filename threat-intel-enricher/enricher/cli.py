"""python -m enricher.cli iocs.txt [--mock] [--format csv|json|markdown|text]"""
import argparse
import sys
import time

from . import report
from .ioc import load_iocs
from .providers import ProviderError, build_providers
from .scoring import verdict


def enrich(iocs, providers, delay: float = 0.0):
    rows = []
    for value, itype in iocs:
        row = {"ioc": value, "type": itype}
        if itype in ("private_ip", "unknown"):
            row.update(verdict="skipped", reason="private address or unrecognised indicator")
            rows.append(row)
            continue
        merged = {}
        errors = []
        for p in providers:
            if itype not in p.supports:
                continue
            try:
                merged.update({k: v for k, v in p.lookup(value, itype).items() if v not in (None, "")})
            except ProviderError as e:
                errors.append(f"{p.name}: {e}")
            if delay:
                time.sleep(delay)
        v, why = verdict(merged)
        if errors:
            why = (why + " | " if why else "") + "errors: " + ", ".join(errors)
        row.update(merged)
        row.update(verdict=v, reason=why)
        rows.append(row)
    return rows


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Enrich IPs, domains, URLs and hashes with threat intelligence.")
    p.add_argument("input", help="text file with one IOC per line (defanged IOCs are accepted)")
    p.add_argument("--mock", action="store_true", help="use FAKE offline data (no API keys needed)")
    p.add_argument("--format", choices=["text", "csv", "json", "markdown"], default="text")
    p.add_argument("--output")
    p.add_argument("--delay", type=float, default=0.0, help="seconds between API calls (VirusTotal free tier: ~15)")
    a = p.parse_args(argv)

    providers = build_providers(a.mock)
    if not providers:
        print("No providers configured. Set VT_API_KEY and/or ABUSEIPDB_API_KEY, or use --mock.", file=sys.stderr)
        return 2
    with open(a.input, encoding="utf-8") as fh:
        iocs = list(load_iocs(fh))
    rows = enrich(iocs, providers, a.delay)
    if a.mock:  # make it impossible to confuse demo output with real intelligence
        for r in rows:
            r["reason"] = "[MOCK DATA - NOT REAL] " + r["reason"]

    text = {"text": report.to_text, "csv": report.to_csv, "json": report.to_json, "markdown": report.to_markdown}[a.format](rows)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"{len(rows)} indicators -> {a.output}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
