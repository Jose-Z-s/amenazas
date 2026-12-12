import csv
import io
import json

FIELDS = ["ioc", "type", "verdict", "reason", "vt_malicious", "vt_suspicious", "abuse_score",
          "abuse_reports", "country", "as_owner", "isp"]
LABEL = {"malicious": "MALICIOUS", "suspicious": "suspicious", "clean": "clean", "unknown": "unknown", "skipped": "skipped"}


def to_csv(rows) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS, extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def to_json(rows) -> str:
    return json.dumps(rows, indent=2)


def to_markdown(rows) -> str:
    out = ["# IOC enrichment report", "", "| IOC | Type | Verdict | Why | Country |", "|---|---|---|---|---|"]
    for r in rows:
        ioc = r["ioc"].replace(".", "[.]") if r["type"] in ("ip", "domain", "url") else r["ioc"]  # defang
        out.append(f"| `{ioc}` | {r['type']} | **{LABEL[r['verdict']]}** | {r['reason']} | {r.get('country', '')} |")
    return "\n".join(out)


def to_text(rows) -> str:
    return "\n".join(f"{LABEL[r['verdict']]:<10} {r['type']:<10} {r['ioc'][:60]:<60} {r['reason']}" for r in rows)
