# Threat Intel Enricher

A command line tool for SOC analysts: give it a list of indicators of compromise (IOCs) and it classifies them, enriches them with **VirusTotal** and **AbuseIPDB**, and returns a verdict with the reason behind it.

Pure Python standard library (3.9+), no dependencies.

## Features

- Detects the IOC type automatically: public IP, domain, URL, MD5, SHA1, SHA256.
- Accepts **defanged** indicators (`hxxp://evil[.]com`) like the ones in threat reports.
- Skips private/reserved IPs (including documentation ranges such as 198.51.100.0/24) and removes duplicates.
- Explainable verdict: `malicious`, `suspicious`, `clean`, `unknown`.
- Output as text, CSV, JSON or Markdown (Markdown output defangs IOCs so they are safe to paste in tickets).
- `--mock` mode with **fake offline data** to try the tool without API keys.
- API keys come from environment variables, never from the code.

## Usage

```bash
# 1. Try it offline (FAKE data, only to see the output format)
python3 -m enricher.cli samples/iocs.txt --mock

# 2. Real enrichment (free API keys from virustotal.com and abuseipdb.com)
export VT_API_KEY="your-key"
export ABUSEIPDB_API_KEY="your-key"
python3 -m enricher.cli samples/iocs.txt --delay 15 --format markdown --output report.md

# 3. Tests
python3 -m unittest discover -s tests -v
```

`--delay 15` respects the VirusTotal free tier (about 4 requests per minute).

## Verdict logic

| Verdict | Condition |
|---|---|
| malicious | 5+ VirusTotal engines flag it, or AbuseIPDB confidence >= 75% |
| suspicious | 1+ VT engines, 3+ suspicious flags, or AbuseIPDB confidence >= 25% |
| clean | found in a provider with no significant detections |
| unknown | not found anywhere |

These thresholds are a simple starting point. A single provider hit is not proof: always pivot (WHOIS, passive DNS, sandbox) before acting.

## Limitations

- Reputation is not intent: shared hosting, CDNs and VPNs produce false positives.
- Only two providers so far. Adding one means writing a class with `supports` and `lookup()` in `enricher/providers.py`.
- Do not upload sensitive internal data to public services.

## Ideas for next steps

- Add AlienVault OTX, URLhaus and GreyNoise.
- Local cache to save API quota.
- Read the IPs found by my `log-detection-engine` project directly.

## License

MIT
