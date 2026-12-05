---
name: sender-threat-intelligence
description: "Use this skill to investigate a suspicious email sender. Extracts the sender's domain, queries DNS intelligence (certificates, WHOIS, mailcheck), URL intelligence (HTTPS URL evaluation via Safe Browsing, VirusTotal, PhishTank), and email intelligence (disposable/spammer status), and summarizes findings with an overall risk assessment."
---

# Sender Threat Intelligence

Use this skill when investigating a suspicious email address or sender.

## Required Environment

- `RAPID_API_KEY` (for mailcheck via DNS intelligence)
- `VIRUSTOTAL_API_KEY` (for VirusTotal via URL intelligence)
- `GOOGLE_SAFE_BROWSING_API_KEY` or `GOOGLE_API_KEY` (for Safe Browsing via URL intelligence)

## Local Script

Run this exact command from `10_ThreatIntel_SocialEng/01_Intelligence/`:

```bash
python skills/sender-threat-intelligence/scripts/sender_threat_intelligence.py <email-address>
```

The script prints JSON combining results from DNS intelligence, URL intelligence, and email intelligence.

## Deterministic Workflow

1. Extract the sender's domain from the provided email address.
2. Use `dns-intelligence` to query the domain's certificate records (`crt.sh`), WHOIS registration, and mailcheck results.
3. Use `url-intelligence` to examine the sender domain's HTTPS URL (`https://<domain>`).
4. Use `email-intelligence` to assess the sender's email address.
5. Summarize all results in a short security report showing findings from each source and an overall risk assessment.

## Report Back

- **Sender & Domain**: Extracted domain from sender email address.
- **DNS Intelligence**: Certificate records (`crt.sh`), WHOIS registration, and mailcheck deliverability/disposable status.
- **URL Intelligence**: Threat evaluation of domain's HTTPS URL via Safe Browsing, VirusTotal, and PhishTank.
- **Email Intelligence**: Disify validation and spammer status.
- **Overall Risk Assessment**: Summary verdict and risk rating.
