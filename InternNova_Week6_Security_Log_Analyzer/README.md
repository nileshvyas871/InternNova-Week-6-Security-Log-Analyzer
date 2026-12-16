# InternNova Week 6 – Security Log Analyzer

**Project 3 | Defensive Security | Beginner**

A small Python project that reads a training authentication log, looks for repeated failed logins, and creates alerts in TXT, CSV and JSON formats.

## What it does
- Reads timestamped authentication events from `data/sample_auth.log`.
- Counts failed login attempts by source IP address.
- Creates a **High** alert when an IP has 5 or more failed logins.
- Creates a **Medium** alert when a successful login follows 3 or more failures from the same IP.
- Saves the alerts and a short analysis summary in `output/`.

This is a learning demonstration using synthetic sample data. It does not monitor a computer or network in real time.

## Requirements
- Python 3.9 or newer
- VS Code (recommended)
- No third-party Python packages required.

## Run in VS Code
1. Extract this ZIP file.
2. Open the `InternNova_Week6_Security_Log_Analyzer` folder in VS Code.
3. Open **Terminal → New Terminal**.
4. Check Python: `python --version` (on some systems use `py --version`).
5. Run:

   ```bash
   python src/log_analyzer.py
   ```

6. Open the `output` folder to see `alerts.csv`, `alerts.json` and `summary.txt`.

If `python` is not recognised on Windows, try:

```powershell
py src/log_analyzer.py
```

## Try your own training events
Open `data/sample_auth.log` and add lines in this format:

```text
2026-12-16T10:30:00Z src=203.0.113.25 event=login status=failed user=demo
```

Use only logs you own or are authorised to analyse. The IP addresses in the sample file are documentation/example addresses, not real targets.

## Detection logic
- **Rule 1 – Repeated failures:** 5 or more failed logins from one IP → High.
- **Rule 2 – Success after failures:** a successful login after 3 or more earlier failures from the same IP → Medium.

The thresholds are simple demonstration rules, not a complete production SOC detection system. An alert is an indicator for investigation, not proof that an account was compromised.

## Project contents
- `src/log_analyzer.py` – main Python program.
- `data/sample_auth.log` – synthetic training log.
- `output/` – generated reports (created/updated when the program runs).
- `tests/test_log_analyzer.py` – basic unit tests.
- `docs/ONE_PAGE_REPORT_TEMPLATE.md` – fill this with your own run results.
- `docs/VIVA_NOTES.md` – short explanation for your demonstration.

## Important safety note
Do not use this project to collect credentials, access other people's systems, or analyse logs without permission. Keep real usernames, IP addresses and other sensitive information out of public GitHub repositories.
