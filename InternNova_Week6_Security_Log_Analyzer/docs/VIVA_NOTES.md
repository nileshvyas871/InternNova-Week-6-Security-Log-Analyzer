# Viva / Demonstration Notes

## Project in one sentence
This is a Python tool that reads authentication logs, detects repeated failed logins and creates evidence-based alerts.

## Explain these terms simply
- **Log:** A record of an event that happened in a system.
- **Source IP:** The network address recorded as the source of an event.
- **Failed login:** An authentication attempt that was not successful.
- **Detection rule:** A condition used to identify an event that may need investigation.
- **Severity:** A label describing the relative importance of an alert.
- **False positive:** A normal event incorrectly flagged as suspicious.
- **SOC:** Security Operations Center; a team/function that monitors and investigates security events.

## How does the code work?
1. `parse_log_line()` checks whether a line follows the expected format.
2. `run_analyzer()` reads the file and skips invalid lines.
3. `analyse_events()` counts failed logins and applies the two detection rules.
4. `write_reports()` saves the alerts in CSV, JSON and TXT formats.

## Why is five failed attempts not proof of an attack?
A shared office IP, a user forgetting a password, or an automated service may create repeated failures. The alert is a signal to investigate, not proof of compromise.

## Why use CSV and JSON?
CSV is easy to open in Excel. JSON is useful for structured data and for passing results to other programs.

## What are the project limitations?
It analyses a prepared file, not live events. The rules are basic examples. A real SOC would add time windows, account context, allow-lists, correlation, secure log collection and alert tuning.

## Safety
Use only synthetic logs or logs you are authorised to analyse. Do not publish real usernames, internal IPs, tokens or personal data.
