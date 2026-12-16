# Week 6 Project Report – Security Log Analyzer & Suspicious Activity Detector

**Student:** [Your name]  
**Organization:** InternNova  
**Track:** Cyber Security Internship – Week 6  
**Project:** Project 3 – Defensive Security

### 1. Why did I choose this project?
I chose this project to understand how a security analyst reviews authentication logs and identifies suspicious login activity. It connects Python programming with practical SOC monitoring concepts.

### 2. Technologies / Tools Used
Python 3, VS Code, regular expressions, CSV, JSON and Python standard-library modules (`re`, `csv`, `json`, `collections`, `pathlib`, `unittest`).

### 3. How did I complete the project?
I prepared a small synthetic authentication log, wrote a Python parser to read each line, grouped failed login attempts by source IP, and applied two simple detection rules. The program then generated CSV, JSON and text reports. I tested the parser and repeated-failure rule with unit tests.

### 4. What did I learn?
I learned log parsing, regular expressions, dictionaries/counters, detection rules, severity levels, evidence-based alerts, CSV/JSON reporting and basic testing.

### 5. Challenges Faced
[Write one real issue you faced while running or testing the program and explain how you fixed it. Do not invent a challenge.]

### 6. Final Outcome
The program analysed [number] valid sample events, skipped [number] invalid lines and generated [number] alerts. It created `alerts.csv`, `alerts.json` and `summary.txt`. The results were checked against the sample log.

**Important:** Replace the bracketed values with the actual output from your own run. This template is not proof that testing was completed.
