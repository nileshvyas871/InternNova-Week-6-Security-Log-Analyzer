# INTERNNOVA – WEEK 6 PROJECT REPORT

## Project Title
**Security Log Analyzer & Suspicious Activity Detector**

### 1. Reason for Choosing This Project
I selected this project to learn how security logs are analyzed and how suspicious login activities can be detected. It helped me understand basic cybersecurity monitoring and security alert generation.

### 2. Tools Used
- Python 3.13
- Python Standard Library
- Windows PowerShell
- CSV and JSON file formats

### 3. Methodology
1. Created a sample authentication log file containing login activities.
2. Used Python to read and analyze the log records.
3. Detected repeated failed login attempts from the same IP address.
4. Detected successful login attempts after multiple failures.
5. Generated security alerts with High and Medium severity levels.
6. Exported the results into TXT, CSV, and JSON reports.
7. Performed unit testing to verify the program.

### 4. Learning Outcomes
- Learned basic Python programming for cybersecurity.
- Understood authentication logs and IP addresses.
- Learned how to identify suspicious login patterns.
- Understood security alert severity levels.
- Learned how to generate CSV, JSON, and TXT reports.
- Practiced testing Python programs using unit tests.

### 5. Challenges Faced
- Understanding the authentication log format.
- Creating rules to detect suspicious login activities.
- Understanding how failed and successful login attempts are connected.
- Generating reports in different file formats.

### 6. Project Outcome
The Security Log Analyzer successfully analyzed 10 valid log events.

**Final Results:**
- Total Events Analyzed: 10
- Failed Login Attempts: 7
- Unique Source IPs: 3
- Security Alerts Generated: 2
- Invalid Lines: 0
- Unit Tests Passed: 3 out of 3

The project successfully detected one High-severity alert for repeated failed logins and one Medium-severity alert for a successful login after repeated failures.

### 7. Screenshots / Project Evidence
- Screenshot 1: Successful Project Execution
- Screenshot 2: Generated Security Alerts
- Screenshot 3: Unit Testing Results

### Conclusion
This project helped me understand how Python can be used for basic security log analysis and suspicious activity detection. It improved my knowledge of Python, cybersecurity monitoring, and report generation.