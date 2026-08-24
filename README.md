# Security Log Analyzer

A Python-based cybersecurity tool that analyzes security logs and identifies suspicious login activity.

## Features

- Analyzes authentication logs
- Detects failed login attempts
- Identifies suspicious IP addresses
- Detects repeated failed login activity
- Detects unauthorized access attempts
- Displays a security status report

## Technologies Used

- Python
- Regular Expressions
- File Handling
- Collections

## How It Works

The application reads security events from a log file and analyzes login activity.

If an IP address generates multiple failed login attempts, the application flags it as suspicious.

It also identifies unauthorized access attempts and displays security alerts.

## How to Run

1. Install Python 3.x.
2. Open the project folder.
3. Make sure `security.log` is in the same folder as `log_analyzer.py`.
4. Run:

```bash
python R:\C\Project\Security_Log_Analyzer\log_analyzer.py