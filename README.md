# Apache Web Log Security Analyzer

A beginner-friendly SOC project built to understand how web server logs can be analyzed and monitored using Linux and Bash.

## Overview

This project analyzes Apache access logs to identify useful security information and potentially suspicious activity.

It supports both historical log analysis and real-time monitoring.

## Features

- HTTP status code analysis
- HTTP method analysis
- Source IP analysis
- Top requested URLs
- 403 and 404 detection
- Sensitive path detection
- Repeated request detection
- Login attempt detection
- Suspicious request pattern detection
- User-Agent detection
- Basic IP risk scoring
- Real-time log monitoring
- Security report generation

## Detection

The analyzer looks for potentially suspicious request patterns such as:

- ../
- /etc/passwd
- <script
- union select
- cmd=
- /bin/sh

It also checks for requests to sensitive paths such as:

- /admin/
- /backup/
- /private/
- /config/
- /phpmyadmin/

These detections are treated as indicators for investigation and do not automatically mean that an attack has occurred.

## Real-Time Monitoring

The project includes a live monitoring script that watches the Apache access log for new requests.

When potentially suspicious activity is detected, the monitor generates an alert and assigns a basic severity level.

## Risk Scoring

The analyzer combines multiple indicators to calculate a basic risk score for an IP address.

The indicators include repeated requests, 403 responses, 404 responses, sensitive paths, login attempts, and suspicious request patterns.

The resulting risk level can be LOW, MEDIUM, or HIGH.

## Security Reports

The project can generate reports containing request statistics, HTTP status codes, source IPs, suspicious activity, login activity, and security alerts.

## Project Structure

apache-log-analyzer/
├── analyzer.sh
├── monitor.sh
├── report.sh
├── sample-access.log
├── README.md
└── reports/

## Technologies Used

- Linux
- Bash
- Apache2
- AWK
- grep
- Regular Expressions

## Usage

Analyze existing Apache logs:

sudo ./analyzer.sh

Start real-time monitoring:

./monitor.sh

Generate a security report:

./report.sh

## Lab Environment

The project was developed and tested in a local Linux virtual machine running Apache2.

All test traffic was generated against the local Apache server. Suspicious-looking requests were intentionally created to test the detection rules.

## What I Learned

This project helped me understand how Apache access logs are structured and how they can be used for security monitoring.

While building it, I practiced Bash scripting, AWK, grep, regular expressions, HTTP methods and status codes, log analysis, detection rules, basic risk scoring, real-time monitoring, and security alerting.

It also helped me understand the basic workflow of a SOC analyst: collecting logs, analyzing events, identifying suspicious activity, and prioritizing events for further investigation.

## Future Improvements

- Web-based dashboard
- Better time-based detection
- JSON and CSV report generation
- IP reputation checks
- SIEM integration
- Improved false-positive handling

## Disclaimer

This project was created for educational and defensive-security purposes. All testing was performed in a locally controlled environment.
