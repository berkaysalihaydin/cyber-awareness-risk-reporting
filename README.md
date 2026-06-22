# Cyber Awareness and Risk Reporting

An academic cybersecurity-awareness project that combines controlled phishing and captive-portal simulations with a macOS analysis dashboard. The application converts simulated user events into risk scores and awareness-oriented reports.

## Components

- Objective-C++/C++ macOS dashboard for log analysis and reporting
- Safe phishing-awareness demo that does not transmit or store credentials
- Captive-portal lab materials for isolated, authorized environments
- Anonymous example event logs
- Screenshots and report figures

## Privacy

Real participant logs, email addresses, passwords, IP addresses, and generated reports are not included. Files such as `access.log`, `captivePortalLog.txt`, and `rapor.txt` are ignored by Git.

To test the desktop analyzer, copy the anonymous example files:

```bash
cp sample_data/access.example.log CyberAwarenessDashboard/access.log
cp sample_data/captive_portal.example.log CyberAwarenessDashboard/captivePortalLog.txt
```

## Safe Demo

Open `phishing-awareness-demo/index.html` in a browser. The form is intentionally local-only: it prevents submission, stores nothing, and displays a training explanation.

## macOS Application

Open `CyberAwarenessDashboard.xcodeproj` in Xcode and run the application. The analyzer reads the local example log formats, groups events, calculates awareness risk, and produces a report.

## Ethical Use

This repository is for defensive education and controlled laboratory exercises only. Do not imitate real organizations, collect real credentials, deploy unauthorized access points, or test users without informed authorization.
