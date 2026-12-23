# RegistryGuard
Windows Registry Change Monitoring System

Author: Siddheshwar Sanjay Bhange | Cybersecurity Intern, Unified Mentor | SB HACKER

## Features
- Autorun Run/RunOnce monitoring HKCU+HKLM
- Defender/Firewall/UAC/Winlogon tampering detection
- Baseline + SHA-256 integrity
- Critical/High alerts, JSON report

## Run
```
python registry_guard.py --baseline
python registry_guard.py --scan
python registry_guard.py --monitor 10
```
