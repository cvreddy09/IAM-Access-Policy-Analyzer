# IAM Policy Analyzer & Least Privilege Enforcer

## Overview
This project is a **security-focused IAM analysis engine** that scans AWS IAM roles,
identifies overly permissive policies, and generates least-privilege recommendations.

This mirrors real-world enterprise IAM governance tooling used for:
- Cloud security posture management (CSPM)
- Insider risk reduction
- Continuous compliance enforcement

## Key Capabilities
- Detects wildcard actions (`*`, `iam:*`, `ec2:*`)
- Flags wildcard resources (`Resource: *`)
- Generates least-privilege policy recommendations
- Designed for multi-account and automation-ready environments

## Architecture
- Flask REST API
- AWS IAM APIs via boto3
- Modular policy analysis engine
- Read-only IAM permissions

## Security Design
- No credential storage
- Uses IAM execution role
- Read-only access (iam:Get*, iam:List*)

## Example Usage
```bash
pip install -r requirements.txt
python app.py
curl http://localhost:5000/scan
```

## Future Enhancements
- CloudTrail-based policy simulation
- Auto-remediation via PRs
- Organization-wide scans
- Policy-as-Code enforcement

