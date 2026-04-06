# UC003 — Windows Privilege Escalation Detection

## Overview
Detects privilege escalation activity on Windows endpoints by correlating Security Event Log entries related to special privilege assignment, privileged service calls, and explicit credential usage (RunAs). Filters out built-in service accounts to reduce noise and focuses on interactive user activity.

## MITRE ATT&CK Mapping
- **Tactic:** Privilege Escalation (TA0004)
- **Technique:** Abuse Elevation Control Mechanism (T1548), Valid Accounts (T1078)
- **Sub-techniques:** Bypass User Account Control (T1548.002)

## Data Sources Required
| Source | Index / Sourcetype | Notes |
|--------|--------------------|-------|
| Windows Security Event Log | `wineventlog` / `WinEventLog:Security` | Requires Advanced Audit Policy: Privilege Use |
| Domain Controllers | `wineventlog` | Required for domain-wide coverage |
| Endpoints (EDR forwarded) | `wineventlog` | Agent-forwarded events |

### Required Windows Audit Policy Settings
```
Computer Configuration > Windows Settings > Security Settings >
  Advanced Audit Policy Configuration > Privilege Use:
    - Audit Sensitive Privilege Use: Success, Failure
    - Audit Non Sensitive Privilege Use: Success
```

## Event Codes Monitored
| EventCode | Description |
|-----------|-------------|
| 4672 | Special privileges assigned to new logon |
| 4673 | A privileged service was called |
| 4674 | An operation was attempted on a privileged object |
| 4648 | A logon was attempted using explicit credentials (RunAs) |

## Search Logic
1. Collects the four privilege-related Security Event Codes.
2. Normalizes username across multiple field names (`Account_Name`, `SubjectUserName`, `TargetUserName`).
3. Excludes built-in service accounts (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, machine accounts ending in `$`).
4. Aggregates by user and host, counting events and distinct event types over the search window.
5. Alerts when 5+ events OR 3+ distinct event types are observed (multi-technique activity).
6. Assigns risk score based on event volume and variety.

## Risk Score Thresholds
| Condition | Risk Score |
|-----------|------------|
| 3+ distinct event types AND 20+ events | Critical |
| 3+ distinct event types (any count)    | High |
| 20+ events (any event type mix)        | High |
| 5+ events                              | Medium |

## Response Actions
1. **Verify** whether the user legitimately requires elevated privileges on the target host.
2. **Review** the user's recent logon history — check for anomalous source IPs or off-hours activity.
3. **Correlate** with process creation events (EventCode 4688) to identify which processes triggered the privilege use.
4. **Check** for UAC bypass indicators: process spawning from unusual parent processes or temp directories.
5. **Escalate** to Incident Response if a non-admin user shows `critical` risk score.

## Tuning Notes
- Add legitimate admin accounts that routinely trigger these events to a `priv_escalation_whitelist` lookup.
- Narrow the search to specific OUs or hosts if domain-wide coverage causes alert fatigue.
- Reduce `event_count` threshold to `3` for high-value asset hosts (Domain Controllers, jump boxes).

## False Positive Scenarios
- IT admins performing routine maintenance tasks
- Software installers legitimately requesting elevated rights
- Scheduled tasks running under elevated service accounts
- Group Policy application events on domain controllers
