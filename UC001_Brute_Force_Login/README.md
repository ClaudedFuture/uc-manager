# UC001 — Brute Force Login Detection

## Overview
Detects brute force login attempts by identifying source IPs that generate 10 or more authentication failures within a 5-minute window against any destination.

## MITRE ATT&CK Mapping
- **Tactic:** Credential Access (TA0006)
- **Technique:** Brute Force (T1110)
- **Sub-techniques:** Password Guessing (T1110.001), Password Spraying (T1110.003)

## Data Sources Required
| Source | Splunk Data Model | Example Sourcetypes |
|--------|-------------------|---------------------|
| Windows Event Logs | Authentication | `WinEventLog:Security` (EventCode 4625) |
| Linux PAM / syslog | Authentication | `linux_secure`, `syslog` |
| VPN / Remote Access | Authentication | `cisco:asa`, `paloalto:firewall` |
| Active Directory | Authentication | `XmlWinEventLog:Security` |

## Search Logic
1. Aggregates failed authentication events using the `Authentication` data model (`tstats`)
2. Groups by source IP, username, and destination in 5-minute buckets
3. Filters for 10+ failures per bucket
4. Assigns a risk score based on failure volume

## Risk Score Thresholds
| Failure Count | Risk Score |
|---------------|------------|
| >= 50         | Critical   |
| >= 25         | High       |
| >= 10         | Medium     |

## Response Actions
1. **Investigate** the source IP — check for geolocation anomalies or known bad IPs via threat intel.
2. **Correlate** with any subsequent successful login from the same `src` within 15 minutes (potential successful breach).
3. **Block** the source IP at the perimeter firewall if confirmed malicious.
4. **Notify** the affected user account owners.

## Tuning Notes
- Increase the `failure_count` threshold (currently `10`) in environments with high-volume service accounts.
- Whitelist known vulnerability scanners and monitoring systems via the `src` field.
- Adjust the time window (`5m`) to `15m` for low-traffic environments to reduce false negatives.

## False Positive Scenarios
- Misconfigured service accounts with expired/rotated credentials
- Password managers hitting multiple systems simultaneously
- Penetration testing or vulnerability scanning activity
