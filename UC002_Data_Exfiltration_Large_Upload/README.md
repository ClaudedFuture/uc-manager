# UC002 — Data Exfiltration via Large Outbound Upload

## Overview
Detects potential data exfiltration by identifying internal hosts that transfer 500 MB or more of outbound data within a single hour. Enriches results with GeoIP and hostname lookups to flag transfers to cloud storage services or foreign destinations.

## MITRE ATT&CK Mapping
- **Tactic:** Exfiltration (TA0010)
- **Technique:** Exfiltration Over C2 Channel (T1041), Exfiltration to Cloud Storage (T1567.002)
- **Sub-techniques:** Exfiltration Over Web Service (T1567)

## Data Sources Required
| Source | Splunk Data Model | Example Sourcetypes |
|--------|-------------------|---------------------|
| Firewall / NGFW | Network_Traffic | `paloalto:firewall`, `cisco:asa` |
| Proxy Logs | Network_Traffic | `bluecoat:proxysg:access:syslog`, `squid` |
| NetFlow / IPFIX | Network_Traffic | `cisco:ios:syslog`, `netflow` |
| DLP Appliances | Network_Traffic | `symantec:dlp` |

## Search Logic
1. Sums outbound bytes per source IP, destination, and port in 1-hour buckets using `tstats`.
2. Converts bytes to MB and filters for transfers >= 500 MB.
3. Enriches with reverse DNS and GeoIP lookups.
4. Flags known cloud storage destinations (Dropbox, OneDrive, Google Drive, S3, Box, MEGA, WeTransfer).
5. Assigns risk score based on volume and destination type.

## Risk Score Thresholds
| Condition | Risk Score |
|-----------|------------|
| >= 5000 MB (any destination) | Critical |
| >= 2000 MB to cloud storage | High |
| >= 2000 MB (any destination) | High |
| >= 500 MB (any destination)  | Medium |

## Response Actions
1. **Verify** with the asset owner whether the transfer was authorized (backup job, migration, etc.).
2. **Inspect** DLP logs for sensitive data classification matches on the source host.
3. **Check** the destination IP/domain against threat intelligence feeds.
4. **Isolate** the source host if exfiltration is confirmed and the transfer is ongoing.
5. **Preserve** forensic evidence — capture endpoint memory and disk image if required.

## Tuning Notes
- Raise the `total_mb` threshold in environments with large backup jobs or media pipelines.
- Add authorized backup destinations to a `exfil_whitelist` lookup table and filter them out before alerting.
- Narrow scope to working hours only if off-hours transfers are already covered by a separate UC.

## False Positive Scenarios
- Scheduled backup jobs to cloud storage
- Large software deployments or patch distribution
- Video conferencing or media streaming with high egress
- Authorized data migrations between environments
