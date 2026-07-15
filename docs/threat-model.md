# AVPCM-ZT Threat Model

## Overview

This document identifies potential security threats against the AVPCM-ZT system and the defenses implemented to mitigate those threats.

The system involves communication between endpoint agents and a central server. Because the system manages security operations such as vulnerability scanning and patch deployment, protecting the integrity, authenticity, and availability of the system is critical.

This threat model focuses on identifying possible attack vectors against the system and the mechanisms used to reduce those risks.

## Identified Threats and Mitigations

| Threat | Description | Mitigation |
|------|-------------|------------|
| Fake Agent Enrollment | An attacker attempts to register a malicious agent in the system. | Enrollment requires a single-use enrollment key provided by the administrator. |
| Token Theft | An attacker steals the authentication token from a device and attempts to impersonate the agent. | Tokens can be revoked by the server and are tied to a specific device identity. |
| Replay Attack | An attacker replays previously captured heartbeat or job messages. | Heartbeat messages include a monotonically increasing counter to detect abnormal patterns. |
| Unauthorized Job Execution | An attacker attempts to execute jobs intended for another device. | Jobs are bound to a specific device_id and validated by the server. |
| Data Tampering | An attacker attempts to modify scan results or job status messages. | All communication occurs over authenticated API requests. |
| Denial of Service | An attacker floods the server API with requests to disrupt system operation. | Server-side rate limiting and authentication checks reduce the impact of such attacks. |

## Security Model

The AVPCM-ZT system follows a security architecture designed to protect both endpoint agents and the central server infrastructure.

### Agent Authentication

Each agent must enroll with the server using a valid single-use enrollment key. During enrollment, the server generates a unique device identifier and an authentication token. The agent must present this token in all subsequent API requests.

### Secure Communication

All communication between agents and the server occurs through authenticated API requests. This prevents unauthorized entities from interacting with the system.

### Agent-Initiated Communication

The system uses an agent-initiated communication model. Endpoint agents always initiate communication with the server when performing actions such as enrollment, heartbeat reporting, scan submission, and job polling.

This design prevents the need for inbound connections to endpoint devices, which improves compatibility with firewall and NAT-restricted environments.

### Controlled Job Execution

Remediation jobs are created by administrators through the web interface and stored on the server. Each job is bound to a specific device and must be claimed by the intended agent before execution.

This ensures that devices cannot execute jobs that were not assigned to them.

### Audit and Monitoring

The system records device activity, job execution status, and administrative actions. These records allow administrators to monitor system behavior and detect abnormal activity patterns.