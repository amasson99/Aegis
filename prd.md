# Product Requirements Document (PRD)

## Product Name

Aegis Sentinel (working title)

## Summary

A lightweight Windows-native security monitoring daemon for self-hosted Docker applications.

The MVP monitors Docker containers running through Docker Desktop on Windows, detects common attack patterns and suspicious behavior, and performs automated defensive actions such as:

* banning IPs
* stopping containers
* sending alerts
* collecting incident logs

The MVP is intentionally:

* GUI-less
* local-only
* single-machine
* rules-based
* simple to install
* focused on developer self-hosters

This is not antivirus software and not AI-driven malware detection.

---

# Goals

## Primary Goal

Provide self-hosted developers with basic automated protection against common attacks targeting Dockerized applications.

## Secondary Goals

* Demonstrate practical security engineering skills
* Create a portfolio-quality open-source security tool
* Build an extensible foundation for future GUI/cloud features
* Learn Docker security and host-level monitoring

---

# Non-Goals (MVP)

The MVP will NOT include:

* AI/LLM detection
* Kernel-level monitoring
* Linux support
* GUI/dashboard
* Cloud sync
* Multi-machine orchestration
* Deep packet inspection
* Malware scanning
* Enterprise SIEM features
* User authentication
* Auto-updating
* Browser UI

---

# Target User

## Primary User

Indie developers self-hosting applications using Docker Desktop on Windows.

## Technical Assumptions

User:

* knows basic Docker usage
* can run CLI commands
* understands basic networking
* wants simple security improvements
* does not want enterprise tooling complexity

---

# Supported Environment

## OS

* Windows 11 latest stable

## Container Runtime

* Docker Desktop latest stable

## Python Version

* Python 3.12+

---

# High-Level Architecture

```text
+-----------------------------+
|     Aegis Sentinel          |
|-----------------------------|
| Event Monitor               |
| Threat Detection Engine     |
| Rule Engine                 |
| Incident Manager            |
| Response Engine             |
| Alert Dispatcher            |
| Local Log Store             |
+-----------------------------+
              |
              v
+-----------------------------+
| Docker Desktop Containers   |
+-----------------------------+

              |
              v

+-----------------------------+
| Windows Firewall            |
+-----------------------------+
```

---

# Core MVP Features

## 1. Docker Container Monitoring

### Description

Continuously monitor running Docker containers and stream logs/events.

### Requirements

* Detect container start/stop/restart
* Monitor container stdout/stderr logs
* Monitor container health status
* Poll resource usage every X seconds

### Inputs

* Docker API
* Docker logs stream

### Outputs

* Structured internal events

### Acceptance Criteria

* System detects new containers within 5 seconds
* Logs can be streamed continuously without crashing
* Handles container restarts gracefully

---

## 2. Threat Detection Engine

### Description

Rules-based detection system for suspicious activity.

### MVP Threat Types

#### Brute Force Detection

Detect repeated failed authentication attempts.

Indicators:

* repeated 401/403 responses
* repeated failed login strings
* threshold exceeded within time window

Default Threshold:

* 25 failed attempts within 60 seconds

---

#### Request Flood Detection

Detect excessive requests from a single IP.

Indicators:

* repeated requests exceeding threshold

Default Threshold:

* 300 requests within 60 seconds

---

#### Suspicious User Agent Detection

Detect obviously malicious/scanner agents.

Examples:

* sqlmap
* nikto
* masscan
* python-requests
* curl flood patterns

---

#### Container Resource Spike

Detect abnormal CPU or memory spikes.

Indicators:

* CPU > 90% for sustained duration
* Memory > 90%

---

## 3. Rule Engine

### Description

Configurable detection thresholds and actions.

### Config Source

YAML config file.

Example:

```yaml
bruteforce:
  enabled: true
  threshold: 25
  interval_seconds: 60
  action: ban_ip

request_flood:
  enabled: true
  threshold: 300
  interval_seconds: 60
  action: temporary_ban
```

### Requirements

* Hot reload config changes
* Graceful fallback to defaults

---

## 4. Automated Response Engine

### Description

Perform defensive actions automatically.

## MVP Actions

### Temporary Firewall Ban

Block offending IP using Windows Firewall.

Implementation:

* PowerShell or netsh

Default Duration:

* 1 hour

---

### Container Shutdown

Stop target container after severe threat detection.

Conditions:

* configurable
* disabled by default

---

### Incident Snapshot

Capture:

* recent logs
* container metadata
* timestamps
* offending IP

Save locally as JSON.

---

## 5. Alert System

### Description

Notify operator of incidents.

## MVP Alert Channels

### Email Alerts

SMTP-based.

### Discord Webhook

Optional.

---

### Alert Payload

Include:

* timestamp
* threat type
* container name
* offending IP
* action taken

---

## 6. Logging System

### Description

Structured local logging.

### Requirements

* JSON logs
* rotating log files
* log severity levels

### Log Types

* INFO
* WARNING
* ALERT
* CRITICAL

---

# Technical Design

## Language

Python

## Recommended Libraries

### Docker

* docker SDK

### Async Runtime

* asyncio

### Config

* pydantic
* pyyaml

### Logging

* structlog

### Monitoring

* psutil

### HTTP

* httpx

### Firewall Integration

* subprocess invoking PowerShell/netsh

---

# Suggested Project Structure

```text
aegis/
├── main.py
├── config/
├── detectors/
├── responders/
├── alerts/
├── monitors/
├── models/
├── storage/
├── utils/
├── tests/
└── logs/
```

---

# Internal Components

## ContainerMonitor

Responsibilities:

* subscribe to Docker events
* stream logs
* normalize events

---

## ThreatDetector

Responsibilities:

* analyze event stream
* apply detection rules
* emit incidents

---

## ResponseManager

Responsibilities:

* execute defensive actions
* track temporary bans
* recover expired bans

---

## AlertManager

Responsibilities:

* send notifications
* format alerts

---

# Security Considerations

## Important Constraints

* Never expose Docker socket remotely
* Never run sentinel inside monitored container
* Principle of least privilege where possible

## Risks

* False positives causing self-DOS
* Attackers triggering automated shutdowns
* Log flooding

## Mitigations

* Cooldowns
* Rate-limited actions
* Configurable thresholds

---

# CLI Interface

## Commands

### Start Daemon

```bash
python main.py
```

### Dry Run Mode

```bash
python main.py --dry-run
```

### Test Alert

```bash
python main.py --test-alert
```

### Print Active Bans

```bash
python main.py --list-bans
```

---

# Example Incident Flow

```text
1. FastAPI logs repeated 401 failures
2. Threat detector aggregates events
3. Threshold exceeded
4. Incident generated
5. Firewall ban applied
6. Alert sent
7. Incident snapshot saved
8. Ban expiration scheduled
```

---

# Storage

## Local SQLite Database

Tables:

* incidents
* banned_ips
* alert_history

---

# Testing Requirements

## Unit Tests

* rule evaluation
* threshold timing
* log parsing
* config loading

## Integration Tests

* Docker container monitoring
* firewall rule creation
* alert sending

---

# MVP Success Criteria

The MVP is successful if:

* it can monitor Docker containers reliably
* it detects brute force attempts
* it can automatically ban IPs
* it can stop a container safely
* alerts function correctly
* it runs continuously for 24+ hours without crashing

---

# Future Roadmap (Post-MVP)

## Phase 2

* GUI dashboard
* real-time threat visualization
* threat scoring
* metrics graphs

## Phase 3

* Linux support
* reverse proxy integrations
* Cloudflare integration
* SSH monitoring

## Phase 4

* distributed monitoring
* remote management
* plugin system
* anomaly detection

---

# Recommended First Sprint

## Sprint Goal

Basic end-to-end attack detection flow.

## Tasks

1. Connect to Docker API
2. Stream container logs
3. Parse failed login attempts
4. Detect brute force threshold
5. Add Windows firewall IP blocking
6. Send Discord webhook
7. Save incident locally

## Definition of Done

A test attacker IP triggers:

* detection
* firewall block
* Discord alert
* incident log creation
