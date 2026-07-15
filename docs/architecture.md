# AVPCM-ZT System Architecture

## System Overview

AVPCM-ZT is a distributed security system designed to monitor endpoint devices, detect vulnerabilities, and automatically deploy remediation actions.

The system consists of three primary components:

1. Agent (Endpoint Node)
2. Server API (Central Control System)
3. Web Administration Interface

The agent runs on endpoint devices such as laptops, servers, or IoT systems. It is responsible for scanning the device, reporting vulnerabilities, receiving remediation jobs, and executing those jobs.

The Server API acts as the central brain of the system. It receives reports from agents, stores system state, creates remediation jobs, and exposes APIs for both agents and administrators.

The Web Administration Interface allows security administrators to monitor devices, review vulnerabilities, approve remediation actions, and observe the overall security posture of the network.

All communication between agents and the server is initiated by the agent. This polling-based architecture ensures compatibility with devices behind firewalls or NAT environments where inbound connections may be restricted.

The system is designed to operate securely using authenticated API communication, device enrollment mechanisms, and controlled job execution.

## High Level System Architecture

```mermaid
flowchart LR

Agent["Agent (Endpoint Node)"]
Server["Server API"]
DB[(Database)]
Admin["Web Admin Dashboard"]

Agent -->|Enroll / Heartbeat / Scan Results| Server
Agent -->|Poll for Jobs| Server
Server -->|Store Data| DB
Admin -->|View Devices / Create Jobs| Server
Server -->|Send Job Response| Agent
```

## Diagram Explanation

The diagram above represents the high-level architecture of the AVPCM-ZT system.

## Diagram Explanation

The diagram above represents the high-level architecture of the AVPCM-ZT system. It shows the main components of the system and how they interact with each other.

### Agent (Endpoint Node)

The Agent runs on endpoint devices such as laptops, servers, or IoT systems. It is responsible for collecting device information, performing vulnerability scans, and executing remediation jobs assigned by the server.

The agent initiates all communication with the central server. This design ensures that devices behind firewalls or NAT environments can still participate in the system without requiring inbound connections.

The agent communicates with the server to perform the following operations:

- Device enrollment
- Heartbeat reporting
- Uploading scan results
- Polling the server for pending jobs
- Reporting job execution status

### Server API

The Server API acts as the central control system of AVPCM-ZT. It receives information from agents, processes that information, and coordinates remediation actions across the system.

The server is responsible for:

- Authenticating agents
- Registering new devices
- Storing scan results
- Creating and assigning remediation jobs
- Tracking job execution progress
- Providing data to the administrative dashboard

All agent communication flows through this component.

### Database

The database stores the persistent state of the system. It maintains records related to devices, vulnerabilities, remediation jobs, and audit logs.

Typical data stored in the database includes:

- Registered devices
- Device heartbeat history
- Vulnerability scan results
- Remediation job definitions
- Job execution status
- Administrative actions and audit logs

Agents never communicate directly with the database. All database interactions are handled by the Server API.

### Web Administration Dashboard

The Web Administration Dashboard is used by security administrators to monitor and control the system.

Through this interface, administrators can:

- View registered devices
- Review vulnerability reports
- Approve or create remediation jobs
- Monitor job execution status
- Observe the overall security posture of the network

The dashboard communicates only with the Server API and never directly with agents.

### Communication Model

The architecture follows an agent-initiated communication model. In this model, the endpoint agents always initiate connections to the server when performing operations such as enrollment, heartbeat reporting, scan submission, and job polling.

This polling-based architecture ensures compatibility with network environments where inbound connections to endpoints are restricted.

## Device Lifecycle Flow

```mermaid
flowchart TD

Install["Agent Installed"]
Enroll["Device Enrollment"]
Heartbeat["Heartbeat Loop"]
Scan["Vulnerability Scan"]
Report["Send Scan Results"]
CreateJob["Admin Creates Job"]
Poll["Agent Polls For Job"]
Execute["Execute Patch Job"]
Status["Send Job Status"]

Install --> Enroll
Enroll --> Heartbeat
Heartbeat --> Scan
Scan --> Report
Report --> Poll
Poll --> Execute
Execute --> Status
Status --> Heartbeat
```

### Lifecycle Explanation

The lifecycle diagram shows the operational loop of an endpoint device in AVPCM-ZT.

After the agent is installed, the device enrolls with the server and receives a unique identity (device_id) and authentication token. The agent then enters a continuous loop where it:

- Sends periodic heartbeats to confirm the device is online
- Performs vulnerability scans and reports findings to the server
- Polls the server for pending remediation jobs
- Executes assigned jobs (such as patch deployment)
- Reports job progress and final status back to the server

The agent returns to the heartbeat loop after completing a job. This polling-based cycle ensures the server can coordinate remediation activities without requiring inbound connections to endpoint devices.