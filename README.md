# OpenPMX — Industrial Predictive Maintenance Platform

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-19-blue.svg)](https://react.dev)
[![Docker](https://img.shields.io/badge/Docker-Compose%20Ready-2496ED.svg)](docker-compose.yml)
[![Tests](https://img.shields.io/badge/Tests-Passing%20(13%20Suites)-brightgreen.svg)](tests/)

An end-to-end industrial predictive maintenance platform engineered to monitor rotary machinery, detect bearing degradation anomalies, track Overall Equipment Effectiveness (OEE), and automate maintenance work orders before catastrophic equipment failure occurs.

---

## 🏗️ System Architecture

OpenPMX couples an edge agent deployed at the machinery level with a central FastAPI processing engine and a high-performance React monitoring dashboard.

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Physical Machine / Simulation                  │
│       [ Bearing 1 ]     [ Bearing 2 ]     [ Bearing 3 ]     [ Bearing 4 ] │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Sensor Signals (Vibration / RMS / FFT)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                        Industrial Edge Agent                           │
│  - Modbus TCP / OPC-UA / Allen-Bradley / Siemens S7 Driver             │
│  - Standalone Synthetic Simulation Mode (NASA IMS benchmark model)     │
│  - Local FIFO Circular Buffer (graceful offline buffering & replay)     │
│  - Secure API Key Ingestion (`X-API-Key` Authentication)               │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ HTTPS Ingestion (HTTP/2 / REST)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                         FastAPI Central Backend                        │
│  - Ingestion Engine & Sensor Data Persistence (SQLite / SQLAlchemy)   │
│  - Real-Time FFT & RMS Bearing Health Assessment (0–100 Health Score) │
│  - Anomaly Detection & Remaining Useful Life (RUL) Forecaster          │
│  - Machine Downtime State Machine & OEE Calculator (24h Window)        │
│  - Dynamic Work-Order & Report Generator (ReportLab PDF)               │
│  - JWT RBAC (Admin, Technician, Viewer) & Dynamic Secret Management    │
└───────────────────┬───────────────────────────────────┬────────────────┘
                    │ WebSocket Event Bus               │ REST API / PDF
                    ▼                                   ▼
┌──────────────────────────────────────┐   ┌─────────────────────────────┐
│       React 19 Monitoring Dashboard  │   │   Maintenance Work Orders   │
│  - Live Health Gauges & RMS Telemetry│   │  - Automated PDF dispatch   │
│  - Bearing Degradation Matrix        │   │  - ISO vibration severity   │
│  - Historical State Rehydration      │   │  - Downtime incident logs   │
│  - Alert Notification Center         │   │                             │
└──────────────────────────────────────┘   └─────────────────────────────┘
```

---

## 🌟 Key Features

### 1. Dual & Multi-Bearing Vibration Analytics
- **RMS Acceleration Tracking**: Continuously monitors root-mean-square acceleration across 4 bearing channels.
- **NASA IMS Bearing Dataset Benchmarking**: Validated against NASA's run-to-failure bearing vibration repository, accurately pinpointing the outer-race failure of Bearing 3 (908% vibration surge) and flagging degradation weeks in advance.
- **Dynamic Health Scoring (0–100)**: Normalizes complex multi-axis spectral data into an actionable health gauge for plant floor technicians.

### 2. Real-Time Telemetry & Historical State Hydration
- **Low-Latency WebSocket Streaming**: Telemetry is pushed instantly to connected operators via WebSockets (`/ws/{machine_id}`).
- **Asynchronous State Hydration**: On dashboard load or machine switching, the UI rehydrates historical health, individual bearing scores, and OEE without requiring active ingestion.
- **Race Condition Prevention**: Client-side request sequence identifiers prevent stale asynchronous responses from overwriting newly selected machine views.

### 3. Operational Resilience & Downtime Tracking
- **Automated Downtime Detection**: Classifies machines into *Normal*, *Warning*, *Critical*, and *Downtime* states.
- **OEE Calculator**: Tracks 24-hour availability, performance, and quality metrics with real-time status banners decoupled from historical unacknowledged alerts.
- **Maintenance Logs & Alert Acknowledgement**: Technicians record shift notes, acknowledge alerts with root cause notes, and track resolution lifecycles.

### 4. One-Click Work Order Dispatch
- **ReportLab PDF Engine**: Generates professional, compliance-ready maintenance work orders containing machine serials, bearing RMS readings, ISO vibration thresholds, and recommended corrective actions.
- **Offline / Static Generation**: Generates work orders directly from the latest persisted telemetry even when the edge agent is paused.

### 5. Enterprise Security & Hardening
- **Role-Based Access Control (RBAC)**: Enforces role permissions for `admin`, `technician`, and `viewer`.
- **Secret Isolation**: Protects JWT secrets, edge API keys, and notification credentials via strict file permission checks (`0600`), directory traversal containment, and `.env` isolation.

---

## ⚡ Quickstart Guide

### Prerequisites
- **Docker & Docker Compose** (Recommended), OR
- **Python 3.11+** and **Node.js 18+**

### 1. Launch with Docker Compose (Recommended)

1. Clone the repository:
   ```bash
   git clone https://github.com/<your-username>/openpmx.git
   cd openpmx
   ```

2. Configure environment:
   ```bash
   cp .env.example .env
   # Edit .env to set a secure SECRET_KEY and OPENPMX_EDGE_API_KEY
   ```

3. Launch services:
   ```bash
   docker compose up -d
   ```

4. Access the platforms:
   - **Web Dashboard**: [http://localhost:5173](http://localhost:5173)
   - **Backend API & Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)
   - **Default Credentials**: `admin` / `admin123` *(change upon first login)*

---

### 2. Manual Local Setup

#### Backend Setup
```bash
# Create virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Start FastAPI backend
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

#### Frontend Dashboard Setup
```bash
# In a separate terminal
cd dashboard
npm install
npm run dev -- --host
```

---

## 🔄 Edge Simulation Mode Walkthrough

You can test and demonstrate the complete OpenPMX predictive maintenance workflow **without physical machinery or industrial PLC hardware**.

The edge agent includes an integrated simulation engine modeling real-world bearing vibration decay curves.

### Running the Edge Simulation

1. Set the target machine and API key in your environment or CLI:
   ```bash
   export OPENPMX_BACKEND_URL="http://localhost:8000"
   export OPENPMX_MACHINE_ID="machine_002"
   export OPENPMX_EDGE_API_KEY="your-edge-api-key"
   ```

2. Run the agent in simulation mode:
   ```bash
   python edge/agent.py --mode simulation
   ```

### Simulation Scenarios
- **Baseline Normal (100% Health)**: Healthy RMS vibration (~0.12–0.18 g) across all bearings.
- **Early Warning Degradation (50–70% Health)**: Micro-spalling in Bearing 3 with elevated high-frequency RMS (>0.35 g).
- **Critical Failure (<15% Health)**: Catastrophic bearing wear triggering automated alerts, downtime state transitions, and immediate work-order dispatch.

---

## 🔌 Industrial PLC & Hardware Integration

OpenPMX bridges factory floor industrial automation protocols with modern web platforms:

| Protocol / Standard | Industry Use Case | Python Library | Status |
|:---------------------|:------------------|:---------------|:-------|
| **Modbus TCP** | Standard sensors, VFDs, power meters | `pymodbus` | Supported & Simulated |
| **OPC-UA** | Modern PLCs, SCADA, Industry 4.0 | `asyncua` | Supported & Simulated |
| **EtherNet/IP** | Rockwell / Allen-Bradley ControlLogix | `pycomm3` | Supported & Simulated |
| **Siemens S7** | Siemens S7-300 / S7-1200 / S7-1500 | `python-snap7` | Supported & Simulated |

### Hardware vs. Simulation Boundaries
- **Built & Validated**: The edge architecture features dynamic tag discovery, protocol parsers, auto-reconnect loops, and asynchronous payload formatting.
- **Physical Hardware Requirement**: Connecting to live production machinery requires physical network routing to the PLC IP address, configured subnet masks, and open industrial ports (e.g., port `502` for Modbus, port `4840` for OPC-UA).
- **Graceful Fallback**: If a physical PLC is unreachable or disconnected on the shop floor, the agent automatically falls back to local FIFO buffer caching to prevent data loss.

---

## 🧪 Comprehensive Test Suite

OpenPMX features 13 dedicated test suites ensuring regression-free maintenance, API security, and dashboard reliability:

```bash
# Run all tests
pytest tests/ -v
```

### Key Test Suites:
- `tests/phase1_security_test.py` — Verifies directory traversal rejection, safe secret file permissions (`0600`), and path containment.
- `tests/route_rbac_test.py` — Confirms role-based access enforcement across admin, technician, and viewer roles.
- `tests/dashboard_hydration_test.py` — Validates historical telemetry hydration, bearing breakdown persistence, and async race-condition prevention.
- `tests/edge_resilience_test.py` — Simulates backend network loss, FIFO buffer queuing, and reconnect replay safety.
- `tests/edge_diagnostics_test.py` — Validates heartbeat transmission, credential redaction in diagnostic logs, and agent status.
- `tests/machine_cooldown_test.py` — Ensures alert notification rate limiting and email spam prevention.

---

## 📁 Repository Layout

```
openpmx/
├── alembic/                # Database schema migrations & version scripts
├── app/                    # FastAPI application core
│   ├── core/               # Auth, config, database, security, and logging
│   ├── models/             # SQLAlchemy ORM models (Machine, Sensor, Alert)
│   └── routes/             # REST endpoints (auth, health, ingest, work orders)
├── dashboard/              # React 19 + Vite frontend
│   ├── src/                # UI components, SVG charts, and state hooks
│   └── public/             # Static icons and assets
├── data/                   # Persistent storage mount (DB & models)
├── docs/                   # Extended setup and API specifications
├── edge/                   # Industrial edge agent
│   ├── agent.py            # Edge daemon (Modbus / OPC-UA / Simulation)
│   └── config.py           # Edge environment and PLC tag bindings
├── scripts/                # Database migration and administration CLI tools
├── tests/                  # 13 automated test suites
├── docker-compose.yml      # Orchestration definition for backend & dashboard
├── Dockerfile              # Backend container definition
└── requirements.txt        # Backend Python dependencies
```

---

## 🔒 Security & Safe Deployment

- **Zero Tracked Secrets**: All API keys, passwords, and tokens are decoupled into `.env` files that are strictly excluded from version control.
- **Isolated SQLite Storage**: Runtime databases (`data/openpmx.db`) and PDF work orders are excluded via `.gitignore` and `.dockerignore`.
- **Production Checklist**:
  - [ ] Replace default admin password (`admin123`).
  - [ ] Generate high-entropy `SECRET_KEY` using `openssl rand -hex 32`.
  - [ ] Configure restrictive `CORS_ORIGINS` for authorized domains only.
  - [ ] Assign dedicated `OPENPMX_EDGE_API_KEY` for each edge client.

---

## 📄 License & Attribution

This project is licensed under the **Apache License 2.0**. See the [LICENSE](LICENSE) file for complete details.

- **Original Architecture & Concept**: [Dhirendra K. Sah](https://github.com/SahDhirendra/openpmx)
- **Hardening, Simulation Engine, Hydration Fixes & Test Suite**: OpenPMX Engineering & Maintenance Team
