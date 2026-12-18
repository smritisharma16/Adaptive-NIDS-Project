# Cloud-Based Adaptive Network Intrusion Detection and Alert System

An adaptive statistical network intrusion detection and alert management platform combining a persistent **C++14 detection engine**, a **Node.js / Express REST API**, **MongoDB** persistence, and a **React + Vite + Tailwind CSS** light-theme security operations dashboard.

---

## Core Capabilities

- **Adaptive Statistical Baseline (C++14):**
  - Monitors three traffic features: `packet_rate`, `connection_rate`, and `port_diversity`.
  - Maintains a configurable rolling sliding window using single-pass Welford mean and sample variance calculations.
  - Computes adaptive thresholds:
    - $T_{\text{upper}} = \mu + k \cdot \max(\sigma, \varepsilon)$
    - $T_{\text{lower}} = \max(0, \mu - k \cdot \max(\sigma, \varepsilon))$
  - **Zero-variance protection:** `epsilon` floor prevents division-by-zero in Z-scores and suppresses tiny fluctuations when $\sigma = 0$.
- **Warm-up Learning & Contamination Protection:**
  - Configurable `warmup_observations` period returns `WARMUP` while building initial baselines.
  - Extreme spikes arriving after the initial warm-up seed (`>= 5` samples) are classified as anomalies and excluded from baseline updates.
  - Post-warmup anomalies (`DDOS_LIKE`, `PORT_SCAN_LIKE`, `GENERAL_ANOMALY`) are never added to the rolling baseline.
- **Multi-Parameter Correlation & Severity Grading:**
  - `DDOS_LIKE`: simultaneous `packet_rate` and `connection_rate` exceedances (takes precedence if all three exceed).
  - `PORT_SCAN_LIKE`: simultaneous `port_diversity` and `connection_rate` exceedances.
  - `GENERAL_ANOMALY`: any single feature exceedance.
  - Severity (`low`, `medium`, `high`, `critical`) is graded from C++ `max_z_score` against configurable `DetectionConfig.severity_thresholds`.
- **Reliable Backend–Engine IPC Protocol:**
  - Node.js serializes all C++ engine operations (`startEngine`, `configureEngine`, `processEventSequential`) through an async FIFO mutex.
  - Every `PREPARE` -> `PERSIST` -> `COMMIT` (or `ABORT`) transaction correlates `event_id` and `processing_sequence` with fail-closed recovery on process crash or timeout.
  - Startup recovery (`RECOVER`) replays the latest eligible `WARMUP`/`NORMAL` events in numeric `processing_sequence` order.
- **Role-Based Access Control & Security:**
  - Internal engine/sensor ingestion (`/api/v1/engine/*`) is authenticated via `X-Engine-Secret` using constant-time SHA-256 `crypto.timingSafeEqual`.
  - Browser dashboard operations (`/api/v1/events`, `/api/v1/alerts`, `PUT /api/v1/config`, `/api/v1/simulator/run`) require HS256 JWT Bearer tokens (`POST /api/v1/auth/login`), completely separate from `X-Engine-Secret`.
  - Includes fixed-window rate limiting, Helmet security headers, strict CORS allowlisting, and input validation.

---

## Project Structure

```text
backend-phase1/
├── backend/
│   ├── detection-engine/
│   │   ├── src/
│   │   │   ├── traffic_features.h      # Immutable TrafficFeatures value object
│   │   │   ├── rolling_baseline.h      # Welford sliding-window baseline + epsilon thresholds
│   │   │   ├── detector.h              # AnomalyDetector, contamination guard, PREPARE/COMMIT/ABORT/RECOVER
│   │   │   └── engine.cpp              # Persistent stdin/stdout JSON IPC daemon
│   │   ├── tests/                      # C++ unit, integration, and protocol test suites
│   │   ├── bin/                        # Compiled detection_engine binary
│   │   └── Makefile
│   ├── src/
│   │   ├── config/database.js          # MongoDB connection with retry logic
│   │   ├── controllers/                # auth, engine, events, alerts, analytics, config, simulator
│   │   ├── middleware/                 # auth (HS256 JWT + RBAC), validation, rateLimit, errorHandler
│   │   ├── models/                     # SecurityEvent, Alert, DetectionConfig, EngineTelemetry, SequenceCounter, User
│   │   ├── routes/                     # Express v1 route definitions
│   │   ├── __tests__/                  # Jest + Supertest suites (isolated nid_test DB)
│   │   └── index.js                    # Express server entrypoint
│   ├── INTEGRATION_ARCHITECTURE.md
│   ├── .env.example
│   └── package.json
├── frontend/
│   ├── src/
│   │   ├── components/                 # Layout, UI, Charts (Recharts), Tables, EventDetailDrawer, LoginModal
│   │   ├── context/AuthContext.jsx     # JWT session context
│   │   ├── lib/                        # api.js (Axios + JWT interceptor), utils.js
│   │   ├── pages/                      # Overview, LiveMonitoring, SecurityAlerts, Analytics, DetectionEngine, Configuration, EventLogs
│   │   └── __tests__/frontend.test.mjs # Node + Vite SSR + component unit/render tests
│   ├── vite.config.js                  # Dev server on :5173 proxying /api & /health to :3000
│   └── package.json
├── docs/
│   └── AWS_DEPLOYMENT.md               # AWS EC2 / ECS / MongoDB Atlas deployment guide
└── README.md
```

---

## Prerequisites

- **Node.js** `>= 18` (verified on `v26.13.1`) and **npm**
- **g++** with C++14 support (`MinGW g++ 6.3+` on Windows or `g++` / `clang++` on Linux/macOS)
- **MongoDB** running locally (`mongodb://localhost:27017`) or MongoDB Atlas URI

---

## Setup & Compilation

### 1. Compile the C++ Detection Engine

On Windows (PowerShell / MinGW):
```powershell
cd backend/detection-engine
mkdir -Force bin
g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o bin/detection_engine.exe src/engine.cpp
```

On Linux / macOS:
```bash
cd backend/detection-engine
make bin
make engine
mv bin/engine bin/detection_engine
```

### 2. Configure Backend Environment

Copy `backend/.env.example` to `backend/.env` and set strong secrets:

```env
PORT=3000
NODE_ENV=development
MONGODB_URI=mongodb://localhost:27017/nid_alert_system
MONGODB_TEST_URI=mongodb://localhost:27017/nid_test
ENGINE_API_SECRET=replace_with_strong_random_secret
JWT_SECRET=replace_with_strong_random_jwt_secret
FRONTEND_URL=http://localhost:5173
ADMIN_EMAIL=admin@cloudids.local
ADMIN_USERNAME=admin
ADMIN_PASSWORD=replace_with_strong_password
```

### 3. Install Dependencies

```bash
cd backend && npm install
cd ../frontend && npm install
```

---

## Running the Application Locally

1. **Start MongoDB** (ensure `mongod` is listening on `27017` or set `MONGODB_URI`).
2. **Start Backend API + C++ Engine:**
   ```bash
   cd backend
   npm start
   ```
   Backend URL: `http://localhost:3000` (health check: `http://localhost:3000/health`).
   On first startup, if no users exist, `User.ensureDefaultAdmin()` seeds the initial administrator account using the `ADMIN_EMAIL` and `ADMIN_PASSWORD` environment variables. Configure a strong, unique password before deployment.
3. **Start Frontend Dashboard:**
   ```bash
   cd frontend
   npm run dev
   ```
   Frontend URL: `http://localhost:5173` (proxies `/api` and `/health` to `http://localhost:3000`).

---

## Running Automated Tests

### C++ Detection Engine Tests
```powershell
cd backend/detection-engine
g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o tests/test_features.exe tests/test_features.cpp
g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o tests/test_rolling_baseline.exe tests/test_rolling_baseline.cpp
g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o tests/test_detector.exe tests/test_detector.cpp
g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o tests/test_integration.exe tests/test_integration.cpp
g++ -std=c++14 -Wall -Wextra -O2 -Isrc -o tests/test_protocol.exe tests/test_protocol.cpp
.\tests\test_features.exe
.\tests\test_rolling_baseline.exe
.\tests\test_detector.exe
.\tests\test_integration.exe
.\tests\test_protocol.exe
```

### Backend Jest Integration & Security Tests (Isolated `nid_test` DB)
```bash
cd backend
npm test
```

### Frontend Lint, Tests, and Production Build
```bash
cd frontend
npm run lint
npm test
npm run build
```

---

## Honest Scope, Simulation & Limitations

- **Traffic Ingestion vs. Packet Sniffing:** The project provides HTTP feature ingestion (`POST /api/v1/engine/ingest/traffic` with `X-Engine-Secret`) and a clearly labeled **Controlled Traffic Simulator** (`POST /api/v1/simulator/run`, tagged `traffic_source: "simulated"`). Live raw NIC packet capture (`libpcap`/`AF_PACKET`) is **not** bundled; an external collector or sensor must post extracted `(packet_rate, connection_rate, port_diversity)` features to `/api/v1/engine/ingest/traffic`.
- **Single-Instance Engine Process:** Node.js communicates with one serialized C++ child process via `stdin`/`stdout`. Horizontal scaling across multiple API instances requires external queue/state partitioning or running a dedicated engine microservice per partition.
- **AWS Deployment:** Deployment architecture, environment configuration, and instructions are documented in [docs/AWS_DEPLOYMENT.md](file:///c:/Users/Smriti/Desktop/backend-phase1/docs/AWS_DEPLOYMENT.md); live cloud provisioning was not executed locally because AWS credentials/account access are not present in this environment.
