# Integration Architecture Document

## Overview

This document describes the persistent C++ detection engine integration with the Node.js / Express backend and MongoDB, implementing serialized two-phase `PREPARE → PERSIST → COMMIT` (or `ABORT` on persistence failure) execution plus startup `RECOVER` and live `CONFIGURE` synchronization.

## C++ Engine Implementation (`backend/detection-engine/`)

### Core Modules
1. **`traffic_features.h`** — Immutable `TrafficFeatures` value object validating finite non-negative `packet_rate`, `connection_rate`, and `port_diversity`.
2. **`rolling_baseline.h`** — Sliding-window `RollingBaseline` using single-pass Welford mean and sample variance ($N - 1$), supporting dynamic `setWindowSize()`, `effectiveStandardDeviation(epsilon)`, `zScore(value, epsilon)`, `median()`, `upperThreshold(k, epsilon)`, and `lowerThreshold(k, epsilon)`.
3. **`detector.h`** — `AnomalyDetector` implementing:
   - Configurable `k_factor`, `window_size`, `warmup_observations`, and `epsilon`.
   - Warm-up contamination guard (`isWarmupContamination`) rejecting extreme spikes during warm-up from polluting the baseline.
   - Upper-threshold classification (`DDOS_LIKE`, `PORT_SCAN_LIKE`, `GENERAL_ANOMALY`, `NORMAL`, `WARMUP`) with `correlated_features`, `z_scores`, and `detection_explanation`.
   - Atomic `prepare()`, idempotent `commit()`, `abort()`, `configure()`, and fail-closed `recover()`.
4. **`engine.cpp`** — Persistent JSON-line `stdin`/`stdout` daemon accepting CLI flags (`--k=`, `--window=`, `--warmup=`, `--epsilon=`) and commands:
   - `RECOVER` → emits `RECOVERING` then `READY` (exits non-zero on malformed payload or non-increasing sequences).
   - `CONFIGURE` → updates detector parameters dynamically when idle and emits `CONFIGURED`.
   - `PREPARE` → non-mutating classification and statistics computation; emits `PREPARED`.
   - `COMMIT` → commits `WARMUP`/`NORMAL` observations to baselines (anomalies excluded); emits `COMMITTED`.
   - `ABORT` → verifies `event_id` and `processing_sequence` match pending observation and discards it; emits `ABORTED`.

## Node.js Backend Integration (`backend/src/`)

### Serialization & Fail-Closed Lifecycle (`controllers/engineController.js`)
- **`enqueueEngineTask`**: FIFO promise mutex ensuring only one `startEngine`, `configureEngine`, or `processEventSequential` transaction interacts with the C++ `stdin`/`stdout` stream at a time.
- **Strict Response Correlation**: `sendEngineCommand` registers a single `activeCommand` correlated by `event_id`, `processing_sequence`, and expected `stage`. Mismatches, timeouts, `stdin` errors, or unexpected process exits mark the engine unready (`engineReady = false`) and terminate wedged processes (fail-closed).
- **MongoDB Persistence & Severity Grading**:
  - `processEventSequential` uses `SequenceCounter` (`incrementSequence()`) inside the mutex, runs `PREPARE`, persists `SecurityEvent` (plus `Alert` for anomalies only) in MongoDB with severity graded from C++ `max_z_score` against `DetectionConfig.severity_thresholds`, records an `EngineTelemetry` snapshot, and sends `COMMIT` (or `ABORT` if DB persistence fails).
- **Recovery & Sequence Initialization**:
  - `buildRecoveryObservations(windowLimit)` uses a MongoDB aggregation pipeline (`$convert` to `long`) to fetch the latest `windowLimit` eligible `WARMUP`/`NORMAL` records in ascending numeric `processing_sequence` order.
  - `initializeSequenceFromDB()` (`models/sequence_counter.js`) computes the numeric maximum `processing_sequence` via `$convert` aggregation, preventing lexicographical string-sorting errors (`"9" > "10"`).

### REST API Separation
- **Internal Engine API (`/api/v1/engine/*`)**: Protected by `X-Engine-Secret` compared with SHA-256 `crypto.timingSafeEqual`.
- **Browser / Operator API (`/api/v1/auth`, `/events`, `/alerts`, `/config`, `/analytics`, `/simulator`)**: Protected by HS256 JWT Bearer tokens and RBAC (`admin`, `analyst`), rate-limited, and never exposed to `X-Engine-Secret`.
