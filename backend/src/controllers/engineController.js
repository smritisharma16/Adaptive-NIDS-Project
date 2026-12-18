/**
 * Engine controller handles all C++ engine communication
 *
 * MONGODB TRANSACTION REQUIREMENT:
 * MongoDB transactions require a replica set (even a single-node replica set).
 */

const mongoose = require('mongoose');
const { spawn } = require('child_process');
const path = require('path');
const crypto = require('crypto');
const SecurityEvent = require('../models/security_event');
const Alert = require('../models/alert');
const EngineTelemetry = require('../models/engine_telemetry');
const DetectionConfig = require('../models/detection_config');
const { incrementSequence, getCurrentSequence, initializeSequenceFromDB } = require('../models/sequence_counter');

// Persistent C++ engine process state
let engineProcess = null;
let engineReady = false;
let engineStartupPromise = null;
let engineStartupError = null;
let nextSequence = null; // Mirrors DB SequenceCounter for status reporting
let activeCommand = null;
let engineQueueTail = Promise.resolve();
let activeEngineConfig = null;

/**
 * Grade anomaly severity from C++ max_z_score using DetectionConfig.severity_thresholds
 */
const gradeSeverity = (detectionStatus, maxZScore, config) => {
  if (detectionStatus === 'WARMUP' || detectionStatus === 'NORMAL') {
    return 'low';
  }
  const thresholds = config?.severity_thresholds || {
    low_max_z: 2.0,
    medium_max_z: 4.0,
    high_max_z: 7.0
  };
  const z = Number.isFinite(maxZScore) ? Math.abs(maxZScore) : 0;
  if (z <= thresholds.low_max_z) return 'low';
  if (z <= thresholds.medium_max_z) return 'medium';
  if (z <= thresholds.high_max_z) return 'high';
  return 'critical';
};

/**
 * Serialize all operations that mutate or talk to the single C++ engine process
 */
const enqueueEngineTask = (task) => {
  const run = engineQueueTail.then(() => task());
  engineQueueTail = run.catch(() => {});
  return run;
};

const CORE_FEATURES = ['packet_rate', 'connection_rate', 'port_diversity'];
const OPTIONAL_FEATURES = [
  'byte_rate',
  'source_ip_diversity',
  'repeated_connection_attempts',
  'avg_packet_size',
  'protocol_distribution'
];
const ALL_FEATURES = [...CORE_FEATURES, ...OPTIONAL_FEATURES];

/**
 * Validate a single numeric traffic feature (allows 0, rejects negative/NaN/Infinity/non-number)
 */
const isValidTrafficFeature = (value) => {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
};

/**
 * Validate traffic features:
 * - Core 3 features (packet_rate, connection_rate, port_diversity) are strictly required.
 * - Optional 5 extended features are allowed to be absent (undefined/null), but if present must be valid.
 */
const validateTrafficFeatures = (features) => {
  if (!features || typeof features !== 'object' || Array.isArray(features)) {
    return { valid: false, feature: 'packet_rate' };
  }

  for (const feature of CORE_FEATURES) {
    if (!isValidTrafficFeature(features[feature])) {
      return { valid: false, feature };
    }
  }

  for (const feature of OPTIONAL_FEATURES) {
    const val = features[feature];
    if (val === undefined || val === null) {
      continue;
    }
    if (!isValidTrafficFeature(val)) {
      return { valid: false, feature };
    }
  }
  return { valid: true };
};

/**
 * Build a clean feature payload preserving genuine 0 values and omitting unavailable optional features
 */
const extractTrafficFeaturePayload = (source) => {
  const payload = {};
  for (const feature of CORE_FEATURES) {
    payload[feature] = source[feature];
  }
  for (const feature of OPTIONAL_FEATURES) {
    if (isValidTrafficFeature(source[feature])) {
      payload[feature] = source[feature];
    }
  }
  return payload;
};

/**
 * Build a MongoDB feature-stat map (means, stddevs, thresholds, z-scores) from C++ baseline_stats.
 * Core 3 features always emit finite numbers; optional 5 features are omitted when unavailable (null/undefined).
 */
const extractBaselineFeatureMap = (baselineStats = {}, prefix = '', fallbackCoreZero = false) => {
  const result = {};
  for (const feature of CORE_FEATURES) {
    const raw = baselineStats[`${prefix}${feature}`];
    if (typeof raw === 'number' && Number.isFinite(raw)) {
      result[feature] = raw;
    } else if (fallbackCoreZero) {
      result[feature] = 0;
    }
  }
  for (const feature of OPTIONAL_FEATURES) {
    const raw = baselineStats[`${prefix}${feature}`];
    if (typeof raw === 'number' && Number.isFinite(raw)) {
      result[feature] = raw;
    }
  }
  return result;
};

const clearActiveCommand = () => {
  if (!activeCommand) return null;
  clearTimeout(activeCommand.timer);
  const cmd = activeCommand;
  activeCommand = null;
  return cmd;
};

const failActiveCommand = (error, targetProc = null) => {
  if (!activeCommand) return;
  if (targetProc && activeCommand.proc !== targetProc) return;
  const cmd = clearActiveCommand();
  if (cmd) {
    cmd.reject(error);
  }
};

const terminateWedgedEngine = (reason, targetProc = null) => {
  const proc = targetProc || engineProcess;
  if (!targetProc || engineProcess === targetProc) {
    engineReady = false;
    engineStartupError = reason;
    engineStartupPromise = null;
    engineProcess = null;
  }
  if (proc && proc.exitCode === null) {
    try {
      proc.kill();
    } catch (killErr) {
      console.error('[Engine] Failed to terminate wedged process:', killErr.message);
    }
  }
};

/**
 * Check if MongoDB is configured for transactions (replica set)
 * Returns true if transactions are explicitly enabled via environment variable
 */
const isTransactionModeEnabled = () => {
  return process.env.USE_TRANSACTIONS === 'true';
};

/**
 * Get or spawn the persistent C++ engine process
 */
const getEngineProcess = (cliArgs = []) => {
  if (engineProcess && engineProcess.exitCode === null) {
    return engineProcess;
  }

  // On Windows, the binary is detection_engine.exe; on Unix it's detection_engine
  const engineBinary = process.platform === 'win32'
    ? 'detection_engine.exe'
    : 'detection_engine';
  const enginePath = path.join(__dirname, '../../detection-engine/bin', engineBinary);

  const proc = spawn(enginePath, cliArgs, {
    env: {
      ...process.env,
      ENGINE_API_SECRET: process.env.ENGINE_API_SECRET
    }
  });
  engineProcess = proc;

  // Buffer for accumulating partial stdout messages
  let stdoutBuffer = '';

  proc.stdout.on('data', (data) => {
    stdoutBuffer += data.toString();

    const lines = stdoutBuffer.split('\n');
    stdoutBuffer = lines.pop(); // Keep incomplete line in buffer

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;

      console.log('[Engine] ' + trimmed);

      let response;
      try {
        response = JSON.parse(trimmed);
      } catch (e) {
        continue;
      }

      if (!activeCommand || activeCommand.proc !== proc) {
        continue;
      }

      if (activeCommand.cmd === 'RECOVER') {
        if (response.stage === 'RECOVERING') {
          continue;
        }
        if (response.stage === 'READY') {
          const cmd = clearActiveCommand();
          cmd.resolve(response);
          continue;
        }
        if (response.status === 'ERROR') {
          const cmd = clearActiveCommand();
          cmd.reject(new Error(`Engine recovery failed: ${response.message}`));
          continue;
        }
        const cmd = clearActiveCommand();
        terminateWedgedEngine(`Unexpected stage during RECOVER: ${response.stage || 'unknown'}`, proc);
        cmd.reject(new Error(`Unexpected engine stage during recovery: ${response.stage || 'unknown'}`));
        continue;
      }

      if (activeCommand.cmd === 'CONFIGURE') {
        const cmd = clearActiveCommand();
        if (response.status === 'ERROR') {
          cmd.reject(new Error(`Engine configure failed: ${response.message}`));
        } else if (response.stage === 'CONFIGURED') {
          cmd.resolve(response);
        } else {
          terminateWedgedEngine(`Unexpected stage during CONFIGURE: ${response.stage || 'unknown'}`, proc);
          cmd.reject(new Error(`Unexpected engine stage during configure: ${response.stage || 'unknown'}`));
        }
        continue;
      }

      // Correlate PREPARE / COMMIT / ABORT responses with expected event_id and processing_sequence
      if (response.status === 'ERROR') {
        const cmd = clearActiveCommand();
        if (
          (response.event_id && response.event_id !== cmd.eventId) ||
          (response.processing_sequence && response.processing_sequence !== cmd.processingSequence)
        ) {
          terminateWedgedEngine('Engine response correlation mismatch on ERROR', proc);
          cmd.reject(new Error(
            `Engine correlation mismatch: expected (${cmd.eventId}, ${cmd.processingSequence}), got (${response.event_id}, ${response.processing_sequence})`
          ));
        } else {
          cmd.reject(new Error(response.message || 'Engine returned ERROR'));
        }
        continue;
      }

      if (response.event_id !== activeCommand.eventId || response.processing_sequence !== activeCommand.processingSequence) {
        const cmd = clearActiveCommand();
        terminateWedgedEngine('Engine response correlation mismatch', proc);
        cmd.reject(new Error(
          `Engine correlation mismatch: expected (${cmd.eventId}, ${cmd.processingSequence}), got (${response.event_id}, ${response.processing_sequence})`
        ));
        continue;
      }

      if (response.stage === activeCommand.expectedStage) {
        const cmd = clearActiveCommand();
        cmd.resolve(response);
      } else {
        const cmd = clearActiveCommand();
        terminateWedgedEngine(`Unexpected engine stage ${response.stage}`, proc);
        cmd.reject(new Error(`Expected stage ${cmd.expectedStage}, got ${response.stage}`));
      }
    }
  });

  proc.stderr.on('data', (data) => {
    console.error('[Engine] ' + data.toString());
  });

  proc.stdin.on('error', (err) => {
    console.error('[Engine] stdin error:', err.message);
    if (engineProcess === proc) {
      engineReady = false;
      engineStartupError = `Engine stdin error: ${err.message}`;
    }
    failActiveCommand(new Error(`Engine stdin error: ${err.message}`), proc);
  });

  proc.on('error', (err) => {
    console.error('[Engine] Process spawn/runtime error:', err.message);
    if (engineProcess === proc) {
      engineProcess = null;
      engineReady = false;
      engineStartupPromise = null;
      engineStartupError = err.message;
    }
    failActiveCommand(new Error(`Engine process error: ${err.message}`), proc);
  });

  proc.on('exit', (code, signal) => {
    console.log(`[Engine] Process exited with code ${code}${signal ? ` (signal ${signal})` : ''}`);
    if (engineProcess === proc) {
      engineProcess = null;
      engineReady = false;
      engineStartupPromise = null;
      engineStartupError = `Engine process exited with code ${code}`;
    }
    failActiveCommand(new Error(`Engine process exited unexpectedly with code ${code}`), proc);
  });

  return proc;
};

/**
 * Get the next sequence number from MongoDB (persistent across restarts)
 * Uses atomic counter to ensure uniqueness
 */
const getNextSequenceFromDB = async () => {
  try {
    return await incrementSequence();
  } catch (error) {
    console.error('[Engine] Failed to get next sequence from DB:', error.message);
    throw new Error('Failed to generate sequence number');
  }
};

/**
 * Generate a UUID for event_id
 */
const generateEventId = () => {
  return 'evt_' + crypto.randomUUID();
};

/**
 * Map C++ detector status to MongoDB detection_category and detector_status
 * Returns { detection_category: [], detector_status: '' }
 */
const mapDetectorStatus = (cppStatus) => {
  switch (cppStatus) {
    case 'WARMUP':
      return { detection_category: [], detector_status: 'WARMUP' };
    case 'NORMAL':
      return { detection_category: [], detector_status: 'NORMAL' };
    case 'DDOS_LIKE':
      return { detection_category: ['ddos_like'], detector_status: 'DDOS_LIKE' };
    case 'PORT_SCAN_LIKE':
      return { detection_category: ['port_scan'], detector_status: 'PORT_SCAN_LIKE' };
    case 'GENERAL_ANOMALY':
      return { detection_category: ['general_anomaly'], detector_status: 'GENERAL_ANOMALY' };
    default:
      return { detection_category: ['general_anomaly'], detector_status: 'GENERAL_ANOMALY' };
  }
};

/**
 * Map MongoDB detector_status to C++ RecoveryObservation detection_status
 */
const mapToRecoveryStatus = (detectorStatus) => {
  const validStatuses = ['WARMUP', 'NORMAL', 'DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'];
  if (validStatuses.includes(detectorStatus)) {
    return detectorStatus;
  }
  throw new Error(`Invalid or missing detector_status on recovery event: ${detectorStatus}`);
};

/**
 * Build recovery observations for C++ engine RECOVER command
 * Gets the latest accepted (WARMUP/NORMAL) observations from MongoDB
 * sorted numerically in ascending processing_sequence order.
 * Strictly validates the 3 core features and preserves optional extended features only when genuinely present.
 */
const buildRecoveryObservations = async (windowLimit = 30) => {
  const safeLimit = Math.max(1, Math.min(3600, Number(windowLimit) || 30));
  const recentAcceptedEvents = await SecurityEvent.aggregate([
    {
      $match: {
        processing_sequence: { $exists: true, $regex: /^\d+$/ },
        detector_status: { $in: ['WARMUP', 'NORMAL'] }
      }
    },
    {
      $addFields: {
        seq_num: {
          $convert: { input: '$processing_sequence', to: 'long', onError: null, onNull: null }
        }
      }
    },
    { $match: { seq_num: { $ne: null } } },
    { $sort: { seq_num: -1 } },
    { $limit: safeLimit },
    { $sort: { seq_num: 1 } },
    {
      $project: {
        event_id: 1,
        processing_sequence: 1,
        observed_features: 1,
        detector_status: 1
      }
    }
  ]);

  return recentAcceptedEvents.map((event) => {
    const observed = event.observed_features || {};
    const recoveryObs = {
      event_id: event.event_id,
      processing_sequence: event.processing_sequence,
      detection_status: mapToRecoveryStatus(event.detector_status)
    };

    for (const feature of CORE_FEATURES) {
      const value = observed[feature];
      if (!isValidTrafficFeature(value)) {
        throw new Error(`Invalid observed_features on recovery event ${event.event_id}: ${feature} must be a finite non-negative number`);
      }
      recoveryObs[feature] = value;
    }

    for (const feature of OPTIONAL_FEATURES) {
      const value = observed[feature];
      if (value === undefined || value === null) {
        // Unavailable historical feature - omit instead of inventing a fake 0
        continue;
      }
      if (!isValidTrafficFeature(value)) {
        throw new Error(`Invalid observed_features on recovery event ${event.event_id}: ${feature} must be a finite non-negative number`);
      }
      recoveryObs[feature] = value;
    }

    return recoveryObs;
  });
};

/**
 * Send RECOVER command to C++ engine and wait for READY response
 * C++ engine accepts empty observations array for fresh startup
 */
const performEngineRecovery = async (proc, windowLimit = 30) => {
  const observations = await buildRecoveryObservations(windowLimit);

  console.log('[Engine] RECOVER command sent with', observations.length, 'observations');

  const recoverMsg = {
    cmd: 'RECOVER',
    observations
  };

  const response = await sendEngineCommand(proc, recoverMsg, 'READY');
  console.log(`[Engine] Recovery complete: ${response.recovered_observations} observations loaded`);
  return response.recovered_observations;
};

/**
 * Start the C++ engine with recovery (serialized through engine mutex)
 * Synchronizes DetectionConfig parameters into C++ CLI args and recovery window.
 * Fail-closed: sets engineReady = false if recovery fails
 */
const startEngine = async () => {
  if (engineStartupPromise) {
    return engineStartupPromise;
  }

  engineStartupPromise = enqueueEngineTask(async () => {
    engineReady = false;
    try {
      console.log('[Engine] Starting C++ detection engine...');

      // Load active DetectionConfig from DB
      const config = await DetectionConfig.getDefault();
      activeEngineConfig = config;

      // Initialize sequence counter from DB
      const seq = await initializeSequenceFromDB();
      nextSequence = seq;
      console.log(`[Engine] Next sequence initialized: ${nextSequence}`);

      // Spawn engine process with configured parameters
      const cliArgs = [
        `--k=${config.k_factor}`,
        `--window=${config.window_size}`,
        `--warmup=${config.warmup_observations}`,
        `--epsilon=${config.epsilon}`
      ];
      const proc = getEngineProcess(cliArgs);

      // Perform recovery using configured window size
      const recoveredCount = await performEngineRecovery(proc, config.window_size);

      engineReady = true;
      engineStartupError = null;

      // Record initial engine telemetry snapshot (best-effort)
      try {
        await EngineTelemetry.create({
          timestamp: new Date(),
          engine_state: config.desired_engine_state || 'running',
          traffic_mode: config.desired_traffic_mode || 'normal',
          warmup_progress: {
            current_observations: recoveredCount,
            min_required: config.warmup_observations,
            is_warmed_up: recoveredCount >= config.warmup_observations
          }
        });
      } catch (telemetryErr) {
        console.warn('[Engine] Initial telemetry write failed:', telemetryErr.message);
      }

      console.log('[Engine] C++ detection engine started successfully');

      return true;
    } catch (error) {
      engineStartupError = error.message;
      terminateWedgedEngine(error.message);
      console.error('[Engine] Failed to start:', error.message);
      // Fail-closed: don't throw, let readiness endpoint report unhealthy
      return false;
    }
  });

  return engineStartupPromise;
};

/**
 * Synchronize updated DetectionConfig with the running C++ engine dynamically
 */
const configureEngine = async (configDoc) => {
  return enqueueEngineTask(async () => {
    activeEngineConfig = configDoc;
    if (!engineReady || !engineProcess || engineProcess.exitCode !== null) {
      return { synced: false, reason: 'Engine not running; config saved for next startup' };
    }

    const response = await sendEngineCommand(engineProcess, {
      cmd: 'CONFIGURE',
      k_factor: configDoc.k_factor,
      window_size: configDoc.window_size,
      warmup_observations: configDoc.warmup_observations,
      epsilon: configDoc.epsilon
    }, 'CONFIGURED');

    return { synced: true, engine_state: response };
  });
};

/**
 * Gracefully stop the C++ engine process (primarily for shutdown/tests)
 */
const stopEngine = async () => {
  return enqueueEngineTask(async () => {
    const proc = engineProcess;
    engineReady = false;
    engineStartupPromise = null;
    engineStartupError = null;
    engineProcess = null;
    failActiveCommand(new Error('Engine stopped'), proc);

    if (!proc || proc.exitCode !== null) {
      return;
    }

    await new Promise((resolve) => {
      let settled = false;
      const done = () => {
        if (!settled) {
          settled = true;
          resolve();
        }
      };
      proc.once('exit', done);
      try {
        proc.stdin.end();
      } catch (e) {
        // Ignore
      }
      setTimeout(() => {
        if (proc.exitCode === null) {
          try {
            proc.kill();
          } catch (e) {
            // Ignore
          }
        }
        done();
      }, 1000);
    });
  });
};

/**
 * Get engine startup status for readiness checks
 */
const getEngineStartupStatus = () => {
  return {
    ready: engineReady,
    error: engineStartupError,
    next_sequence: nextSequence
  };
};

/**
 * Send a JSON message to the C++ engine and wait for a correlated response stage
 */
const sendEngineCommand = (proc, message, expectedStage, timeoutMs = 30000) => {
  return new Promise((resolve, reject) => {
    if (!proc || proc.exitCode !== null || !proc.stdin || !proc.stdin.writable) {
      reject(new Error('Engine process is not running or stdin is not writable'));
      return;
    }

    if (activeCommand) {
      reject(new Error(`Engine busy with pending ${activeCommand.cmd} command`));
      return;
    }

    const cmdName = message.cmd;
    const eventId = message.event_id;
    const processingSequence = message.processing_sequence;

    const timer = setTimeout(() => {
      if (activeCommand && activeCommand.proc === proc && activeCommand.timer === timer) {
        const timedOutCmd = clearActiveCommand();
        terminateWedgedEngine(`Timeout waiting for ${expectedStage} response`, proc);
        timedOutCmd.reject(new Error(`Timeout waiting for ${expectedStage} response`));
      }
    }, timeoutMs);

    activeCommand = {
      proc,
      cmd: cmdName,
      expectedStage,
      eventId,
      processingSequence,
      resolve,
      reject,
      timer
    };

    try {
      proc.stdin.write(JSON.stringify(message) + '\n', (writeErr) => {
        if (writeErr && activeCommand && activeCommand.timer === timer) {
          const failedCmd = clearActiveCommand();
          terminateWedgedEngine(`Engine stdin write failed: ${writeErr.message}`, proc);
          failedCmd.reject(new Error(`Engine stdin write failed: ${writeErr.message}`));
        }
      });
    } catch (writeErr) {
      clearActiveCommand();
      terminateWedgedEngine(`Engine stdin write threw: ${writeErr.message}`, proc);
      reject(new Error(`Engine stdin write failed: ${writeErr.message}`));
    }
  });
};

/**
 * Build duplicate response payload from an existing persisted SecurityEvent
 * Now includes all 8 features.
 */
const buildDuplicateResult = async (existingEvent) => {
  const isAnomaly = ['DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'].includes(existingEvent.detector_status);
  let existingAlert = await Alert.findOne({ event_id: existingEvent._id });
  if (isAnomaly && !existingAlert) {
    existingAlert = await Alert.create({ event_id: existingEvent._id });
  }

  const baselineStats = {};
  for (const feature of ALL_FEATURES) {
    const meanVal = existingEvent.rolling_baseline_means?.[feature];
    const upperVal = existingEvent.thresholds_upper?.[feature];
    const lowerVal = existingEvent.thresholds_lower?.[feature];
    if (typeof meanVal === 'number' && Number.isFinite(meanVal)) {
      baselineStats[`mean_${feature}`] = meanVal;
    }
    if (typeof upperVal === 'number' && Number.isFinite(upperVal)) {
      baselineStats[`upper_threshold_${feature}`] = upperVal;
    }
    if (typeof lowerVal === 'number' && Number.isFinite(lowerVal)) {
      baselineStats[`lower_threshold_${feature}`] = lowerVal;
    }
  }

  return {
    event_id: existingEvent.event_id,
    _id: existingEvent._id,
    processing_sequence: existingEvent.processing_sequence,
    detection_status: existingEvent.detector_status,
    detection_category: existingEvent.detection_category,
    detector_status: existingEvent.detector_status,
    severity: existingEvent.severity,
    baseline_stats: baselineStats,
    persisted: true,
    alert_created: isAnomaly && !!existingAlert,
    duplicate: true,
    z_scores: existingEvent.z_scores,
    max_z_score: existingEvent.max_z_score,
    correlated_features: existingEvent.correlated_features || [],
    detection_explanation: existingEvent.detection_explanation,
    engine_version: existingEvent.engine_version,
    traffic_source: existingEvent.traffic_source,
    source_ip: existingEvent.source_ip,
    destination_ip: existingEvent.destination_ip,
    source_port: existingEvent.source_port,
    destination_port: existingEvent.destination_port,
    protocol: existingEvent.protocol,
    timestamp: existingEvent.timestamp
  };
};

/**
 * Process a single event through the full PREPARE → PERSIST → COMMIT protocol
 * Serialized through enqueueEngineTask so only one observation is in flight at a time.
 * @param {Object} trafficFeatures - Raw traffic features (all 8 features)
 * @param {Object} metadata - Optional metadata (source_ip, destination_ip, protocol, traffic_source, idempotency_key, etc.)
 * @returns {Promise<Object>} Result with event_id, _id, processing_sequence, detector_status, duplicate, etc.
 */
const processEventSequential = async (trafficFeatures, metadata = {}) => {
  const validation = validateTrafficFeatures(trafficFeatures);
  if (!validation.valid) {
    throw new Error(`Invalid traffic features: ${validation.feature} must be a finite non-negative number`);
  }

  return enqueueEngineTask(async () => {
    if (!engineReady) {
      throw new Error('Engine not ready: recovery not completed or failed');
    }

    const proc = getEngineProcess();
    if (!proc || proc.exitCode !== null) {
      engineReady = false;
      throw new Error('Engine process not running');
    }

    // Check idempotency_key BEFORE incrementing sequence or touching C++ engine state
    if (metadata.idempotency_key) {
      const existingByKey = await SecurityEvent.findOne({ idempotency_key: metadata.idempotency_key });
      if (existingByKey) {
        return buildDuplicateResult(existingByKey);
      }
    }

    // Use atomic sequence counter from MongoDB inside the serialized lock
    const seqNum = await incrementSequence();
    nextSequence = seqNum;
    const eventId = generateEventId();
    const processingSeq = String(seqNum);
    const eventTimestamp = metadata.timestamp ? new Date(metadata.timestamp) : new Date();

    // Step 1: PREPARE - Send core features and any measured optional features
    const observedFeaturesPayload = extractTrafficFeaturePayload(trafficFeatures);
    const prepareMsg = {
      cmd: 'PREPARE',
      event_id: eventId,
      processing_sequence: processingSeq,
      ...observedFeaturesPayload,
      timestamp: eventTimestamp.toISOString()
    };

    let prepareResponse;
    try {
      prepareResponse = await sendEngineCommand(proc, prepareMsg, 'PREPARED');
    } catch (error) {
      throw new Error(`PREPARE failed: ${error.message}`);
    }

    const detectionStatus = prepareResponse.detection_result;
    const baselineStats = prepareResponse.baseline_stats || {};
    const activeCfg = activeEngineConfig || await DetectionConfig.getDefault();

    const rollingMeans = extractBaselineFeatureMap(baselineStats, 'mean_', true);
    const stdDevs = extractBaselineFeatureMap(baselineStats, 'stddev_', true);
    const thresholdsUpper = extractBaselineFeatureMap(baselineStats, 'upper_threshold_', true);
    const thresholdsLower = extractBaselineFeatureMap(baselineStats, 'lower_threshold_', true);
    const zScores = extractBaselineFeatureMap(baselineStats, 'z_score_', true);

    const finiteZScores = Object.values(zScores).filter((v) => typeof v === 'number' && Number.isFinite(v));
    const maxZScore = Number.isFinite(baselineStats.max_z_score)
      ? baselineStats.max_z_score
      : (finiteZScores.length > 0 ? Math.max(...finiteZScores.map(Math.abs)) : 0);

    const correlatedFeatures = Array.isArray(prepareResponse.correlated_features) && prepareResponse.correlated_features.length > 0
      ? prepareResponse.correlated_features
      : (metadata.correlated_features || []);

    const detectionExplanation = prepareResponse.detection_explanation || (
      detectionStatus === 'WARMUP' ? 'Warmup observation' :
      detectionStatus === 'NORMAL' ? 'Normal traffic' :
      `Anomaly detected: ${detectionStatus}`
    );

    const computedSeverity = gradeSeverity(detectionStatus, maxZScore, activeCfg);

    // Map C++ detection status to MongoDB fields
    const { detection_category, detector_status } = mapDetectorStatus(detectionStatus);

    // Determine if alert should be created (only for anomalies, not WARMUP/NORMAL)
    const createAlert = !['WARMUP', 'NORMAL'].includes(detector_status);

    // Step 2: PERSIST to MongoDB (before COMMIT)
    let persistedEvent;
    try {
      persistedEvent = await persistEvent({
        event_id: eventId,
        processing_sequence: processingSeq,
        idempotency_key: metadata.idempotency_key,
        timestamp: eventTimestamp,
        detection_category,
        detector_status,
        severity: computedSeverity,
        traffic_source: metadata.traffic_source || 'real',
        observed_features: observedFeaturesPayload,
        rolling_baseline_means: rollingMeans,
        standard_deviations: stdDevs,
        thresholds_upper: thresholdsUpper,
        thresholds_lower: thresholdsLower,
        z_scores: zScores,
        max_z_score: maxZScore,
        correlated_features: correlatedFeatures,
        detection_explanation: detectionExplanation,
        engine_version: metadata.engine_version || '1.0.0',
        source_ip: metadata.source_ip,
        destination_ip: metadata.destination_ip,
        source_port: metadata.source_port,
        destination_port: metadata.destination_port,
        protocol: metadata.protocol
      }, createAlert);
    } catch (persistError) {
      // Step 2 failed: Send ABORT to C++ engine
      try {
        await sendEngineCommand(proc, {
          cmd: 'ABORT',
          event_id: eventId,
          processing_sequence: processingSeq
        }, 'ABORTED');
      } catch (abortError) {
        console.error('[Engine] ABORT also failed:', abortError.message);
        // Fail-closed: engine still holds pending observation
        terminateWedgedEngine(`ABORT failed after PERSIST error: ${abortError.message}`, proc);
      }

      if (persistError.code === 11000 && metadata.idempotency_key) {
        const existingByKey = await SecurityEvent.findOne({ idempotency_key: metadata.idempotency_key });
        if (existingByKey) {
          return buildDuplicateResult(existingByKey);
        }
      }
      throw new Error(`PERSIST failed: ${persistError.message}`);
    }

    // Step 3: COMMIT
    try {
      await sendEngineCommand(proc, {
        cmd: 'COMMIT',
        event_id: eventId,
        processing_sequence: processingSeq
      }, 'COMMITTED');
    } catch (commitError) {
      // COMMIT failed after PERSIST: fail-closed so engine restarts/recovers cleanly
      console.error('[Engine] COMMIT failed after PERSIST:', commitError.message);
      terminateWedgedEngine(`COMMIT failed after PERSIST: ${commitError.message}`, proc);
      throw new Error(`COMMIT failed after PERSIST: ${commitError.message}`);
    }

    // Record live telemetry snapshot (best-effort; never fail event ingestion)
    try {
      const priorWarmup = Number.isFinite(baselineStats.warmup_count) ? baselineStats.warmup_count : 0;
      const postWarmup = detectionStatus === 'WARMUP' ? priorWarmup + 1 : priorWarmup;
      const warmupReq = Number.isFinite(baselineStats.warmup_observations)
        ? baselineStats.warmup_observations
        : (activeCfg.warmup_observations || 30);

      await EngineTelemetry.create({
        timestamp: eventTimestamp,
        engine_state: activeCfg.desired_engine_state || 'running',
        traffic_mode: metadata.traffic_mode || activeCfg.desired_traffic_mode || 'normal',
        warmup_progress: {
          current_observations: postWarmup,
          min_required: warmupReq,
          is_warmed_up: postWarmup >= warmupReq
        },
        current_metrics: observedFeaturesPayload,
        current_baselines: {
          means: rollingMeans,
          std_devs: stdDevs,
          upper_thresholds: thresholdsUpper,
          lower_thresholds: thresholdsLower
        }
      });
    } catch (telemetryErr) {
      console.warn('[Engine] Telemetry snapshot failed:', telemetryErr.message);
    }

    return {
      event_id: eventId,
      _id: persistedEvent._id,
      processing_sequence: processingSeq,
      detection_status: detectionStatus,
      detection_category,
      detector_status,
      severity: persistedEvent.severity,
      z_scores: zScores,
      max_z_score: maxZScore,
      correlated_features: correlatedFeatures,
      detection_explanation: detectionExplanation,
      baseline_stats: baselineStats,
      persisted: true,
      alert_created: createAlert,
      duplicate: false,
      engine_version: persistedEvent.engine_version,
      traffic_source: persistedEvent.traffic_source,
      source_ip: persistedEvent.source_ip,
      destination_ip: persistedEvent.destination_ip,
      source_port: persistedEvent.source_port,
      destination_port: persistedEvent.destination_port,
      protocol: persistedEvent.protocol,
      timestamp: persistedEvent.timestamp
    };
  });
};

/**
 * Persist event to MongoDB with proper transaction handling
 * @param {Object} eventData - Event data to persist
 * @param {boolean} createAlert - Whether to create an alert (default: true)
 */
const persistEvent = async (eventData, createAlert = true) => {
  let session = null;
  try {
    const useTransactions = isTransactionModeEnabled();

    if (useTransactions) {
      session = await mongoose.startSession();
      session.startTransaction();
    }

    const securityEvent = await SecurityEvent.create([{
      event_id: eventData.event_id,
      idempotency_key: eventData.idempotency_key,
      timestamp: eventData.timestamp,
      source_ip: eventData.source_ip,
      destination_ip: eventData.destination_ip,
      source_port: eventData.source_port,
      destination_port: eventData.destination_port,
      protocol: eventData.protocol,
      detection_category: eventData.detection_category,
      detector_status: eventData.detector_status,
      severity: eventData.severity,
      traffic_source: eventData.traffic_source,
      observed_features: eventData.observed_features,
      rolling_baseline_means: eventData.rolling_baseline_means,
      standard_deviations: eventData.standard_deviations,
      thresholds_upper: eventData.thresholds_upper,
      thresholds_lower: eventData.thresholds_lower,
      z_scores: eventData.z_scores,
      max_z_score: eventData.max_z_score,
      correlated_features: eventData.correlated_features,
      detection_explanation: eventData.detection_explanation,
      engine_version: eventData.engine_version,
      processing_sequence: eventData.processing_sequence
    }], { session });

    // Only create alert for anomaly events (DDOS_LIKE, PORT_SCAN_LIKE, GENERAL_ANOMALY)
    if (createAlert) {
      await Alert.create([{ event_id: securityEvent[0]._id }], { session });
    }

    if (session) {
      await session.commitTransaction();
    }

    return securityEvent[0];
  } catch (error) {
    if (session) {
      try {
        await session.abortTransaction();
      } catch (abortErr) {
        console.error('Transaction abort failed:', abortErr.message);
      }
    }
    throw error;
  } finally {
    if (session) {
      try {
        session.endSession();
      } catch (endErr) {
        console.error('Session end failed:', endErr.message);
      }
    }
  }
};

/**
 * Process a batch of traffic features through the sequential protocol
 * POST /ingest - receives raw traffic features and processes each through PREPARE → PERSIST → COMMIT → COMPLETED
 * Returns results with proper alert creation only for anomalies
 */
const processTrafficBatch = async (req, res, next) => {
  const { events, engine_version, traffic_source = 'real' } = req.body;

  if (!events || !Array.isArray(events) || events.length === 0) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_PAYLOAD', message: 'events array is required and non-empty' }
    });
  }

  const MAX_BATCH_SIZE = 100;
  if (events.length > MAX_BATCH_SIZE) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_PAYLOAD', message: `Batch size exceeds maximum of ${MAX_BATCH_SIZE}` }
    });
  }

  const results = [];
  let successCount = 0;
  let errorCount = 0;

  try {
    for (let idx = 0; idx < events.length; idx++) {
      const trafficFeatures = events[idx];
      // Validate required traffic features (0 is valid; negative/NaN/missing rejected)
      const validation = validateTrafficFeatures(trafficFeatures);
      if (!validation.valid) {
        results.push({
          success: false,
          error: `Missing or invalid traffic feature: ${validation.feature} must be a finite non-negative number`
        });
        errorCount++;
        continue;
      }

      try {
        const result = await processEventSequential(extractTrafficFeaturePayload(trafficFeatures), {
          engine_version: engine_version || '1.0.0',
          traffic_source: trafficFeatures.traffic_source || traffic_source,
          source_ip: trafficFeatures.source_ip,
          destination_ip: trafficFeatures.destination_ip,
          source_port: trafficFeatures.source_port,
          destination_port: trafficFeatures.destination_port,
          protocol: trafficFeatures.protocol,
          timestamp: trafficFeatures.timestamp,
          correlated_features: trafficFeatures.correlated_features || [],
          idempotency_key: trafficFeatures.idempotency_key
        });

        results.push({
          success: true,
          data: result,
          ...(result.duplicate ? { message: 'Duplicate event - status verified' } : {})
        });
        successCount++;
      } catch (processError) {
        console.error('[Engine] Failed to process event:', processError.message);
        results.push({
          success: false,
          error: processError.message
        });
        errorCount++;
      }
    }

    res.json({
      success: true,
      data: {
        processed: events.length,
        successful: successCount,
        errors: errorCount,
        results: results
      },
      message: `Processed ${successCount}/${events.length} events successfully`
    });

  } catch (error) {
    next(error);
  }
};

/**
 * POST /ingest/traffic
 * New endpoint for traffic ingestion with X-Engine-Secret authentication
 * Validates raw traffic features (all 8 features)
 * Rejects client-supplied event_id, processing_sequence, detector_status, and detection_category
 * Calls processEventSequential for every submitted traffic event
 * Persists results to MongoDB and creates alerts only for anomaly statuses
 */
const processTrafficBatchV2 = async (req, res, next) => {
  const { events, engine_version, traffic_source = 'system' } = req.body;
  const headerIdempotencyKey = req.headers['x-idempotency-key'];

  // Validate events array
  if (!events || !Array.isArray(events) || events.length === 0) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_PAYLOAD', message: 'events array is required and non-empty' }
    });
  }

  const MAX_BATCH_SIZE = 100;
  if (events.length > MAX_BATCH_SIZE) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_PAYLOAD', message: `Batch size exceeds maximum of ${MAX_BATCH_SIZE}` }
    });
  }

  const results = [];
  let successCount = 0;
  let errorCount = 0;

  try {
    for (let idx = 0; idx < events.length; idx++) {
      const trafficFeatures = events[idx];
      // Validate required traffic features (0 is valid; negative/NaN/missing rejected)
      const validation = validateTrafficFeatures(trafficFeatures);
      if (!validation.valid) {
        results.push({
          success: false,
          error: `Missing or invalid traffic feature: ${validation.feature} must be a finite non-negative number`
        });
        errorCount++;
        continue;
      }

      // Reject client-supplied protected fields
      if (trafficFeatures.event_id !== undefined || trafficFeatures.processing_sequence !== undefined ||
          trafficFeatures.detector_status !== undefined || trafficFeatures.detection_category !== undefined) {
        results.push({
          success: false,
          error: 'Client-supplied event_id, processing_sequence, detector_status, and detection_category are not allowed'
        });
        errorCount++;
        continue;
      }

      const rawHeaderKey = typeof headerIdempotencyKey === 'string' ? headerIdempotencyKey.trim() : '';
      const eventIdempotencyKey = trafficFeatures.idempotency_key ||
        (rawHeaderKey ? `${rawHeaderKey}:${idx}` : undefined);

      try {
        // Process through C++ engine protocol - uses atomic sequence counter & mutex
        const result = await processEventSequential(extractTrafficFeaturePayload(trafficFeatures), {
          engine_version: engine_version || '2.0.0',
          traffic_source: trafficFeatures.traffic_source || traffic_source,
          source_ip: trafficFeatures.source_ip,
          destination_ip: trafficFeatures.destination_ip,
          source_port: trafficFeatures.source_port,
          destination_port: trafficFeatures.destination_port,
          protocol: trafficFeatures.protocol,
          timestamp: trafficFeatures.timestamp,
          correlated_features: trafficFeatures.correlated_features || [],
          idempotency_key: eventIdempotencyKey
        });

        const responseData = {
          event_id: result.event_id,
          _id: result._id,
          processing_sequence: result.processing_sequence,
          detector_status: result.detector_status,
          detection_category: result.detection_category,
          alert_created: result.alert_created,
          detection_status: result.detection_status,
          severity: result.severity,
          z_scores: result.z_scores,
          max_z_score: result.max_z_score,
          correlated_features: result.correlated_features || [],
          detection_explanation: result.detection_explanation,
          baselines: result.baseline_stats,
          duplicate: Boolean(result.duplicate),
          engine_version: result.engine_version || '2.0.0',
          traffic_source: result.traffic_source,
          source_ip: result.source_ip,
          destination_ip: result.destination_ip,
          source_port: result.source_port,
          destination_port: result.destination_port,
          protocol: result.protocol,
          timestamp: result.timestamp
        };

        results.push({
          success: true,
          data: responseData,
          ...(result.duplicate ? { message: 'Duplicate event - status verified' } : {})
        });
        successCount++;
      } catch (processError) {
        console.error('[Engine] Failed to process event:', processError.message);
        results.push({
          success: false,
          error: processError.message
        });
        errorCount++;
      }
    }

    res.json({
      success: true,
      data: {
        processed: events.length,
        successful: successCount,
        errors: errorCount,
        results: results
      },
      message: `Processed ${successCount}/${events.length} events successfully`
    });

  } catch (error) {
    next(error);
  }
};

/**
 * Middleware to validate X-Engine-Secret header for all engine routes
 */
const requireEngineSecret = (req, res, next) => {
  const providedSecret = req.headers['x-engine-secret'];
  const expectedSecret = process.env.ENGINE_API_SECRET;

  if (!expectedSecret) {
    console.error('ENGINE_API_SECRET not configured in environment');
    return res.status(500).json({
      success: false,
      error: { code: 'CONFIG_ERROR', message: 'Server misconfiguration' }
    });
  }

  if (typeof providedSecret !== 'string' || providedSecret.length === 0) {
    return res.status(401).json({
      success: false,
      error: { code: 'UNAUTHORIZED', message: 'Invalid or missing engine secret' }
    });
  }

  const providedHash = crypto.createHash('sha256').update(providedSecret).digest();
  const expectedHash = crypto.createHash('sha256').update(expectedSecret).digest();
  if (!crypto.timingSafeEqual(providedHash, expectedHash)) {
    return res.status(401).json({
      success: false,
      error: { code: 'UNAUTHORIZED', message: 'Invalid or missing engine secret' }
    });
  }

  next();
};

/**
 * POST /ingest
 * Receives batched events from the C++ detection engine
 * Uses sequential PREPARE → PERSIST → COMMIT → COMPLETED protocol
 */
const ingestEvents = async (req, res, next) => {
  const { events, engine_version, processing_sequence } = req.body;

  if (!events || !Array.isArray(events) || events.length === 0) {
    return res.status(400).json({
      success: false,
      error: { code: 'INVALID_PAYLOAD', message: 'events array is required and non-empty' }
    });
  }

  let insertedCount = 0;
  let duplicatesSkipped = 0;
  let alertsCreated = 0;
  let session = null;
  let transactionMode = 'best_effort';

  try {
    const useTransactions = isTransactionModeEnabled();

    if (useTransactions) {
      session = await mongoose.startSession();
      session.startTransaction();
      transactionMode = 'atomic';
    }

    for (const event of events) {
      // REQUIREMENT: Require valid processing_sequence for recovery, exclude legacy records
      if (!event.processing_sequence || event.processing_sequence.trim() === '') {
        console.warn(`[SECURITY] Rejecting event without processing_sequence: ${event.event_id}`);
        continue;
      }

      const resolvedDetectorStatus = event.detector_status || (
        Array.isArray(event.detection_category) && event.detection_category.length > 0
          ? (event.detection_category.includes('ddos_like')
            ? 'DDOS_LIKE'
            : event.detection_category.includes('port_scan')
              ? 'PORT_SCAN_LIKE'
              : 'GENERAL_ANOMALY')
          : 'NORMAL'
      );
      const shouldCreateAlert = !['WARMUP', 'NORMAL'].includes(resolvedDetectorStatus);

      const existingEvent = await SecurityEvent.findOne({ event_id: event.event_id }).session(session);

      if (existingEvent) {
        if (shouldCreateAlert) {
          const existingAlert = await Alert.findOne({ event_id: existingEvent._id }).session(session);
          if (!existingAlert) {
            await Alert.create([{ event_id: existingEvent._id }], { session });
            alertsCreated++;
          }
        }
        duplicatesSkipped++;
        continue;
      }

      let newEvent;
      if (session) {
        [newEvent] = await SecurityEvent.create([{
          event_id: event.event_id,
          timestamp: event.timestamp,
          source_ip: event.source_ip,
          destination_ip: event.destination_ip,
          source_port: event.source_port,
          destination_port: event.destination_port,
          protocol: event.protocol,
          detection_category: event.detection_category,
          detector_status: resolvedDetectorStatus,
          severity: event.severity,
          traffic_source: event.traffic_source,
          observed_features: event.observed_features,
          rolling_baseline_means: event.rolling_baseline_means,
          standard_deviations: event.standard_deviations,
          thresholds_upper: event.thresholds_upper,
          thresholds_lower: event.thresholds_lower,
          z_scores: event.z_scores,
          max_z_score: event.max_z_score,
          correlated_features: event.correlated_features,
          detection_explanation: event.detection_explanation,
          engine_version: engine_version || '1.0.0',
          processing_sequence: event.processing_sequence
        }], { session });

        if (shouldCreateAlert) {
          await Alert.create([{ event_id: newEvent._id }], { session });
          alertsCreated++;
        }
      } else {
        const eventDoc = await SecurityEvent.create({
          event_id: event.event_id,
          timestamp: event.timestamp,
          source_ip: event.source_ip,
          destination_ip: event.destination_ip,
          source_port: event.source_port,
          destination_port: event.destination_port,
          protocol: event.protocol,
          detection_category: event.detection_category,
          detector_status: resolvedDetectorStatus,
          severity: event.severity,
          traffic_source: event.traffic_source,
          observed_features: event.observed_features,
          rolling_baseline_means: event.rolling_baseline_means,
          standard_deviations: event.standard_deviations,
          thresholds_upper: event.thresholds_upper,
          thresholds_lower: event.thresholds_lower,
          z_scores: event.z_scores,
          max_z_score: event.max_z_score,
          correlated_features: event.correlated_features,
          detection_explanation: event.detection_explanation,
          engine_version: engine_version || '1.0.0',
          processing_sequence: event.processing_sequence
        });

        if (shouldCreateAlert) {
          try {
            await Alert.create({ event_id: eventDoc._id });
            alertsCreated++;
          } catch (alertErr) {
            console.error('Best-effort: Failed to create alert for event', event.event_id, alertErr.message);
          }
        }
      }

      insertedCount++;
    }

    if (session) {
      await session.commitTransaction();
    }

    res.json({
      success: true,
      data: {
        ingested: insertedCount,
        duplicates_skipped: duplicatesSkipped,
        alerts_created: alertsCreated,
        total_processed: events.length,
        transaction_mode: transactionMode
      },
      message: 'Processed ' + events.length + ' events'
    });

  } catch (error) {
    if (session) {
      try {
        await session.abortTransaction();
      } catch (abortErr) {
        console.error('Transaction abort failed:', abortErr.message);
      }
    }
    next(error);
  } finally {
    if (session) {
      try {
        session.endSession();
      } catch (endErr) {
        console.error('Session end failed:', endErr.message);
      }
    }
  }
};

/**
 * Recovery mechanism for events missing alerts
 */
const recoverAlerts = async (req, res, next) => {
  try {
    const recoveryObservations = await buildRecoveryObservations();
    const recoveryMap = new Map();
    recoveryObservations.forEach(obs => {
      recoveryMap.set(obs.processing_sequence, extractTrafficFeaturePayload(obs));
    });

    let recoveredCount = 0;

    // Find anomaly events without alerts (never create alerts for WARMUP/NORMAL)
    const eventsWithoutAlerts = await SecurityEvent.aggregate([
      {
        $match: {
          $or: [
            { detector_status: { $in: ['DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'] } },
            { 'detection_category.0': { $exists: true } }
          ]
        }
      },
      {
        $lookup: {
          from: 'alerts',
          localField: '_id',
          foreignField: 'event_id',
          as: 'alert'
        }
      },
      {
        $match: {
          alert: { $size: 0 }
        }
      }
    ]);

    for (const event of eventsWithoutAlerts) {
      try {
        await Alert.create({ event_id: event._id });
        recoveredCount++;
      } catch (alertErr) {
        console.error('Failed to create alert for event', event.event_id, alertErr.message);
      }
    }

    res.json({
      success: true,
      data: {
        missing_alerts_found: eventsWithoutAlerts.length,
        alerts_recovered: recoveredCount,
        baseline_recovery: {
          recovery_map_size: recoveryMap.size,
          recent_accepted_count: recoveryObservations.length
        }
      }
    });

  } catch (error) {
    next(error);
  }
};

/**
 * POST /telemetry
 * Receives periodic heartbeats from the C++ engine
 */
const receiveTelemetry = async (req, res, next) => {
  try {
    const telemetryData = {
      timestamp: new Date(),
      engine_state: req.body.engine_state,
      traffic_mode: req.body.traffic_mode,
      warmup_progress: req.body.warmup_progress,
      current_metrics: req.body.current_metrics,
      current_baselines: req.body.current_baselines
    };

    await EngineTelemetry.create([telemetryData]);

    res.json({
      success: true,
      data: { status: 'telemetry recorded' }
    });

  } catch (error) {
    next(error);
  }
};

/**
 * GET /config/poll
 * Polls for updated configuration from the dashboard
 */
const pollConfig = async (req, res, next) => {
  try {
    const config = await DetectionConfig.getDefault();

    res.json({
      success: true,
      data: {
        k_factor: config.k_factor,
        epsilon: config.epsilon,
        window_size: config.window_size,
        warmup_observations: config.warmup_observations,
        severity_thresholds: config.severity_thresholds,
        desired_engine_state: config.desired_engine_state,
        desired_traffic_mode: config.desired_traffic_mode
      }
    });

  } catch (error) {
    next(error);
  }
};

/**
 * Get engine process (for health checks)
 */
const getEngineStatus = async (req, res) => {
  let dbSeq = nextSequence;
  try {
    dbSeq = await getCurrentSequence();
  } catch (e) {
    // Fallback to cached nextSequence
  }
  res.json({
    engine_running: engineProcess !== null && engineProcess.exitCode === null,
    engine_ready: engineReady,
    next_sequence: dbSeq !== null ? dbSeq : 'not_initialized'
  });
};

/**
 * Increment sequence counter
 */
const getNextSequence = () => {
  return nextSequence++;
};

/**
 * GET /engine/recovery-data
 * Returns the last 30 WARMUP/NORMAL observations for C++ engine RECOVER command
 */
const getRecoveryDataForEngine = async (req, res, next) => {
  try {
    const observations = await buildRecoveryObservations();

    res.json({
      success: true,
      data: {
        observations: observations,
        count: observations.length
      }
    });
  } catch (error) {
    next(error);
  }
};

module.exports = {
  ingestEvents,
  receiveTelemetry,
  pollConfig,
  recoverAlerts,
  requireEngineSecret,
  isTransactionModeEnabled,
  getEngineProcess,
  getEngineStatus,
  getNextSequence,
  processEventSequential,
  processTrafficBatch,
  processTrafficBatchV2,
  startEngine,
  stopEngine,
  configureEngine,
  gradeSeverity,
  getEngineStartupStatus,
  getRecoveryDataForEngine,
  buildRecoveryObservations
};