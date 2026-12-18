/**
 * Detection configuration schema
 * Implements safe singleton pattern for concurrent document creation
 */

const mongoose = require('mongoose');

const DetectionConfigSchema = new mongoose.Schema({
  config_id: {
    type: String,
    required: true,
    unique: true,
    default: 'global_default'
  },
  k_factor: {
    type: Number,
    required: true,
    default: 2.0,
    min: 0.5,
    max: 5.0
  },
  epsilon: {
    type: Number,
    required: true,
    default: 0.001,
    min: 0.0001,
    max: 0.1
  },
  window_size: {
    type: Number,
    required: true,
    default: 60,
    min: 10,
    max: 3600
  },
  warmup_observations: {
    type: Number,
    required: true,
    default: 30,
    min: 10,
    max: 100
  },
  severity_thresholds: {
    low_max_z: { type: Number, default: 2.0 },
    medium_max_z: { type: Number, default: 4.0 },
    high_max_z: { type: Number, default: 7.0 }
  },
  desired_engine_state: {
    type: String,
    enum: ['running', 'paused', 'stopped'],
    default: 'running'
  },
  desired_traffic_mode: {
    type: String,
    enum: [
      'normal',
      'ddos_simulation',
      'port_scan_simulation',
      'general_anomaly',
      'warmup_batch',
      'mixed_attack',
      'stealth_scan',
      'volumetric_ddos'
    ],
    default: 'normal'
  }
}, { timestamps: true });

/**
 * Get or create default config safely
 * Uses findOneAndUpdate with upsert to handle concurrent requests
 */
DetectionConfigSchema.statics.getDefault = async function() {
  const result = await this.findOneAndUpdate(
    { config_id: 'global_default' },
    { $setOnInsert: {} }, // Insert default values only on new document
    {
      upsert: true,
      new: true,
      runValidators: true
    }
  );
  return result;
};

/**
 * Validate partial or full configuration updates before persistence/engine sync
 */
DetectionConfigSchema.statics.validateUpdate = function(payload = {}, currentConfig = {}) {
  const errors = [];
  const next = {};

  const kFactor = payload.k_factor !== undefined ? payload.k_factor : currentConfig.k_factor ?? 2.0;
  if (typeof kFactor !== 'number' || !Number.isFinite(kFactor) || kFactor < 0.5 || kFactor > 5.0) {
    errors.push('k_factor must be a number between 0.5 and 5.0');
  } else if (payload.k_factor !== undefined) {
    next.k_factor = kFactor;
  }

  const epsilon = payload.epsilon !== undefined ? payload.epsilon : currentConfig.epsilon ?? 0.001;
  if (typeof epsilon !== 'number' || !Number.isFinite(epsilon) || epsilon < 0.0001 || epsilon > 0.1) {
    errors.push('epsilon must be a number between 0.0001 and 0.1');
  } else if (payload.epsilon !== undefined) {
    next.epsilon = epsilon;
  }

  const windowSize = payload.window_size !== undefined ? payload.window_size : currentConfig.window_size ?? 60;
  if (typeof windowSize !== 'number' || !Number.isInteger(windowSize) || windowSize < 10 || windowSize > 3600) {
    errors.push('window_size must be an integer between 10 and 3600');
  } else if (payload.window_size !== undefined) {
    next.window_size = windowSize;
  }

  const warmupObs = payload.warmup_observations !== undefined
    ? payload.warmup_observations
    : currentConfig.warmup_observations ?? 30;
  if (typeof warmupObs !== 'number' || !Number.isInteger(warmupObs) || warmupObs < 10 || warmupObs > 100) {
    errors.push('warmup_observations must be an integer between 10 and 100');
  } else if (payload.warmup_observations !== undefined) {
    next.warmup_observations = warmupObs;
  }

  if (payload.severity_thresholds !== undefined) {
    const st = payload.severity_thresholds;
    const prevSt = currentConfig.severity_thresholds || { low_max_z: 2.0, medium_max_z: 4.0, high_max_z: 7.0 };
    if (!st || typeof st !== 'object') {
      errors.push('severity_thresholds must be an object');
    } else {
      const low = st.low_max_z !== undefined ? st.low_max_z : prevSt.low_max_z;
      const medium = st.medium_max_z !== undefined ? st.medium_max_z : prevSt.medium_max_z;
      const high = st.high_max_z !== undefined ? st.high_max_z : prevSt.high_max_z;

      if (
        typeof low !== 'number' || !Number.isFinite(low) || low <= 0 ||
        typeof medium !== 'number' || !Number.isFinite(medium) ||
        typeof high !== 'number' || !Number.isFinite(high) ||
        !(low < medium && medium < high)
      ) {
        errors.push('severity_thresholds must satisfy 0 < low_max_z < medium_max_z < high_max_z');
      } else {
        next.severity_thresholds = { low_max_z: low, medium_max_z: medium, high_max_z: high };
      }
    }
  }

  if (payload.desired_engine_state !== undefined) {
    if (!['running', 'paused', 'stopped'].includes(payload.desired_engine_state)) {
      errors.push('desired_engine_state must be one of: running, paused, stopped');
    } else {
      next.desired_engine_state = payload.desired_engine_state;
    }
  }

  if (payload.desired_traffic_mode !== undefined) {
    const validModes = [
      'normal',
      'ddos_simulation',
      'port_scan_simulation',
      'general_anomaly',
      'warmup_batch',
      'mixed_attack',
      'stealth_scan',
      'volumetric_ddos'
    ];
    if (!validModes.includes(payload.desired_traffic_mode)) {
      errors.push('desired_traffic_mode must be one of: ' + validModes.join(', '));
    } else {
      next.desired_traffic_mode = payload.desired_traffic_mode;
    }
  }

  return { valid: errors.length === 0, errors, sanitized: next };
};

module.exports = mongoose.model('DetectionConfig', DetectionConfigSchema);