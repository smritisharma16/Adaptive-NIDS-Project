/**
 * Input validation middleware using express-validator
 * Protects all sensitive endpoints from malformed input
 */

const { body, query, param, validationResult } = require('express-validator');
const { FEATURE_NAMES } = require('../models/security_event');

/**
 * Middleware to check validation results and return early if invalid
 */
const handleValidation = (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: 'Request validation failed',
        details: errors.array().map(e => ({
          field: e.path || e.param,
          message: e.msg
        }))
      }
    });
  }
  next();
};

/**
 * Maximum batch size for event ingestion
 */
const MAX_BATCH_SIZE = 100;

/**
 * Validate finite non-negative number (allows 0, rejects NaN/Infinity/negative/non-number)
 */
const isNonNegativeFiniteNumber = (value) => {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error('must be a finite non-negative number');
  }
  return true;
};

/**
 * Traffic batch validation rules for raw traffic features
 * Used by processTrafficBatch for real-time engine processing
 */
const trafficBatchValidation = [
  body('traffic_source')
    .optional()
    .isIn(['simulated', 'real', 'system', 'api', 'sensor'])
    .withMessage('traffic_source must be simulated, real, system, api, or sensor'),

  body('engine_version')
    .optional()
    .isString()
    .trim()
    .notEmpty()
    .withMessage('engine_version must be a non-empty string'),

  body('events')
    .isArray({ min: 1, max: MAX_BATCH_SIZE })
    .withMessage(`events must be a non-empty array (max ${MAX_BATCH_SIZE})`),

  body('events.*.packet_rate')
    .custom(isNonNegativeFiniteNumber)
    .withMessage('packet_rate must be a finite non-negative number'),

  body('events.*.connection_rate')
    .custom(isNonNegativeFiniteNumber)
    .withMessage('connection_rate must be a finite non-negative number'),

  body('events.*.port_diversity')
    .custom(isNonNegativeFiniteNumber)
    .withMessage('port_diversity must be a finite non-negative number'),

  body('events.*.byte_rate')
    .optional()
    .custom(isNonNegativeFiniteNumber)
    .withMessage('byte_rate must be a finite non-negative number'),

  body('events.*.source_ip_diversity')
    .optional()
    .custom(isNonNegativeFiniteNumber)
    .withMessage('source_ip_diversity must be a finite non-negative number'),

  body('events.*.repeated_connection_attempts')
    .optional()
    .custom(isNonNegativeFiniteNumber)
    .withMessage('repeated_connection_attempts must be a finite non-negative number'),

  body('events.*.avg_packet_size')
    .optional()
    .custom(isNonNegativeFiniteNumber)
    .withMessage('avg_packet_size must be a finite non-negative number'),

  body('events.*.protocol_distribution')
    .optional()
    .custom(isNonNegativeFiniteNumber)
    .withMessage('protocol_distribution must be a finite non-negative number'),

  // Reject client-supplied internal fields
  body('events.*.event_id')
    .not().exists()
    .withMessage('Client-supplied event_id is not allowed'),

  body('events.*.processing_sequence')
    .not().exists()
    .withMessage('Client-supplied processing_sequence is not allowed'),

  body('events.*.detector_status')
    .not().exists()
    .withMessage('Client-supplied detector_status is not allowed'),

  body('events.*.detection_category')
    .not().exists()
    .withMessage('Client-supplied detection_category is not allowed'),

  // Optional metadata fields
  body('events.*.idempotency_key')
    .optional()
    .isString()
    .trim()
    .notEmpty()
    .withMessage('idempotency_key must be a non-empty string'),

  body('events.*.source_ip')
    .optional()
    .isIP()
    .withMessage('source_ip must be a valid IP address'),

  body('events.*.destination_ip')
    .optional()
    .isIP()
    .withMessage('destination_ip must be a valid IP address'),

  body('events.*.source_port')
    .optional()
    .isInt({ min: 0, max: 65535 })
    .withMessage('source_port must be a valid port number (0-65535)'),

  body('events.*.destination_port')
    .optional()
    .isInt({ min: 0, max: 65535 })
    .withMessage('destination_port must be a valid port number (0-65535)'),

  body('events.*.protocol')
    .optional()
    .isIn(['TCP', 'UDP', 'ICMP'])
    .withMessage('protocol must be one of: TCP, UDP, ICMP'),

  body('events.*.timestamp')
    .optional()
    .isISO8601()
    .withMessage('timestamp must be a valid ISO 8601 date'),

  body('events.*.traffic_source')
    .optional()
    .isIn(['simulated', 'real', 'system', 'api', 'sensor'])
    .withMessage('traffic_source must be simulated, real, system, api, or sensor'),

  body('events.*.correlated_features')
    .optional()
    .isArray()
    .withMessage('correlated_features must be an array'),

  body('events.*.correlated_features.*')
    .optional()
    .isIn(FEATURE_NAMES)
    .withMessage(`correlated_features must be one of: ${FEATURE_NAMES.join(', ')}`),

  handleValidation
];

/**
 * Engine endpoint validation rules
 */
const engineValidation = [
  body('events')
    .isArray({ min: 1, max: MAX_BATCH_SIZE })
    .withMessage(`events must be a non-empty array (max ${MAX_BATCH_SIZE})`),

  body('events.*.event_id')
    .isString()
    .notEmpty()
    .withMessage('event_id is required and must be a non-empty string'),

  body('events.*.timestamp')
    .isISO8601()
    .withMessage('timestamp must be a valid ISO 8601 date'),

  // detection_category must be an array (can be empty for WARMUP/NORMAL events)
  body('events.*.detection_category')
    .isArray({ min: 0 })
    .withMessage('detection_category must be an array'),

  body('events.*.detection_category.*')
    .optional({ checkFalsy: true })
    .isIn(['ddos_like', 'port_scan', 'general_anomaly'])
    .withMessage('detection_category must be one of: ddos_like, port_scan, general_anomaly'),

  body('events.*.detector_status')
    .optional()
    .isIn(['WARMUP', 'NORMAL', 'DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'])
    .withMessage('detector_status must be one of: WARMUP, NORMAL, DDOS_LIKE, PORT_SCAN_LIKE, GENERAL_ANOMALY'),

  body('events.*.severity')
    .isIn(['low', 'medium', 'high', 'critical'])
    .withMessage('severity must be one of: low, medium, high, critical'),

  body('events.*.traffic_source')
    .isIn(['simulated', 'real'])
    .withMessage('traffic_source must be simulated or real'),
  
  // Observed features - required
  body('events.*.observed_features.packet_rate')
    .isFloat({ min: 0 })
    .withMessage('packet_rate must be a non-negative number'),
  
  body('events.*.observed_features.connection_rate')
    .isFloat({ min: 0 })
    .withMessage('connection_rate must be a non-negative number'),
  
  body('events.*.observed_features.port_diversity')
    .isFloat({ min: 0 })
    .withMessage('port_diversity must be a non-negative number'),
  
  // Rolling baseline means - required
  body('events.*.rolling_baseline_means.packet_rate')
    .isFloat()
    .withMessage('rolling_baseline_means.packet_rate must be a number'),
  
  body('events.*.rolling_baseline_means.connection_rate')
    .isFloat()
    .withMessage('rolling_baseline_means.connection_rate must be a number'),
  
  body('events.*.rolling_baseline_means.port_diversity')
    .isFloat()
    .withMessage('rolling_baseline_means.port_diversity must be a number'),
  
  // Standard deviations - required
  body('events.*.standard_deviations.packet_rate')
    .isFloat({ min: 0 })
    .withMessage('standard_deviations.packet_rate must be a non-negative number'),
  
  body('events.*.standard_deviations.connection_rate')
    .isFloat({ min: 0 })
    .withMessage('standard_deviations.connection_rate must be a non-negative number'),
  
  body('events.*.standard_deviations.port_diversity')
    .isFloat({ min: 0 })
    .withMessage('standard_deviations.port_diversity must be a non-negative number'),
  
  // Upper thresholds - required
  body('events.*.thresholds_upper.packet_rate')
    .isFloat()
    .withMessage('thresholds_upper.packet_rate must be a number'),
  
  body('events.*.thresholds_upper.connection_rate')
    .isFloat()
    .withMessage('thresholds_upper.connection_rate must be a number'),
  
  body('events.*.thresholds_upper.port_diversity')
    .isFloat()
    .withMessage('thresholds_upper.port_diversity must be a number'),
  
  // Lower thresholds - required
  body('events.*.thresholds_lower.packet_rate')
    .isFloat({ min: 0 })
    .withMessage('thresholds_lower.packet_rate must be a non-negative number'),
  
  body('events.*.thresholds_lower.connection_rate')
    .isFloat({ min: 0 })
    .withMessage('thresholds_lower.connection_rate must be a non-negative number'),
  
  body('events.*.thresholds_lower.port_diversity')
    .isFloat({ min: 0 })
    .withMessage('thresholds_lower.port_diversity must be a non-negative number'),
  
  // z-scores - required (z-scores can be negative, no min: 0 constraint)
  body('events.*.z_scores.packet_rate')
    .isFloat()
    .withMessage('z_scores.packet_rate must be a number'),

  body('events.*.z_scores.connection_rate')
    .isFloat()
    .withMessage('z_scores.connection_rate must be a number'),

  body('events.*.z_scores.port_diversity')
    .isFloat()
    .withMessage('z_scores.port_diversity must be a number'),
  
  // max_z_score - required
  body('events.*.max_z_score')
    .isFloat({ min: 0 })
    .withMessage('max_z_score must be a non-negative number'),
  
  // correlated_features - optional but must be valid if present
  body('events.*.correlated_features')
    .optional()
    .isArray()
    .withMessage('correlated_features must be an array'),
  
  body('events.*.correlated_features.*')
    .optional()
    .isIn(FEATURE_NAMES)
    .withMessage(`correlated_features must be one of: ${FEATURE_NAMES.join(', ')}`),
  
  // detection_explanation - required
  body('events.*.detection_explanation')
    .isString()
    .notEmpty()
    .withMessage('detection_explanation is required and must be a non-empty string'),

  // processing_sequence - required to filter legacy records (REQUIREMENT 4)
  body('events.*.processing_sequence')
    .isString()
    .notEmpty()
    .withMessage('processing_sequence is required and must be a non-empty string'),

  handleValidation
];

/**
 * Telemetry validation rules - all required fields for engine status
 */
const telemetryValidation = [
  body('engine_state')
    .isIn(['initializing', 'running', 'pausing', 'stopping', 'paused', 'stopped'])
    .withMessage('Invalid engine_state'),
  
  body('traffic_mode')
    .isIn(['normal', 'ddos_simulation', 'port_scan_simulation'])
    .withMessage('Invalid traffic_mode'),
  
  body('warmup_progress')
    .exists()
    .withMessage('warmup_progress is required')
    .isObject()
    .withMessage('warmup_progress must be an object'),
  
  body('warmup_progress.current_observations')
    .exists()
    .withMessage('warmup_progress.current_observations is required')
    .isFloat({ min: 0 })
    .withMessage('warmup_progress.current_observations must be a non-negative number'),
  
  body('warmup_progress.min_required')
    .exists()
    .withMessage('warmup_progress.min_required is required')
    .isFloat({ min: 0 })
    .withMessage('warmup_progress.min_required must be a non-negative number'),
  
  body('warmup_progress.is_warmed_up')
    .exists()
    .withMessage('warmup_progress.is_warmed_up is required')
    .isBoolean()
    .withMessage('warmup_progress.is_warmed_up must be a boolean'),
  
  body('current_metrics')
    .exists()
    .withMessage('current_metrics is required')
    .isObject()
    .withMessage('current_metrics must be an object'),
  
  handleValidation
];

module.exports = {
  engineValidation,
  telemetryValidation,
  trafficBatchValidation,
  handleValidation
};
