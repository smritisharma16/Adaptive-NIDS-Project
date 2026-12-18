const mongoose = require('mongoose');

// Detector status enum (matches C++ engine detection_result values)
const DETECTOR_STATUSES = ['WARMUP', 'NORMAL', 'DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'];
// Anomaly statuses for recovery API (excludes WARMUP and NORMAL)
const ANOMALY_STATUSES = ['DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'];

// All 8 feature names (must match C++ TrafficFeatures::featureName)
const FEATURE_NAMES = [
  'packet_rate',
  'connection_rate',
  'port_diversity',
  'byte_rate',
  'source_ip_diversity',
  'repeated_connection_attempts',
  'avg_packet_size',
  'protocol_distribution'
];

const SecurityEventSchema = new mongoose.Schema({
  event_id: {
    type: String,
    required: true,
    unique: true,
    index: true
  },
  processing_sequence: {
    type: String,
    unique: true,
    sparse: true,
    partialFilterExpression: { processing_sequence: { $exists: true, $ne: '' } }
  },
  idempotency_key: {
    type: String,
    unique: true,
    sparse: true,
    partialFilterExpression: { idempotency_key: { $exists: true, $ne: '' } }
  },

  timestamp: {
    type: Date,
    required: true,
    index: -1
  },

  // Optional network identifiers
  source_ip: { type: String },
  destination_ip: { type: String },
  source_port: { type: Number },
  destination_port: { type: Number },
  protocol: {
    type: String,
    enum: ['TCP', 'UDP', 'ICMP']
  },

  // Detection information
  // detection_category must be non-empty for anomaly events (ddos_like, port_scan, general_anomaly)
  // WARMUP and NORMAL events have empty detection_category and are only for baseline recovery
  detection_category: {
    type: [{
      type: String,
      enum: ['ddos_like', 'port_scan', 'general_anomaly']
    }],
    validate: {
      validator: function(arr) {
        // WARMUP and NORMAL events have empty detection_category
        if (this.detector_status === 'WARMUP' || this.detector_status === 'NORMAL') {
          return true;
        }
        // Anomaly events must have non-empty detection_category
        return arr.length > 0;
      },
      message: 'detection_category must be non-empty for anomaly events'
    }
  },
  // Exact detector status for recovery (WARMUP, NORMAL, DDOS_LIKE, PORT_SCAN_LIKE, GENERAL_ANOMALY)
  // This preserves the actual C++ detector state for accurate baseline recovery
  detector_status: {
    type: String,
    enum: ['WARMUP', 'NORMAL', 'DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'],
    required: true,
    default: 'NORMAL'
  },
  severity: {
    type: String,
    required: true,
    enum: ['low', 'medium', 'high', 'critical'],
    index: true
  },
  traffic_source: {
    type: String,
    required: true,
    enum: ['simulated', 'real', 'system', 'api', 'sensor'],
    default: 'real',
    index: true
  },

  // Feature values and baselines (core 3 features required; 5 extended features optional when absent)
  observed_features: {
    packet_rate: { type: Number, required: true },
    connection_rate: { type: Number, required: true },
    port_diversity: { type: Number, required: true },
    byte_rate: { type: Number },
    source_ip_diversity: { type: Number },
    repeated_connection_attempts: { type: Number },
    avg_packet_size: { type: Number },
    protocol_distribution: { type: Number }
  },
  rolling_baseline_means: {
    packet_rate: { type: Number, required: true },
    connection_rate: { type: Number, required: true },
    port_diversity: { type: Number, required: true },
    byte_rate: { type: Number },
    source_ip_diversity: { type: Number },
    repeated_connection_attempts: { type: Number },
    avg_packet_size: { type: Number },
    protocol_distribution: { type: Number }
  },
  standard_deviations: {
    packet_rate: { type: Number, required: true },
    connection_rate: { type: Number, required: true },
    port_diversity: { type: Number, required: true },
    byte_rate: { type: Number },
    source_ip_diversity: { type: Number },
    repeated_connection_attempts: { type: Number },
    avg_packet_size: { type: Number },
    protocol_distribution: { type: Number }
  },
  thresholds_upper: {
    packet_rate: { type: Number, required: true },
    connection_rate: { type: Number, required: true },
    port_diversity: { type: Number, required: true },
    byte_rate: { type: Number },
    source_ip_diversity: { type: Number },
    repeated_connection_attempts: { type: Number },
    avg_packet_size: { type: Number },
    protocol_distribution: { type: Number }
  },
  thresholds_lower: {
    packet_rate: { type: Number, required: true },
    connection_rate: { type: Number, required: true },
    port_diversity: { type: Number, required: true },
    byte_rate: { type: Number },
    source_ip_diversity: { type: Number },
    repeated_connection_attempts: { type: Number },
    avg_packet_size: { type: Number },
    protocol_distribution: { type: Number }
  },
  z_scores: {
    packet_rate: { type: Number, required: true },
    connection_rate: { type: Number, required: true },
    port_diversity: { type: Number, required: true },
    byte_rate: { type: Number },
    source_ip_diversity: { type: Number },
    repeated_connection_attempts: { type: Number },
    avg_packet_size: { type: Number },
    protocol_distribution: { type: Number }
  },
  max_z_score: {
    type: Number,
    required: true
  },
  correlated_features: [{
    type: String,
    enum: FEATURE_NAMES
  }],

  // Human-readable explanation
  detection_explanation: {
    type: String,
    required: true
  },

  // Engine metadata
  engine_version: {
    type: String,
    required: true,
    default: '1.0.0'
  }
}, { timestamps: true });

// Compound indexes for common queries
SecurityEventSchema.index({ timestamp: -1, severity: 1 });
SecurityEventSchema.index({ detection_category: 1, timestamp: -1 });
SecurityEventSchema.index({ traffic_source: 1, timestamp: -1 });

const SecurityEvent = mongoose.model('SecurityEvent', SecurityEventSchema);

module.exports = SecurityEvent;
module.exports.DETECTOR_STATUSES = DETECTOR_STATUSES;
module.exports.ANOMALY_STATUSES = ANOMALY_STATUSES;
module.exports.FEATURE_NAMES = FEATURE_NAMES;