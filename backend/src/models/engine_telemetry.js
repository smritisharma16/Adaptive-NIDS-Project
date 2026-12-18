const mongoose = require('mongoose');

const EngineTelemetrySchema = new mongoose.Schema({
  timestamp: {
    type: Date,
    required: true,
    default: Date.now
  },
  engine_state: {
    type: String,
    required: true,
    enum: ['initializing', 'running', 'pausing', 'stopping', 'paused', 'stopped']
  },
  traffic_mode: {
    type: String,
    required: true,
    enum: ['normal', 'ddos_simulation', 'port_scan_simulation']
  },
  warmup_progress: {
    current_observations: { type: Number, required: true },
    min_required: { type: Number, required: true, default: 30 },
    is_warmed_up: { type: Boolean, required: true, default: false }
  },
  current_metrics: {
    packet_rate: { type: Number },
    connection_rate: { type: Number },
    port_diversity: { type: Number },
    byte_rate: { type: Number },
    source_ip_diversity: { type: Number },
    repeated_connection_attempts: { type: Number },
    avg_packet_size: { type: Number },
    protocol_distribution: { type: Number }
  },
  current_baselines: {
    means: {
      packet_rate: { type: Number },
      connection_rate: { type: Number },
      port_diversity: { type: Number },
      byte_rate: { type: Number },
      source_ip_diversity: { type: Number },
      repeated_connection_attempts: { type: Number },
      avg_packet_size: { type: Number },
      protocol_distribution: { type: Number }
    },
    std_devs: {
      packet_rate: { type: Number },
      connection_rate: { type: Number },
      port_diversity: { type: Number },
      byte_rate: { type: Number },
      source_ip_diversity: { type: Number },
      repeated_connection_attempts: { type: Number },
      avg_packet_size: { type: Number },
      protocol_distribution: { type: Number }
    },
    upper_thresholds: {
      packet_rate: { type: Number },
      connection_rate: { type: Number },
      port_diversity: { type: Number },
      byte_rate: { type: Number },
      source_ip_diversity: { type: Number },
      repeated_connection_attempts: { type: Number },
      avg_packet_size: { type: Number },
      protocol_distribution: { type: Number }
    },
    lower_thresholds: {
      packet_rate: { type: Number },
      connection_rate: { type: Number },
      port_diversity: { type: Number },
      byte_rate: { type: Number },
      source_ip_diversity: { type: Number },
      repeated_connection_attempts: { type: Number },
      avg_packet_size: { type: Number },
      protocol_distribution: { type: Number }
    }
  }
}, { timestamps: true });

// Single TTL index - documents expire 7 days after creation
EngineTelemetrySchema.index(
  { createdAt: 1 }, 
  { expireAfterSeconds: 604800 } // 7 days
);

module.exports = mongoose.model('EngineTelemetry', EngineTelemetrySchema);
