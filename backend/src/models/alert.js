const mongoose = require('mongoose');

const AlertSchema = new mongoose.Schema({
  event_id: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'SecurityEvent',
    required: true,
    unique: true,
    index: true
  },
  status: {
    type: String,
    required: true,
    enum: ['new', 'acknowledged', 'investigating', 'resolved', 'false_positive'],
    default: 'new',
    index: true
  },
  acknowledged_by: { type: String, default: null },
  acknowledged_at: { type: Date, default: null },
  resolved_at: { type: Date, default: null },
  resolution_notes: { type: String, default: '' }
}, { timestamps: true });

// Indexes for common alerting operations
AlertSchema.index({ status: 1, createdAt: -1 });
AlertSchema.index({ createdAt: -1 });

module.exports = mongoose.model('Alert', AlertSchema);
