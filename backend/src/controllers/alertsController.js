const mongoose = require('mongoose');
const Alert = require('../models/alert');
const SecurityEvent = require('../models/security_event');

const VALID_ALERT_STATUSES = ['new', 'acknowledged', 'investigating', 'resolved', 'false_positive'];
const POPULATED_EVENT_FIELDS = 'event_id processing_sequence timestamp severity detection_category detector_status traffic_source source_ip destination_ip observed_features rolling_baseline_means standard_deviations thresholds_upper z_scores max_z_score correlated_features detection_explanation';

const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * GET /
 * List alerts with status, severity, category, search filtering and pagination
 */
const listAlerts = async (req, res, next) => {
  try {
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const parsedLimit = parseInt(req.query.limit, 10);
    const limit = Math.min(100, Math.max(1, Number.isFinite(parsedLimit) ? parsedLimit : 50));
    const skip = (page - 1) * limit;

    const filter = {};

    if (req.query.status && VALID_ALERT_STATUSES.includes(req.query.status)) {
      filter.status = req.query.status;
    }

    // Filter by linked SecurityEvent properties when severity, category, or search is specified
    const eventFilter = {};
    if (req.query.severity) {
      eventFilter.severity = req.query.severity;
    }
    if (req.query.category) {
      eventFilter.detection_category = req.query.category;
    }
    if (req.query.search && String(req.query.search).trim()) {
      const pattern = new RegExp(escapeRegex(String(req.query.search).trim()), 'i');
      eventFilter.$or = [
        { event_id: pattern },
        { source_ip: pattern },
        { destination_ip: pattern },
        { detection_explanation: pattern }
      ];
    }

    if (Object.keys(eventFilter).length > 0) {
      const matchingEvents = await SecurityEvent.find(eventFilter).select('_id').lean();
      const matchingIds = matchingEvents.map((e) => e._id);
      if (req.query.search && String(req.query.search).trim()) {
        const pattern = new RegExp(escapeRegex(String(req.query.search).trim()), 'i');
        filter.$or = [
          { event_id: { $in: matchingIds } },
          { resolution_notes: pattern },
          { acknowledged_by: pattern }
        ];
      } else {
        filter.event_id = { $in: matchingIds };
      }
    }

    const [alerts, total, rawStats] = await Promise.all([
      Alert.find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(limit)
        .populate('event_id', POPULATED_EVENT_FIELDS)
        .lean(),
      Alert.countDocuments(filter),
      Alert.aggregate([
        { $group: { _id: '$status', count: { $sum: 1 } } }
      ])
    ]);

    const stats = {
      new: 0,
      acknowledged: 0,
      investigating: 0,
      resolved: 0,
      false_positive: 0
    };
    rawStats.forEach((item) => {
      if (item._id && Object.prototype.hasOwnProperty.call(stats, item._id)) {
        stats[item._id] = item.count;
      }
    });

    const totalPages = Math.ceil(total / limit);

    return res.json({
      success: true,
      data: {
        alerts,
        pagination: {
          page,
          limit,
          total,
          totalPages,
          hasNext: page < totalPages,
          hasPrev: page > 1
        },
        stats
      }
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * PATCH /:alertId/status
 * Update alert workflow status (acknowledgement, investigation, resolution)
 */
const updateAlertStatus = async (req, res, next) => {
  try {
    const { alertId } = req.params;
    const { status, resolution_notes } = req.body || {};

    if (!mongoose.Types.ObjectId.isValid(alertId)) {
      return res.status(400).json({
        success: false,
        error: { code: 'INVALID_ID', message: 'Invalid alert identifier' }
      });
    }

    if (!VALID_ALERT_STATUSES.includes(status)) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: `status must be one of: ${VALID_ALERT_STATUSES.join(', ')}`
        }
      });
    }

    const alert = await Alert.findById(alertId);
    if (!alert) {
      return res.status(404).json({
        success: false,
        error: { code: 'NOT_FOUND', message: 'Alert not found' }
      });
    }

    alert.status = status;
    const actor = req.user?.email || req.user?.username || 'analyst';

    if (status === 'new') {
      alert.acknowledged_by = null;
      alert.acknowledged_at = null;
      alert.resolved_at = null;
    } else if (status === 'acknowledged' || status === 'investigating') {
      alert.acknowledged_by = alert.acknowledged_by || actor;
      alert.acknowledged_at = alert.acknowledged_at || new Date();
      alert.resolved_at = null;
    } else if (status === 'resolved' || status === 'false_positive') {
      alert.acknowledged_by = alert.acknowledged_by || actor;
      alert.acknowledged_at = alert.acknowledged_at || new Date();
      alert.resolved_at = new Date();
    }

    if (typeof resolution_notes === 'string') {
      alert.resolution_notes = resolution_notes.trim().slice(0, 1000);
    }

    await alert.save();
    const populated = await Alert.findById(alert._id)
      .populate('event_id', POPULATED_EVENT_FIELDS)
      .lean();

    return res.json({
      success: true,
      data: populated,
      message: `Alert status updated to ${status}`
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * PATCH /:alertId/note
 * Update resolution note on an alert
 */
const addAlertNote = async (req, res, next) => {
  try {
    const { alertId } = req.params;
    const { note } = req.body || {};

    if (!mongoose.Types.ObjectId.isValid(alertId)) {
      return res.status(400).json({
        success: false,
        error: { code: 'INVALID_ID', message: 'Invalid alert identifier' }
      });
    }

    if (typeof note !== 'string' || note.trim().length === 0) {
      return res.status(400).json({
        success: false,
        error: { code: 'VALIDATION_ERROR', message: 'note must be a non-empty string' }
      });
    }

    const alert = await Alert.findByIdAndUpdate(
      alertId,
      { $set: { resolution_notes: note.trim().slice(0, 1000) } },
      { new: true }
    ).populate('event_id', POPULATED_EVENT_FIELDS).lean();

    if (!alert) {
      return res.status(404).json({
        success: false,
        error: { code: 'NOT_FOUND', message: 'Alert not found' }
      });
    }

    return res.json({
      success: true,
      data: alert,
      message: 'Resolution note updated'
    });
  } catch (error) {
    return next(error);
  }
};

module.exports = {
  listAlerts,
  updateAlertStatus,
  addAlertNote
};
