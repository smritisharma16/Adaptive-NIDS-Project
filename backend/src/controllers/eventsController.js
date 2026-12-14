const SecurityEvent = require('../models/security_event');
const Alert = require('../models/alert');

const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * GET /
 * List events with filtering, search, sorting, and pagination
 */
const listEvents = async (req, res, next) => {
  try {
    const page = Math.max(1, parseInt(req.query.page, 10) || 1);
    const parsedLimit = parseInt(req.query.limit, 10);
    const limit = Math.min(100, Math.max(1, Number.isFinite(parsedLimit) ? parsedLimit : 20));
    const skip = (page - 1) * limit;

    const filter = {};

    // Filter by severity
    if (req.query.severity) {
      filter.severity = req.query.severity;
    }

    // Filter by detection category or detector_status
    if (req.query.category) {
      const cat = String(req.query.category).trim();
      if (['WARMUP', 'NORMAL', 'DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'].includes(cat)) {
        filter.detector_status = cat;
      } else {
        filter.detection_category = cat;
      }
    }

    if (req.query.detector_status) {
      filter.detector_status = req.query.detector_status;
    }

    // Filter by traffic source
    if (req.query.traffic_source) {
      filter.traffic_source = req.query.traffic_source;
    }

    // Filter by date range with validation
    if (req.query.from_date || req.query.to_date) {
      filter.timestamp = {};
      if (req.query.from_date) {
        const fromDate = new Date(req.query.from_date);
        if (Number.isNaN(fromDate.getTime())) {
          return res.status(400).json({
            success: false,
            error: { code: 'INVALID_DATE', message: 'Invalid from_date parameter' }
          });
        }
        filter.timestamp.$gte = fromDate;
      }
      if (req.query.to_date) {
        const toDate = new Date(req.query.to_date);
        if (Number.isNaN(toDate.getTime())) {
          return res.status(400).json({
            success: false,
            error: { code: 'INVALID_DATE', message: 'Invalid to_date parameter' }
          });
        }
        filter.timestamp.$lte = toDate;
      }
    }

    // Search across event_id, IPs, explanation, or sequence
    if (req.query.search && String(req.query.search).trim()) {
      const pattern = new RegExp(escapeRegex(String(req.query.search).trim()), 'i');
      filter.$or = [
        { event_id: pattern },
        { source_ip: pattern },
        { destination_ip: pattern },
        { detection_explanation: pattern },
        { processing_sequence: pattern }
      ];
    }

    const sortMap = {
      timestamp_desc: { timestamp: -1, _id: -1 },
      timestamp_asc: { timestamp: 1, _id: 1 },
      z_desc: { max_z_score: -1, timestamp: -1 }
    };
    const sortSpec = sortMap[req.query.sort] || sortMap.timestamp_desc;

    const [events, total] = await Promise.all([
      SecurityEvent.find(filter)
        .sort(sortSpec)
        .skip(skip)
        .limit(limit)
        .lean(),
      SecurityEvent.countDocuments(filter)
    ]);

    const totalPages = Math.ceil(total / limit);

    return res.json({
      success: true,
      data: {
        events,
        pagination: {
          page,
          limit,
          total,
          totalPages,
          hasNext: page < totalPages,
          hasPrev: page > 1
        }
      }
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * GET /:eventId
 * Get detailed information for a single event
 */
const getEvent = async (req, res, next) => {
  try {
    const { eventId } = req.params;

    const event = await SecurityEvent.findOne({ event_id: eventId }).lean();

    if (!event) {
      return res.status(404).json({
        success: false,
        error: {
          code: 'NOT_FOUND',
          message: 'Event not found'
        }
      });
    }

    return res.json({
      success: true,
      data: event
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * DELETE /
 * Admin-only cleanup for simulated or specified events and their linked alerts
 */
const deleteEvents = async (req, res, next) => {
  try {
    const filter = {};
    if (req.query.traffic_source) {
      filter.traffic_source = req.query.traffic_source;
    } else if (Array.isArray(req.body?.event_ids) && req.body.event_ids.length > 0) {
      filter.event_id = { $in: req.body.event_ids };
    } else {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Specify traffic_source query parameter or event_ids array'
        }
      });
    }

    const matchingEvents = await SecurityEvent.find(filter).select('_id').lean();
    const ids = matchingEvents.map((e) => e._id);
    const alertRes = ids.length > 0 ? await Alert.deleteMany({ event_id: { $in: ids } }) : { deletedCount: 0 };
    const eventRes = await SecurityEvent.deleteMany(filter);

    return res.json({
      success: true,
      data: {
        deleted_events: eventRes.deletedCount || 0,
        deleted_alerts: alertRes.deletedCount || 0
      },
      message: `Deleted ${eventRes.deletedCount || 0} events`
    });
  } catch (error) {
    return next(error);
  }
};

module.exports = {
  listEvents,
  getEvent,
  deleteEvents
};
