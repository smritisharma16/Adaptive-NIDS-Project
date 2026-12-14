const SecurityEvent = require('../models/security_event');
const Alert = require('../models/alert');
const EngineTelemetry = require('../models/engine_telemetry');
const DetectionConfig = require('../models/detection_config');
const { getEngineStartupStatus, getEngineProcess } = require('./engineController');

const parseHoursFilter = (rawHours) => {
  if (rawHours === undefined || rawHours === null || rawHours === '') {
    return null;
  }
  const parsed = parseInt(rawHours, 10);
  if (!Number.isFinite(parsed)) {
    return 24;
  }
  return Math.max(1, Math.min(168, parsed));
};

const getEngineHealthSnapshot = () => {
  const startup = getEngineStartupStatus();
  const proc = getEngineProcess ? null : null; // avoid spawning lazily on read
  void proc;
  return {
    ready: Boolean(startup.ready),
    next_sequence: startup.next_sequence,
    error: startup.error || null
  };
};

/**
 * GET /summary
 * Overall summary statistics
 */
const getSummary = async (req, res, next) => {
  try {
    const [
      totalEvents,
      totalAlerts,
      eventsBySeverity,
      eventsByCategory,
      eventsByStatus,
      alertsByStatus
    ] = await Promise.all([
      SecurityEvent.countDocuments(),
      Alert.countDocuments(),
      SecurityEvent.aggregate([
        { $group: { _id: '$severity', count: { $sum: 1 } } }
      ]),
      SecurityEvent.aggregate([
        { $unwind: '$detection_category' },
        { $group: { _id: '$detection_category', count: { $sum: 1 } } }
      ]),
      SecurityEvent.aggregate([
        { $group: { _id: '$detector_status', count: { $sum: 1 } } }
      ]),
      Alert.aggregate([
        { $group: { _id: '$status', count: { $sum: 1 } } }
      ])
    ]);

    const statusCounts = eventsByStatus.reduce((acc, curr) => {
      if (curr._id) acc[curr._id] = curr.count;
      return acc;
    }, {});

    const alertStatusCounts = alertsByStatus.reduce((acc, curr) => {
      if (curr._id) acc[curr._id] = curr.count;
      return acc;
    }, {});

    const normalEvents = (statusCounts.WARMUP || 0) + (statusCounts.NORMAL || 0);
    const anomalyEvents =
      (statusCounts.DDOS_LIKE || 0) +
      (statusCounts.PORT_SCAN_LIKE || 0) +
      (statusCounts.GENERAL_ANOMALY || 0);
    const activeAlerts =
      (alertStatusCounts.new || 0) +
      (alertStatusCounts.acknowledged || 0) +
      (alertStatusCounts.investigating || 0);
    const detectionRate = totalEvents > 0
      ? Number(((anomalyEvents / totalEvents) * 100).toFixed(2))
      : 0;

    return res.json({
      success: true,
      data: {
        total_events: totalEvents,
        normal_events: normalEvents,
        anomaly_events: anomalyEvents,
        total_alerts: totalAlerts,
        active_alerts: activeAlerts,
        detection_rate: detectionRate,
        events_by_severity: eventsBySeverity.reduce((acc, curr) => {
          acc[curr._id] = curr.count;
          return acc;
        }, {}),
        events_by_category: eventsByCategory.reduce((acc, curr) => {
          acc[curr._id] = curr.count;
          return acc;
        }, {}),
        events_by_status: statusCounts,
        alerts_by_status: alertStatusCounts,
        engine_health: getEngineHealthSnapshot(),
        last_updated: new Date().toISOString()
      }
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * GET /timeline
 * Events over time for charting (UTC buckets with normal vs anomaly breakdown)
 */
const getTimeline = async (req, res, next) => {
  try {
    const hours = parseHoursFilter(req.query.hours) || 24;
    const now = new Date();
    const from = new Date(now.getTime() - hours * 60 * 60 * 1000);
    const format = hours <= 6 ? '%Y-%m-%dT%H:%M:00Z' : '%Y-%m-%dT%H:00:00Z';

    const timeline = await SecurityEvent.aggregate([
      { $match: { timestamp: { $gte: from } } },
      {
        $group: {
          _id: { $dateToString: { format, date: '$timestamp', timezone: 'UTC' } },
          count: { $sum: 1 },
          anomalies: {
            $sum: {
              $cond: [
                { $in: ['$detector_status', ['DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY']] },
                1,
                0
              ]
            }
          },
          normal: {
            $sum: {
              $cond: [
                { $in: ['$detector_status', ['WARMUP', 'NORMAL']] },
                1,
                0
              ]
            }
          }
        }
      },
      { $sort: { _id: 1 } }
    ]);

    return res.json({
      success: true,
      data: timeline
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * GET /severity-distribution
 * Breakdown by severity level
 */
const getSeverityDistribution = async (req, res, next) => {
  try {
    const hours = parseHoursFilter(req.query.hours);
    const matchStage = hours
      ? [{ $match: { timestamp: { $gte: new Date(Date.now() - hours * 60 * 60 * 1000) } } }]
      : [];

    const distribution = await SecurityEvent.aggregate([
      ...matchStage,
      { $group: { _id: '$severity', count: { $sum: 1 } } }
    ]);

    const result = {
      low: 0,
      medium: 0,
      high: 0,
      critical: 0
    };

    distribution.forEach((item) => {
      if (item._id && Object.prototype.hasOwnProperty.call(result, item._id)) {
        result[item._id] = item.count;
      }
    });

    return res.json({
      success: true,
      data: result
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * GET /type-distribution
 * Breakdown by detection category
 */
const getTypeDistribution = async (req, res, next) => {
  try {
    const hours = parseHoursFilter(req.query.hours);
    const matchStage = hours
      ? [{ $match: { timestamp: { $gte: new Date(Date.now() - hours * 60 * 60 * 1000) } } }]
      : [];

    const distribution = await SecurityEvent.aggregate([
      ...matchStage,
      { $unwind: '$detection_category' },
      { $group: { _id: '$detection_category', count: { $sum: 1 } } }
    ]);

    const result = {
      ddos_like: 0,
      port_scan: 0,
      general_anomaly: 0
    };

    distribution.forEach((item) => {
      if (item._id && Object.prototype.hasOwnProperty.call(result, item._id)) {
        result[item._id] = item.count;
      }
    });

    return res.json({
      success: true,
      data: result
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * GET /feature-stats
 * Current telemetry, recent telemetry history, engine health, and configuration for live dashboards
 */
const getFeatureStats = async (req, res, next) => {
  try {
    const [latestTelemetry, telemetryHistoryDesc, config] = await Promise.all([
      EngineTelemetry.findOne().sort({ timestamp: -1 }).lean(),
      EngineTelemetry.find().sort({ timestamp: -1 }).limit(30).lean(),
      DetectionConfig.getDefault()
    ]);

    const telemetryHistory = [...telemetryHistoryDesc].reverse();

    return res.json({
      success: true,
      data: {
        latest_telemetry: latestTelemetry || null,
        telemetry_history: telemetryHistory,
        engine_health: getEngineHealthSnapshot(),
        config: config ? {
          k_factor: config.k_factor,
          epsilon: config.epsilon,
          window_size: config.window_size,
          warmup_observations: config.warmup_observations,
          severity_thresholds: config.severity_thresholds,
          engine_state: config.desired_engine_state,
          traffic_mode: config.desired_traffic_mode
        } : null,
        computed_at: new Date().toISOString()
      }
    });
  } catch (error) {
    return next(error);
  }
};

module.exports = {
  getSummary,
  getTimeline,
  getSeverityDistribution,
  getTypeDistribution,
  getFeatureStats
};
