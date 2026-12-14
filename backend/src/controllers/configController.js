const DetectionConfig = require('../models/detection_config');
const { configureEngine } = require('./engineController');

const formatConfigResponse = (config, engineSync = null) => ({
  k_factor: config.k_factor,
  epsilon: config.epsilon,
  window_size: config.window_size,
  warmup_observations: config.warmup_observations,
  severity_thresholds: config.severity_thresholds,
  desired_engine_state: config.desired_engine_state,
  desired_traffic_mode: config.desired_traffic_mode,
  last_updated: config.updatedAt,
  ...(engineSync ? { engine_sync: engineSync } : {})
});

/**
 * GET /
 * Get current configuration
 */
const getConfig = async (req, res, next) => {
  try {
    const config = await DetectionConfig.getDefault();

    return res.json({
      success: true,
      data: formatConfigResponse(config)
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * PUT /
 * Validate, persist, and synchronize configuration with the C++ detection engine
 */
const updateConfig = async (req, res, next) => {
  try {
    const current = await DetectionConfig.getDefault();
    const { valid, errors, sanitized } = DetectionConfig.validateUpdate(req.body || {}, current);

    if (!valid) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: errors[0] || 'Configuration validation failed',
          details: errors
        }
      });
    }

    if (Object.keys(sanitized).length === 0) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'No valid configuration fields provided'
        }
      });
    }

    const updated = await DetectionConfig.findOneAndUpdate(
      { config_id: 'global_default' },
      { $set: sanitized },
      { new: true, upsert: true, runValidators: true }
    );

    let engineSync = { synced: false };
    try {
      engineSync = await configureEngine(updated);
    } catch (syncError) {
      engineSync = { synced: false, error: syncError.message };
    }

    return res.json({
      success: true,
      data: formatConfigResponse(updated, engineSync),
      message: engineSync.synced
        ? 'Configuration updated and synchronized with detection engine'
        : 'Configuration saved to database'
    });
  } catch (error) {
    return next(error);
  }
};

module.exports = {
  getConfig,
  updateConfig
};
