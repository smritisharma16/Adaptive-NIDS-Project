const { processEventSequential, startEngine, getEngineStartupStatus } = require('./engineController');
const DetectionConfig = require('../models/detection_config');

const VALID_MODES = ['normal', 'ddos_simulation', 'port_scan_simulation', 'general_anomaly', 'warmup_batch'];

const randomInRange = (min, max) => Number((min + Math.random() * (max - min)).toFixed(2));
const randomInt = (min, max) => Math.floor(min + Math.random() * (max - min + 1));

const buildSimulatedSample = (mode) => {
  const protocols = ['TCP', 'UDP', 'ICMP'];
  const srcSubnet = mode === 'normal' ? '10.0.1' : '198.51.100';
  const sourceIp = `${srcSubnet}.${randomInt(10, 240)}`;
  const destIp = `10.0.0.${randomInt(2, 20)}`;

  if (mode === 'ddos_simulation') {
    return {
      features: {
        packet_rate: randomInRange(4500, 9500),
        connection_rate: randomInRange(1800, 4200),
        port_diversity: randomInRange(6, 12)
      },
      metadata: {
        traffic_source: 'simulated',
        traffic_mode: 'ddos_simulation',
        source_ip: sourceIp,
        destination_ip: destIp,
        source_port: randomInt(1024, 65000),
        destination_port: 80,
        protocol: 'UDP'
      }
    };
  }

  if (mode === 'port_scan_simulation') {
    return {
      features: {
        packet_rate: randomInRange(180, 220),
        connection_rate: randomInRange(900, 1800),
        port_diversity: randomInRange(150, 450)
      },
      metadata: {
        traffic_source: 'simulated',
        traffic_mode: 'port_scan_simulation',
        source_ip: sourceIp,
        destination_ip: destIp,
        source_port: randomInt(30000, 65000),
        destination_port: randomInt(1, 1024),
        protocol: 'TCP'
      }
    };
  }

  if (mode === 'general_anomaly') {
    // Generate traffic that triggers ONLY single-feature anomaly (GENERAL_ANOMALY)
    // Not DDoS: packet_rate must be below connection_rate threshold
    // Not PORT_SCAN: port_diversity must be below connection_rate threshold
    return {
      features: {
        packet_rate: randomInRange(300, 800),   // High enough to exceed adaptive threshold but not combined with high connection_rate
        connection_rate: randomInRange(20, 35),  // Low enough to NOT trigger DDoS or PORT_SCAN
        port_diversity: randomInRange(5, 11)
      },
      metadata: {
        traffic_source: 'simulated',
        traffic_mode: 'general_anomaly',
        source_ip: sourceIp,
        destination_ip: destIp,
        source_port: randomInt(1024, 65000),
        destination_port: 443,
        protocol: protocols[randomInt(0, 1)]
      }
    };
  }

  // normal or warmup_batch
  return {
    features: {
      packet_rate: randomInRange(175, 225),
      connection_rate: randomInRange(38, 56),
      port_diversity: randomInRange(5, 11)
    },
    metadata: {
      traffic_source: 'simulated',
      traffic_mode: 'normal',
      source_ip: sourceIp,
      destination_ip: destIp,
      source_port: randomInt(1024, 65000),
      destination_port: 443,
      protocol: 'TCP'
    }
  };
};

/**
 * POST /api/v1/simulator/run
 * Generates clearly-labeled simulated network traffic and processes it through
 * the real C++ engine -> MongoDB -> Alert pipeline.
 */
const runSimulation = async (req, res, next) => {
  try {
    const mode = req.body?.mode || 'normal';
    const rawCount = parseInt(req.body?.count, 10);
    const count = Number.isFinite(rawCount) ? Math.max(1, Math.min(50, rawCount)) : (mode === 'warmup_batch' ? 30 : 5);

    if (!VALID_MODES.includes(mode)) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: `mode must be one of: ${VALID_MODES.join(', ')}`
        }
      });
    }

    if (!getEngineStartupStatus().ready) {
      const restarted = await startEngine();
      if (!restarted) {
        return res.status(503).json({
          success: false,
          error: {
            code: 'ENGINE_UNAVAILABLE',
            message: 'C++ detection engine is not ready'
          }
        });
      }
    }

    // Check configured warmup count if warmup_batch
    let targetCount = count;
    if (mode === 'warmup_batch' && !req.body?.count) {
      const cfg = await DetectionConfig.getDefault();
      targetCount = cfg.warmup_observations || 30;
    }

    const results = [];
    for (let i = 0; i < targetCount; i++) {
      const sample = buildSimulatedSample(mode);
      const outcome = await processEventSequential(sample.features, {
        ...sample.metadata,
        engine_version: '2.0.0'
      });
      results.push({
        event_id: outcome.event_id,
        processing_sequence: outcome.processing_sequence,
        detector_status: outcome.detector_status,
        severity: outcome.severity,
        alert_created: outcome.alert_created,
        traffic_source: outcome.traffic_source,
        max_z_score: outcome.max_z_score
      });
    }

    return res.json({
      success: true,
      data: {
        mode,
        simulated: true,
        processed: results.length,
        results
      },
      message: `Simulated ${results.length} ${mode} observations through detection engine`
    });
  } catch (error) {
    return next(error);
  }
};

module.exports = {
  runSimulation
};
