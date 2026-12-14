/**
 * Detection Quality Evaluation Module
 *
 * Compares fixed-threshold vs adaptive (rolling baseline) detection approaches
 * Computes TP, FP, TN, FN, Precision, Recall, F1 using labelled ground-truth data
 * Clearly separates simulator results from real traffic
 *
 * This module is for offline/academic evaluation only - does not affect production detection
 */

const { processEventSequential, startEngine, getEngineStartupStatus } = require('./engineController');
const DetectionConfig = require('../models/detection_config');
const SecurityEvent = require('../models/security_event');

const VALID_MODES = ['normal', 'ddos_simulation', 'port_scan_simulation', 'general_anomaly', 'warmup_batch'];

const randomInRange = (min, max) => Number((min + Math.random() * (max - min)).toFixed(2));
const randomInt = (min, max) => Math.floor(min + Math.random() * (max - min + 1));

/**
 * Generate ground-truth labelled dataset for evaluation
 * Returns array of { features, metadata, groundTruthLabel }
 * Labels: 'normal', 'ddos', 'port_scan', 'anomaly'
 */
const buildLabelledSample = (mode) => {
  const protocols = ['TCP', 'UDP', 'ICMP'];
  const srcSubnet = mode === 'normal' ? '10.0.1' : '198.51.100';
  const sourceIp = `${srcSubnet}.${randomInt(10, 240)}`;
  const destIp = `10.0.0.${randomInt(2, 20)}`;

  let groundTruthLabel = 'normal';
  let features, metadata;

  if (mode === 'ddos_simulation') {
    groundTruthLabel = 'ddos';
    features = {
      packet_rate: randomInRange(4500, 9500),
      connection_rate: randomInRange(1800, 4200),
      port_diversity: randomInRange(6, 12)
    };
    metadata = {
      traffic_source: 'simulated',
      traffic_mode: 'ddos_simulation',
      source_ip: sourceIp,
      destination_ip: destIp,
      source_port: randomInt(1024, 65000),
      destination_port: 80,
      protocol: 'UDP'
    };
  } else if (mode === 'port_scan_simulation') {
    groundTruthLabel = 'port_scan';
    features = {
      packet_rate: randomInRange(180, 220),
      connection_rate: randomInRange(900, 1800),
      port_diversity: randomInRange(150, 450)
    };
    metadata = {
      traffic_source: 'simulated',
      traffic_mode: 'port_scan_simulation',
      source_ip: sourceIp,
      destination_ip: destIp,
      source_port: randomInt(30000, 65000),
      destination_port: randomInt(1, 1024),
      protocol: 'TCP'
    };
  } else if (mode === 'general_anomaly') {
    groundTruthLabel = 'anomaly';
    features = {
      packet_rate: randomInRange(300, 800),
      connection_rate: randomInRange(20, 35),
      port_diversity: randomInRange(5, 11)
    };
    metadata = {
      traffic_source: 'simulated',
      traffic_mode: 'normal',
      source_ip: sourceIp,
      destination_ip: destIp,
      source_port: randomInt(1024, 65000),
      destination_port: 443,
      protocol: protocols[randomInt(0, 1)]
    };
  } else {
    // normal or warmup_batch
    groundTruthLabel = 'normal';
    features = {
      packet_rate: randomInRange(175, 225),
      connection_rate: randomInRange(38, 56),
      port_diversity: randomInRange(5, 11)
    };
    metadata = {
      traffic_source: 'simulated',
      traffic_mode: 'normal',
      source_ip: sourceIp,
      destination_ip: destIp,
      source_port: randomInt(1024, 65000),
      destination_port: 443,
      protocol: 'TCP'
    };
  }

  return { features, metadata, groundTruthLabel };
};

/**
 * Fixed-threshold baseline detector (non-adaptive)
 * Uses static thresholds defined in config - no learning/warmup
 */
class FixedThresholdDetector {
  constructor(thresholds) {
    this.thresholds = thresholds || {
      packet_rate: 1000,
      connection_rate: 500,
      port_diversity: 50
    };
  }

  evaluate(features) {
    const { packet_rate, connection_rate, port_diversity } = features;

    const packetExceeds = packet_rate > this.thresholds.packet_rate;
    const connExceeds = connection_rate > this.thresholds.connection_rate;
    const portExceeds = port_diversity > this.thresholds.port_diversity;

    let detection = 'normal';
    if (packetExceeds && connExceeds && portExceeds) {
      detection = 'ddos';
    } else if (packetExceeds && connExceeds) {
      detection = 'ddos';
    } else if (connExceeds && portExceeds) {
      detection = 'port_scan';
    } else if (portExceeds) {
      detection = 'port_scan';
    } else if (packetExceeds) {
      detection = 'anomaly';
    }

    return detection;
  }
}

/**
 * Map adaptive detector status to evaluation categories
 */
const mapAdaptiveStatus = (status) => {
  switch (status) {
    case 'DDOS_LIKE': return 'ddos';
    case 'PORT_SCAN_LIKE': return 'port_scan';
    case 'GENERAL_ANOMALY': return 'anomaly';
    case 'NORMAL': return 'normal';
    case 'WARMUP': return 'warmup';
    default: return 'unknown';
  }
};

/**
 * Compute confusion matrix metrics
 */
const computeMetrics = (confusionMatrix) => {
  const { TP, FP, TN, FN } = confusionMatrix;

  const precision = (TP + FP) > 0 ? TP / (TP + FP) : 0;
  const recall = (TP + FN) > 0 ? TP / (TP + FN) : 0;
  const f1 = (precision + recall) > 0 ? 2 * (precision * recall) / (precision + recall) : 0;
  const accuracy = (TP + TN + FP + FN) > 0 ? (TP + TN) / (TP + TN + FP + FN) : 0;
  const specificity = (TN + FP) > 0 ? TN / (TN + FP) : 0;

  return {
    TP, FP, TN, FN,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    accuracy: Number(accuracy.toFixed(4)),
    specificity: Number(specificity.toFixed(4))
  };
};

/**
 * Initialize confusion matrix for all classes
 */
const initConfusionMatrix = (classes) => {
  const matrix = {};
  for (const cls of classes) {
    matrix[cls] = { TP: 0, FP: 0, TN: 0, FN: 0 };
  }
  return matrix;
};

/**
 * Update confusion matrix with a single prediction
 */
const updateConfusionMatrix = (matrix, predicted, actual, classes) => {
  for (const cls of classes) {
    if (predicted === cls && actual === cls) matrix[cls].TP++;
    else if (predicted === cls && actual !== cls) matrix[cls].FP++;
    else if (predicted !== cls && actual !== cls) matrix[cls].TN++;
    else if (predicted !== cls && actual === cls) matrix[cls].FN++;
  }
};

/**
 * Run evaluation comparison: Fixed Threshold vs Adaptive (Rolling Baseline)
 *
 * @param {Object} options
 * @param {number} options.normalCount - Number of normal samples
 * @param {number} options.ddosCount - Number of DDoS samples
 * @param {number} options.portScanCount - Number of port scan samples
 * @param {number} options.anomalyCount - Number of general anomaly samples
 * @param {number} options.warmupCount - Warmup observations for adaptive detector
 * @param {Object} options.fixedThresholds - Custom fixed thresholds (optional)
 * @returns {Promise<Object>} Evaluation results with metrics for both approaches
 */
const runEvaluation = async (options = {}) => {
  const {
    normalCount = 100,
    ddosCount = 20,
    portScanCount = 20,
    anomalyCount = 20,
    warmupCount = 30,
    fixedThresholds = null
  } = options;

  // Ensure engine is ready
  if (!getEngineStartupStatus().ready) {
    await startEngine();
  }

  // Build labelled dataset
  const dataset = [];

  // Add warmup samples first (normal traffic for adaptive baseline)
  for (let i = 0; i < warmupCount; i++) {
    dataset.push(buildLabelledSample('warmup_batch'));
  }

  // Add evaluation samples with ground truth
  for (let i = 0; i < normalCount; i++) dataset.push(buildLabelledSample('normal'));
  for (let i = 0; i < ddosCount; i++) dataset.push(buildLabelledSample('ddos_simulation'));
  for (let i = 0; i < portScanCount; i++) dataset.push(buildLabelledSample('port_scan_simulation'));
  for (let i = 0; i < anomalyCount; i++) dataset.push(buildLabelledSample('general_anomaly'));

  // Initialize detectors
  const fixedDetector = new FixedThresholdDetector(fixedThresholds);
  const classes = ['normal', 'ddos', 'port_scan', 'anomaly'];

  const fixedMatrix = initConfusionMatrix(classes);
  const adaptiveMatrix = initConfusionMatrix(classes);

  const results = {
    fixed: [],
    adaptive: [],
    samples: []
  };

  // Process through both detectors
  for (let i = 0; i < dataset.length; i++) {
    const { features, metadata, groundTruthLabel } = dataset[i];

    // Fixed threshold detection (no warmup concept - evaluates immediately)
    const fixedPrediction = fixedDetector.evaluate(features);

    // Adaptive detection (uses C++ engine with warmup)
    let adaptivePrediction = 'warmup';
    if (i >= warmupCount) {
      try {
        const outcome = await processEventSequential(features, {
          ...metadata,
          engine_version: '2.0.0'
        });
        adaptivePrediction = mapAdaptiveStatus(outcome.detector_status);
      } catch (error) {
        adaptivePrediction = 'error';
      }
    }

    // Only evaluate non-warmup samples for metrics
    if (i >= warmupCount) {
      updateConfusionMatrix(fixedMatrix, fixedPrediction, groundTruthLabel, classes);
      updateConfusionMatrix(adaptiveMatrix, adaptivePrediction, groundTruthLabel, classes);
    }

    results.samples.push({
      index: i,
      groundTruth: groundTruthLabel,
      fixedPrediction,
      adaptivePrediction,
      features,
      isWarmup: i < warmupCount
    });

    results.fixed.push({
      index: i,
      prediction: fixedPrediction,
      groundTruth: groundTruthLabel,
      correct: fixedPrediction === groundTruthLabel
    });

    results.adaptive.push({
      index: i,
      prediction: adaptivePrediction,
      groundTruth: groundTruthLabel,
      correct: adaptivePrediction === groundTruthLabel
    });
  }

  // Compute per-class metrics
  const fixedMetrics = {};
  const adaptiveMetrics = {};

  for (const cls of classes) {
    fixedMetrics[cls] = computeMetrics(fixedMatrix[cls]);
    adaptiveMetrics[cls] = computeMetrics(adaptiveMatrix[cls]);
  }

  // Compute macro-averaged metrics
  const macroAvg = (metrics) => {
    const keys = ['precision', 'recall', 'f1', 'accuracy', 'specificity'];
    const avg = {};
    for (const key of keys) {
      const sum = classes.reduce((s, cls) => s + metrics[cls][key], 0);
      avg[key] = Number((sum / classes.length).toFixed(4));
    }
    return avg;
  };

  // Compute weighted metrics (by support)
  const weightedAvg = (metrics, matrix) => {
    const keys = ['precision', 'recall', 'f1', 'accuracy', 'specificity'];
    const avg = {};
    let totalSupport = 0;
    for (const cls of classes) {
      const support = matrix[cls].TP + matrix[cls].FN;
      totalSupport += support;
    }
    for (const key of keys) {
      const sum = classes.reduce((s, cls) => {
        const support = matrix[cls].TP + matrix[cls].FN;
        return s + metrics[cls][key] * support;
      }, 0);
      avg[key] = totalSupport > 0 ? Number((sum / totalSupport).toFixed(4)) : 0;
    }
    return avg;
  };

  return {
    datasetInfo: {
      totalSamples: dataset.length,
      warmupSamples: warmupCount,
      evaluationSamples: dataset.length - warmupCount,
      classDistribution: {
        normal: normalCount,
        ddos: ddosCount,
        port_scan: portScanCount,
        anomaly: anomalyCount
      },
      trafficSource: 'simulated', // Clearly labelled as simulated
      fixedThresholds: fixedDetector.thresholds,
      adaptiveConfig: {
        warmupObservations: warmupCount,
        kFactor: 2.0,
        windowSize: 30,
        epsilon: 0.001
      }
    },
    confusionMatrices: {
      fixed: fixedMatrix,
      adaptive: adaptiveMatrix
    },
    perClassMetrics: {
      fixed: fixedMetrics,
      adaptive: adaptiveMetrics
    },
    macroAverages: {
      fixed: macroAvg(fixedMetrics),
      adaptive: macroAvg(adaptiveMetrics)
    },
    weightedAverages: {
      fixed: weightedAvg(fixedMetrics, fixedMatrix),
      adaptive: weightedAvg(adaptiveMetrics, adaptiveMatrix)
    },
    detailedResults: results
  };
};

/**
 * Run evaluation on REAL traffic data from MongoDB (if available)
 * Separates simulator traffic from real traffic
 */
const runRealTrafficEvaluation = async () => {
  // Query real events (non-simulated)
  const realEvents = await SecurityEvent.find({
    traffic_source: { $ne: 'simulated' }
  }).sort({ timestamp: 1 }).limit(1000).lean();

  if (realEvents.length === 0) {
    return {
      message: 'No real traffic data available for evaluation',
      trafficSource: 'real',
      samplesEvaluated: 0
    };
  }

  // For real traffic, we don't have ground truth labels
  // We can only show detector behavior, not compute TP/FP/TN/FN
  // This is a limitation noted in the evaluation

  const adaptiveResults = [];
  for (const event of realEvents) {
    adaptiveResults.push({
      event_id: event.event_id,
      timestamp: event.timestamp,
      detector_status: event.detection_category || event.detector_status,
      severity: event.severity,
      max_z_score: event.max_z_score,
      traffic_source: event.traffic_source
    });
  }

  return {
    message: 'Real traffic evaluation - no ground truth labels available for TP/FP/FN computation',
    trafficSource: 'real',
    samplesEvaluated: realEvents.length,
    adaptiveResults,
    note: 'Real traffic lacks labelled ground truth. Metrics (TP/FP/TN/FN, precision, recall, F1) require labelled data. Simulator provides labelled data for quantitative evaluation.'
  };
};

/**
 * API endpoint: POST /api/v1/evaluation/run
 * Run detection quality evaluation
 */
const runEvaluationEndpoint = async (req, res, next) => {
  try {
    const {
      normalCount = 100,
      ddosCount = 20,
      portScanCount = 20,
      anomalyCount = 20,
      warmupCount = 30,
      fixedThresholds = null,
      includeRealTraffic = false
    } = req.body;

    // Validate counts
    const totalSamples = normalCount + ddosCount + portScanCount + anomalyCount + warmupCount;
    if (totalSamples > 500) {
      return res.status(400).json({
        success: false,
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Total samples (including warmup) cannot exceed 500'
        }
      });
    }

    const evaluationResults = await runEvaluation({
      normalCount,
      ddosCount,
      portScanCount,
      anomalyCount,
      warmupCount,
      fixedThresholds
    });

    let realTrafficResults = null;
    if (includeRealTraffic) {
      realTrafficResults = await runRealTrafficEvaluation();
    }

    return res.json({
      success: true,
      data: {
        evaluation: evaluationResults,
        realTraffic: realTrafficResults,
        comparisonSummary: {
          fixedThresholds: evaluationResults.datasetInfo.fixedThresholds,
          adaptiveConfig: evaluationResults.datasetInfo.adaptiveConfig,
          macroF1: {
            fixed: evaluationResults.macroAverages.fixed.f1,
            adaptive: evaluationResults.macroAverages.adaptive.f1
          },
          weightedF1: {
            fixed: evaluationResults.weightedAverages.fixed.f1,
            adaptive: evaluationResults.weightedAverages.adaptive.f1
          },
          keyFinding: evaluationResults.macroAverages.adaptive.f1 > evaluationResults.macroAverages.fixed.f1
            ? 'Adaptive (rolling baseline) outperforms fixed thresholds on simulated labelled data'
            : 'Fixed thresholds perform comparably or better on this simulated dataset'
        }
      },
      message: 'Detection quality evaluation completed'
    });
  } catch (error) {
    return next(error);
  }
};

/**
 * API endpoint: GET /api/v1/evaluation/history
 * Get historical evaluation runs (if stored)
 */
const getEvaluationHistory = async (req, res, next) => {
  try {
    // Could be extended to store evaluation runs in a collection
    return res.json({
      success: true,
      data: {
        history: [],
        message: 'Evaluation history storage not yet implemented. Each run is ephemeral.'
      }
    });
  } catch (error) {
    return next(error);
  }
};

module.exports = {
  runEvaluation,
  runRealTrafficEvaluation,
  runEvaluationEndpoint,
  getEvaluationHistory,
  FixedThresholdDetector,
  buildLabelledSample,
  computeMetrics,
  mapAdaptiveStatus
};