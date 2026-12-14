/**
 * Detection Quality Evaluation Routes
 * Academic evaluation: Fixed Threshold vs Adaptive (Rolling Baseline) comparison
 * Requires admin role (educational/diagnostic use)
 */

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const { runEvaluationEndpoint, getEvaluationHistory } = require('../controllers/evaluationController');

const router = express.Router();

// All evaluation routes require authentication
router.use(requireAuth);

// Admin-only access for evaluation (diagnostic/educational)
router.use(requireRole('admin'));

/**
 * POST /api/v1/evaluation/run
 * Run detection quality evaluation comparing fixed vs adaptive thresholds
 * Body params (all optional, defaults shown):
 * - normalCount: 100
 * - ddosCount: 20
 * - portScanCount: 20
 * - anomalyCount: 20
 * - warmupCount: 30
 * - fixedThresholds: { packet_rate: 1000, connection_rate: 500, port_diversity: 50 }
 * - includeRealTraffic: false
 */
router.post('/run', runEvaluationEndpoint);

/**
 * GET /api/v1/evaluation/history
 * Get historical evaluation runs
 */
router.get('/history', getEvaluationHistory);

module.exports = router;