const express = require('express');
const router = express.Router();
const analyticsController = require('../controllers/analyticsController');

/**
 * Analytics routes
 * Public read access for dashboard
 */

// GET /api/v1/analytics/summary - Overall event counts and stats
router.get('/summary', analyticsController.getSummary);

// GET /api/v1/analytics/timeline - Events over time
router.get('/timeline', analyticsController.getTimeline);

// GET /api/v1/analytics/severity-distribution - Severity breakdown
router.get('/severity-distribution', analyticsController.getSeverityDistribution);

// GET /api/v1/analytics/type-distribution - Event type breakdown
router.get('/type-distribution', analyticsController.getTypeDistribution);

// GET /api/v1/analytics/feature-stats - Current baseline statistics
router.get('/feature-stats', analyticsController.getFeatureStats);

module.exports = router;
