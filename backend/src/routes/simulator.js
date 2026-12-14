const express = require('express');
const router = express.Router();
const simulatorController = require('../controllers/simulatorController');
const { requireAuth, requireRole } = require('../middleware/auth');

/**
 * Traffic simulator routes (authenticated admin only)
 * Feeds clearly labeled simulated traffic through the real C++ engine.
 */
router.post('/run', requireAuth, requireRole('admin'), simulatorController.runSimulation);

module.exports = router;
