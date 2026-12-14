const express = require('express');
const router = express.Router();
const configController = require('../controllers/configController');
const { requireAuth, requireRole } = require('../middleware/auth');

/**
 * Configuration routes
 * GET public for dashboard display
 * PUT requires authenticated admin
 */

// GET /api/v1/config - Get current configuration
router.get('/', configController.getConfig);

// PUT /api/v1/config - Update configuration and sync to C++ engine (admin only)
router.put('/', requireAuth, requireRole('admin'), configController.updateConfig);

module.exports = router;
