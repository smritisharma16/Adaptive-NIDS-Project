const express = require('express');
const router = express.Router();
const alertsController = require('../controllers/alertsController');
const { requireAuth } = require('../middleware/auth');

/**
 * Alerts routes
 * Protected by JWT authentication
 */

// GET /api/v1/alerts - List alerts with filtering, stats, and pagination
router.get('/', requireAuth, alertsController.listAlerts);

// PATCH /api/v1/alerts/:alertId/status - Update alert status
router.patch('/:alertId/status', requireAuth, alertsController.updateAlertStatus);

// PATCH /api/v1/alerts/:alertId/note - Add/update resolution note
router.patch('/:alertId/note', requireAuth, alertsController.addAlertNote);

module.exports = router;
