const express = require('express');
const router = express.Router();
const eventsController = require('../controllers/eventsController');
const { requireAuth, requireRole } = require('../middleware/auth');

/**
 * Security Events routes
 * Protected by JWT authentication (separate from internal X-Engine-Secret)
 */

// GET /api/v1/events - List events with filtering, search, and pagination
router.get('/', requireAuth, eventsController.listEvents);

// GET /api/v1/events/:eventId - Get single event details
router.get('/:eventId', requireAuth, eventsController.getEvent);

// DELETE /api/v1/events - Cleanup events (admin only)
router.delete('/', requireAuth, requireRole('admin'), eventsController.deleteEvents);

module.exports = router;
