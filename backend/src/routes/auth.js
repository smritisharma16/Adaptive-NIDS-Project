const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const { requireAuth } = require('../middleware/auth');
const { createRateLimiter } = require('../middleware/rateLimit');

const loginLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 25,
  message: 'Too many login attempts, please wait before retrying'
});

router.post('/login', loginLimiter, authController.login);
router.get('/me', requireAuth, authController.getProfile);
router.post('/logout', authController.logout);

module.exports = router;
