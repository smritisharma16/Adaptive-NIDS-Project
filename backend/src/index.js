const mongoose = require('mongoose');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const morgan = require('morgan');
require('dotenv').config();

// Import error handler
const errorHandler = require('./middleware/errorHandler');
const connectDB = require('./config/database');

// Import routes
const authRoutes = require('./routes/auth');
const engineRoutes = require('./routes/engine');
const eventsRoutes = require('./routes/events');
const alertsRoutes = require('./routes/alerts');
const analyticsRoutes = require('./routes/analytics');
const configRoutes = require('./routes/config');
const simulatorRoutes = require('./routes/simulator');
const evaluationRoutes = require('./routes/evaluation');

const User = require('./models/user');
const { createRateLimiter } = require('./middleware/rateLimit');

// Import engine controller for startup
const { startEngine, getEngineStartupStatus } = require('./controllers/engineController');

const app = express();
const PORT = process.env.PORT || 3000;

const allowedOrigins = (process.env.FRONTEND_URL || 'http://localhost:5173,http://localhost:3000')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

// Middleware stack
app.use(helmet());
app.use(cors({
  origin: (origin, callback) => {
    // Allow non-browser / curl / test clients (no Origin header)
    if (!origin) return callback(null, true);
    if (allowedOrigins.includes(origin)) return callback(null, true);
    return callback(null, false);
  }
}));
app.use(express.json({ limit: '1mb' }));
app.use(morgan('dev'));
app.use('/api/v1/', createRateLimiter({ windowMs: 60 * 1000, max: 300 }));

// Health check endpoint (reports DB and C++ engine readiness)
app.get('/health', (req, res) => {
  const dbConnected = mongoose.connection.readyState === 1;
  const engineStatus = getEngineStartupStatus();
  const overallStatus = dbConnected && engineStatus.ready ? 'healthy' : 'degraded';

  res.status(dbConnected && engineStatus.ready ? 200 : 503).json({
    success: dbConnected,
    status: overallStatus,
    database: dbConnected ? 'connected' : 'disconnected',
    engine: {
      ready: engineStatus.ready,
      next_sequence: engineStatus.next_sequence,
      error: engineStatus.error || null
    },
    timestamp: new Date().toISOString()
  });
});

// Root endpoint
app.get('/', (req, res) => {
  res.json({
    success: true,
    message: 'NID Alert System API v1.0.0',
    endpoints: {
      events: '/api/v1/events',
      alerts: '/api/v1/alerts',
      analytics: '/api/v1/analytics',
      engine: '/api/v1/engine'
    }
  });
});

// API routes
app.use('/api/v1/auth', authRoutes);
app.use('/api/v1/engine', engineRoutes);
app.use('/api/v1/events', eventsRoutes);
app.use('/api/v1/alerts', alertsRoutes);
app.use('/api/v1/analytics', analyticsRoutes);
app.use('/api/v1/config', configRoutes);
app.use('/api/v1/simulator', simulatorRoutes);
app.use('/api/v1/evaluation', evaluationRoutes);

// 404 handler
app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: {
      code: 'NOT_FOUND',
      message: `Route ${req.method} ${req.path} not found`
    }
  });
});

// Global error handler (must be last)
app.use(errorHandler);

// Start server after database connection (only when run directly, not when imported)
const startServer = async () => {
  try {
    await connectDB();

    // Seed initial admin account if no users exist
    await User.ensureDefaultAdmin();

    // Start C++ detection engine with recovery
    await startEngine();

    const engineStatus = getEngineStartupStatus();
    if (!engineStatus.ready) {
      console.error('[Server] WARNING: Engine startup failed - pipeline unavailable');
      console.error('[Server] Engine error:', engineStatus.error);
      // Fail-closed: continue running but engine endpoints will return unhealthy
    } else {
      console.log('[Server] Engine ready at sequence:', engineStatus.next_sequence);
    }

    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
    });
  } catch (error) {
    console.error('Failed to start server:', error);
    process.exit(1);
  }
};

// Only start server if this file is run directly (not imported for tests)
if (require.main === module) {
  startServer();
}

module.exports = app;
// Export startServer for testing purposes
module.exports.startServer = startServer;
