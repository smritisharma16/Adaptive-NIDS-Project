const Alert = require('../models/alert');
/**
 * Test suite for engine API authentication
 */

const request = require('supertest');
const mongoose = require('mongoose');
const SecurityEvent = require('../models/security_event');

// Test fixture for valid event
const validTestEvent = {
  event_id: 'evt_auth_test_event',
  timestamp: new Date().toISOString(),
  detection_category: ['general_anomaly'],
  severity: 'low',
  traffic_source: 'simulated',
  observed_features: {
    packet_rate: 150,
    connection_rate: 100,
    port_diversity: 8
  },
  rolling_baseline_means: {
    packet_rate: 200,
    connection_rate: 150,
    port_diversity: 12
  },
  standard_deviations: {
    packet_rate: 45,
    connection_rate: 30,
    port_diversity: 5
  },
  thresholds_upper: {
    packet_rate: 290,
    connection_rate: 210,
    port_diversity: 22
  },
  thresholds_lower: {
    packet_rate: 110,
    connection_rate: 90,
    port_diversity: 2
  },
  z_scores: {
    packet_rate: 1.11,
    connection_rate: 1.67,
    port_diversity: 0.4
  },
  max_z_score: 8.33,
  detection_explanation: 'Test event for auth',
  engine_version: '1.0.0',
  processing_sequence: '1'
};

describe('Engine API Authentication', () => {
  let app;
  let testSecret;

  beforeAll(async () => {
    // Connect to test database
    const mongoUri = process.env.MONGODB_TEST_URI || 'mongodb://localhost:27017/nid_test';
    await mongoose.connect(mongoUri);
    
    testSecret = 'test_engine_secret_valid';
    process.env.ENGINE_API_SECRET = testSecret;
    
    app = require('../index');
  });

  afterAll(async () => {
    await mongoose.connection.close();
  });

  beforeEach(async () => {
    await SecurityEvent.deleteMany({});
  });

  describe('Ingestion endpoint', () => {
    test('should reject request without X-Engine-Secret header', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest')
        .send({ events: [{ event_id: 'evt_test' }] });
      
      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
      expect(response.body.error.code).toBe('UNAUTHORIZED');
    });

    test('should reject request with wrong secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest')
        .set('X-Engine-Secret', 'wrong_secret')
        .send({ events: [validTestEvent] });
      
      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
      expect(response.body.error.code).toBe('UNAUTHORIZED');
    });

    test('should accept request with correct secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [validTestEvent] });
      
      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });

    test('should reject request with arbitrary Bearer-like header', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest')
        .set('X-Engine-Secret', 'arbitrary_value')
        .send({ events: [validTestEvent] });
      
      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
    });
  });

  describe('Telemetry endpoint', () => {
    test('should reject telemetry without auth secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/telemetry')
        .send({});
      
      expect(response.status).toBe(401);
    });

    test('should accept telemetry with valid secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/telemetry')
        .set('X-Engine-Secret', testSecret)
        .send({
          engine_state: 'running',
          traffic_mode: 'normal',
          warmup_progress: {
            current_observations: 45,
            min_required: 30,
            is_warmed_up: true
          },
          current_metrics: {
            packet_rate: 210,
            connection_rate: 45,
            port_diversity: 8
          }
        });
      
      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });
  });

  
  describe('Recovery endpoint', () => {
    test('should reject recovery request without X-Engine-Secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/recover')
        .send({});
      
      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
      expect(response.body.error.code).toBe('UNAUTHORIZED');
    });

    test('should reject recovery request with wrong secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/recover')
        .set('X-Engine-Secret', 'wrong_secret')
        .send({});
      
      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
    });

    test('should accept recovery request with correct secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/recover')
        .set('X-Engine-Secret', testSecret)
        .send({});
      
      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });

    test('should create alert for event without alert via recovery', async () => {
      const eventWithoutAlert = {
        event_id: 'evt_recovery_test_' + Date.now(),
        timestamp: new Date().toISOString(),
        detection_category: ['general_anomaly'],
        severity: 'low',
        traffic_source: 'simulated',
        observed_features: { packet_rate: 100, connection_rate: 50, port_diversity: 5 },
        rolling_baseline_means: { packet_rate: 200, connection_rate: 150, port_diversity: 12 },
        standard_deviations: { packet_rate: 45, connection_rate: 30, port_diversity: 5 },
        thresholds_upper: { packet_rate: 290, connection_rate: 210, port_diversity: 22 },
        thresholds_lower: { packet_rate: 110, connection_rate: 90, port_diversity: 2 },
        z_scores: { packet_rate: 0.5, connection_rate: 0.5, port_diversity: 0.5 },
        max_z_score: 0.5,
        detection_explanation: 'Test event for recovery',
        engine_version: '1.0.0',
        processing_sequence: '1'
      };

      // Create event only, no alert
      await SecurityEvent.create([eventWithoutAlert]);
      
      // Verify no alert exists
      const eventBefore = await SecurityEvent.findOne({ event_id: eventWithoutAlert.event_id });
      let alertCountBefore = await Alert.countDocuments({ event_id: eventBefore._id });
      expect(alertCountBefore).toBe(0);

      // Run recovery
      const response = await request(app)
        .post('/api/v1/engine/ingest/recover')
        .set('X-Engine-Secret', testSecret)
        .send({});
      
      expect(response.status).toBe(200);
      expect(response.body.data.alerts_recovered).toBe(1);

      // Verify alert was created
      const alertCountAfter = await Alert.countDocuments({ event_id: eventBefore._id });
      expect(alertCountAfter).toBe(1);

      // Run recovery again - should not duplicate
      const response2 = await request(app)
        .post('/api/v1/engine/ingest/recover')
        .set('X-Engine-Secret', testSecret)
        .send({});
      
      expect(response2.status).toBe(200);
      
      // Count should still be 1
      const alertCountFinal = await Alert.countDocuments({ event_id: eventBefore._id });
      expect(alertCountFinal).toBe(1);
    });
  });
describe('Config poll endpoint', () => {
    test('should reject config poll without auth secret', async () => {
      const response = await request(app)
        .get('/api/v1/engine/config/poll');
      
      expect(response.status).toBe(401);
    });

    test('should accept config poll with valid secret', async () => {
      const response = await request(app)
        .get('/api/v1/engine/config/poll')
        .set('X-Engine-Secret', testSecret);
      
      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });
  });
});
