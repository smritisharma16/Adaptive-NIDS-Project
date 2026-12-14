/**
 * Test suite for request validation
 */

const request = require('supertest');
const mongoose = require('mongoose');
const SecurityEvent = require('../models/security_event');

// Test fixture for valid event
const validEvent = {
  event_id: 'evt_valid_123',
  timestamp: new Date().toISOString(),
  detection_category: ['ddos_like'],
  severity: 'high',
  traffic_source: 'simulated',
  observed_features: {
    packet_rate: 850,
    connection_rate: 720,
    port_diversity: 45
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
    packet_rate: 12.22,
    connection_rate: 19.0,
    port_diversity: 6.6
  },
  max_z_score: 19.0,
  detection_explanation: 'DDoS-like attack detected',
  engine_version: '1.0.0',
  processing_sequence: '1'
};

describe('Request Validation', () => {
  let app;
  let testSecret;

  beforeAll(async () => {
    const mongoUri = process.env.MONGODB_TEST_URI || 'mongodb://localhost:27017/nid_test';
    await mongoose.connect(mongoUri);
    
    testSecret = process.env.ENGINE_API_SECRET || 'test_secret_123';
    process.env.ENGINE_API_SECRET = testSecret;
    
    app = require('../index');
  });

  afterAll(async () => {
    await mongoose.connection.close();
  });

  beforeEach(async () => {
    await SecurityEvent.deleteMany({});
  });

  describe('Event Ingestion Validation', () => {
    test('should reject empty events array', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [] });
      
      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
      expect(response.body.error.code).toBe('VALIDATION_ERROR');
    });

    test('should reject negative packet_rate in observed_features', async () => {
      const invalidEvent = { 
        ...validEvent, 
        observed_features: { ...validEvent.observed_features, packet_rate: -10 }
      };
      
      const response = await request(app)
        .post('/api/v1/engine/ingest')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [invalidEvent] });
      
      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should accept event with multiple detection categories', async () => {
      const multiCategoryEvent = {
        ...validEvent,
        event_id: 'evt_multi_999',
        processing_sequence: '2',
        detection_category: ['ddos_like', 'port_scan']
      };

      const response = await request(app)
        .post('/api/v1/engine/ingest')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [multiCategoryEvent] });

      expect(response.status).toBe(200);
      expect(response.body.data.ingested).toBe(1);
    });
  });
});
