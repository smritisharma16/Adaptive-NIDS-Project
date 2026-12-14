/**
 * Test suite for event ingestion behavior
 */

const request = require('supertest');
const mongoose = require('mongoose');
const SecurityEvent = require('../models/security_event');
const Alert = require('../models/alert');

describe('Event Ingestion Behavior', () => {
  let app;
  let testSecret;

  const validEvent = {
    event_id: 'evt_dup_test_unique',
    timestamp: new Date().toISOString(),
    detection_category: ['general_anomaly'],
    severity: 'medium',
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
    max_z_score: 1.67,
    detection_explanation: 'Test event for duplicate handling',
    engine_version: '1.0.0',
    processing_sequence: '1'
  };

  const secondEvent = {
    event_id: 'evt_dup_test_second',
    timestamp: new Date().toISOString(),
    detection_category: ['ddos_like'],
    severity: 'high',
    traffic_source: 'simulated',
    observed_features: {
      packet_rate: 500,
      connection_rate: 400,
      port_diversity: 10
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
      packet_rate: 6.67,
      connection_rate: 8.33,
      port_diversity: 0.4
    },
    max_z_score: 8.33,
    detection_explanation: 'Mixed batch test event',
    engine_version: '1.0.0',
    processing_sequence: '2'
  };

  beforeAll(async () => {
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
    await Alert.deleteMany({});
  });

  test('should create new event and alert on first submission', async () => {
    const response = await request(app)
      .post('/api/v1/engine/ingest')
      .set('X-Engine-Secret', testSecret)
      .send({ events: [validEvent] });
    
    expect(response.status).toBe(200);
    expect(response.body.success).toBe(true);
    expect(response.body.data.ingested).toBe(1);
    
    const event = await SecurityEvent.findOne({ event_id: validEvent.event_id });
    expect(event).toBeDefined();
    
    const alert = await Alert.findOne({ event_id: event._id });
    expect(alert).toBeDefined();
  });

  test('should handle duplicate event submission idempotently', async () => {
    const response1 = await request(app)
      .post('/api/v1/engine/ingest')
      .set('X-Engine-Secret', testSecret)
      .send({ events: [validEvent] });
    
    expect(response1.status).toBe(200);
    expect(response1.body.data.ingested).toBe(1);
    
    const response2 = await request(app)
      .post('/api/v1/engine/ingest')
      .set('X-Engine-Secret', testSecret)
      .send({ events: [validEvent] });
    
    expect(response2.status).toBe(200);
    expect(response2.body.success).toBe(true);
    expect(response2.body.data.duplicates_skipped).toBe(1);
    
    const event = await SecurityEvent.findOne({ event_id: validEvent.event_id });
    const alertCount = await Alert.countDocuments({ event_id: event._id });
    expect(alertCount).toBe(1);
  });

  test('should handle batch with both new and duplicate events', async () => {
    const response1 = await request(app)
      .post('/api/v1/engine/ingest')
      .set('X-Engine-Secret', testSecret)
      .send({ events: [validEvent] });
    
    const response2 = await request(app)
      .post('/api/v1/engine/ingest')
      .set('X-Engine-Secret', testSecret)
      .send({ events: [validEvent, secondEvent] });
    
    expect(response2.status).toBe(200);
    expect(response2.body.data.ingested).toBe(1);
    expect(response2.body.data.duplicates_skipped).toBe(1);
    expect(response2.body.data.total_processed).toBe(2);
  });

  test('event should have exactly one alert after recovery from deletion', async () => {
    // Create event and alert
    await request(app)
      .post('/api/v1/engine/ingest')
      .set('X-Engine-Secret', testSecret)
      .send({ events: [validEvent] });
    
    const event = await SecurityEvent.findOne({ event_id: validEvent.event_id });
    expect(event).toBeDefined();
    
    // Store alert ID and delete alert
    const deletedAlert = await Alert.findOneAndDelete({ event_id: event._id });
    expect(deletedAlert).toBeDefined();
    
    // Resubmit same event - duplicate detection triggers alert recreation
    const response = await request(app)
      .post('/api/v1/engine/ingest')
      .set('X-Engine-Secret', testSecret)
      .send({ events: [validEvent] });
    
    expect(response.status).toBe(200);
    expect(response.body.data.duplicates_skipped).toBe(1);
    
    // Verify exactly one alert exists now
    const alertCount = await Alert.countDocuments({ event_id: event._id });
    expect(alertCount).toBe(1);
  });
});
