/**
 * Test suite for POST /ingest/traffic endpoint
 * Tests new C++ engine integration endpoint with raw traffic features
 *
 * Requires C++ engine binary at detection-engine/bin/detection_engine
 */

const request = require('supertest');
const mongoose = require('mongoose');
const SecurityEvent = require('../models/security_event');
const Alert = require('../models/alert');
const DetectionConfig = require('../models/detection_config');
const EngineTelemetry = require('../models/engine_telemetry');
const { initializeSequenceFromDB, incrementSequence } = require('../models/sequence_counter');
const {
  startEngine,
  stopEngine,
  configureEngine,
  getEngineProcess,
  getEngineStartupStatus,
  buildRecoveryObservations
} = require('../controllers/engineController');

describe('POST /api/v1/engine/ingest/traffic', () => {
  let app;
  let testSecret;
  let engineReady = false;

  beforeAll(async () => {
    // Connect to test database
    const mongoUri = process.env.MONGODB_TEST_URI || 'mongodb://localhost:27017/nid_test';
    await mongoose.connect(mongoUri);

    testSecret = 'test_engine_secret_valid';
    process.env.ENGINE_API_SECRET = testSecret;

    // Import app (this does NOT start the engine when imported)
    app = require('../index');

    // Start the C++ engine for integration tests
    engineReady = await startEngine();
    expect(engineReady).toBe(true);
  });

  afterAll(async () => {
    await stopEngine();
    await mongoose.connection.close();
  });

  beforeEach(async () => {
    await SecurityEvent.deleteMany({});
    await Alert.deleteMany({});
    // Reset sequence counter for test isolation
    const SequenceCounter = mongoose.models.SequenceCounter;
    if (SequenceCounter) {
      await SequenceCounter.findOneAndUpdate(
        { _id: 'event_sequence' },
        { $set: { current_value: 0 } },
        { upsert: true }
      );
    }
  });

  describe('Authentication', () => {
    const validTrafficEvent = {
      packet_rate: 100,
      connection_rate: 50,
      port_diversity: 5
    };

    test('should reject request without X-Engine-Secret header', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .send({ events: [validTrafficEvent] });

      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
      expect(response.body.error.code).toBe('UNAUTHORIZED');
    });

    test('should reject request with wrong secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', 'wrong_secret')
        .send({ events: [validTrafficEvent] });

      expect(response.status).toBe(401);
      expect(response.body.success).toBe(false);
      expect(response.body.error.code).toBe('UNAUTHORIZED');
    });

    test('should accept request with correct secret', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [validTrafficEvent] });

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });
  });

  describe('Input Validation', () => {
    test('should reject empty events array', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
      expect(response.body.error.code).toBe('VALIDATION_ERROR');
    });

    test('should reject missing packet_rate', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ connection_rate: 50, port_diversity: 5 }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should reject missing connection_rate', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, port_diversity: 5 }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should reject missing port_diversity', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50 }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should reject negative packet_rate', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: -1, connection_rate: 50, port_diversity: 5 }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should reject client-supplied event_id', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5, event_id: 'client_id' }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should reject client-supplied processing_sequence', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5, processing_sequence: '123' }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should reject client-supplied detector_status', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5, detector_status: 'NORMAL' }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should reject client-supplied detection_category', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5, detection_category: ['general_anomaly'] }] });

      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });

    test('should accept valid optional metadata fields', async () => {
      const eventWithMetadata = {
        packet_rate: 100,
        connection_rate: 50,
        port_diversity: 5,
        source_ip: '192.168.1.1',
        destination_ip: '10.0.0.1',
        source_port: 12345,
        destination_port: 80,
        protocol: 'TCP',
        timestamp: new Date().toISOString(),
        correlated_features: ['packet_rate']
      };

      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [eventWithMetadata] });

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
    });
  });

  describe('Response Format', () => {
    test('should return proper batch response structure', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5 }] });

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
      expect(response.body.data).toBeDefined();
      expect(response.body.data.processed).toBe(1);
      expect(response.body.data.successful).toBe(1);
      expect(response.body.data.errors).toBe(0);
      expect(response.body.data.results).toHaveLength(1);

      const result = response.body.data.results[0];
      expect(result.success).toBe(true);
      expect(result.data).toBeDefined();
      expect(result.data.event_id).toBeDefined();
      expect(result.data.processing_sequence).toBeDefined();
      expect(typeof result.data.processing_sequence).toBe('string');
    });

    test('should generate unique event_ids for each event', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [
          { packet_rate: 100, connection_rate: 50, port_diversity: 5 },
          { packet_rate: 150, connection_rate: 75, port_diversity: 8 }
        ]});

      expect(response.status).toBe(200);
      expect(response.body.data.results).toHaveLength(2);

      const eventIds = response.body.data.results.map(r => r.data.event_id);
      const uniqueEventIds = new Set(eventIds);
      expect(uniqueEventIds.size).toBe(2);
    });

    test('should generate sequential processing_sequence numbers', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [
          { packet_rate: 100, connection_rate: 50, port_diversity: 5 },
          { packet_rate: 150, connection_rate: 75, port_diversity: 8 }
        ]});

      expect(response.status).toBe(200);
      expect(response.body.data.results).toHaveLength(2);

      const sequences = response.body.data.results.map(r => parseInt(r.data.processing_sequence, 10));
      sequences.sort((a, b) => a - b);

      // Check sequential order
      expect(sequences[1]).toBeGreaterThan(sequences[0]);
    });
  });

  describe('Duplicate Handling', () => {
    test('should NOT treat distinct submissions with identical features as duplicates', async () => {
      const response1 = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5 }] });

      expect(response1.status).toBe(200);
      expect(response1.body.data.successful).toBe(1);
      expect(response1.body.data.results[0].data.duplicate).toBe(false);

      const response2 = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5 }] });

      expect(response2.status).toBe(200);
      expect(response2.body.data.successful).toBe(1);
      expect(response2.body.data.results[0].data.duplicate).toBe(false);
      expect(response2.body.data.results[0].data.event_id).not.toBe(
        response1.body.data.results[0].data.event_id
      );
      expect(response2.body.data.results[0].data.processing_sequence).not.toBe(
        response1.body.data.results[0].data.processing_sequence
      );

      const count = await SecurityEvent.countDocuments({});
      expect(count).toBe(2);
    });

    test('should handle genuine duplicate submissions idempotently via idempotency_key', async () => {
      const payload = {
        events: [{
          packet_rate: 100,
          connection_rate: 50,
          port_diversity: 5,
          idempotency_key: 'idem-req-001'
        }]
      };

      const response1 = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send(payload);

      expect(response1.status).toBe(200);
      expect(response1.body.data.successful).toBe(1);
      expect(response1.body.data.results[0].data.duplicate).toBe(false);

      const response2 = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send(payload);

      expect(response2.status).toBe(200);
      expect(response2.body.data.successful).toBe(1);
      expect(response2.body.data.results[0].data.duplicate).toBe(true);
      expect(response2.body.data.results[0].data.event_id).toBe(
        response1.body.data.results[0].data.event_id
      );
      expect(response2.body.data.results[0].data.processing_sequence).toBe(
        response1.body.data.results[0].data.processing_sequence
      );

      const count = await SecurityEvent.countDocuments({});
      expect(count).toBe(1);
    });

    test('should handle duplicate batch retries idempotently via X-Idempotency-Key header', async () => {
      const payload = {
        events: [
          { packet_rate: 100, connection_rate: 50, port_diversity: 5 },
          { packet_rate: 110, connection_rate: 55, port_diversity: 6 }
        ]
      };

      const res1 = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .set('X-Idempotency-Key', 'batch-retry-key')
        .send(payload);

      expect(res1.status).toBe(200);
      expect(res1.body.data.successful).toBe(2);
      expect(res1.body.data.results[0].data.duplicate).toBe(false);
      expect(res1.body.data.results[1].data.duplicate).toBe(false);

      const res2 = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .set('X-Idempotency-Key', 'batch-retry-key')
        .send(payload);

      expect(res2.status).toBe(200);
      expect(res2.body.data.successful).toBe(2);
      expect(res2.body.data.results[0].data.duplicate).toBe(true);
      expect(res2.body.data.results[1].data.duplicate).toBe(true);
      expect(res2.body.data.results[0].data.event_id).toBe(res1.body.data.results[0].data.event_id);
      expect(res2.body.data.results[1].data.event_id).toBe(res1.body.data.results[1].data.event_id);
      expect(await SecurityEvent.countDocuments({})).toBe(2);
    });
  });

  describe('Batch Processing', () => {
    test('should process multiple events in a single batch', async () => {
      const events = [
        { packet_rate: 100, connection_rate: 50, port_diversity: 5 },
        { packet_rate: 150, connection_rate: 75, port_diversity: 8 },
        { packet_rate: 200, connection_rate: 100, port_diversity: 10 }
      ];

      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events });

      expect(response.status).toBe(200);
      expect(response.body.success).toBe(true);
      expect(response.body.data.processed).toBe(3);
      expect(response.body.data.successful).toBe(3);
      expect(response.body.data.results).toHaveLength(3);
    });

    test('should accept legitimate zero-valued traffic features', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({
          events: [
            { packet_rate: 0, connection_rate: 0, port_diversity: 0 },
            { packet_rate: 0, connection_rate: 10, port_diversity: 0 }
          ]
        });

      expect(response.status).toBe(200);
      expect(response.body.data.successful).toBe(2);
      expect(response.body.data.errors).toBe(0);
      expect(response.body.data.results[0].data.duplicate).toBe(false);
      expect(response.body.data.results[1].data.duplicate).toBe(false);

      const stored = await SecurityEvent.find({}).sort({ processing_sequence: 1 }).lean();
      expect(stored).toHaveLength(2);
      expect(stored[0].observed_features).toEqual({
        packet_rate: 0,
        connection_rate: 0,
        port_diversity: 0
      });
    });

    test('should reject non-numeric string and null traffic features', async () => {
      const badPayloads = [
        { packet_rate: '100', connection_rate: 50, port_diversity: 5 },
        { packet_rate: null, connection_rate: 50, port_diversity: 5 },
        { packet_rate: 100, connection_rate: -0.1, port_diversity: 5 }
      ];

      for (const evt of badPayloads) {
        const res = await request(app)
          .post('/api/v1/engine/ingest/traffic')
          .set('X-Engine-Secret', testSecret)
          .send({ events: [evt] });

        expect(res.status).toBe(400);
        expect(res.body.success).toBe(false);
      }
    });

    test('should preserve and persist all optional traffic metadata', async () => {
      const ts = '2026-12-01T12:00:00.000Z';
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({
          traffic_source: 'system',
          events: [{
            packet_rate: 120,
            connection_rate: 60,
            port_diversity: 8,
            source_ip: '192.168.10.25',
            destination_ip: '10.0.0.5',
            source_port: 54321,
            destination_port: 443,
            protocol: 'TCP',
            traffic_source: 'sensor',
            timestamp: ts,
            correlated_features: ['packet_rate']
          }]
        });

      expect(response.status).toBe(200);
      expect(response.body.data.successful).toBe(1);

      const resData = response.body.data.results[0].data;
      expect(resData.source_ip).toBe('192.168.10.25');
      expect(resData.destination_ip).toBe('10.0.0.5');
      expect(resData.protocol).toBe('TCP');
      expect(resData.traffic_source).toBe('sensor');

      const doc = await SecurityEvent.findById(resData._id).lean();
      expect(doc.source_ip).toBe('192.168.10.25');
      expect(doc.destination_ip).toBe('10.0.0.5');
      expect(doc.source_port).toBe(54321);
      expect(doc.destination_port).toBe(443);
      expect(doc.protocol).toBe('TCP');
      expect(doc.traffic_source).toBe('sensor');
      expect(doc.timestamp.toISOString()).toBe(ts);
      expect(doc.correlated_features).toEqual(['packet_rate']);
    });

    test('should reject invalid metadata against schema (invalid protocol or IP)', async () => {
      const invalidProtoRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({
          events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5, protocol: 'OTHER' }]
        });
      expect(invalidProtoRes.status).toBe(400);

      const invalidIpRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({
          events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5, source_ip: 'not-an-ip' }]
        });
      expect(invalidIpRes.status).toBe(400);
    });

    test('should serialize concurrent requests without engine interleaving or lost events', async () => {
      const concurrency = 15;
      const requests = Array.from({ length: concurrency }, (_, idx) =>
        request(app)
          .post('/api/v1/engine/ingest/traffic')
          .set('X-Engine-Secret', testSecret)
          .send({
            events: [{
              packet_rate: 100 + idx,
              connection_rate: 50 + idx,
              port_diversity: 5 + idx
            }]
          })
      );

      const responses = await Promise.all(requests);

      const eventIds = [];
      const sequences = [];
      for (const res of responses) {
        expect(res.status).toBe(200);
        expect(res.body.data.successful).toBe(1);
        expect(res.body.data.errors).toBe(0);
        const item = res.body.data.results[0].data;
        expect(item.duplicate).toBe(false);
        eventIds.push(item.event_id);
        sequences.push(parseInt(item.processing_sequence, 10));
      }

      expect(new Set(eventIds).size).toBe(concurrency);
      expect(new Set(sequences).size).toBe(concurrency);
      sequences.sort((a, b) => a - b);
      expect(sequences[0]).toBe(1);
      expect(sequences[concurrency - 1]).toBe(concurrency);

      const dbCount = await SecurityEvent.countDocuments({});
      expect(dbCount).toBe(concurrency);
    });

    test('should recover the most recent 30 eligible observations in numeric order (>30 docs) and exclude anomalies', async () => {
      await stopEngine();
      await SecurityEvent.deleteMany({});
      await Alert.deleteMany({});

      const docs = [];
      for (let seq = 1; seq <= 45; seq++) {
        const isAnomaly = seq === 15 || seq === 42;
        docs.push({
          event_id: `evt_rec_${seq}`,
          processing_sequence: String(seq),
          timestamp: new Date(Date.now() + seq * 1000),
          detection_category: isAnomaly ? ['ddos_like'] : [],
          detector_status: isAnomaly ? 'DDOS_LIKE' : (seq <= 10 ? 'WARMUP' : 'NORMAL'),
          severity: isAnomaly ? 'high' : 'low',
          traffic_source: 'system',
          observed_features: {
            packet_rate: isAnomaly ? 99999 : 100 + seq,
            connection_rate: isAnomaly ? 99999 : 50 + seq,
            port_diversity: isAnomaly ? 500 : 5 + seq
          },
          rolling_baseline_means: { packet_rate: 100, connection_rate: 50, port_diversity: 5 },
          standard_deviations: { packet_rate: 1, connection_rate: 1, port_diversity: 1 },
          thresholds_upper: { packet_rate: 102, connection_rate: 52, port_diversity: 7 },
          thresholds_lower: { packet_rate: 98, connection_rate: 48, port_diversity: 3 },
          z_scores: { packet_rate: 0, connection_rate: 0, port_diversity: 0 },
          max_z_score: 0,
          detection_explanation: 'Recovery ordering test'
        });
      }
      // Insert in shuffled order so Mongo natural order differs from numeric sequence
      const shuffled = [...docs].reverse();
      await SecurityEvent.insertMany(shuffled);

      const observations = await buildRecoveryObservations();
      expect(observations).toHaveLength(30);

      // Eligible sequences are 1..45 excluding 15 and 42 -> latest 30 start at 14
      const expectedSeqs = [];
      for (let s = 14; s <= 45; s++) {
        if (s !== 15 && s !== 42) expectedSeqs.push(String(s));
      }
      expect(expectedSeqs).toHaveLength(30);
      expect(observations.map(o => o.processing_sequence)).toEqual(expectedSeqs);
      expect(observations.every(o => ['WARMUP', 'NORMAL'].includes(o.detection_status))).toBe(true);

      const restarted = await startEngine();
      expect(restarted).toBe(true);
      expect(getEngineStartupStatus().ready).toBe(true);

      // Verify post-recovery classification works as warmed up and excludes spike
      const normalRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 130, connection_rate: 80, port_diversity: 35 }] });

      expect(normalRes.status).toBe(200);
      expect(normalRes.body.data.results[0].data.detector_status).toBe('NORMAL');
    });

    test('should distinguish unavailable historical extended features from genuine zeros during recovery', async () => {
      await stopEngine();
      await SecurityEvent.deleteMany({});
      await Alert.deleteMany({});

      const docs = [];
      for (let seq = 1; seq <= 30; seq++) {
        docs.push({
          event_id: `evt_legacy_${seq}`,
          processing_sequence: String(seq),
          timestamp: new Date(Date.now() + seq * 1000),
          detection_category: [],
          detector_status: 'NORMAL',
          severity: 'low',
          traffic_source: 'system',
          observed_features: {
            packet_rate: 100,
            connection_rate: 50,
            port_diversity: 5,
            ...(seq === 30 ? { byte_rate: 0 } : {})
          },
          rolling_baseline_means: { packet_rate: 100, connection_rate: 50, port_diversity: 5 },
          standard_deviations: { packet_rate: 1, connection_rate: 1, port_diversity: 1 },
          thresholds_upper: { packet_rate: 102, connection_rate: 52, port_diversity: 7 },
          thresholds_lower: { packet_rate: 98, connection_rate: 48, port_diversity: 3 },
          z_scores: { packet_rate: 0, connection_rate: 0, port_diversity: 0 },
          max_z_score: 0,
          detection_explanation: 'Legacy 3-feature recovery test'
        });
      }
      await SecurityEvent.insertMany(docs);

      const observations = await buildRecoveryObservations(30);
      expect(observations).toHaveLength(30);
      expect(observations[0].byte_rate).toBeUndefined();
      expect(observations[0].protocol_distribution).toBeUndefined();
      expect(observations[29].byte_rate).toBe(0);
      expect(observations[29].protocol_distribution).toBeUndefined();

      expect(await startEngine()).toBe(true);

      // Post-recovery 8-feature normal event must NOT false-positive from fake zero baselines
      const res8 = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({
          events: [{
            packet_rate: 100,
            connection_rate: 50,
            port_diversity: 5,
            byte_rate: 5000,
            source_ip_diversity: 20,
            repeated_connection_attempts: 0,
            avg_packet_size: 500,
            protocol_distribution: 3
          }]
        });

      expect(res8.status).toBe(200);
      expect(res8.body.data.successful).toBe(1);
      const data8 = res8.body.data.results[0].data;
      expect(data8.detector_status).toBe('NORMAL');
      expect(data8.baselines.mean_protocol_distribution).toBeNull();

      const persisted = await SecurityEvent.findById(data8._id).lean();
      expect(persisted.observed_features.byte_rate).toBe(5000);
      expect(persisted.observed_features.repeated_connection_attempts).toBe(0);
      expect(persisted.observed_features.protocol_distribution).toBe(3);
      expect(persisted.rolling_baseline_means.protocol_distribution).toBeUndefined();
    });

    test('should accept 8-feature events with genuine zeros and reject invalid optional features', async () => {
      const okRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({
          events: [{
            packet_rate: 100,
            connection_rate: 50,
            port_diversity: 5,
            byte_rate: 0,
            source_ip_diversity: 0,
            repeated_connection_attempts: 0,
            avg_packet_size: 0,
            protocol_distribution: 0
          }]
        });

      expect(okRes.status).toBe(200);
      expect(okRes.body.data.successful).toBe(1);
      const saved = await SecurityEvent.findById(okRes.body.data.results[0].data._id).lean();
      expect(saved.observed_features.byte_rate).toBe(0);
      expect(saved.observed_features.protocol_distribution).toBe(0);

      const badRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({
          events: [{
            packet_rate: 100,
            connection_rate: 50,
            port_diversity: 5,
            byte_rate: -5
          }]
        });

      expect(badRes.status).toBe(400);
      expect(badRes.body.success).toBe(false);
    });

    test('should fail closed when C++ engine crashes and recover cleanly on restart', async () => {
      const proc = getEngineProcess();
      expect(proc).not.toBeNull();

      const exitPromise = new Promise(resolve => proc.once('exit', resolve));
      proc.kill();
      await exitPromise;

      expect(getEngineStartupStatus().ready).toBe(false);

      const failRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5 }] });

      expect(failRes.status).toBe(200);
      expect(failRes.body.data.errors).toBe(1);
      expect(failRes.body.data.results[0].success).toBe(false);
      expect(failRes.body.data.results[0].error).toMatch(/Engine not ready/i);

      const restarted = await startEngine();
      expect(restarted).toBe(true);
      expect(getEngineStartupStatus().ready).toBe(true);
    });

    test('should initialize SequenceCounter numerically (>9 vs 10+) without lexicographical error', async () => {
      await SecurityEvent.deleteMany({});
      const SequenceCounter = mongoose.models.SequenceCounter;
      await SequenceCounter.deleteMany({});

      const seqs = ['1', '2', '9', '10', '11', '12'];
      await SecurityEvent.insertMany(seqs.map(s => ({
        event_id: `evt_seq_${s}`,
        processing_sequence: s,
        timestamp: new Date(),
        detection_category: [],
        detector_status: 'WARMUP',
        severity: 'low',
        traffic_source: 'system',
        observed_features: { packet_rate: 10, connection_rate: 5, port_diversity: 2 },
        rolling_baseline_means: { packet_rate: 10, connection_rate: 5, port_diversity: 2 },
        standard_deviations: { packet_rate: 0, connection_rate: 0, port_diversity: 0 },
        thresholds_upper: { packet_rate: 10, connection_rate: 5, port_diversity: 2 },
        thresholds_lower: { packet_rate: 10, connection_rate: 5, port_diversity: 2 },
        z_scores: { packet_rate: 0, connection_rate: 0, port_diversity: 0 },
        max_z_score: 0,
        detection_explanation: 'Sequence test'
      })));

      const initialized = await initializeSequenceFromDB();
      expect(initialized).toBe(12);

      const next = await incrementSequence();
      expect(next).toBe(13);
    });

    test('should sync DetectionConfig (k_factor, window_size, warmup_observations, epsilon) to C++ engine and grade severity', async () => {
      await stopEngine();
      await SecurityEvent.deleteMany({});
      await Alert.deleteMany({});
      await DetectionConfig.deleteMany({});
      await EngineTelemetry.deleteMany({});

      const customConfig = await DetectionConfig.create({
        config_id: 'global_default',
        k_factor: 2.0,
        epsilon: 0.05,
        window_size: 20,
        warmup_observations: 10,
        severity_thresholds: { low_max_z: 2.0, medium_max_z: 4.0, high_max_z: 7.0 }
      });

      const started = await startEngine();
      expect(started).toBe(true);

      // 10 constant warmup observations -> should become warmed up at 10 (not 30!)
      const warmupEvents = Array.from({ length: 10 }, () => ({
        packet_rate: 100,
        connection_rate: 50,
        port_diversity: 5
      }));
      const warmupRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: warmupEvents });

      expect(warmupRes.status).toBe(200);
      expect(warmupRes.body.data.results[9].data.detector_status).toBe('WARMUP');

      // Sub-epsilon jitter when stddev=0 must stay NORMAL (0.05 <= 2.0 * 0.05 = 0.1)
      const jitterRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100.05, connection_rate: 50.05, port_diversity: 5.05 }] });

      expect(jitterRes.status).toBe(200);
      expect(jitterRes.body.data.results[0].data.detector_status).toBe('NORMAL');
      expect(jitterRes.body.data.results[0].data.alert_created).toBe(false);

      // Extreme spike during warmup-completed steady baseline -> DDOS_LIKE + critical severity + correlated_features
      const ddosRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 10000, connection_rate: 5000, port_diversity: 5 }] });

      expect(ddosRes.status).toBe(200);
      const ddosData = ddosRes.body.data.results[0].data;
      expect(ddosData.detector_status).toBe('DDOS_LIKE');
      expect(ddosData.severity).toBe('critical');
      expect(ddosData.correlated_features).toEqual(['packet_rate', 'connection_rate']);
      expect(ddosData.alert_created).toBe(true);

      // Live configure k_factor to 5.0 and verify sync succeeds
      customConfig.k_factor = 5.0;
      await customConfig.save();
      const syncResult = await configureEngine(customConfig);
      expect(syncResult.synced).toBe(true);
      expect(syncResult.engine_state.k_factor).toBe(5.0);

      // Telemetry should have been recorded
      const latestTelemetry = await EngineTelemetry.findOne().sort({ timestamp: -1 }).lean();
      expect(latestTelemetry).not.toBeNull();
      expect(latestTelemetry.warmup_progress.min_required).toBe(10);
      expect(latestTelemetry.warmup_progress.is_warmed_up).toBe(true);

      // Cleanup custom config for subsequent tests
      await DetectionConfig.deleteMany({});
      await stopEngine();
      await startEngine();
    });

    test('should protect baseline from contamination during warmup on extreme spike', async () => {
      await stopEngine();
      await SecurityEvent.deleteMany({});
      await Alert.deleteMany({});
      await DetectionConfig.deleteMany({});

      await DetectionConfig.create({
        config_id: 'global_default',
        k_factor: 2.0,
        epsilon: 0.001,
        window_size: 30,
        warmup_observations: 15
      });

      expect(await startEngine()).toBe(true);

      // 8 steady warmup observations
      const steady = Array.from({ length: 8 }, () => ({
        packet_rate: 100,
        connection_rate: 50,
        port_diversity: 5
      }));
      await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: steady });

      // Extreme spike during warmup should be flagged DDOS_LIKE, NOT added to warmup baseline
      const spikeRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 50000, connection_rate: 20000, port_diversity: 5 }] });

      expect(spikeRes.status).toBe(200);
      const spikeData = spikeRes.body.data.results[0].data;
      expect(spikeData.detector_status).toBe('DDOS_LIKE');
      expect(spikeData.alert_created).toBe(true);

      // Next normal observation must still be WARMUP and have uncontaminated mean ~100
      const nextRes = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5 }] });

      expect(nextRes.status).toBe(200);
      expect(nextRes.body.data.results[0].data.detector_status).toBe('WARMUP');
      expect(nextRes.body.data.results[0].data.baselines.mean_packet_rate).toBeCloseTo(100, 1);

      await DetectionConfig.deleteMany({});
      await stopEngine();
      await startEngine();
    });

    test('should reject invalid DetectionConfig updates safely', () => {
      const invalid1 = DetectionConfig.validateUpdate({ k_factor: 10 });
      expect(invalid1.valid).toBe(false);

      const invalid2 = DetectionConfig.validateUpdate({
        severity_thresholds: { low_max_z: 5, medium_max_z: 4, high_max_z: 7 }
      });
      expect(invalid2.valid).toBe(false);

      const invalid3 = DetectionConfig.validateUpdate({ window_size: 5, epsilon: 2 });
      expect(invalid3.valid).toBe(false);

      const valid = DetectionConfig.validateUpdate({
        k_factor: 2.5,
        epsilon: 0.01,
        window_size: 45,
        warmup_observations: 20,
        severity_thresholds: { low_max_z: 2.0, medium_max_z: 4.5, high_max_z: 8.0 }
      });
      expect(valid.valid).toBe(true);
      expect(valid.sanitized.k_factor).toBe(2.5);
    });

    test('should reject mixed events with client-supplied protected fields', async () => {
      const events = [
        { packet_rate: 100, connection_rate: 50, port_diversity: 5 }, // valid
        { packet_rate: 150, connection_rate: 75, port_diversity: 8, event_id: 'client_id' } // invalid
      ];

      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events });

      // Validation middleware rejects the entire batch if any event has protected fields
      expect(response.status).toBe(400);
      expect(response.body.success).toBe(false);
    });
  });

  describe('Engine Dependent Tests (skipped when C++ engine unavailable)', () => {
    // These tests require the C++ engine binary to be running
    // They are skipped by default in unit test environments
    test.skip('should return error when engine is not ready', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5 }] });

      // When engine is not ready, should return 200 with error in result
      expect([200, 500]).toContain(response.status);
    });

    test.skip('should create MongoDB document with proper fields', async () => {
      const response = await request(app)
        .post('/api/v1/engine/ingest/traffic')
        .set('X-Engine-Secret', testSecret)
        .send({ events: [{ packet_rate: 100, connection_rate: 50, port_diversity: 5, source_ip: '192.168.1.1' }] });

      expect(response.status).toBe(200);
      expect(response.body.data.results[0].data._id).toBeDefined();

      // Verify document in database
      const events = await SecurityEvent.find({});
      expect(events.length).toBeGreaterThan(0);
    });

    test.skip('should create alerts only for anomaly statuses', async () => {
      // This test verifies that alerts are created for anomaly detection results
      // but not for NORMAL or WARMUP results
    });
  });
});

// ============================================================
// Separate test suite for atomic sequence counter verification
// ============================================================

describe('Atomic Sequence Counter', () => {
  let app;
  let testSecret;

  beforeAll(async () => {
    const mongoUri = process.env.MONGODB_TEST_URI || 'mongodb://localhost:27017/nid_test';
    await mongoose.connect(mongoUri);

    testSecret = 'test_engine_secret_valid';
    process.env.ENGINE_API_SECRET = testSecret;

    app = require('../index');
    const ready = await startEngine();
    expect(ready).toBe(true);
  });

  afterAll(async () => {
    await stopEngine();
    await mongoose.connection.close();
  });

  beforeEach(async () => {
    await SecurityEvent.deleteMany({});
    const SequenceCounter = mongoose.models.SequenceCounter;
    if (SequenceCounter) {
      await SequenceCounter.findOneAndUpdate(
        { _id: 'event_sequence' },
        { $set: { current_value: 0 } },
        { upsert: true }
      );
    }
  });

  test('should generate unique sequential sequence numbers under concurrent load', async () => {
    const numRequests = 20;

    const responses = await Promise.all(
      Array.from({ length: numRequests }, (_, i) =>
        request(app)
          .post('/api/v1/engine/ingest/traffic')
          .set('X-Engine-Secret', testSecret)
          .send({ events: [{ packet_rate: 100 + i, connection_rate: 50, port_diversity: 5 + i }] })
      )
    );

    const validSequences = responses.map((response) => {
      expect(response.status).toBe(200);
      expect(response.body.data.results[0].success).toBe(true);
      return parseInt(response.body.data.results[0].data.processing_sequence, 10);
    });

    expect(validSequences).toHaveLength(numRequests);

    // Check all are unique
    const uniqueSequences = new Set(validSequences);
    expect(uniqueSequences.size).toBe(numRequests);

    // Check they are sequential (no gaps)
    validSequences.sort((a, b) => a - b);
    for (let i = 1; i < validSequences.length; i++) {
      expect(validSequences[i]).toBe(validSequences[i - 1] + 1);
    }
  });
});