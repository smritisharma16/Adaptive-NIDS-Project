/**
 * Phase C Test Suite: REST API, JWT Authentication, RBAC, Analytics, and Traffic Simulator
 * Targets ONLY the isolated nid_test database.
 */

const request = require('supertest');
const mongoose = require('mongoose');
const path = require('path');
const { spawn } = require('child_process');
const { signJwt } = require('../middleware/auth');
const User = require('../models/user');
const SecurityEvent = require('../models/security_event');
const Alert = require('../models/alert');
const DetectionConfig = require('../models/detection_config');
const EngineTelemetry = require('../models/engine_telemetry');
const { startEngine, stopEngine } = require('../controllers/engineController');

describe('Phase C: REST API, Authentication, RBAC, and Simulator', () => {
  let app;
  let adminToken;
  let analystToken;

  beforeAll(async () => {
    const mongoUri = process.env.MONGODB_TEST_URI || 'mongodb://localhost:27017/nid_test';
    await mongoose.connect(mongoUri);
    process.env.JWT_SECRET = 'test_jwt_secret_phase_c';
    process.env.ENGINE_API_SECRET = 'test_engine_secret_valid';

    app = require('../index');
    const ready = await startEngine();
    expect(ready).toBe(true);
  });

  afterAll(async () => {
    await stopEngine();
    await mongoose.connection.close();
  });

  beforeEach(async () => {
    await Promise.all([
      User.deleteMany({}),
      SecurityEvent.deleteMany({}),
      Alert.deleteMany({}),
      DetectionConfig.deleteMany({}),
      EngineTelemetry.deleteMany({})
    ]);

    const SequenceCounter = mongoose.models.SequenceCounter;
    if (SequenceCounter) {
      await SequenceCounter.findOneAndUpdate(
        { _id: 'event_sequence' },
        { $set: { current_value: 0 } },
        { upsert: true }
      );
    }

    const admin = new User({ username: 'admin', email: 'admin@cloudids.local', role: 'admin' });
    admin.setPassword('Admin@12345');
    await admin.save();

    const analyst = new User({ username: 'analyst', email: 'analyst@cloudids.local', role: 'analyst' });
    analyst.setPassword('Analyst@12345');
    await analyst.save();

    const adminLogin = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: 'admin@cloudids.local', password: 'Admin@12345' });
    adminToken = adminLogin.body.data.token;

    const analystLogin = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: 'analyst@cloudids.local', password: 'Analyst@12345' });
    analystToken = analystLogin.body.data.token;
  });

  describe('Authentication & RBAC', () => {
    test('should reject invalid password on login', async () => {
      const res = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'admin@cloudids.local', password: 'WrongPassword' });

      expect(res.status).toBe(401);
      expect(res.body.success).toBe(false);
      expect(res.body.error.code).toBe('INVALID_CREDENTIALS');
    });

    test('should return current user profile for /auth/me', async () => {
      const res = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.data.email).toBe('admin@cloudids.local');
      expect(res.body.data.role).toBe('admin');
    });

    test('should reject unauthenticated requests to protected endpoints', async () => {
      const [evRes, alRes, cfgRes, simRes] = await Promise.all([
        request(app).get('/api/v1/events'),
        request(app).get('/api/v1/alerts'),
        request(app).put('/api/v1/config').send({ k_factor: 2.5 }),
        request(app).post('/api/v1/simulator/run').send({ mode: 'normal', count: 1 })
      ]);

      expect(evRes.status).toBe(401);
      expect(alRes.status).toBe(401);
      expect(cfgRes.status).toBe(401);
      expect(simRes.status).toBe(401);
    });

    test('should forbid non-admin analyst from modifying config or running simulator', async () => {
      const cfgRes = await request(app)
        .put('/api/v1/config')
        .set('Authorization', `Bearer ${analystToken}`)
        .send({ k_factor: 2.5 });
      expect(cfgRes.status).toBe(403);

      const simRes = await request(app)
        .post('/api/v1/simulator/run')
        .set('Authorization', `Bearer ${analystToken}`)
        .send({ mode: 'normal', count: 1 });
      expect(simRes.status).toBe(403);
    });
  });

  describe('Configuration Update & C++ Synchronization', () => {
    test('should validate, persist, and sync configuration via PUT /api/v1/config', async () => {
      const invalidRes = await request(app)
        .put('/api/v1/config')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ k_factor: 99 });
      expect(invalidRes.status).toBe(400);

      const updateRes = await request(app)
        .put('/api/v1/config')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({
          k_factor: 2.5,
          epsilon: 0.01,
          window_size: 40,
          warmup_observations: 12,
          severity_thresholds: { low_max_z: 2.0, medium_max_z: 4.5, high_max_z: 8.0 }
        });

      expect(updateRes.status).toBe(200);
      expect(updateRes.body.success).toBe(true);
      expect(updateRes.body.data.k_factor).toBe(2.5);
      expect(updateRes.body.data.engine_sync.synced).toBe(true);
      expect(updateRes.body.data.engine_sync.engine_state.k_factor).toBe(2.5);
      expect(updateRes.body.data.engine_sync.engine_state.window_size).toBe(40);
      expect(updateRes.body.data.engine_sync.engine_state.warmup_observations).toBe(12);
    });
  });

  describe('Events, Alerts, Analytics & Traffic Simulator Flow', () => {
    test('should run simulated warmup + DDoS traffic and support event/alert workflows and analytics', async () => {
      // Lower warmup_observations to 10 and restart engine with clean 0-observation baseline
      await stopEngine();
      await DetectionConfig.create({
        config_id: 'global_default',
        warmup_observations: 10,
        window_size: 20
      });
      expect(await startEngine()).toBe(true);

      const warmupSim = await request(app)
        .post('/api/v1/simulator/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ mode: 'warmup_batch', count: 10 });
      expect(warmupSim.status).toBe(200);
      expect(warmupSim.body.data.processed).toBe(10);
      expect(warmupSim.body.data.results[9].detector_status).toBe('WARMUP');

      const ddosSim = await request(app)
        .post('/api/v1/simulator/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ mode: 'ddos_simulation', count: 2 });
      expect(ddosSim.status).toBe(200);
      expect(ddosSim.body.data.results[0].detector_status).toBe('DDOS_LIKE');
      expect(ddosSim.body.data.results[0].alert_created).toBe(true);
      expect(ddosSim.body.data.results[0].traffic_source).toBe('simulated');

      // Query Events API with search and category filters
      const eventsRes = await request(app)
        .get('/api/v1/events?category=ddos_like&traffic_source=simulated')
        .set('Authorization', `Bearer ${analystToken}`);
      expect(eventsRes.status).toBe(200);
      expect(eventsRes.body.data.events).toHaveLength(2);

      // Invalid date filter should return 400
      const badDateRes = await request(app)
        .get('/api/v1/events?from_date=not-a-date')
        .set('Authorization', `Bearer ${analystToken}`);
      expect(badDateRes.status).toBe(400);

      // Single event detail
      const targetEventId = eventsRes.body.data.events[0].event_id;
      const detailRes = await request(app)
        .get(`/api/v1/events/${targetEventId}`)
        .set('Authorization', `Bearer ${analystToken}`);
      expect(detailRes.status).toBe(200);
      expect(detailRes.body.data.event_id).toBe(targetEventId);

      // Query Alerts API & update status + note
      const alertsRes = await request(app)
        .get('/api/v1/alerts')
        .set('Authorization', `Bearer ${analystToken}`);
      expect(alertsRes.status).toBe(200);
      expect(alertsRes.body.data.alerts).toHaveLength(2);
      expect(alertsRes.body.data.stats.new).toBe(2);

      const alertId = alertsRes.body.data.alerts[0]._id;
      const ackRes = await request(app)
        .patch(`/api/v1/alerts/${alertId}/status`)
        .set('Authorization', `Bearer ${analystToken}`)
        .send({ status: 'acknowledged' });
      expect(ackRes.status).toBe(200);
      expect(ackRes.body.data.status).toBe('acknowledged');
      expect(ackRes.body.data.acknowledged_by).toBe('analyst@cloudids.local');

      const noteRes = await request(app)
        .patch(`/api/v1/alerts/${alertId}/note`)
        .set('Authorization', `Bearer ${analystToken}`)
        .send({ note: 'Mitigated via rate-limit policy' });
      expect(noteRes.status).toBe(200);
      expect(noteRes.body.data.resolution_notes).toBe('Mitigated via rate-limit policy');

      // Verify Analytics API endpoints reflect real counts
      const summaryRes = await request(app).get('/api/v1/analytics/summary');
      expect(summaryRes.status).toBe(200);
      expect(summaryRes.body.data.total_events).toBe(12);
      expect(summaryRes.body.data.normal_events).toBe(10);
      expect(summaryRes.body.data.anomaly_events).toBe(2);
      expect(summaryRes.body.data.active_alerts).toBe(2);
      expect(summaryRes.body.data.engine_health.ready).toBe(true);

      const [timelineRes, featureStatsRes] = await Promise.all([
        request(app).get('/api/v1/analytics/timeline?hours=24'),
        request(app).get('/api/v1/analytics/feature-stats')
      ]);
      expect(timelineRes.status).toBe(200);
      expect(timelineRes.body.data.length).toBeGreaterThan(0);
      expect(featureStatsRes.status).toBe(200);
      expect(featureStatsRes.body.data.telemetry_history.length).toBeGreaterThan(0);

      // Port scan & general anomaly simulations
      const portScanSim = await request(app)
        .post('/api/v1/simulator/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ mode: 'port_scan_simulation', count: 1 });
      expect(portScanSim.status).toBe(200);
      expect(portScanSim.body.data.results[0].detector_status).toBe('PORT_SCAN_LIKE');

      const generalSim = await request(app)
        .post('/api/v1/simulator/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ mode: 'general_anomaly', count: 1 });
      expect(generalSim.status).toBe(200);
      expect(generalSim.body.data.results[0].detector_status).toBe('GENERAL_ANOMALY');

      // Admin cleanup of simulated events removes events and linked alerts
      const deleteRes = await request(app)
        .delete('/api/v1/events?traffic_source=simulated')
        .set('Authorization', `Bearer ${adminToken}`);
      expect(deleteRes.status).toBe(200);
      expect(deleteRes.body.data.deleted_events).toBe(14);
      expect(deleteRes.body.data.deleted_alerts).toBe(4);
    });
  });

  describe('Phase E: Security Hardening, Validation & Engine IPC Fail-Closed Checks', () => {
    test('should reject tampered and expired JWT tokens', async () => {
      const tampered = `${adminToken.slice(0, -4)}xxxx`;
      const tamperedRes = await request(app)
        .get('/api/v1/events')
        .set('Authorization', `Bearer ${tampered}`);
      expect(tamperedRes.status).toBe(401);

      const expiredToken = signJwt(
        { sub: 'user1', email: 'admin@cloudids.local', username: 'admin', role: 'admin' },
        -10
      );
      const expiredRes = await request(app)
        .get('/api/v1/events')
        .set('Authorization', `Bearer ${expiredToken}`);
      expect(expiredRes.status).toBe(401);
    });

    test('should enforce rate limiting on login endpoint when active', async () => {
      let lastRes = null;
      for (let i = 0; i < 27; i++) {
        lastRes = await request(app)
          .post('/api/v1/auth/login')
          .set('X-Test-Rate-Limit', 'true')
          .send({ email: 'admin@cloudids.local', password: 'WrongPassword' });
      }
      expect(lastRes.status).toBe(429);
      expect(lastRes.body.error.code).toBe('RATE_LIMIT_EXCEEDED');
    });

    test('should apply strict CORS origin allowlist', async () => {
      const allowedRes = await request(app)
        .get('/health')
        .set('Origin', 'http://localhost:5173');
      expect(allowedRes.headers['access-control-allow-origin']).toBe('http://localhost:5173');

      const blockedRes = await request(app)
        .get('/health')
        .set('Origin', 'https://untrusted.example.com');
      expect(blockedRes.headers['access-control-allow-origin']).toBeUndefined();
    });

    test('should validate alert IDs, alert statuses, and resolution notes', async () => {
      const badIdRes = await request(app)
        .patch('/api/v1/alerts/not-an-object-id/status')
        .set('Authorization', `Bearer ${analystToken}`)
        .send({ status: 'acknowledged' });
      expect(badIdRes.status).toBe(400);

      const validObjectId = new mongoose.Types.ObjectId().toString();
      const badStatusRes = await request(app)
        .patch(`/api/v1/alerts/${validObjectId}/status`)
        .set('Authorization', `Bearer ${analystToken}`)
        .send({ status: 'invalid_state' });
      expect(badStatusRes.status).toBe(400);

      const emptyNoteRes = await request(app)
        .patch(`/api/v1/alerts/${validObjectId}/note`)
        .set('Authorization', `Bearer ${analystToken}`)
        .send({ note: '   ' });
      expect(emptyNoteRes.status).toBe(400);
    });

    test('C++ engine binary should fail closed on malformed RECOVER and reject mismatched ABORT', async () => {
      const binName = process.platform === 'win32' ? 'detection_engine.exe' : 'detection_engine';
      const binPath = path.join(__dirname, '../../detection-engine/bin', binName);

      // 1. Malformed RECOVER exits with code 1 (fail-closed)
      const recoverFail = await new Promise((resolve) => {
        const child = spawn(binPath, []);
        let stdout = '';
        child.stdout.on('data', (d) => { stdout += d.toString(); });
        child.on('exit', (code) => resolve({ code, stdout }));
        child.stdin.write('{"cmd":"RECOVER","observations":[{"event_id":"bad","processing_sequence":"1","packet_rate":"notanumber"}]}\n');
      });
      expect(recoverFail.code).toBe(1);
      expect(recoverFail.stdout).toMatch(/"status":"ERROR"/);

      // 2. Mismatched ABORT returns ERROR and preserves pending observation
      const abortMismatch = await new Promise((resolve) => {
        const child = spawn(binPath, ['--k=2.0', '--window=30', '--warmup=10', '--epsilon=0.001']);
        let stdout = '';
        child.stdout.on('data', (d) => { stdout += d.toString(); });
        child.on('exit', (code) => resolve({ code, stdout }));
        child.stdin.write('{"cmd":"RECOVER","observations":[]}\n');
        child.stdin.write('{"cmd":"PREPARE","event_id":"evt-1","processing_sequence":"1","packet_rate":100,"connection_rate":50,"port_diversity":5}\n');
        child.stdin.write('{"cmd":"ABORT","event_id":"evt-wrong","processing_sequence":"1"}\n');
        child.stdin.write('{"cmd":"COMMIT","event_id":"evt-1","processing_sequence":"1"}\n');
        child.stdin.end();
      });
      expect(abortMismatch.code).toBe(0);
      expect(abortMismatch.stdout).toMatch(/mismatch on ABORT/);
      expect(abortMismatch.stdout).toMatch(/"stage":"COMMITTED","event_id":"evt-1","processing_sequence":"1"/);
    });
  });
});
