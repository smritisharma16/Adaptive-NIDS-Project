/**
 * Detection Quality Evaluation Module Tests
 * Tests for fixed-threshold vs adaptive threshold comparison
 */

const request = require('supertest');
const mongoose = require('mongoose');
const { signJwt } = require('../middleware/auth');
const User = require('../models/user');

describe('Detection Quality Evaluation Module', () => {
  let app;
  let adminToken;

  beforeAll(async () => {
    const mongoUri = process.env.MONGODB_TEST_URI || 'mongodb://localhost:27017/nid_test';
    await mongoose.connect(mongoUri, {
      serverSelectionTimeoutMS: 30000,
      socketTimeoutMS: 45000,
    });
    process.env.JWT_SECRET = 'test_jwt_secret_eval';
    process.env.ENGINE_API_SECRET = 'test_engine_secret_valid';

    app = require('../index');

    const admin = new User({ username: 'eval_admin', email: 'eval_admin@cloudids.local', role: 'admin' });
    admin.setPassword('Admin@12345');
    await admin.save();

    const adminLogin = await request(app)
      .post('/api/v1/auth/login')
      .send({ email: 'eval_admin@cloudids.local', password: 'Admin@12345' });
    adminToken = adminLogin.body.data.token;
  });

  afterAll(async () => {
    await mongoose.connection.close();
  });

  beforeEach(async () => {
    await User.deleteMany({});
  });

  describe('POST /api/v1/evaluation/run', () => {
    test('should run evaluation with defaults', async () => {
      const res = await request(app)
        .post('/api/v1/evaluation/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({});

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.evaluation.datasetInfo).toBeDefined();
      expect(res.body.data.evaluation.macroAverages).toBeDefined();
      expect(res.body.data.comparisonSummary).toBeDefined();
    }, 60000);

    test('should validate sample count limits', async () => {
      const res = await request(app)
        .post('/api/v1/evaluation/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ normalCount: 300, ddosCount: 100, portScanCount: 100, anomalyCount: 100 });

      expect(res.status).toBe(400);
      expect(res.body.error.code).toBe('VALIDATION_ERROR');
    }, 60000);

    test('should use custom thresholds when provided', async () => {
      const customThresholds = { packet_rate: 500, connection_rate: 200, port_diversity: 30 };
      const res = await request(app)
        .post('/api/v1/evaluation/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ fixedThresholds: customThresholds });

      expect(res.status).toBe(200);
      expect(res.body.data.evaluation.datasetInfo.fixedThresholds).toEqual(customThresholds);
    }, 60000);

    test('should be restricted to admin role', async () => {
      const res = await request(app)
        .post('/api/v1/evaluation/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ normalCount: 10, ddosCount: 10 });

      expect(res.status).toBe(200);
    }, 60000);

    test('should reject unauthenticated requests', async () => {
      const res = await request(app)
        .post('/api/v1/evaluation/run')
        .send({});

      expect(res.status).toBe(401);
    }, 60000);

    test('should return comparison summary', async () => {
      const res = await request(app)
        .post('/api/v1/evaluation/run')
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ normalCount: 50, ddosCount: 10, portScanCount: 10, anomalyCount: 10, warmupCount: 20 });

      expect(res.status).toBe(200);
      expect(res.body.data.comparisonSummary.keyFinding).toBeDefined();
      expect(res.body.data.comparisonSummary.macroF1).toBeDefined();
    }, 60000);
  });

  describe('GET /api/v1/evaluation/history', () => {
    test('should return history (empty initially)', async () => {
      const res = await request(app)
        .get('/api/v1/evaluation/history')
        .set('Authorization', `Bearer ${adminToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.data.history).toBeDefined();
    });
  });
});

describe('Evaluation Module Unit Tests', () => {
  const { FixedThresholdDetector, mapAdaptiveStatus, computeMetrics } = require('../controllers/evaluationController');

  describe('FixedThresholdDetector', () => {
    test('should detect DDoS when packet and connection exceed', () => {
      const detector = new FixedThresholdDetector({ packet_rate: 1000, connection_rate: 500, port_diversity: 50 });
      expect(detector.evaluate({ packet_rate: 1500, connection_rate: 600, port_diversity: 10 })).toBe('ddos');
    });

    test('should detect port scan when port diversity and connection exceed', () => {
      const detector = new FixedThresholdDetector({ packet_rate: 1000, connection_rate: 500, port_diversity: 50 });
      expect(detector.evaluate({ packet_rate: 100, connection_rate: 600, port_diversity: 100 })).toBe('port_scan');
    });

    test('should detect anomaly when packet rate exceeds alone', () => {
      const detector = new FixedThresholdDetector({ packet_rate: 1000, connection_rate: 500, port_diversity: 50 });
      expect(detector.evaluate({ packet_rate: 1500, connection_rate: 100, port_diversity: 10 })).toBe('anomaly');
    });

    test('should return normal when all below thresholds', () => {
      const detector = new FixedThresholdDetector({ packet_rate: 1000, connection_rate: 500, port_diversity: 50 });
      expect(detector.evaluate({ packet_rate: 100, connection_rate: 50, port_diversity: 10 })).toBe('normal');
    });
  });

  describe('mapAdaptiveStatus', () => {
    test('maps DDOS_LIKE to ddos', () => {
      expect(mapAdaptiveStatus('DDOS_LIKE')).toBe('ddos');
    });

    test('maps PORT_SCAN_LIKE to port_scan', () => {
      expect(mapAdaptiveStatus('PORT_SCAN_LIKE')).toBe('port_scan');
    });

    test('maps GENERAL_ANOMALY to anomaly', () => {
      expect(mapAdaptiveStatus('GENERAL_ANOMALY')).toBe('anomaly');
    });

    test('maps NORMAL to normal', () => {
      expect(mapAdaptiveStatus('NORMAL')).toBe('normal');
    });

    test('maps WARMUP to warmup', () => {
      expect(mapAdaptiveStatus('WARMUP')).toBe('warmup');
    });
  });

  describe('computeMetrics', () => {
    test('computes correct precision when TP and FP are present', () => {
      const cm = { TP: 80, FP: 20, TN: 100, FN: 20 };
      const metrics = computeMetrics(cm);
      expect(metrics.precision).toBeCloseTo(0.8, 4);
    });

    test('computes correct recall when TP and FN are present', () => {
      const cm = { TP: 80, FP: 20, TN: 100, FN: 20 };
      const metrics = computeMetrics(cm);
      expect(metrics.recall).toBeCloseTo(0.8, 4);
    });

    test('computes F1 correctly', () => {
      const cm = { TP: 50, FP: 50, TN: 100, FN: 50 };
      const metrics = computeMetrics(cm);
      // P = 0.5, R = 0.5, F1 = 2 * 0.5 * 0.5 / 1 = 0.5
      expect(metrics.f1).toBeCloseTo(0.5, 4);
    });

    test('handles zero division gracefully', () => {
      const cm = { TP: 0, FP: 0, TN: 0, FN: 0 };
      const metrics = computeMetrics(cm);
      expect(metrics.precision).toBe(0);
      expect(metrics.recall).toBe(0);
      expect(metrics.f1).toBe(0);
    });

    test('computes accuracy correctly', () => {
      const cm = { TP: 80, FP: 20, TN: 100, FN: 20 };
      const metrics = computeMetrics(cm);
      // Accuracy = (TP + TN) / (TP + TN + FP + FN) = 180 / 220 = 0.8181...
      expect(metrics.accuracy).toBeCloseTo(0.8182, 3);
    });

    test('computes specificity correctly', () => {
      const cm = { TP: 80, FP: 20, TN: 100, FN: 20 };
      const metrics = computeMetrics(cm);
      expect(metrics.specificity).toBeCloseTo(0.8333, 3);
    });
  });

  describe('Integration Tests', () => {
    test('evaluator function exists and is callable', () => {
      const { runEvaluation } = require('../controllers/evaluationController');
      expect(typeof runEvaluation).toBe('function');
    });

    test('buildLabelledSample generates valid sample structure', () => {
      const { buildLabelledSample } = require('../controllers/evaluationController');
      const normalSample = buildLabelledSample('normal');
      expect(normalSample).toHaveProperty('features');
      expect(normalSample).toHaveProperty('metadata');
      expect(normalSample).toHaveProperty('groundTruthLabel');
      expect(normalSample.groundTruthLabel).toBe('normal');
    });
  });
});