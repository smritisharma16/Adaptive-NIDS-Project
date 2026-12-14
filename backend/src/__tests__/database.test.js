/**
 * Test suite for database connectivity and schema validation
 * Part of Phase 1 Core Functionality Tests
 */

const mongoose = require('mongoose');
const SecurityEvent = require('../models/security_event');
const Alert = require('../models/alert');
const EngineTelemetry = require('../models/engine_telemetry');
const DetectionConfig = require('../models/detection_config');

// Mock timeout for CI environments
jest.setTimeout(10000);

// Test fixture data defined inline (no self-import)
const validEventFixture = {
  event_id: 'evt_test_123',
  timestamp: new Date(),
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
  correlated_features: ['packet_rate', 'connection_rate'],
  detection_explanation: 'DDoS-like attack detected',
  engine_version: '1.0.0',
  processing_sequence: '1'
};

beforeAll(async () => {
  const mongoUri = process.env.MONGODB_TEST_URI || 'mongodb://localhost:27017/nid_test';
  await mongoose.connect(mongoUri);
});

afterAll(async () => {
  await mongoose.disconnect();
});

describe('Database Connection', () => {
  test('should connect to MongoDB successfully (readyState 1)', () => {
    expect(mongoose.connection.readyState).toBe(1);
  });
});

describe('Security Event Schema Validation', () => {
  beforeEach(async () => {
    // Clean up before each test
    await SecurityEvent.deleteMany({});
  });

  test('should create a valid security event', async () => {
    const event = await SecurityEvent.create([validEventFixture]);
    expect(event).toBeDefined();
    expect(event[0].event_id).toBe('evt_test_123');
    expect(event[0].detection_category).toEqual(['ddos_like']);
  });

  test('should reject event with invalid severity', async () => {
    const invalidEvent = { ...validEventFixture, severity: 'emergency' };
    await expect(SecurityEvent.create([invalidEvent])).rejects.toThrow();
  });

  test('should reject event with empty detection_category for anomaly events', async () => {
    // Anomaly events (DDOS_LIKE, PORT_SCAN_LIKE, GENERAL_ANOMALY) require non-empty detection_category
    const invalidEvent = {
      ...validEventFixture,
      detection_category: [],
      detector_status: 'DDOS_LIKE'
    };
    await expect(SecurityEvent.create([invalidEvent])).rejects.toThrow(/detection_category/);
  });

  test('should accept event with empty detection_category for WARMUP events', async () => {
    // WARMUP events have empty detection_category
    const warmupEvent = {
      ...validEventFixture,
      event_id: 'evt_warmup_001',
      detection_category: [],
      detector_status: 'WARMUP'
    };
    const event = await SecurityEvent.create([warmupEvent]);
    expect(event[0].detection_category).toEqual([]);
    expect(event[0].detector_status).toBe('WARMUP');
  });

  test('should accept event with empty detection_category for NORMAL events', async () => {
    // NORMAL events have empty detection_category
    const normalEvent = {
      ...validEventFixture,
      event_id: 'evt_normal_001',
      detection_category: [],
      detector_status: 'NORMAL'
    };
    const event = await SecurityEvent.create([normalEvent]);
    expect(event[0].detection_category).toEqual([]);
    expect(event[0].detector_status).toBe('NORMAL');
  });

  test('should reject duplicate event_id', async () => {
    await SecurityEvent.create([validEventFixture]);
    await expect(SecurityEvent.create([validEventFixture])).rejects.toThrow(/duplicate key/);
  });

  test('should create event with multiple detection categories', async () => {
    const multiCategoryEvent = { 
      ...validEventFixture, 
      event_id: 'evt_multi_456',
      detection_category: ['ddos_like', 'port_scan']
    };
    const event = await SecurityEvent.create([multiCategoryEvent]);
    expect(event[0].detection_category).toHaveLength(2);
  });

  test('should create event with optional network fields omitted', async () => {
    const eventWithoutNetwork = { ...validEventFixture, event_id: 'evt_no_net_789' };
    const event = await SecurityEvent.create([eventWithoutNetwork]);
    expect(event[0].source_ip).toBeUndefined();
    expect(event[0].destination_ip).toBeUndefined();
  });

  test('should create event with real traffic source indicator', async () => {
    const realTrafficEvent = { 
      ...validEventFixture, 
      event_id: 'evt_real_111',
      traffic_source: 'real',
      source_ip: '192.168.1.100',
      destination_ip: '10.0.0.50'
    };
    const event = await SecurityEvent.create([realTrafficEvent]);
    expect(event[0].traffic_source).toBe('real');
  });
});

describe('Alert Schema Validation', () => {
  beforeEach(async () => {
    await SecurityEvent.deleteMany({});
    await Alert.deleteMany({});
  });

  test('should create alert with valid event reference', async () => {
    const event = await SecurityEvent.create([validEventFixture]);
    
    const alert = await Alert.create([{ event_id: event[0]._id }]);
    expect(alert).toBeDefined();
    expect(alert[0].status).toBe('new');
    expect(alert[0].event_id.toString()).toBe(event[0]._id.toString());
  });
});

describe('EngineTelemetry Schema', () => {
  beforeEach(async () => {
    await EngineTelemetry.deleteMany({});
  });

  test('should create valid telemetry document', async () => {
    const telemetry = await EngineTelemetry.create([{
      timestamp: new Date(),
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
    }]);
    expect(telemetry).toBeDefined();
    expect(telemetry[0].engine_state).toBe('running');
  });

  test('should default warmup_progress min_required to 30', async () => {
    const telemetry = await EngineTelemetry.create([{
      engine_state: 'running',
      traffic_mode: 'normal',
      warmup_progress: {
        current_observations: 15,
        is_warmed_up: false
      }
    }]);
    expect(telemetry[0].warmup_progress.min_required).toBe(30);
  });
});

describe('DetectionConfig Schema', () => {
  beforeEach(async () => {
    await DetectionConfig.deleteMany({});
  });

  test('should create default config', async () => {
    const config = await DetectionConfig.getDefault();
    expect(config).toBeDefined();
    expect(config.k_factor).toBe(2.0);
    expect(config.warmup_observations).toBe(30);
  });

  test('should return same config on subsequent calls', async () => {
    const config1 = await DetectionConfig.getDefault();
    const config2 = await DetectionConfig.getDefault();
    expect(config1.config_id).toBe(config2.config_id);
  });

  test('should apply all schema defaults on insert', async () => {
    const config = new DetectionConfig();
    expect(config.k_factor).toBe(2.0);
    expect(config.epsilon).toBe(0.001);
    expect(config.window_size).toBe(60);
    expect(config.warmup_observations).toBe(30);
    expect(config.desired_engine_state).toBe('running');
    expect(config.desired_traffic_mode).toBe('normal');
    expect(config.severity_thresholds.low_max_z).toBe(2.0);
    expect(config.severity_thresholds.medium_max_z).toBe(4.0);
    expect(config.severity_thresholds.high_max_z).toBe(7.0);
  });
});
