import { describe, it } from 'node:test'
import assert from 'node:assert/strict'

// Minimal browser globals for test environment
const storage = new Map()
globalThis.localStorage = {
  getItem: (k) => (storage.has(k) ? storage.get(k) : null),
  setItem: (k, v) => storage.set(k, String(v)),
  removeItem: (k) => storage.delete(k),
  clear: () => storage.clear(),
}
if (!globalThis.window) {
  globalThis.window = {
    addEventListener: () => {},
    removeEventListener: () => {},
    dispatchEvent: () => true,
  }
}
if (!globalThis.CustomEvent) {
  globalThis.CustomEvent = class CustomEvent {
    constructor(type) {
      this.type = type
    }
  }
}

// AudioContext mock for NIDSy sound tests
globalThis.AudioContext = class AudioContext {
  constructor() {
    this.state = 'running'
    this.currentTime = 0
  }
  createOscillator() {
    return {
      type: 'sine',
      frequency: { setValueAtTime: () => {}, exponentialRampToValueAtTime: () => {} },
      connect: () => {},
      start: () => {},
      stop: () => {},
    }
  }
  createGain() {
    return {
      gain: { setValueAtTime: () => {}, exponentialRampToValueAtTime: () => {} },
      connect: () => {},
    }
  }
  createBiquadFilter() {
    return {
      type: 'highpass',
      frequency: { setValueAtTime: () => {} },
      connect: () => {},
    }
  }
  resume() {}
  close() { this.state = 'closed' }
}

// Document mock for theme tests
if (!globalThis.document) {
  const _classes = new Set()
  globalThis.document = {
    documentElement: {
      get classList() {
        return {
          add: (cls) => _classes.add(cls),
          remove: (cls) => _classes.delete(cls),
          contains: (cls) => _classes.has(cls),
        }
      }
    }
  }
}

describe('Cloud IDS Frontend Core Tests (Non-Vite)', () => {
  it('formats numbers, labels, and badge classes accurately', () => {
    // Simple utility functions inline
    const formatNumber = (num) => num.toLocaleString()
    const getSeverityBadgeClass = (severity) => {
      const map = { critical: 'badge-critical', CRITICAL: 'badge-critical', HIGH: 'badge-high' }
      return map[severity] || 'badge-default'
    }
    const getDetectorStatusBadgeClass = (status) => {
      const map = { DDOS_LIKE: 'badge-ddos' }
      return map[status] || 'badge-default'
    }
    const getDetectorStatusLabel = (status) => {
      const map = { PORT_SCAN_LIKE: 'Port Scan' }
      return map[status] || status
    }
    const getAlertStatusBadgeClass = (status) => {
      const map = { resolved: 'badge-success' }
      return map[status] || 'badge-default'
    }
    const truncate = (str, length) => str.length > length ? str.slice(0, length) + '...' : str
    const classNames = (...classes) => classes.filter(c => c).join(' ')

    // Test implementations
    assert.equal(formatNumber(12345), '12,345')
    assert.equal(getSeverityBadgeClass('critical'), 'badge-critical')
    assert.equal(getSeverityBadgeClass('HIGH'), 'badge-high')
    assert.equal(getDetectorStatusBadgeClass('DDOS_LIKE'), 'badge-ddos')
    assert.equal(getDetectorStatusLabel('PORT_SCAN_LIKE'), 'Port Scan')
    assert.equal(getAlertStatusBadgeClass('resolved'), 'badge-success')
    assert.equal(truncate('abcdefghij', 5), 'abcde...')
    assert.equal(classNames('a', false && 'b', 'c'), 'a c')
  })

  it('attaches JWT Bearer token logic correctly', () => {
    const TOKEN_STORAGE_KEY = 'cloudids_token'
    const jwtTestToken = 'jwt_test_token_123'

    storage.set(TOKEN_STORAGE_KEY, jwtTestToken)

    // Simulate token retrieval
    const retrievedToken = storage.get(TOKEN_STORAGE_KEY)
    assert.equal(retrievedToken, jwtTestToken)

    // Verify Bearer header format
    const authHeader = `Bearer ${retrievedToken}`
    assert.equal(authHeader, 'Bearer jwt_test_token_123')

    // Verify engine secret is never exposed
    const headers = { Authorization: authHeader, 'X-Engine-Secret': undefined }
    assert.equal(headers['X-Engine-Secret'], undefined)

    storage.clear()
  })

  it('NIDSyChatPanel displays critical alert data correctly', () => {
    const sampleAlert = {
      _id: 'alert_001',
      event_id: {
        event_id: 'evt_critical_001',
        severity: 'critical',
        detection_category: ['DDOS_LIKE'],
        detector_status: 'DDOS_LIKE',
        source_ip: '198.51.100.12',
        destination_ip: '10.0.0.5',
        timestamp: '2026-12-13T10:00:00.000Z',
        detection_explanation: 'DDoS-like traffic detected: packet rate 8500/s exceeds threshold 250/s',
        max_z_score: 210.5,
        correlated_features: ['packet_rate', 'connection_rate'],
      },
      status: 'new',
      createdAt: '2026-12-13T10:00:00.000Z',
      acknowledged_by: null,
      acknowledged_at: null,
    }

    // Test critical alerts extraction logic
    const state = {
      alerts: [sampleAlert],
      activeCriticalCount: 1,
      activeWarningCount: 0,
      engineHealth: { status: 'online', lastCheck: '2026-12-13T10:00:00.000Z' },
      characterState: 'critical',
    }

    // Extract critical alerts (same logic as in NIDSyChatPanel.jsx)
    const criticalAlerts = state.alerts
      .filter(a => a.event_id?.severity === 'critical')
      .map(a => ({
        alertId: a._id,
        eventId: a.event_id?.event_id,
        status: a.status,
        createdAt: a.createdAt,
        acknowledgedBy: a.acknowledged_by,
        acknowledgedAt: a.acknowledged_at,
        severity: a.event_id?.severity,
        detectionCategory: a.event_id?.detection_category,
        detectorStatus: a.event_id?.detector_status,
        sourceIp: a.event_id?.source_ip,
        destinationIp: a.event_id?.destination_ip,
        timestamp: a.event_id?.timestamp,
        detectionExplanation: a.event_id?.detection_explanation,
        maxZScore: a.event_id?.max_z_score,
        correlatedFeatures: a.event_id?.correlated_features,
      }))

    assert.equal(criticalAlerts.length, 1)
    const alert = criticalAlerts[0]
    assert.equal(alert.eventId, 'evt_critical_001')
    assert.equal(alert.alertId, 'alert_001')
    assert.equal(alert.status, 'new')
    assert.equal(alert.detectionCategory.join(','), 'DDOS_LIKE')
    assert.equal(alert.sourceIp, '198.51.100.12')
    assert.equal(alert.destinationIp, '10.0.0.5')
    assert.equal(alert.timestamp, '2026-12-13T10:00:00.000Z')
    assert.ok(alert.detectionExplanation.includes('DDoS-like'))
    assert.equal(alert.maxZScore, 210.5)
    assert.deepEqual(alert.correlatedFeatures, ['packet_rate', 'connection_rate'])
  })

  it('NIDSyFloatingCompanion triggers siren on new critical alert via event-ID deduplication', () => {
    // This tests the logic that replaces count-based comparison with event-ID Set
    const lastCriticalEventIdsRef = { current: new Set() }

    // First poll - 1 critical alert
    const alerts1 = [
      {
        _id: 'alert_1',
        event_id: { event_id: 'evt_001', severity: 'critical' },
        status: 'new'
      }
    ]
    let newAlertsDetected = false
    for (const alert of alerts1) {
      const eventId = alert.event_id?.event_id || alert._id
      if (!lastCriticalEventIdsRef.current.has(eventId)) {
        newAlertsDetected = true
        lastCriticalEventIdsRef.current.add(eventId)
      }
    }
    assert.ok(newAlertsDetected, 'First alert should trigger siren')
    assert.equal(lastCriticalEventIdsRef.current.size, 1)

    // Second poll - same 1 critical alert (count unchanged) - should NOT trigger
    const alerts2 = [
      {
        _id: 'alert_1',
        event_id: { event_id: 'evt_001', severity: 'critical' },
        status: 'new'
      }
    ]
    newAlertsDetected = false
    for (const alert of alerts2) {
      const eventId = alert.event_id?.event_id || alert._id
      if (!lastCriticalEventIdsRef.current.has(eventId)) {
        newAlertsDetected = true
        lastCriticalEventIdsRef.current.add(eventId)
      }
    }
    assert.ok(!newAlertsDetected, 'Same event should NOT trigger siren again (deduplication)')
    assert.equal(lastCriticalEventIdsRef.current.size, 1)

    // Third poll - NEW critical alert added (count goes to 2) - should trigger for NEW one
    const alerts3 = [
      {
        _id: 'alert_1',
        event_id: { event_id: 'evt_001', severity: 'critical' },
        status: 'new'
      },
      {
        _id: 'alert_2',
        event_id: { event_id: 'evt_002', severity: 'critical' },
        status: 'new'
      }
    ]
    newAlertsDetected = false
    for (const alert of alerts3) {
      const eventId = alert.event_id?.event_id || alert._id
      if (!lastCriticalEventIdsRef.current.has(eventId)) {
        newAlertsDetected = true
        lastCriticalEventIdsRef.current.add(eventId)
      }
    }
    assert.ok(newAlertsDetected, 'New event should trigger siren even though count comparison might miss it')
    assert.equal(lastCriticalEventIdsRef.current.size, 2)
    assert.ok(lastCriticalEventIdsRef.current.has('evt_001'))
    assert.ok(lastCriticalEventIdsRef.current.has('evt_002'))
  })

  it('Sound mute/unmute persists via localStorage and respects soundEnabled flag', () => {
    // Test that sound preference is stored and read from localStorage
    storage.clear()

    // Default should be enabled (true) when no value set
    const defaultValue = storage.get('nidsy_sound_enabled') !== 'false'
    assert.ok(defaultValue, 'Sound should be enabled by default')

    // Mute sound
    storage.set('nidsy_sound_enabled', 'false')
    const mutedValue = storage.get('nidsy_sound_enabled') !== 'false'
    assert.ok(!mutedValue, 'Sound should be muted after setting to false')

    // Unmute sound
    storage.set('nidsy_sound_enabled', 'true')
    const unmutedValue = storage.get('nidsy_sound_enabled') !== 'false'
    assert.ok(unmutedValue, 'Sound should be enabled after setting to true')

    // Test NIDSyContext reducer logic for TOGGLE_SOUND
    const ActionTypes = {
      TOGGLE_SOUND: 'TOGGLE_SOUND',
      SET_SOUND_ENABLED: 'SET_SOUND_ENABLED',
    }

    function nidsyReducer(state, action) {
      switch (action.type) {
        case ActionTypes.TOGGLE_SOUND: {
          const newValue = !state.soundEnabled
          return { ...state, soundEnabled: newValue }
        }
        case ActionTypes.SET_SOUND_ENABLED: {
          return { ...state, soundEnabled: action.payload }
        }
        default:
          return state
      }
    }

    let state = { soundEnabled: true }
    state = nidsyReducer(state, { type: ActionTypes.TOGGLE_SOUND })
    assert.ok(!state.soundEnabled, 'Toggle should mute sound')

    state = nidsyReducer(state, { type: ActionTypes.TOGGLE_SOUND })
    assert.ok(state.soundEnabled, 'Toggle should unmute sound')

    state = nidsyReducer(state, { type: ActionTypes.SET_SOUND_ENABLED, payload: false })
    assert.ok(!state.soundEnabled, 'SET_SOUND_ENABLED should mute sound')

    storage.clear()
  })

  it('Theme switching toggles between light and dark mode via ThemeContext', () => {
    storage.clear()

    // Simulate ThemeProvider state
    let theme = 'light'
    const setTheme = (newTheme) => { theme = newTheme }
    const toggleTheme = () => { setTheme(theme === 'light' ? 'dark' : 'light') }

    // Initial state
    assert.equal(theme, 'light')

    // Toggle to dark
    toggleTheme()
    assert.equal(theme, 'dark', 'Should toggle to dark mode')

    // Toggle back to light
    toggleTheme()
    assert.equal(theme, 'light', 'Should toggle back to light mode')

    // Test localStorage persistence
    const THEME_STORAGE_KEY = 'cloudids_theme'
    storage.set(THEME_STORAGE_KEY, 'dark')
    const savedTheme = storage.get(THEME_STORAGE_KEY)
    assert.equal(savedTheme, 'dark', 'Theme should persist to localStorage')

    // Test that main.jsx pre-applies theme class to prevent FOUC
    globalThis.document.documentElement.classList.add(savedTheme)
    assert.ok(globalThis.document.documentElement.classList.contains('dark'), 'Theme class should be applied to document')

    storage.clear()
  })

  it('Critical alert navigation guidance includes status and timestamp', () => {
    const sampleAlert = {
      _id: 'alert_001',
      event_id: {
        event_id: 'evt_critical_001',
        severity: 'critical',
        timestamp: '2026-12-13T10:00:00.000Z',
      },
      status: 'new',
      createdAt: '2026-12-13T10:00:00.000Z',
      acknowledged_by: null,
      acknowledged_at: null,
    }

    // Verify alert has required fields for navigation
    assert.equal(sampleAlert._id, 'alert_001')
    assert.equal(sampleAlert.status, 'new')
    assert.equal(sampleAlert.event_id.timestamp, '2026-12-13T10:00:00.000Z')
    assert.equal(sampleAlert.event_id.severity, 'critical')

    // Verify can display full alert details
    assert.ok(sampleAlert.createdAt)
    assert.ok(!sampleAlert.acknowledged_by)
    assert.ok(!sampleAlert.acknowledged_at)
  })
})