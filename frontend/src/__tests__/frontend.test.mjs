import { describe, it, before, after } from 'node:test'
import assert from 'node:assert/strict'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { StaticRouter } from 'react-router-dom/server.js'
import { createServer } from 'vite'

// Minimal browser globals for SSR test environment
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

describe('Cloud IDS Frontend Automated Tests', () => {
  let vite
  let utils
  let apiModule
  let App
  let AuthProvider
  let ThemeProvider
  let Charts
  let Tables
  let EventDetailDrawer

  before(async () => {
    vite = await createServer({
      server: { middlewareMode: true },
      appType: 'custom',
      logLevel: 'silent',
    })
    utils = await vite.ssrLoadModule('/src/lib/utils.js')
    apiModule = await vite.ssrLoadModule('/src/lib/api.js')
    App = (await vite.ssrLoadModule('/src/App.jsx')).default
    AuthProvider = (await vite.ssrLoadModule('/src/context/AuthContext.jsx')).AuthProvider
    ThemeProvider = (await vite.ssrLoadModule('/src/context/ThemeContext.jsx')).ThemeProvider
    Charts = await vite.ssrLoadModule('/src/components/Charts.jsx')
    Tables = await vite.ssrLoadModule('/src/components/Tables.jsx')
    EventDetailDrawer = (await vite.ssrLoadModule('/src/components/EventDetailDrawer.jsx')).default
  })

  after(async () => {
    if (vite) await vite.close()
  })

  it('formats numbers, labels, and badge classes accurately', () => {
    assert.equal(utils.formatNumber(12345), '12,345')
    assert.equal(utils.getSeverityBadgeClass('critical'), 'badge-critical')
    assert.equal(utils.getSeverityBadgeClass('HIGH'), 'badge-high')
    assert.equal(utils.getDetectorStatusBadgeClass('DDOS_LIKE'), 'badge-ddos')
    assert.equal(utils.getDetectorStatusLabel('PORT_SCAN_LIKE'), 'Port Scan')
    assert.equal(utils.getAlertStatusBadgeClass('resolved'), 'badge-success')
    assert.equal(utils.truncate('abcdefghij', 5), 'abcde...')
    assert.equal(utils.classNames('a', false && 'b', 'c'), 'a c')
  })

  it('attaches JWT Bearer token in Axios request interceptor and avoids engine secret exposure', async () => {
    globalThis.localStorage.setItem(apiModule.TOKEN_STORAGE_KEY, 'jwt_test_token_123')
    const handlers = apiModule.default.interceptors.request.handlers
    assert.ok(handlers.length > 0)

    const reqConfig = { headers: {} }
    const transformed = await handlers[0].fulfilled(reqConfig)
    assert.equal(transformed.headers.Authorization, 'Bearer jwt_test_token_123')
    assert.equal(transformed.headers['X-Engine-Secret'], undefined)
    assert.equal(apiModule.engineApi, undefined)
    assert.ok(typeof apiModule.simulatorApi.run === 'function')
    assert.ok(typeof apiModule.authApi.login === 'function')
    assert.ok(typeof apiModule.alertsApi.updateStatus === 'function')
    globalThis.localStorage.clear()
  })

  it('renders all 7 dashboard routes and 404 fallback cleanly without errors', () => {
    const routes = [
      { path: '/overview', heading: 'Overview' },
      { path: '/live', heading: 'Live Monitoring' },
      { path: '/alerts', heading: 'Security Alerts' },
      { path: '/analytics', heading: 'Analytics' },
      { path: '/engine', heading: 'Detection Engine' },
      { path: '/config', heading: 'Configuration' },
      { path: '/events', heading: 'Event Logs' },
      { path: '/nonexistent-route', heading: '404' },
    ]

    for (const r of routes) {
      const html = renderToStaticMarkup(
        React.createElement(
          StaticRouter,
          { location: r.path },
          React.createElement(
            ThemeProvider,
            null,
            React.createElement(
              AuthProvider,
              null,
              React.createElement(App)
            )
          )
        )
      )
      assert.ok(html.includes('Cloud IDS'), `Missing brand on ${r.path}`)
      assert.ok(html.includes(r.heading), `Missing expected content "${r.heading}" on ${r.path}`)
      assert.equal(html.includes('recharts-pie'), false, `Pie chart detected on ${r.path}`)
    }
  })

  it('renders charts with empty and populated data (no pie charts, no gradients)', () => {
    const emptySeverity = renderToStaticMarkup(
      React.createElement(Charts.SeverityBarChart, { data: { low: 0, medium: 0, high: 0, critical: 0 } })
    )
    assert.ok(emptySeverity.includes('No severity distribution data available'))

    const populatedSeverity = renderToStaticMarkup(
      React.createElement(Charts.SeverityBarChart, { data: { low: 10, medium: 3, high: 2, critical: 1 } })
    )
    assert.equal(populatedSeverity.includes('linearGradient'), false)
    assert.equal(populatedSeverity.includes('recharts-pie'), false)

    const populatedTimeline = renderToStaticMarkup(
      React.createElement(Charts.TimelineChart, {
        data: [{ name: '12:00', normal: 20, anomalies: 2 }]
      })
    )
    assert.equal(populatedTimeline.includes('linearGradient'), false)
  })

  it('renders EventRow, AlertRow with populated event object, and EventDetailDrawer safely', () => {
    const sampleEvent = {
      _id: '507f1f77bcf86cd799439011',
      event_id: 'evt_test_9876543210',
      timestamp: '2026-12-13T10:00:00.000Z',
      detector_status: 'DDOS_LIKE',
      severity: 'critical',
      traffic_source: 'simulated',
      processing_sequence: '42',
      source_ip: '198.51.100.12',
      destination_ip: '10.0.0.5',
      protocol: 'UDP',
      observed_features: { packet_rate: 8500, connection_rate: 3200, port_diversity: 8 },
      rolling_baseline_means: { packet_rate: 200, connection_rate: 45, port_diversity: 8 },
      thresholds_upper: { packet_rate: 250, connection_rate: 60, port_diversity: 12 },
      z_scores: { packet_rate: 166, connection_rate: 210, port_diversity: 0 },
      max_z_score: 210,
      correlated_features: ['packet_rate', 'connection_rate'],
      detection_explanation: 'DDoS-like traffic detected',
    }

    const eventRowHtml = renderToStaticMarkup(
      React.createElement('table', null, React.createElement('tbody', null,
        React.createElement(Tables.EventRow, { event: sampleEvent })
      ))
    )
    assert.ok(eventRowHtml.includes('evt_test_98765'))
    assert.ok(eventRowHtml.includes('DDoS-like'))
    assert.equal(eventRowHtml.includes('text-xs font-mono text-text-muted break-all'), false)

    const alertRowHtml = renderToStaticMarkup(
      React.createElement('table', null, React.createElement('tbody', null,
        React.createElement(Tables.AlertRow, {
          alert: {
            _id: '607f1f77bcf86cd799439022',
            status: 'acknowledged',
            createdAt: '2026-12-13T10:00:00.000Z',
            acknowledged_by: 'admin@cloudids.local',
            event_id: sampleEvent,
          }
        })
      ))
    )
    assert.ok(alertRowHtml.includes('admin@cloudids.local'))
    assert.ok(alertRowHtml.includes('CRITICAL'))

    const drawerHtml = renderToStaticMarkup(
      React.createElement(EventDetailDrawer, { event: sampleEvent, onClose: () => {} })
    )
    assert.ok(drawerHtml.includes('DDoS-like traffic detected'))
    assert.ok(drawerHtml.includes('198.51.100.12'))
    assert.ok(drawerHtml.includes('packet_rate'))
  })
})
