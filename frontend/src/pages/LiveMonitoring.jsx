import { useEffect, useState, useCallback } from 'react'
import { StatCard, ErrorMessage, EmptyState } from '../components/UI'
import { FeatureStatsChart } from '../components/Charts'
import { analyticsApi, simulatorApi } from '../lib/api'
import { useAuth } from '../context/AuthContext'
import { useTheme } from '../context/ThemeContext'
import { getDetectorStatusBadgeClass, getDetectorStatusLabel } from '../lib/utils'
import { Activity, Cpu, Pause, Play, Radio, Zap, RefreshCw } from 'lucide-react'

export default function LiveMonitoring() {
  const { isAuthenticated, isAdmin, openLoginModal } = useAuth()
  const { theme } = useTheme()
  const [featureStats, setFeatureStats] = useState(null)
  const [summary, setSummary] = useState(null)
  const [isPolling, setIsPolling] = useState(true)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [simMode, setSimMode] = useState('normal')
  const [simCount, setSimCount] = useState(5)
  const [simulating, setSimulating] = useState(false)
  const [simFeedback, setSimFeedback] = useState(null)

  const loadLiveTelemetry = useCallback(async (isInitial = false) => {
    try {
      if (isInitial) setLoading(true)
      setError(null)
      const [statsRes, summaryRes] = await Promise.all([
        analyticsApi.getFeatureStats(),
        analyticsApi.getSummary(),
      ])
      setFeatureStats(statsRes.data.data)
      setSummary(summaryRes.data.data)
    } catch (err) {
      setError(err.message || 'Failed to fetch live telemetry')
    } finally {
      if (isInitial) setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadLiveTelemetry(true)
    if (!isPolling) return undefined
    const interval = setInterval(() => loadLiveTelemetry(false), 3000)
    return () => clearInterval(interval)
  }, [isPolling, loadLiveTelemetry])

  const handleRunSimulation = async (overrideMode, overrideCount) => {
    const modeToRun = overrideMode || simMode
    const countToRun = overrideCount || simCount
    try {
      setSimulating(true)
      setSimFeedback(null)
      const res = await simulatorApi.run(modeToRun, countToRun)
      const data = res.data.data
      const statuses = data.results.reduce((acc, item) => {
        acc[item.detector_status] = (acc[item.detector_status] || 0) + 1
        return acc
      }, {})
      const summaryText = Object.entries(statuses)
        .map(([k, v]) => `${v} ${k}`)
        .join(', ')
      setSimFeedback({
        type: 'success',
        text: `Simulated ${data.processed} ${modeToRun.replace(/_/g, ' ')} observations: ${summaryText}`
      })
      await loadLiveTelemetry(false)
    } catch (err) {
      setSimFeedback({
        type: 'error',
        text: err.response?.data?.error?.message || err.message || 'Simulation failed'
      })
    } finally {
      setSimulating(false)
    }
  }

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {[...Array(4)].map((_, i) => (
            <div key={i} className="stat-card animate-pulse space-y-2">
              <div className="h-3 bg-surface-200 rounded w-1/3" />
              <div className="h-7 bg-surface-200 rounded w-1/2" />
            </div>
          ))}
        </div>
        <div className="card h-80 animate-pulse bg-surface-200/40" />
      </div>
    )
  }

  if (error) {
    return <ErrorMessage message={error} onRetry={() => loadLiveTelemetry(true)} />
  }

  const telemetry = featureStats?.latest_telemetry
  const metrics = telemetry?.current_metrics
  const baselines = telemetry?.current_baselines
  const engineHealth = featureStats?.engine_health
  const warmup = telemetry?.warmup_progress

  const chartSeries = (featureStats?.telemetry_history || [])
    .filter((item) => item.current_metrics)
    .map((item) => ({
      timestamp: item.timestamp || item.createdAt,
      packet_rate: item.current_metrics?.packet_rate ?? 0,
      connection_rate: item.current_metrics?.connection_rate ?? 0,
      port_diversity: item.current_metrics?.port_diversity ?? 0,
    }))

  const activeTrafficMode = telemetry?.traffic_mode || featureStats?.config?.traffic_mode || 'normal'
  const isSimulatedMode = activeTrafficMode.includes('simulation')

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h2 className="text-xl font-bold text-text-primary">Live Traffic Monitoring</h2>
            {isSimulatedMode && (
              <span className="badge-warning">Simulated Traffic</span>
            )}
          </div>
          <p className="text-sm text-text-secondary mt-0.5">
            Continuous 3-second polling of C++ engine telemetry, observed feature rates, and adaptive thresholds
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setIsPolling((prev) => !prev)}
            className="btn-secondary text-xs"
          >
            {isPolling ? (
              <>
                <Pause className="w-3.5 h-3.5" aria-hidden="true" />
                Pause Live Poll
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                Resume Live Poll
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => loadLiveTelemetry(false)}
            className="btn-ghost text-xs"
            aria-label="Refresh telemetry"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Packet Rate"
          value={metrics?.packet_rate !== undefined ? `${Number(metrics.packet_rate).toFixed(1)}/s` : 'No data'}
          subtitle={baselines?.upper_thresholds?.packet_rate !== undefined
            ? `T_upper: ${Number(baselines.upper_thresholds.packet_rate).toFixed(1)}/s`
            : 'Awaiting telemetry'}
          icon={Activity}
          iconColor="primary"
        />
        <StatCard
          title="Connection Rate"
          value={metrics?.connection_rate !== undefined ? `${Number(metrics.connection_rate).toFixed(1)}/s` : 'No data'}
          subtitle={baselines?.upper_thresholds?.connection_rate !== undefined
            ? `T_upper: ${Number(baselines.upper_thresholds.connection_rate).toFixed(1)}/s`
            : 'Awaiting telemetry'}
          icon={Radio}
          iconColor="secondary"
        />
        <StatCard
          title="Port Diversity"
          value={metrics?.port_diversity !== undefined ? Number(metrics.port_diversity).toFixed(1) : 'No data'}
          subtitle={baselines?.upper_thresholds?.port_diversity !== undefined
            ? `T_upper: ${Number(baselines.upper_thresholds.port_diversity).toFixed(1)}`
            : 'Awaiting telemetry'}
          icon={Zap}
          iconColor="warning"
        />
        <StatCard
          title="Engine Connectivity"
          value={engineHealth?.ready ? 'Connected' : 'Degraded'}
          subtitle={`Active alerts: ${summary?.active_alerts ?? 0} · Seq #${engineHealth?.next_sequence ?? 0}`}
          icon={Cpu}
          iconColor={engineHealth?.ready ? 'success' : 'danger'}
        />
      </div>

      <div className="card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-text-primary">Traffic Activity & Baseline Threshold</h3>
            <p className="text-xs text-text-muted">
              Observed telemetry snapshots (last 30 updates) · Last updated:{' '}
              <span className="font-mono">
                {telemetry?.timestamp ? new Date(telemetry.timestamp).toLocaleString() : 'Never'}
              </span>
            </p>
          </div>
          <div className="flex items-center gap-2">
            {warmup && (
              <span className={getDetectorStatusBadgeClass(warmup.is_warmed_up ? 'NORMAL' : 'WARMUP')}>
                {warmup.is_warmed_up
                  ? 'Baseline Warmed Up'
                  : `${getDetectorStatusLabel('WARMUP')} (${warmup.current_observations}/${warmup.min_required})`}
              </span>
            )}
          </div>
        </div>

        {chartSeries.length === 0 ? (
          <EmptyState
            title="No telemetry points recorded yet"
            description="Process traffic through /api/v1/engine/ingest/traffic or run a clearly labeled simulation below."
            icon={Activity}
          />
        ) : (
          <FeatureStatsChart
            data={chartSeries}
            thresholds={baselines?.upper_thresholds}
            height={300}
            theme={theme}
          />
        )}
      </div>

      <div className="card border-l-4 border-l-warning-500 dark:border-l-warning-400">
        <div className="flex flex-col lg-flex-row lg:items-center justify-between gap-4 mb-4">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-semibold text-text-primary">Controlled Traffic Simulator</h3>
              <span className="badge-warning">Labeled as Simulated</span>
            </div>
            <p className="text-xs text-text-secondary mt-1">
              Generates synthetic feature vectors tagged <span className="font-mono">traffic_source: &quot;simulated&quot;</span> and
              executes the real C++ PREPARE / PERSIST / COMMIT pipeline.
            </p>
          </div>

          {!isAuthenticated && (
            <button type="button" onClick={openLoginModal} className="btn-primary text-xs">
              Sign in as Admin to Simulate
            </button>
          )}
        </div>

        {isAuthenticated && !isAdmin && (
          <p className="text-xs text-text-muted">
            Admin privileges are required to trigger traffic simulations.
          </p>
        )}

        {isAdmin && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-end gap-3">
              <div>
                <label htmlFor="sim-mode" className="label">Traffic Pattern</label>
                <select
                  id="sim-mode"
                  value={simMode}
                  onChange={(e) => setSimMode(e.target.value)}
                  className="input w-56"
                  disabled={simulating}
                >
                  <option value="warmup_batch">Warm-up Learning Batch</option>
                  <option value="normal">Normal Baseline Traffic</option>
                  <option value="ddos_simulation">DDoS-like Burst (packet + conn)</option>
                  <option value="port_scan_simulation">Port Scan (ports + conn)</option>
                  <option value="general_anomaly">General Anomaly (packet spike)</option>
                </select>
              </div>
              <div>
                <label htmlFor="sim-count" className="label">Sample Count</label>
                <input
                  id="sim-count"
                  type="number"
                  min={1}
                  max={50}
                  value={simCount}
                  onChange={(e) => setSimCount(Math.max(1, Math.min(50, parseInt(e.target.value, 10) || 1)))}
                  className="input w-28"
                  disabled={simulating}
                />
              </div>
              <button
                type="button"
                disabled={simulating}
                onClick={() => handleRunSimulation()}
                className="btn-primary"
              >
                {simulating ? 'Processing...' : 'Run Simulation'}
              </button>
              <button
                type="button"
                disabled={simulating}
                onClick={() => handleRunSimulation('warmup_batch', featureStats?.config?.warmup_observations || 30)}
                className="btn-secondary"
              >
                Complete Warm-up ({featureStats?.config?.warmup_observations || 30})
              </button>
            </div>

            {simFeedback && (
              <div
                className={`rounded-lg border px-3 py-2 text-xs ${
                  simFeedback.type === 'success'
                    ? 'bg-success-50 border-success-200 text-success-700'
                    : 'bg-danger-50 border-danger-200 text-danger-700'
                }`}
              >
                {simFeedback.text}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}