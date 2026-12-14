import { useEffect, useState, useCallback } from 'react'
import { useTheme } from '../context/ThemeContext'
import { StatCard, ErrorMessage, EmptyState } from '../components/UI'
import { analyticsApi, configApi } from '../lib/api'
import { Cpu, Activity, Shield, AlertTriangle, RefreshCw } from 'lucide-react'

export default function DetectionEngine() {
  const { theme } = useTheme()
  const [featureStats, setFeatureStats] = useState(null)
  const [summary, setSummary] = useState(null)
  const [config, setConfig] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const loadEngineData = useCallback(async (isInitial = false) => {
    try {
      if (isInitial) setLoading(true)
      setError(null)
      const [configRes, featureRes, summaryRes] = await Promise.all([
        configApi.getConfig(),
        analyticsApi.getFeatureStats(),
        analyticsApi.getSummary(),
      ])
      setConfig(configRes.data.data)
      setFeatureStats(featureRes.data.data)
      setSummary(summaryRes.data.data)
    } catch (err) {
      setError(err.message || 'Failed to load detection engine telemetry')
    } finally {
      if (isInitial) setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadEngineData(true)
    const interval = setInterval(() => loadEngineData(false), 10000)
    return () => clearInterval(interval)
  }, [loadEngineData])

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-5">
          {[...Array(4)].map((_, i) => (
            <div key={i} className="stat-card animate-pulse space-y-2">
              <div className="h-3 bg-surface-200 rounded w-1/3" />
              <div className="h-7 bg-surface-200 rounded w-1/2" />
            </div>
          ))}
        </div>
        <div className="card h-64 animate-pulse bg-surface-200/40" />
      </div>
    )
  }

  if (error) {
    return <ErrorMessage message={error} onRetry={() => loadEngineData(true)} />
  }

  const telemetry = featureStats?.latest_telemetry
  const engineHealth = featureStats?.engine_health
  const baselines = telemetry?.current_baselines
  const warmup = telemetry?.warmup_progress
  const warmupCurrent = warmup?.current_observations ?? 0
  const warmupRequired = warmup?.min_required ?? config?.warmup_observations ?? 30
  const warmupPct = Math.min(100, Math.round((warmupCurrent / Math.max(1, warmupRequired)) * 100))
  const statusCounts = summary?.events_by_status || {}

  const featureRows = [
    { key: 'packet_rate', label: 'Packet Rate (/s)' },
    { key: 'connection_rate', label: 'Connection Rate (/s)' },
    { key: 'port_diversity', label: 'Port Diversity' },
  ]

  const categoryDefs = [
    { key: 'WARMUP', label: 'WARMUP', desc: 'Initial observations building statistical baseline (contamination-guarded)', badge: 'badge-warmup' },
    { key: 'NORMAL', label: 'NORMAL', desc: 'Traffic within adaptive upper/lower statistical thresholds', badge: 'badge-normal' },
    { key: 'DDOS_LIKE', label: 'DDOS_LIKE', desc: 'Simultaneous packet_rate and connection_rate threshold exceedance', badge: 'badge-ddos' },
    { key: 'PORT_SCAN_LIKE', label: 'PORT_SCAN_LIKE', desc: 'Simultaneous port_diversity and connection_rate threshold exceedance', badge: 'badge-portscan' },
    { key: 'GENERAL_ANOMALY', label: 'GENERAL_ANOMALY', desc: 'Single-feature statistical deviation above adaptive threshold', badge: 'badge-anomaly' },
  ]

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-text-primary">Detection Engine</h2>
          <p className="text-sm text-text-secondary mt-0.5">
            C++ Welford rolling baseline state, adaptive thresholds, and warm-up status
          </p>
        </div>
        <button type="button" onClick={() => loadEngineData(false)} className="btn-secondary text-xs">
          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          Refresh State
        </button>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Engine Process"
          value={engineHealth?.ready ? 'Ready' : 'Degraded'}
          subtitle={telemetry?.engine_state ? `State: ${telemetry.engine_state}` : 'Awaiting heartbeat'}
          icon={Cpu}
          iconColor={engineHealth?.ready ? 'success' : 'danger'}
        />
        <StatCard
          title="Sequence Cursor"
          value={`#${engineHealth?.next_sequence ?? 0}`}
          subtitle={`Traffic mode: ${config?.desired_traffic_mode || 'normal'}`}
          icon={Activity}
          iconColor="primary"
        />
        <StatCard
          title="Processed Events"
          value={(summary?.total_events ?? 0).toLocaleString()}
          subtitle={`Normal: ${summary?.normal_events ?? 0} · Anomaly: ${summary?.anomaly_events ?? 0}`}
          icon={Shield}
          iconColor="secondary"
        />
        <StatCard
          title="Active Alerts"
          value={(summary?.active_alerts ?? 0).toLocaleString()}
          subtitle={`Total alerts: ${summary?.total_alerts ?? 0}`}
          icon={AlertTriangle}
          iconColor="warning"
        />
      </div>

      <div className="card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
          <div>
            <h3 className="text-sm font-semibold text-text-primary">Warm-up Learning Progress</h3>
            <p className="text-xs text-text-muted">
              Minimum clean observations required before statistical anomaly classification activates
            </p>
          </div>
          <span className={warmup?.is_warmed_up ? 'badge-normal' : 'badge-warmup'}>
            {warmup?.is_warmed_up ? 'Warmed Up' : `Learning (${warmupCurrent}/${warmupRequired})`}
          </span>
        </div>

        <div className="w-full h-2.5 bg-surface-200 rounded-full overflow-hidden">
          <div
            className="h-full bg-primary-700 transition-all duration-500"
            style={{ width: `${warmupPct}%` }}
            role="progressbar"
            aria-valuenow={warmupPct}
            aria-valuemin={0}
            aria-valuemax={100}
          />
        </div>
        <div className="flex justify-between text-xs text-text-muted mt-2 font-mono">
          <span>{warmupCurrent} accepted baseline samples</span>
          <span>{warmupPct}% of {warmupRequired} required</span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          <h3 className="text-sm font-semibold text-text-primary mb-1">Adaptive Rolling Baseline Statistics</h3>
          <p className="text-xs text-text-muted mb-4">
            Current Welford statistics and thresholds computed by the C++ engine (T = μ ± kσ)
          </p>

          {!baselines?.means ? (
            <EmptyState
              title="No baseline snapshots recorded"
              description="Submit traffic events or run a simulation to compute rolling means, standard deviations, and adaptive thresholds."
              icon={Cpu}
            />
          ) : (
            <div className="table-container">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Monitored Feature</th>
                    <th scope="col">Mean (μ)</th>
                    <th scope="col">StdDev (σ)</th>
                    <th scope="col">Lower (T_lower)</th>
                    <th scope="col">Upper (T_upper)</th>
                  </tr>
                </thead>
                <tbody>
                  {featureRows.map(({ key, label }) => (
                    <tr key={key}>
                      <td className="text-xs font-medium text-text-primary">{label}</td>
                      <td className="text-xs font-mono">{Number(baselines.means?.[key] ?? 0).toFixed(2)}</td>
                      <td className="text-xs font-mono">{Number(baselines.std_devs?.[key] ?? 0).toFixed(4)}</td>
                      <td className="text-xs font-mono">{Number(baselines.lower_thresholds?.[key] ?? 0).toFixed(2)}</td>
                      <td className="text-xs font-mono font-semibold text-primary-700">
                        {Number(baselines.upper_thresholds?.[key] ?? 0).toFixed(2)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-text-primary">Active Engine Parameters</h3>
            <p className="text-xs text-text-muted mt-0.5">Synchronized from MongoDB DetectionConfig</p>
          </div>

          <div className="space-y-2.5 text-xs">
            <div className="flex justify-between py-1.5 border-b border-surface-200">
              <span className="text-text-muted">Sensitivity (k-factor)</span>
              <span className="font-mono font-semibold text-primary-700">{config?.k_factor ?? 2.0} σ</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-surface-200">
              <span className="text-text-muted">Epsilon Floor (ε)</span>
              <span className="font-mono font-semibold text-secondary-600">{config?.epsilon ?? 0.001}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-surface-200">
              <span className="text-text-muted">Rolling Window</span>
              <span className="font-mono font-semibold text-text-primary">{config?.window_size ?? 60} obs</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-surface-200">
              <span className="text-text-muted">Warm-up Target</span>
              <span className="font-mono font-semibold text-text-primary">{config?.warmup_observations ?? 30} obs</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-text-muted">Severity Z-Cuts</span>
              <span className="font-mono text-text-primary">
                {config?.severity_thresholds?.low_max_z ?? 2} / {config?.severity_thresholds?.medium_max_z ?? 4} / {config?.severity_thresholds?.high_max_z ?? 7}
              </span>
            </div>
          </div>
        </div>
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-text-primary mb-1">Classification Counts by Detection Status</h3>
        <p className="text-xs text-text-muted mb-4">Observed counts across all persisted C++ engine evaluations</p>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {categoryDefs.map((cat) => (
            <div key={cat.key} className="rounded-lg border border-surface-200 bg-surface-50 p-3.5">
              <div className="flex items-center justify-between mb-2">
                <span className={cat.badge}>{cat.label}</span>
                <span className="text-lg font-bold font-mono text-text-primary">
                  {(statusCounts[cat.key] ?? 0).toLocaleString()}
                </span>
              </div>
              <p className="text-xs text-text-muted leading-relaxed">{cat.desc}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
