import { useEffect, useState, useCallback } from 'react'
import { StatCard, ErrorMessage, EmptyState } from '../components/UI'
import { TimelineChart, SeverityBarChart, TypeBarChart, FeatureStatsChart } from '../components/Charts'
import { analyticsApi } from '../lib/api'
import { useTheme } from '../context/ThemeContext'
import { Calendar, TrendingUp, AlertTriangle, ShieldAlert } from 'lucide-react'

export default function Analytics() {
  const { theme } = useTheme()
  const [summary, setSummary] = useState(null)
  const [timeline, setTimeline] = useState([])
  const [severityData, setSeverityData] = useState(null)
  const [typeData, setTypeData] = useState(null)
  const [featureStats, setFeatureStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [hours, setHours] = useState(24)

  const loadAnalytics = useCallback(async (isInitial = false) => {
    try {
      if (isInitial) setLoading(true)
      setError(null)

      const [summaryRes, timelineRes, severityRes, typeRes, featureRes] = await Promise.all([
        analyticsApi.getSummary(),
        analyticsApi.getTimeline(hours),
        analyticsApi.getSeverityDistribution(hours),
        analyticsApi.getTypeDistribution(hours),
        analyticsApi.getFeatureStats(),
      ])

      setSummary(summaryRes.data.data)
      const timelineRaw = timelineRes.data.data || []
      setTimeline(timelineRaw.map((item) => ({
        name: new Date(item._id).toLocaleTimeString('en-US', {
          month: hours > 24 ? 'short' : undefined,
          day: hours > 24 ? 'numeric' : undefined,
          hour: '2-digit',
          minute: '2-digit'
        }),
        normal: item.normal ?? item.count ?? 0,
        anomalies: item.anomalies ?? 0,
        count: item.count ?? 0,
      })))
      setSeverityData(severityRes.data.data)
      setTypeData(typeRes.data.data)
      setFeatureStats(featureRes.data.data)
    } catch (err) {
      setError(err.message || 'Failed to load analytics data')
    } finally {
      if (isInitial) setLoading(false)
    }
  }, [hours])

  useEffect(() => {
    loadAnalytics(true)
    const interval = setInterval(() => loadAnalytics(false), 30000)
    return () => clearInterval(interval)
  }, [loadAnalytics])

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
        <div className="card h-72 animate-pulse bg-surface-200/40" />
      </div>
    )
  }

  if (error) {
    return <ErrorMessage message={error} onRetry={() => loadAnalytics(true)} />
  }

  const chartSeries = (featureStats?.telemetry_history || [])
    .filter((item) => item.current_metrics)
    .map((item) => ({
      timestamp: item.timestamp || item.createdAt,
      packet_rate: item.current_metrics?.packet_rate ?? 0,
      connection_rate: item.current_metrics?.connection_rate ?? 0,
      port_diversity: item.current_metrics?.port_diversity ?? 0,
    }))

  const baselines = featureStats?.latest_telemetry?.current_baselines

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-text-primary">Network Analytics</h2>
          <p className="text-sm text-text-secondary mt-0.5">
            Traffic trends, adaptive baseline comparisons, and anomaly distribution
          </p>
        </div>
        <select
          aria-label="Analytics time range"
          value={hours}
          onChange={(e) => setHours(Number(e.target.value))}
          className="input w-auto text-sm"
        >
          <option value={1}>Last 1 Hour</option>
          <option value={6}>Last 6 Hours</option>
          <option value={24}>Last 24 Hours</option>
          <option value={168}>Last 7 Days</option>
        </select>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total Events"
          value={(summary?.total_events ?? 0).toLocaleString()}
          subtitle="All stored observations"
          icon={Calendar}
          iconColor="primary"
        />
        <StatCard
          title="Detection Rate"
          value={`${summary?.detection_rate ?? 0}%`}
          subtitle="Anomalies / total events"
          icon={TrendingUp}
          iconColor="secondary"
        />
        <StatCard
          title="Anomalies Detected"
          value={(summary?.anomaly_events ?? 0).toLocaleString()}
          subtitle="DDoS, Port Scan, General"
          icon={ShieldAlert}
          iconColor="warning"
        />
        <StatCard
          title="Active Alerts"
          value={(summary?.active_alerts ?? 0).toLocaleString()}
          subtitle={`Total alerts: ${(summary?.total_alerts ?? 0).toLocaleString()}`}
          icon={AlertTriangle}
          iconColor="danger"
        />
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-text-primary mb-1">Traffic & Detection Activity</h3>
        <p className="text-xs text-text-muted mb-4">Time-bucketed normal vs anomalous detections</p>
        <TimelineChart data={timeline} height={280} theme={theme} />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="card">
          <h3 className="text-sm font-semibold text-text-primary mb-1">Severity Distribution ({hours}h)</h3>
          <p className="text-xs text-text-muted mb-4">Z-score severity grading across window</p>
          <SeverityBarChart data={severityData} height={210} theme={theme} />
        </div>

        <div className="card">
          <h3 className="text-sm font-semibold text-text-primary mb-1">Detection Categories ({hours}h)</h3>
          <p className="text-xs text-text-muted mb-4">Anomaly types identified by multi-feature correlation</p>
          <TypeBarChart data={typeData} height={210} theme={theme} />
        </div>
      </div>

      <div className="card">
        <h3 className="text-sm font-semibold text-text-primary mb-1">Feature Telemetry Comparison</h3>
        <p className="text-xs text-text-muted mb-4">
          Recent telemetry snapshots across packet rate, connection rate, and port diversity
        </p>
        {chartSeries.length === 0 ? (
          <EmptyState
            title="No telemetry snapshots recorded"
            description="Telemetry trends populate automatically as traffic events are processed."
            icon={TrendingUp}
          />
        ) : (
          <FeatureStatsChart
            data={chartSeries}
            thresholds={baselines?.upper_thresholds}
            height={260}
            theme={theme}
          />
        )}
      </div>
    </div>
  )
}
