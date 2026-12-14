import { useEffect, useState, useCallback } from 'react'
import { Link } from 'react-router-dom'
import { StatCard, ErrorMessage, EmptyState, AuthRequiredCard } from '../components/UI'
import { TimelineChart, SeverityBarChart, TypeBarChart } from '../components/Charts'
import { EventRow } from '../components/Tables'
import EventDetailDrawer from '../components/EventDetailDrawer'
import { analyticsApi, eventsApi } from '../lib/api'
import { useAuth } from '../context/AuthContext'
import { useTheme } from '../context/ThemeContext'
import { Activity, AlertTriangle, ShieldCheck, ShieldAlert, Cpu } from 'lucide-react'

export default function Overview() {
  const { isAuthenticated, openLoginModal } = useAuth()
  const { theme } = useTheme()
  const [summary, setSummary] = useState(null)
  const [timeline, setTimeline] = useState([])
  const [severityData, setSeverityData] = useState(null)
  const [typeData, setTypeData] = useState(null)
  const [featureStats, setFeatureStats] = useState(null)
  const [recentEvents, setRecentEvents] = useState([])
  const [selectedEvent, setSelectedEvent] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const loadDashboardData = useCallback(async (isInitial = false) => {
    try {
      if (isInitial) setLoading(true)
      setError(null)

      const requests = [
        analyticsApi.getSummary(),
        analyticsApi.getTimeline(24),
        analyticsApi.getSeverityDistribution(),
        analyticsApi.getTypeDistribution(),
        analyticsApi.getFeatureStats(),
      ]
      if (isAuthenticated) {
        requests.push(eventsApi.listEvents({ limit: 6, page: 1 }))
      }

      const results = await Promise.allSettled(requests)
      const [summaryRes, timelineRes, severityRes, typeRes, featureRes, eventsRes] = results

      if (summaryRes.status === 'fulfilled') {
        setSummary(summaryRes.value.data.data)
      } else {
        throw new Error(summaryRes.reason?.message || 'Failed to load analytics summary')
      }

      if (timelineRes.status === 'fulfilled') {
        const raw = timelineRes.value.data.data || []
        setTimeline(raw.map((item) => ({
          name: new Date(item._id).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
          normal: item.normal ?? item.count ?? 0,
          anomalies: item.anomalies ?? 0,
          count: item.count ?? 0,
        })))
      }

      if (severityRes.status === 'fulfilled') {
        setSeverityData(severityRes.value.data.data)
      }

      if (typeRes.status === 'fulfilled') {
        setTypeData(typeRes.value.data.data)
      }

      if (featureRes.status === 'fulfilled') {
        setFeatureStats(featureRes.value.data.data)
      }

      if (isAuthenticated && eventsRes?.status === 'fulfilled') {
        setRecentEvents(eventsRes.value.data.data?.events || [])
      } else if (!isAuthenticated) {
        setRecentEvents([])
      }
    } catch (err) {
      setError(err.message || 'Failed to load overview metrics')
    } finally {
      if (isInitial) setLoading(false)
    }
  }, [isAuthenticated])

  useEffect(() => {
    loadDashboardData(true)
    const interval = setInterval(() => loadDashboardData(false), 15000)
    return () => clearInterval(interval)
  }, [loadDashboardData])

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
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="card h-72 animate-pulse bg-surface-200/40" />
          <div className="card h-72 animate-pulse bg-surface-200/40" />
        </div>
      </div>
    )
  }

  if (error) {
    return <ErrorMessage message={error} onRetry={() => loadDashboardData(true)} />
  }

  const engineReady = Boolean(summary?.engine_health?.ready)
  const warmup = featureStats?.latest_telemetry?.warmup_progress
  const activeCfg = featureStats?.config

  return (
    <div className="space-y-6">
      <EventDetailDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-text-primary">Security Overview</h2>
          <p className="text-sm text-text-secondary mt-0.5">
            Adaptive statistical baseline telemetry and intrusion detection summary
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs text-text-muted">
          <span>Last updated:</span>
          <span className="font-mono text-text-secondary">
            {summary?.last_updated ? new Date(summary.last_updated).toLocaleTimeString() : 'N/A'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          title="Total Events"
          value={(summary?.total_events ?? 0).toLocaleString()}
          subtitle="Processed observations"
          icon={Activity}
          iconColor="primary"
        />
        <StatCard
          title="Normal Traffic"
          value={(summary?.normal_events ?? 0).toLocaleString()}
          subtitle="Warmup & baseline-accepted"
          icon={ShieldCheck}
          iconColor="success"
        />
        <StatCard
          title="Anomalies Detected"
          value={(summary?.anomaly_events ?? 0).toLocaleString()}
          subtitle={`Detection rate: ${summary?.detection_rate ?? 0}%`}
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

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-text-primary">Traffic & Anomaly Trend (24h)</h3>
              <p className="text-xs text-text-muted">Hourly observation counts split by normal vs anomalous traffic</p>
            </div>
            <Link to="/analytics" className="text-xs font-medium text-primary-600 hover:underline dark:text-primary-400">
              Full analytics
            </Link>
          </div>
          <TimelineChart data={timeline} height={270} theme={theme} />
        </div>

        <div className="card flex flex-col justify-between space-y-4">
          <div>
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-text-primary">Engine Health</h3>
              <span className={engineReady ? 'badge-normal' : 'badge-high'}>
                {engineReady ? 'Operational' : 'Degraded'}
              </span>
            </div>
            <div className="space-y-3 text-xs">
              <div className="flex justify-between py-1.5 border-b border-surface-200">
                <span className="text-text-muted">Sequence Cursor</span>
                <span className="font-mono font-medium text-text-primary">
                  #{summary?.engine_health?.next_sequence ?? 0}
                </span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-surface-200">
                <span className="text-text-muted">Warm-up Learning</span>
                <span className="font-mono font-medium text-text-primary">
                  {warmup
                    ? `${warmup.current_observations}/${warmup.min_required} (${warmup.is_warmed_up ? 'Ready' : 'Learning'})`
                    : `0/${activeCfg?.warmup_observations ?? 30}`}
                </span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-surface-200">
                <span className="text-text-muted">Sensitivity (k-factor)</span>
                <span className="font-mono font-medium text-text-primary">
                  {activeCfg?.k_factor ?? 2.0} σ
                </span>
              </div>
              <div className="flex justify-between py-1.5">
                <span className="text-text-muted">Rolling Window</span>
                <span className="font-mono font-medium text-text-primary">
                  {activeCfg?.window_size ?? 60} observations
                </span>
              </div>
            </div>
          </div>

          <Link to="/engine" className="btn-secondary w-full text-xs">
            <Cpu className="w-3.5 h-3.5" aria-hidden="true" />
            Inspect Engine Baselines
          </Link>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="card">
          <h3 className="text-sm font-semibold text-text-primary mb-1">Detection Category Distribution</h3>
          <p className="text-xs text-text-muted mb-4">Multi-parameter classification breakdown</p>
          <TypeBarChart data={typeData} height={200} theme={theme} />
        </div>

        <div className="card">
          <h3 className="text-sm font-semibold text-text-primary mb-1">Severity Distribution</h3>
          <p className="text-xs text-text-muted mb-4">Events graded by adaptive z-score thresholds</p>
          <SeverityBarChart data={severityData} height={200} theme={theme} />
        </div>
      </div>

      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-text-primary">Recent Security Activity</h3>
            <p className="text-xs text-text-muted">Latest persisted events from the C++ detection pipeline</p>
          </div>
          <Link to="/events" className="text-xs font-medium text-primary-700 hover:underline">
            View all events
          </Link>
        </div>

        {!isAuthenticated ? (
          <AuthRequiredCard
            title="Sign in to inspect individual event logs"
            description="Aggregate metrics are public; individual event records require an authenticated operator session."
            onSignIn={openLoginModal}
          />
        ) : recentEvents.length === 0 ? (
          <EmptyState
            title="No security events recorded"
            description="Send live traffic or trigger a clearly labeled simulation in Live Monitoring to populate detections."
            icon={Activity}
          />
        ) : (
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Event ID</th>
                  <th scope="col">Timestamp</th>
                  <th scope="col">Classification</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Source</th>
                  <th scope="col">Sequence</th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.map((event) => (
                  <EventRow
                    key={event._id || event.event_id}
                    event={event}
                    isSelected={selectedEvent?.event_id === event.event_id}
                    onClick={() => setSelectedEvent(event)}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
