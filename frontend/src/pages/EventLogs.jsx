import { useEffect, useState, useCallback } from 'react'
import { useTheme } from '../context/ThemeContext'
import { EmptyState, ErrorMessage, AuthRequiredCard } from '../components/UI'
import { EventRow } from '../components/Tables'
import EventDetailDrawer from '../components/EventDetailDrawer'
import { eventsApi } from '../lib/api'
import { useAuth } from '../context/AuthContext'
import { Search, RefreshCw, ChevronLeft, ChevronRight } from 'lucide-react'

export default function EventLogs() {
  const { theme } = useTheme()
  const { isAuthenticated, openLoginModal } = useAuth()
  const [events, setEvents] = useState([])
  const [selectedEvent, setSelectedEvent] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [searchTerm, setSearchTerm] = useState('')
  const [filters, setFilters] = useState({
    severity: '',
    category: '',
    traffic_source: '',
    from_date: '',
    to_date: '',
  })
  const [pagination, setPagination] = useState({
    page: 1,
    limit: 20,
    total: 0,
    totalPages: 0,
    hasNext: false,
    hasPrev: false,
  })

  const loadEvents = useCallback(async (page = pagination.page) => {
    if (!isAuthenticated) {
      setEvents([])
      return
    }
    try {
      setLoading(true)
      setError(null)
      const params = {
        page,
        limit: pagination.limit,
        ...(filters.severity ? { severity: filters.severity } : {}),
        ...(filters.category ? { category: filters.category } : {}),
        ...(filters.traffic_source ? { traffic_source: filters.traffic_source } : {}),
        ...(filters.from_date ? { from_date: filters.from_date } : {}),
        ...(filters.to_date ? { to_date: filters.to_date } : {}),
        ...(searchTerm.trim() ? { search: searchTerm.trim() } : {}),
      }
      const res = await eventsApi.listEvents(params)
      const data = res.data.data
      setEvents(data.events || [])
      if (data.pagination) setPagination(data.pagination)
    } catch (err) {
      setError(err.response?.data?.error?.message || err.message || 'Failed to load security events')
    } finally {
      setLoading(false)
    }
  }, [isAuthenticated, filters, pagination.limit, pagination.page, searchTerm])

  useEffect(() => {
    loadEvents(1)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAuthenticated, filters.severity, filters.category, filters.traffic_source, filters.from_date, filters.to_date])

  const handleSearch = (e) => {
    e.preventDefault()
    loadEvents(1)
  }

  if (!isAuthenticated) {
    return (
      <div className="space-y-6">
        <div>
          <h2 className="text-xl font-bold text-text-primary">Event Logs</h2>
          <p className="text-sm text-text-secondary mt-0.5">
            Searchable audit trail of all network traffic observations processed by the C++ engine
          </p>
        </div>
        <AuthRequiredCard
          title="Authentication required to view event logs"
          description="Sign in to search, filter, and inspect per-event z-scores, adaptive thresholds, and network metadata."
          onSignIn={openLoginModal}
        />
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <EventDetailDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-text-primary">Event Logs</h2>
          <p className="text-sm text-text-secondary mt-0.5">
            Click any event row to inspect adaptive thresholds, z-scores, and network metadata
          </p>
        </div>
        <button type="button" onClick={() => loadEvents(pagination.page)} className="btn-secondary text-xs">
          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          Refresh
        </button>
      </div>

      <div className="card space-y-4">
        <form className="flex flex-col sm:flex-row gap-3" onSubmit={handleSearch}>
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-text-muted" aria-hidden="true" />
            <input
              type="text"
              placeholder="Search by event ID, IP address, sequence, or explanation..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="input pl-9"
            />
          </div>
          <button type="submit" className="btn-primary text-xs">
            Search
          </button>
        </form>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div>
            <label className="label" htmlFor="severity-filter">Severity</label>
            <select
              id="severity-filter"
              value={filters.severity}
              onChange={(e) => setFilters((prev) => ({ ...prev, severity: e.target.value }))}
              className="input"
            >
              <option value="">All Severities</option>
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div>
            <label className="label" htmlFor="category-filter">Category / Status</label>
            <select
              id="category-filter"
              value={filters.category}
              onChange={(e) => setFilters((prev) => ({ ...prev, category: e.target.value }))}
              className="input"
            >
              <option value="">All Classifications</option>
              <option value="ddos_like">DDoS-like</option>
              <option value="port_scan">Port Scan</option>
              <option value="general_anomaly">General Anomaly</option>
              <option value="WARMUP">Warmup</option>
              <option value="NORMAL">Normal</option>
            </select>
          </div>
          <div>
            <label className="label" htmlFor="traffic-source-filter">Traffic Source</label>
            <select
              id="traffic-source-filter"
              value={filters.traffic_source}
              onChange={(e) => setFilters((prev) => ({ ...prev, traffic_source: e.target.value }))}
              className="input"
            >
              <option value="">All Sources</option>
              <option value="real">Real</option>
              <option value="simulated">Simulated</option>
              <option value="system">System</option>
              <option value="sensor">Sensor</option>
              <option value="api">API</option>
            </select>
          </div>
          <div>
            <label className="label" htmlFor="from-date-filter">From Date</label>
            <input
              id="from-date-filter"
              type="date"
              value={filters.from_date}
              onChange={(e) => setFilters((prev) => ({ ...prev, from_date: e.target.value }))}
              className="input"
            />
          </div>
          <div>
            <label className="label" htmlFor="to-date-filter">To Date</label>
            <input
              id="to-date-filter"
              type="date"
              value={filters.to_date}
              onChange={(e) => setFilters((prev) => ({ ...prev, to_date: e.target.value }))}
              className="input"
            />
          </div>
        </div>
      </div>

      {error && <ErrorMessage message={error} onRetry={() => loadEvents(pagination.page)} />}

      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-text-primary">
            Events <span className="text-xs font-normal text-text-muted">({pagination.total} total)</span>
          </h3>
        </div>

        {loading ? (
          <div className="space-y-3 animate-pulse">
            {[...Array(5)].map((_, i) => (
              <div key={i} className="h-11 bg-surface-200/60 rounded" />
            ))}
          </div>
        ) : events.length === 0 ? (
          <EmptyState
            title="No security events match your criteria"
            description="Adjust filters or process traffic through the detection engine to view logs."
            icon={Search}
          />
        ) : (
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Event ID</th>
                  <th scope="col">Timestamp</th>
                  <th scope="col">Status</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Source</th>
                  <th scope="col">Sequence</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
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

        {pagination.totalPages > 1 && (
          <div className="flex items-center justify-between pt-4 mt-4 border-t border-surface-200 text-xs text-text-secondary">
            <span>Page {pagination.page} of {pagination.totalPages}</span>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => loadEvents(pagination.page - 1)}
                disabled={!pagination.hasPrev}
                className="btn-ghost p-1.5"
                aria-label="Previous page"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => loadEvents(pagination.page + 1)}
                disabled={!pagination.hasNext}
                className="btn-ghost p-1.5"
                aria-label="Next page"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
