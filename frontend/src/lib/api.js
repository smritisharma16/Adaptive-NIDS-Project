import axios from 'axios'

export const TOKEN_STORAGE_KEY = 'cloudids_token'
export const USER_STORAGE_KEY = 'cloudids_user'

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 30000,
  headers: {
    'Content-Type': 'application/json',
  },
})

api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY)
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      window.dispatchEvent(new CustomEvent('cloudids:unauthorized'))
    }
    return Promise.reject(error)
  }
)

// Health endpoint is at root level, not under /api/v1
// We use the interceptor-configured axios directly for this endpoint
const healthApi = axios.create({
  timeout: 5000,
  headers: { 'Content-Type': 'application/json' },
})
healthApi.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem(TOKEN_STORAGE_KEY)
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)
healthApi.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      window.dispatchEvent(new CustomEvent('cloudids:unauthorized'))
    }
    return Promise.reject(error)
  }
)

// Add convenience methods to the api object for direct use
api.getHealth = () => healthApi.get('/health')
api.getEngineHealth = () => healthApi.get('/health')

export const authApi = {
  login: (credentials) => api.post('/auth/login', credentials),
  me: () => api.get('/auth/me'),
  logout: () => api.post('/auth/logout'),
}

export const analyticsApi = {
  getSummary: () => api.get('/analytics/summary'),
  getTimeline: (hours = 24) => api.get('/analytics/timeline', { params: { hours } }),
  getSeverityDistribution: (hours) => api.get('/analytics/severity-distribution', { params: hours ? { hours } : {} }),
  getTypeDistribution: (hours) => api.get('/analytics/type-distribution', { params: hours ? { hours } : {} }),
  getFeatureStats: () => api.get('/analytics/feature-stats'),
  getHealth: () => healthApi.get('/health'),
  getEngineHealth: () => healthApi.get('/health'),
}

export const eventsApi = {
  listEvents: (params = {}) => api.get('/events', { params }),
  getEvent: (eventId) => api.get(`/events/${eventId}`),
  deleteEvents: (params = {}) => api.delete('/events', { params }),
}

export const alertsApi = {
  listAlerts: (params = {}) => api.get('/alerts', { params }),
  getAlerts: (params = {}) => api.get('/alerts', { params }),
  updateStatus: (alertId, status, resolution_notes) =>
    api.patch(`/alerts/${alertId}/status`, { status, ...(resolution_notes !== undefined ? { resolution_notes } : {}) }),
  addNote: (alertId, note) => api.patch(`/alerts/${alertId}/note`, { note }),
}

export const configApi = {
  getConfig: () => api.get('/config'),
  updateConfig: (config) => api.put('/config', config),
}

export const simulatorApi = {
  run: (mode, count) => api.post('/simulator/run', { mode, count }),
}

export default api
