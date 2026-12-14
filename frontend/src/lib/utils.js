/**
 * Format a date for display
 */
export function formatDate(dateString, options = {}) {
  const defaultOptions = {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    ...options,
  }
  return new Date(dateString).toLocaleDateString('en-US', defaultOptions)
}

/**
 * Format a date for relative time (e.g., "2 minutes ago")
 */
export function formatRelativeTime(dateString) {
  const now = new Date()
  const date = new Date(dateString)
  const diffMs = now - date
  const diffSecs = Math.floor(diffMs / 1000)
  const diffMins = Math.floor(diffSecs / 60)
  const diffHours = Math.floor(diffMins / 60)
  const diffDays = Math.floor(diffHours / 24)

  if (diffSecs < 60) return 'Just now'
  if (diffMins < 60) return `${diffMins}m ago`
  if (diffHours < 24) return `${diffHours}h ago`
  if (diffDays < 7) return `${diffDays}d ago`
  return formatDate(dateString, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

/**
 * Format a number with commas
 */
export function formatNumber(num) {
  if (num === null || num === undefined) return '0'
  return new Intl.NumberFormat().format(num)
}

/**
 * Format a number compactly (e.g., 1.2K, 3.4M)
 */
export function formatCompactNumber(num) {
  if (num === null || num === undefined) return '0'
  return new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 }).format(num)
}

/**
 * Get severity badge class
 */
export function getSeverityBadgeClass(severity) {
  const classes = {
    low: 'badge-low',
    medium: 'badge-medium',
    high: 'badge-high',
    critical: 'badge-critical',
  }
  return classes[severity?.toLowerCase()] || 'badge-low'
}

/**
 * Get detector status badge class
 */
export function getDetectorStatusBadgeClass(status) {
  const classes = {
    WARMUP: 'badge-warmup',
    NORMAL: 'badge-normal',
    DDOS_LIKE: 'badge-ddos',
    PORT_SCAN_LIKE: 'badge-portscan',
    GENERAL_ANOMALY: 'badge-anomaly',
  }
  return classes[status] || 'badge-normal'
}

/**
 * Get human-readable detector status
 */
export function getDetectorStatusLabel(status) {
  const labels = {
    WARMUP: 'Warmup',
    NORMAL: 'Normal',
    DDOS_LIKE: 'DDoS-like',
    PORT_SCAN_LIKE: 'Port Scan',
    GENERAL_ANOMALY: 'Anomaly',
  }
  return labels[status] || status
}

/**
 * Get alert status badge class
 */
export function getAlertStatusBadgeClass(status) {
  const classes = {
    new: 'badge-medium',
    acknowledged: 'badge-secondary',
    investigating: 'badge-warning',
    resolved: 'badge-success',
    false_positive: 'badge-muted',
  }
  return classes[status] || 'badge-medium'
}

/**
 * Truncate text with ellipsis
 */
export function truncate(text, maxLength = 50) {
  if (!text) return ''
  if (text.length <= maxLength) return text
  return text.slice(0, maxLength) + '...'
}

/**
 * Debounce function
 */
export function debounce(func, wait) {
  let timeout
  return function executedFunction(...args) {
    const later = () => {
      clearTimeout(timeout)
      func(...args)
    }
    clearTimeout(timeout)
    timeout = setTimeout(later, wait)
  }
}

/**
 * Generate a unique ID
 */
export function generateId() {
  return Math.random().toString(36).substr(2, 9)
}

/**
 * Classnames utility
 */
export function classNames(...classes) {
  return classes.filter(Boolean).join(' ')
}