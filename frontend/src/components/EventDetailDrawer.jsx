import React from 'react'
import { X } from 'lucide-react'
import { useTheme } from '../context/ThemeContext'
import {
  formatDate,
  getDetectorStatusBadgeClass,
  getDetectorStatusLabel,
  getSeverityBadgeClass
} from '../lib/utils'

const CLASSIFICATION_LABELS = {
  DDOS_LIKE: 'DDoS-Like Traffic',
  PORT_SCAN_LIKE: 'Port Scan Activity',
  GENERAL_ANOMALY: 'General Anomaly',
}

export default function EventDetailDrawer({ event, onClose }) {
  if (!event) return null

  const features = [
    { key: 'packet_rate', label: 'Packet Rate (/s)' },
    { key: 'connection_rate', label: 'Connection Rate (/s)' },
    { key: 'port_diversity', label: 'Port Diversity' },
  ]

  const isAnomaly = ['DDOS_LIKE', 'PORT_SCAN_LIKE', 'GENERAL_ANOMALY'].includes(event.detector_status || '')
  const maxAbsZ = isAnomaly && Number.isFinite(event.max_z_score) ? Math.abs(event.max_z_score) : 0
  const triggeringFeature = features.find(({ key }) => {
    const z = event.z_scores?.[key]
    return Number.isFinite(z) && Math.abs(z) === maxAbsZ && maxAbsZ > 0
  })

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35"
      role="dialog"
      aria-modal="true"
      aria-labelledby="event-detail-title"
    >
      <div className="w-full max-w-xl bg-surface-100 h-full overflow-y-auto border-l border-surface-200 shadow-card-hover p-6 space-y-5">
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-surface-200">
          <div>
            <h2 id="event-detail-title" className="text-base font-semibold text-text-primary">
              Security Event Inspection
            </h2>
            <p className="text-xs font-mono text-text-muted mt-1 break-all">{event.event_id}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-text-muted hover:bg-surface-200 hover:text-text-primary"
            aria-label="Close event details"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className={getDetectorStatusBadgeClass(event.detector_status)}>
            {getDetectorStatusLabel(event.detector_status)}
          </span>
          <span className={getSeverityBadgeClass(event.severity)}>
            {event.severity?.toUpperCase()}
          </span>
          <span className={event.traffic_source === 'simulated' ? 'badge-warning' : 'badge-muted'}>
            Source: {event.traffic_source}
          </span>
          {event.processing_sequence && (
            <span className="badge-muted font-mono">Seq #{event.processing_sequence}</span>
          )}
        </div>

        {isAnomaly && (
          <div className="rounded-lg border-l-4 border-l-primary-700 bg-primary-50 border border-primary-100 p-3.5">
            <p className="text-xs font-semibold uppercase tracking-wide text-primary-700 mb-1">
              Classification Reason
            </p>
            <p className="text-sm font-medium text-text-primary mb-1">
              {CLASSIFICATION_LABELS[event.detector_status] || event.detector_status}
            </p>
            <p className="text-xs text-text-secondary">
              Triggering feature: {triggeringFeature ? triggeringFeature.label : 'N/A'}
              {triggeringFeature && Number.isFinite(event.z_scores?.[triggeringFeature.key])
                ? ` · Z-score: ${Number(event.z_scores[triggeringFeature.key]).toFixed(2)}`
                : ''}
            </p>
          </div>
        )}

        <div className="rounded-lg bg-surface-50 border border-surface-200 p-3.5">
          <p className="text-xs font-semibold uppercase tracking-wide text-text-muted mb-1">
            Detection Explanation
          </p>
          <p className="text-sm text-text-primary">{event.detection_explanation || 'No explanation recorded'}</p>
          {Array.isArray(event.correlated_features) && event.correlated_features.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {event.correlated_features.map((feat) => (
                <span key={feat} className="badge-high font-mono">{feat}</span>
              ))}
            </div>
          )}
        </div>

        <div>
          <h3 className="text-xs font-semibold uppercase tracking-wide text-text-muted mb-2">
            Adaptive Statistical Comparison
          </h3>
          <div className="border border-surface-200 rounded-lg overflow-hidden">
            <table className="table">
              <thead>
                <tr>
                  <th>Feature</th>
                  <th>Observed</th>
                  <th>Mean (μ)</th>
                  <th>Std Dev (σ)</th>
                  <th>Upper (T_upper)</th>
                  <th>Z-Score</th>
                </tr>
              </thead>
              <tbody>
                {features.map(({ key, label }) => {
                  const obs = event.observed_features?.[key]
                  const mean = event.rolling_baseline_means?.[key]
                  const stddev = event.standard_deviations?.[key]
                  const upper = event.thresholds_upper?.[key]
                  const z = event.z_scores?.[key]
                  const exceeded = Number.isFinite(obs) && Number.isFinite(upper) && upper > 0 && obs > upper
                  const isTriggering = triggeringFeature && triggeringFeature.key === key
                  return (
                    <tr key={key} className={isTriggering ? 'bg-primary-50/40' : ''}>
                      <td className={`text-xs font-medium text-text-primary ${isTriggering ? 'font-semibold' : ''}`}>{label}</td>
                      <td className={`text-xs font-mono ${exceeded ? 'text-danger-600 font-semibold' : ''} ${isTriggering ? 'font-semibold' : ''}`}>
                        {obs !== undefined ? Number(obs).toFixed(2) : '-'}
                      </td>
                      <td className={`text-xs font-mono ${isTriggering ? 'font-semibold' : ''}`}>
                        {mean !== undefined ? Number(mean).toFixed(2) : '-'}
                      </td>
                      <td className={`text-xs font-mono ${isTriggering ? 'font-semibold' : ''}`}>
                        {stddev !== undefined ? Number(stddev).toFixed(4) : '-'}
                      </td>
                      <td className={`text-xs font-mono ${isTriggering ? 'font-semibold' : ''}`}>
                        {upper !== undefined ? Number(upper).toFixed(2) : '-'}
                      </td>
                      <td className={`text-xs font-mono ${isTriggering ? 'font-semibold' : ''}`}>
                        {z !== undefined ? Number(z).toFixed(2) : '-'}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3 text-xs">
          <div className="bg-surface-50 border border-surface-200 rounded-lg p-3">
            <span className="text-text-muted block">Timestamp</span>
            <span className="font-medium text-text-primary mt-0.5 block">
              {event.timestamp ? formatDate(event.timestamp, { second: '2-digit' }) : 'N/A'}
            </span>
          </div>
          <div className="bg-surface-50 border border-surface-200 rounded-lg p-3">
            <span className="text-text-muted block">Max Z-Score</span>
            <span className="font-mono font-semibold text-text-primary mt-0.5 block">
              {event.max_z_score !== undefined ? Number(event.max_z_score).toFixed(3) : 'N/A'}
            </span>
          </div>
          <div className="bg-surface-50 border border-surface-200 rounded-lg p-3">
            <span className="text-text-muted block">Source Endpoint</span>
            <span className="font-mono text-text-primary mt-0.5 block">
              {event.source_ip || 'N/A'}{event.source_port ? `:${event.source_port}` : ''}
            </span>
          </div>
          <div className="bg-surface-50 border border-surface-200 rounded-lg p-3">
            <span className="text-text-muted block">Destination Endpoint</span>
            <span className="font-mono text-text-primary mt-0.5 block">
              {event.destination_ip || 'N/A'}{event.destination_port ? `:${event.destination_port}` : ''}
              {event.protocol ? ` (${event.protocol})` : ''}
            </span>
          </div>
        </div>
      </div>
    </div>
  )
}
