import React from 'react'
import {
  classNames,
  formatNumber,
  formatDate,
  getDetectorStatusLabel,
  getDetectorStatusBadgeClass,
  getSeverityBadgeClass,
  getAlertStatusBadgeClass
} from '../lib/utils'

/**
 * Security Event row - displays a single event in a table
 */
export function EventRow({ event, onClick, isSelected = false }) {
  return (
    <tr
      onClick={onClick}
      className={classNames(
        'border-b border-surface-200 hover:bg-surface-50 transition-colors duration-150 cursor-pointer',
        isSelected && 'nidsy-highlight-primary',
      )}
    >
      <td className="px-4 py-3 text-xs font-mono text-text-primary whitespace-nowrap">
        {event.event_id ? `${event.event_id.substring(0, 14)}...` : 'N/A'}
      </td>
      <td className="px-4 py-3 text-xs text-text-secondary whitespace-nowrap">
        {event.timestamp ? formatDate(event.timestamp, {
          month: 'short',
          day: 'numeric',
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit'
        }) : 'N/A'}
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <span className={getDetectorStatusBadgeClass(event.detector_status)}>
          {getDetectorStatusLabel(event.detector_status)}
        </span>
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <span className={getSeverityBadgeClass(event.severity)}>
          {event.severity?.toUpperCase() || 'LOW'}
        </span>
      </td>
      <td className="px-4 py-3 text-xs text-text-secondary whitespace-nowrap">
        <span className={event.traffic_source === 'simulated' ? 'badge-warning' : 'badge-muted'}>
          {event.traffic_source || 'real'}
        </span>
      </td>
      <td className="px-4 py-3 text-xs font-mono text-text-muted whitespace-nowrap">
        #{event.processing_sequence || '-'}
      </td>
    </tr>
  )
}

/**
 * Alert row - displays a single alert in a table
 */
export function AlertRow({ alert, onStatusChange, onSelect, isSelected = false }) {
  const eventObj = alert.event_id && typeof alert.event_id === 'object' ? alert.event_id : null
  const eventLabel = eventObj?.event_id || (typeof alert.event_id === 'string' ? alert.event_id : 'N/A')

  return (
    <tr
      className={classNames(
        'border-b border-surface-200 hover:bg-surface-50 transition-colors duration-150',
        isSelected && 'nidsy-highlight-primary',
      )}
    >
      <td className="px-4 py-3 font-mono text-xs text-text-muted whitespace-nowrap">
        #{alert._id?.substring(0, 8) || '-'}
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <button
          type="button"
          onClick={() => onSelect?.(alert)}
          className="text-xs font-mono text-secondary-600 hover:underline text-left"
        >
          {eventLabel.substring(0, 16)}...
        </button>
        {eventObj?.detector_status && (
          <div className="mt-1">
            <span className={getDetectorStatusBadgeClass(eventObj.detector_status)}>
              {getDetectorStatusLabel(eventObj.detector_status)}
            </span>
          </div>
        )}
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        {eventObj?.severity ? (
          <span className={getSeverityBadgeClass(eventObj.severity)}>
            {eventObj.severity.toUpperCase()}
          </span>
        ) : (
          <span className="text-xs text-text-muted">N/A</span>
        )}
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <span className={getAlertStatusBadgeClass(alert.status)}>
          {alert.status?.replace(/_/g, ' ')?.toUpperCase() || 'NEW'}
        </span>
      </td>
      <td className="px-4 py-3 text-xs text-text-secondary whitespace-nowrap">
        {alert.createdAt ? formatDate(alert.createdAt) : 'N/A'}
      </td>
      <td className="px-4 py-3 text-xs text-text-secondary whitespace-nowrap">
        {alert.acknowledged_by || <span className="text-text-muted">Unassigned</span>}
      </td>
      <td className="px-4 py-3 whitespace-nowrap">
        <select
          aria-label={`Update status for alert ${alert._id}`}
          value={alert.status || 'new'}
          onChange={(e) => onStatusChange?.(alert._id, e.target.value)}
          className="input text-xs py-1 px-2 w-auto"
        >
          <option value="new">New</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False Positive</option>
        </select>
      </td>
    </tr>
  )
}

/**
 * Feature value display
 */
export function FeatureValue({ label, value, unit = '', threshold, isAnomaly = false }) {
  const formattedValue = value !== undefined && value !== null ? formatNumber(value) : 'N/A'

  return (
    <div className="bg-surface-50 border border-surface-200 rounded-lg p-3">
      <div className="text-xs text-text-muted mb-1">{label}</div>
      <div className="text-lg font-semibold tabular-nums text-text-primary">
        <span className={isAnomaly ? 'text-danger-600' : 'text-text-primary'}>
          {formattedValue}{unit}
        </span>
      </div>
      {threshold !== undefined && threshold !== null && (
        <div className="mt-1 text-xs text-text-muted font-mono">
          T_upper: {Number(threshold).toFixed(2)}{unit}
        </div>
      )}
    </div>
  )
}
