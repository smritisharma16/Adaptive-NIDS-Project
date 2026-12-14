import React from 'react'
import {
  LineChart,
  Line,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  Legend,
  BarChart,
  Bar,
  Cell,
  ReferenceLine,
} from 'recharts'
import { classNames } from '../lib/utils'

/**
 * Theme-aware chart colors
 * Light theme uses solid colors, dark theme uses brighter variants
 */
const getChartColors = (theme = 'light') => {
  if (theme === 'dark') {
    return {
      primary: '#5EEAD4',     // teal-400
      secondary: '#60A5FA',   // blue-400
      warning: '#FBBF24',     // amber-400
      danger: '#F87171',      // red-400
      success: '#4ADE80',     // green-400
      muted: '#94A3B8',       // slate-400
      low: '#4ADE80',
      medium: '#FBBF24',
      high: '#F87171',
      critical: '#EF4444',    // red-500
      ddos_like: '#F87171',
      port_scan: '#FBBF24',
      general_anomaly: '#60A5FA',
      grid: '#334155',
      axis: '#64748B',
      tooltipBg: '#1E293B',
      tooltipBorder: '#334155',
    }
  }
  return {
    primary: '#0F766E',
    secondary: '#2563EB',
    warning: '#D97706',
    danger: '#DC2626',
    success: '#16A34A',
    muted: '#94A3B8',
    low: '#16A34A',
    medium: '#D97706',
    high: '#DC2626',
    critical: '#991B1B',
    ddos_like: '#DC2626',
    port_scan: '#D97706',
    general_anomaly: '#2563EB',
    grid: '#E2E8F0',
    axis: '#64748B',
    tooltipBg: '#FFFFFF',
    tooltipBorder: '#CBD5E1',
  }
}

// Default colors for backwards compatibility
const CHART_COLORS = {
  primary: '#0F766E',
  secondary: '#2563EB',
  warning: '#D97706',
  danger: '#DC2626',
  success: '#16A34A',
  muted: '#94A3B8',
  low: '#16A34A',
  medium: '#D97706',
  high: '#DC2626',
  critical: '#991B1B',
  ddos_like: '#DC2626',
  port_scan: '#D97706',
  general_anomaly: '#2563EB',
}

function CustomTooltip({ active, payload, label }) {
  if (active && payload && payload.length) {
    return (
      <div className="bg-surface-100 border border-surface-200 rounded-lg shadow-card p-3">
        <p className="text-xs font-semibold text-text-primary mb-1.5">{label}</p>
        {payload.map((entry, index) => (
          <p key={index} className="text-xs text-text-secondary flex items-center gap-2 py-0.5">
            <span
              className="w-2.5 h-2.5 rounded-sm flex-shrink-0"
              style={{ backgroundColor: entry.color }}
            />
            <span>{entry.name}:</span>
            <span className="font-mono font-semibold text-text-primary">{entry.value}</span>
          </p>
        ))}
      </div>
    )
  }
  return null
}

/**
 * Timeline & Anomaly chart with theme-aware colors
 */
export function TimelineChart({ data, height = 280, className = '', theme = 'light' }) {
  const colors = getChartColors(theme)

  if (!data || data.length === 0) {
    return (
      <div className={classNames('flex items-center justify-center text-xs text-text-muted', className)} style={{ height }}>
        No timeline data recorded in selected window
      </div>
    )
  }

  return (
    <div className={classNames('w-full', className)} style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 10, right: 12, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={colors.grid} vertical={false} />
          <XAxis
            dataKey="name"
            tick={{ fill: colors.axis, fontSize: 11 }}
            axisLine={{ stroke: colors.grid }}
            tickLine={false}
            interval="preserveStartEnd"
          />
          <YAxis
            tick={{ fill: colors.axis, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
            tickFormatter={(value) => (value >= 1000 ? `${(value / 1000).toFixed(1)}k` : value)}
          />
          <Tooltip content={<CustomTooltip />} />
          <Legend wrapperStyle={{ fontSize: '12px' }} />
          <Area
            type="monotone"
            dataKey="normal"
            name="Normal / Warmup"
            stroke={colors.primary}
            strokeWidth={2}
            fill={colors.primary}
            fillOpacity={0.1}
            isAnimationActive={false}
          />
          <Area
            type="monotone"
            dataKey="anomalies"
            name="Anomalies"
            stroke={colors.danger}
            strokeWidth={2}
            fill={colors.danger}
            fillOpacity={0.12}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

/**
 * Horizontal bar chart for severity distribution
 */
export function SeverityBarChart({ data, height = 220, className = '', theme = 'light' }) {
  const colors = getChartColors(theme)

  const severityData = data
    ? [
        { name: 'Critical', value: data.critical || 0, color: colors.critical },
        { name: 'High', value: data.high || 0, color: colors.high },
        { name: 'Medium', value: data.medium || 0, color: colors.medium },
        { name: 'Low', value: data.low || 0, color: colors.low },
      ]
    : []

  const total = severityData.reduce((acc, d) => acc + d.value, 0)

  if (total === 0) {
    return (
      <div className={classNames('flex items-center justify-center text-xs text-text-muted', className)} style={{ height }}>
        No severity distribution data available
      </div>
    )
  }

  return (
    <div className={classNames('w-full', className)} style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={severityData} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 4 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={colors.grid} horizontal={false} />
          <XAxis
            type="number"
            tick={{ fill: colors.axis, fontSize: 11 }}
            axisLine={{ stroke: colors.grid }}
            tickLine={false}
            allowDecimals={false}
          />
          <YAxis
            type="category"
            dataKey="name"
            width={62}
            tick={{ fill: colors.axis, fontSize: 12 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip content={<CustomTooltip />} />
          <Bar dataKey="value" name="Events" radius={[0, 4, 4, 0]} barSize={20} isAnimationActive={false}>
            {severityData.map((entry, index) => (
              <Cell key={`sev-${index}`} fill={entry.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

/**
 * Horizontal bar chart for detection category comparison
 */
export function TypeBarChart({ data, height = 200, className = '', theme = 'light' }) {
  const colors = getChartColors(theme)

  const typeData = data
    ? [
        { name: 'DDoS-like', value: data.ddos_like || 0, color: colors.ddos_like },
        { name: 'Port Scan', value: data.port_scan || 0, color: colors.port_scan },
        { name: 'General Anomaly', value: data.general_anomaly || 0, color: colors.general_anomaly },
      ]
    : []

  const total = typeData.reduce((acc, d) => acc + d.value, 0)

  if (total === 0) {
    return (
      <div className={classNames('flex items-center justify-center text-xs text-text-muted', className)} style={{ height }}>
        No anomaly categories detected yet
      </div>
    )
  }

  return (
    <div className={classNames('w-full', className)} style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={typeData} layout="vertical" margin={{ top: 4, right: 16, left: 10, bottom: 4 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={colors.grid} horizontal={false} />
          <XAxis
            type="number"
            tick={{ fill: colors.axis, fontSize: 11 }}
            axisLine={{ stroke: colors.grid }}
            tickLine={false}
            allowDecimals={false}
          />
          <YAxis
            type="category"
            dataKey="name"
            width={110}
            tick={{ fill: colors.axis, fontSize: 12 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip content={<CustomTooltip />} />
          <Bar dataKey="value" name="Detections" radius={[0, 4, 4, 0]} barSize={20} isAnimationActive={false}>
            {typeData.map((entry, index) => (
              <Cell key={`type-${index}`} fill={entry.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

/**
 * Multi-line chart for live traffic features with optional adaptive upper thresholds
 */
export function FeatureStatsChart({ data, thresholds = null, height = 280, className = '', theme = 'light' }) {
  const colors = getChartColors(theme)

  if (!data || data.length === 0) {
    return (
      <div className={classNames('flex items-center justify-center text-xs text-text-muted', className)} style={{ height }}>
        No telemetry history available yet
      </div>
    )
  }

  return (
    <div className={classNames('w-full', className)} style={{ height }}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 10, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke={colors.grid} vertical={false} />
          <XAxis
            dataKey="timestamp"
            tick={{ fill: colors.axis, fontSize: 11 }}
            axisLine={{ stroke: colors.grid }}
            tickLine={false}
            tickFormatter={(value) => new Date(value).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
          />
          <YAxis
            tick={{ fill: colors.axis, fontSize: 11 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip
            content={<CustomTooltip />}
            labelFormatter={(value) => new Date(value).toLocaleString()}
          />
          <Legend wrapperStyle={{ fontSize: '12px' }} />
          {Number.isFinite(thresholds?.packet_rate) && thresholds.packet_rate > 0 && (
            <ReferenceLine
              y={thresholds.packet_rate}
              stroke={colors.danger}
              strokeDasharray="4 4"
              label={{ value: 'Packet T_upper', fill: colors.danger, fontSize: 10, position: 'insideTopRight' }}
            />
          )}
          <Line
            type="monotone"
            dataKey="packet_rate"
            stroke={colors.primary}
            strokeWidth={2}
            dot={{ r: 2 }}
            name="Packet Rate (/s)"
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="connection_rate"
            stroke={colors.secondary}
            strokeWidth={2}
            dot={{ r: 2 }}
            name="Connection Rate (/s)"
            isAnimationActive={false}
          />
          <Line
            type="monotone"
            dataKey="port_diversity"
            stroke={colors.warning}
            strokeWidth={2}
            dot={{ r: 2 }}
            name="Port Diversity"
            isAnimationActive={false}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}

export { CHART_COLORS, getChartColors }