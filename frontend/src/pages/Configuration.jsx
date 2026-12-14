import { useEffect, useState, useCallback } from 'react'
import { useTheme } from '../context/ThemeContext'
import { ErrorMessage, AuthRequiredCard } from '../components/UI'
import { configApi } from '../lib/api'
import { useAuth } from '../context/AuthContext'
import { classNames } from '../lib/utils'
import { Save, RefreshCw, AlertTriangle, Shield, Cpu } from 'lucide-react'

export default function Configuration() {
  const { theme } = useTheme()
  const { isAuthenticated, isAdmin, openLoginModal } = useAuth()
  const [config, setConfig] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [saving, setSaving] = useState(false)
  const [saveFeedback, setSaveFeedback] = useState(null)
  const [formData, setFormData] = useState({
    k_factor: 2.0,
    epsilon: 0.001,
    window_size: 60,
    warmup_observations: 30,
    severity_thresholds: {
      low_max_z: 2.0,
      medium_max_z: 4.0,
      high_max_z: 7.0,
    },
    desired_engine_state: 'running',
    desired_traffic_mode: 'normal',
  })
  const [formErrors, setFormErrors] = useState({})

  const loadConfig = useCallback(async () => {
    try {
      setLoading(true)
      setError(null)
      const res = await configApi.getConfig()
      const data = res.data.data
      setConfig(data)
      setFormData({
        k_factor: data.k_factor,
        epsilon: data.epsilon,
        window_size: data.window_size,
        warmup_observations: data.warmup_observations,
        severity_thresholds: {
          low_max_z: data.severity_thresholds?.low_max_z ?? 2.0,
          medium_max_z: data.severity_thresholds?.medium_max_z ?? 4.0,
          high_max_z: data.severity_thresholds?.high_max_z ?? 7.0,
        },
        desired_engine_state: data.desired_engine_state || 'running',
        desired_traffic_mode: data.desired_traffic_mode || 'normal',
      })
    } catch (err) {
      setError(err.message || 'Failed to load configuration')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadConfig()
  }, [loadConfig])

  const validateForm = () => {
    const errors = {}

    if (!Number.isFinite(formData.k_factor) || formData.k_factor < 0.5 || formData.k_factor > 5.0) {
      errors.k_factor = 'K-Factor must be between 0.5 and 5.0'
    }

    if (!Number.isFinite(formData.epsilon) || formData.epsilon < 0.0001 || formData.epsilon > 0.1) {
      errors.epsilon = 'Epsilon must be between 0.0001 and 0.1'
    }

    if (!Number.isInteger(formData.window_size) || formData.window_size < 10 || formData.window_size > 3600) {
      errors.window_size = 'Window size must be an integer between 10 and 3600'
    }

    if (!Number.isInteger(formData.warmup_observations) || formData.warmup_observations < 10 || formData.warmup_observations > 100) {
      errors.warmup_observations = 'Warmup observations must be an integer between 10 and 100'
    }

    const { low_max_z, medium_max_z, high_max_z } = formData.severity_thresholds
    if (
      !Number.isFinite(low_max_z) ||
      !Number.isFinite(medium_max_z) ||
      !Number.isFinite(high_max_z) ||
      low_max_z <= 0 ||
      !(low_max_z < medium_max_z && medium_max_z < high_max_z)
    ) {
      errors.thresholds = 'Thresholds must satisfy: 0 < low_max_z < medium_max_z < high_max_z'
    }

    setFormErrors(errors)
    return Object.keys(errors).length === 0
  }

  const handleChange = (field, value) => {
    setFormData((prev) => ({ ...prev, [field]: value }))
    if (formErrors[field]) {
      setFormErrors((prev) => ({ ...prev, [field]: '' }))
    }
  }

  const handleThresholdChange = (key, value) => {
    setFormData((prev) => ({
      ...prev,
      severity_thresholds: { ...prev.severity_thresholds, [key]: value }
    }))
    if (formErrors.thresholds) {
      setFormErrors((prev) => ({ ...prev, thresholds: '' }))
    }
  }

  const handleSave = async (e) => {
    e.preventDefault()
    if (!validateForm()) return

    try {
      setSaving(true)
      setSaveFeedback(null)
      const res = await configApi.updateConfig(formData)
      const updated = res.data.data
      setConfig(updated)
      const synced = updated?.engine_sync?.synced
      setSaveFeedback({
        type: 'success',
        text: synced
          ? 'Configuration persisted to MongoDB and synchronized live with the C++ detection engine.'
          : 'Configuration persisted to MongoDB (will apply on next engine startup).'
      })
    } catch (err) {
      const msg = err.response?.data?.error?.message || err.message || 'Failed to save configuration'
      setSaveFeedback({ type: 'error', text: msg })
    } finally {
      setSaving(false)
    }
  }

  const handleReset = () => {
    if (!config) return
    setFormData({
      k_factor: config.k_factor,
      epsilon: config.epsilon,
      window_size: config.window_size,
      warmup_observations: config.warmup_observations,
      severity_thresholds: {
        low_max_z: config.severity_thresholds?.low_max_z ?? 2.0,
        medium_max_z: config.severity_thresholds?.medium_max_z ?? 4.0,
        high_max_z: config.severity_thresholds?.high_max_z ?? 7.0,
      },
      desired_engine_state: config.desired_engine_state || 'running',
      desired_traffic_mode: config.desired_traffic_mode || 'normal',
    })
    setFormErrors({})
    setSaveFeedback(null)
  }

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="card h-48 animate-pulse bg-surface-200/40" />
        <div className="card h-48 animate-pulse bg-surface-200/40" />
      </div>
    )
  }

  if (error) {
    return <ErrorMessage message={error} onRetry={loadConfig} />
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-text-primary">Detection Configuration</h2>
          <p className="text-sm text-text-secondary mt-0.5">
            Tune statistical thresholds, rolling window size, warm-up rules, and severity z-score boundaries
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button type="button" onClick={handleReset} className="btn-secondary text-xs" disabled={saving}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            Revert Changes
          </button>
          <button
            type="button"
            onClick={handleSave}
            className="btn-primary text-xs"
            disabled={saving || !isAdmin}
          >
            <Save className="w-3.5 h-3.5" aria-hidden="true" />
            {saving ? 'Syncing...' : 'Save & Sync Engine'}
          </button>
        </div>
      </div>

      {!isAuthenticated && (
        <AuthRequiredCard
          title="Read-only preview — Admin sign-in required to save"
          description="Configuration parameters are readable for inspection. Sign in as an administrator to persist and synchronize changes with the C++ engine."
          onSignIn={openLoginModal}
        />
      )}

      {isAuthenticated && !isAdmin && (
        <div className="rounded-lg border border-warning-200 bg-warning-50 px-4 py-3 text-xs text-warning-700">
          Your account has <span className="font-semibold">analyst</span> permissions. Admin permissions are required to update engine configuration.
        </div>
      )}

      {saveFeedback && (
        <div
          className={classNames(
            'rounded-lg border px-4 py-3 text-xs',
            saveFeedback.type === 'success'
              ? 'bg-success-50 border-success-200 text-success-700'
              : 'bg-danger-50 border-danger-200 text-danger-700'
          )}
        >
          {saveFeedback.text}
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-6">
        <div className="card">
          <h3 className="text-sm font-semibold text-text-primary mb-1 flex items-center gap-2">
            <Shield className="w-4 h-4 text-primary-700" aria-hidden="true" />
            Adaptive Baseline Parameters
          </h3>
          <p className="text-xs text-text-muted mb-5">
            Synchronized directly to the C++ detection engine (`--k`, `--epsilon`, `--window`, `--warmup` and live CONFIGURE)
          </p>

          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label className="label" htmlFor="k_factor">K-Factor (0.5 – 5.0)</label>
              <input
                type="number"
                id="k_factor"
                step="0.1"
                min="0.5"
                max="5.0"
                value={formData.k_factor}
                onChange={(e) => handleChange('k_factor', parseFloat(e.target.value))}
                disabled={!isAdmin}
                className={classNames('input', formErrors.k_factor && 'border-danger-500')}
              />
              {formErrors.k_factor && <p className="mt-1 text-xs text-danger-600">{formErrors.k_factor}</p>}
              <p className="mt-1 text-xs text-text-muted">Multiplier σ in T = μ ± kσ</p>
            </div>

            <div>
              <label className="label" htmlFor="epsilon">Epsilon Floor (0.0001 – 0.1)</label>
              <input
                type="number"
                id="epsilon"
                step="0.0001"
                min="0.0001"
                max="0.1"
                value={formData.epsilon}
                onChange={(e) => handleChange('epsilon', parseFloat(e.target.value))}
                disabled={!isAdmin}
                className={classNames('input', formErrors.epsilon && 'border-danger-500')}
              />
              {formErrors.epsilon && <p className="mt-1 text-xs text-danger-600">{formErrors.epsilon}</p>}
              <p className="mt-1 text-xs text-text-muted">Minimum σ floor for constant traffic</p>
            </div>

            <div>
              <label className="label" htmlFor="window_size">Window Size (10 – 3600)</label>
              <input
                type="number"
                id="window_size"
                min="10"
                max="3600"
                value={formData.window_size}
                onChange={(e) => handleChange('window_size', parseInt(e.target.value, 10))}
                disabled={!isAdmin}
                className={classNames('input', formErrors.window_size && 'border-danger-500')}
              />
              {formErrors.window_size && <p className="mt-1 text-xs text-danger-600">{formErrors.window_size}</p>}
              <p className="mt-1 text-xs text-text-muted">Rolling observation capacity</p>
            </div>

            <div>
              <label className="label" htmlFor="warmup_observations">Warm-up Count (10 – 100)</label>
              <input
                type="number"
                id="warmup_observations"
                min="10"
                max="100"
                value={formData.warmup_observations}
                onChange={(e) => handleChange('warmup_observations', parseInt(e.target.value, 10))}
                disabled={!isAdmin}
                className={classNames('input', formErrors.warmup_observations && 'border-danger-500')}
              />
              {formErrors.warmup_observations && (
                <p className="mt-1 text-xs text-danger-600">{formErrors.warmup_observations}</p>
              )}
              <p className="mt-1 text-xs text-text-muted">Clean samples before detection</p>
            </div>
          </div>
        </div>

        <div className="card">
          <h3 className="text-sm font-semibold text-text-primary mb-1 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-warning-600" aria-hidden="true" />
            Severity Grading Boundaries (Z-Score Cutoffs)
          </h3>
          <p className="text-xs text-text-muted mb-5">
            Anomalies with max |z| above high_max_z are graded Critical; must satisfy low_max_z &lt; medium_max_z &lt; high_max_z
          </p>

          <div className="grid grid-cols-1 gap-5 sm:grid-cols-3">
            <div>
              <label className="label" htmlFor="low_max_z">Low Max Z-Score</label>
              <input
                type="number"
                id="low_max_z"
                step="0.1"
                min="0.1"
                value={formData.severity_thresholds.low_max_z}
                onChange={(e) => handleThresholdChange('low_max_z', parseFloat(e.target.value))}
                disabled={!isAdmin}
                className={classNames('input', formErrors.thresholds && 'border-danger-500')}
              />
            </div>
            <div>
              <label className="label" htmlFor="medium_max_z">Medium Max Z-Score</label>
              <input
                type="number"
                id="medium_max_z"
                step="0.1"
                min="0.2"
                value={formData.severity_thresholds.medium_max_z}
                onChange={(e) => handleThresholdChange('medium_max_z', parseFloat(e.target.value))}
                disabled={!isAdmin}
                className={classNames('input', formErrors.thresholds && 'border-danger-500')}
              />
            </div>
            <div>
              <label className="label" htmlFor="high_max_z">High Max Z-Score (&gt; Critical)</label>
              <input
                type="number"
                id="high_max_z"
                step="0.1"
                min="0.3"
                value={formData.severity_thresholds.high_max_z}
                onChange={(e) => handleThresholdChange('high_max_z', parseFloat(e.target.value))}
                disabled={!isAdmin}
                className={classNames('input', formErrors.thresholds && 'border-danger-500')}
              />
            </div>
          </div>
          {formErrors.thresholds && <p className="mt-2 text-xs text-danger-600">{formErrors.thresholds}</p>}
        </div>

        <div className="card">
          <h3 className="text-sm font-semibold text-text-primary mb-1 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-secondary-600" aria-hidden="true" />
            Operational Mode Defaults
          </h3>
          <p className="text-xs text-text-muted mb-5">
            Desired state and telemetry mode metadata persisted in DetectionConfig
          </p>

          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2">
            <div>
              <label className="label" htmlFor="desired_engine_state">Desired Engine State</label>
              <select
                id="desired_engine_state"
                value={formData.desired_engine_state}
                onChange={(e) => handleChange('desired_engine_state', e.target.value)}
                disabled={!isAdmin}
                className="input"
              >
                <option value="running">Running</option>
                <option value="paused">Paused</option>
                <option value="stopped">Stopped</option>
              </select>
            </div>
            <div>
              <label className="label" htmlFor="desired_traffic_mode">Desired Traffic Mode</label>
              <select
                id="desired_traffic_mode"
                value={formData.desired_traffic_mode}
                onChange={(e) => handleChange('desired_traffic_mode', e.target.value)}
                disabled={!isAdmin}
                className="input"
              >
                <option value="normal">Normal</option>
                <option value="ddos_simulation">DDoS Simulation</option>
                <option value="port_scan_simulation">Port Scan Simulation</option>
              </select>
            </div>
          </div>
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <button type="button" onClick={handleReset} className="btn-secondary text-xs" disabled={saving}>
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            Revert Changes
          </button>
          <button type="submit" className="btn-primary text-xs" disabled={saving || !isAdmin}>
            <Save className="w-3.5 h-3.5" aria-hidden="true" />
            {saving ? 'Syncing...' : 'Save & Sync Engine'}
          </button>
        </div>
      </form>
    </div>
  )
}
