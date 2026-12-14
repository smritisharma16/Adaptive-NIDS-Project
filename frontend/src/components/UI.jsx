import React from 'react'
import { Lock } from 'lucide-react'
import { classNames } from '../lib/utils'

export function StatCard({
  title,
  value,
  subtitle,
  icon: Icon,
  iconColor = 'primary',
  className = ''
}) {
  const iconColors = {
    primary: 'text-primary-700 bg-primary-50 border border-primary-100',
    secondary: 'text-secondary-600 bg-secondary-50 border border-secondary-100',
    warning: 'text-warning-600 bg-warning-50 border border-warning-100',
    danger: 'text-danger-600 bg-danger-50 border border-danger-100',
    success: 'text-success-600 bg-success-50 border border-success-100',
    muted: 'text-text-secondary bg-surface-200 border border-surface-300',
  }

  return (
    <div className={classNames('stat-card', className)}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-semibold uppercase tracking-wide text-text-muted">{title}</p>
          <p className="mt-1.5 text-2xl font-bold text-text-primary tabular-nums">{value}</p>
          {subtitle && (
            <p className="mt-1 text-xs text-text-secondary truncate">{subtitle}</p>
          )}
        </div>
        {Icon && (
          <div className={classNames('p-2.5 rounded-lg flex-shrink-0', iconColors[iconColor] || iconColors.primary)}>
            <Icon className="w-5 h-5" aria-hidden="true" />
          </div>
        )}
      </div>
    </div>
  )
}

export function LoadingSpinner({ size = 'md', className = '' }) {
  const sizeClasses = {
    sm: 'w-4 h-4 border-2',
    md: 'w-7 h-7 border-2',
    lg: 'w-10 h-10 border-4',
  }

  return (
    <div className={classNames('flex items-center justify-center', className)}>
      <div
        className={classNames(
          'animate-spin rounded-full border-surface-300 border-t-primary-700',
          sizeClasses[size] || sizeClasses.md
        )}
        role="status"
        aria-label="Loading"
      />
    </div>
  )
}

export function ErrorMessage({
  message = 'Unable to load requested data',
  onRetry,
  retryLabel = 'Retry',
  className = ''
}) {
  return (
    <div className={classNames('card text-center py-8', className)}>
      <h3 className="text-base font-semibold text-text-primary mb-1">Request Failed</h3>
      <p className="text-sm text-text-secondary mb-4">{message}</p>
      {onRetry && (
        <button type="button" onClick={onRetry} className="btn-secondary">
          {retryLabel}
        </button>
      )}
    </div>
  )
}

export function EmptyState({
  title = 'No data available',
  description,
  icon: Icon,
  action,
  actionLabel,
  className = ''
}) {
  return (
    <div className={classNames('border border-dashed border-surface-300 rounded-lg bg-surface-50/60 p-8 text-center', className)}>
      {Icon && (
        <div className="w-11 h-11 mx-auto mb-3 rounded-lg bg-surface-200 flex items-center justify-center">
          <Icon className="w-5 h-5 text-text-muted" aria-hidden="true" />
        </div>
      )}
      <h3 className="text-sm font-semibold text-text-primary mb-1">{title}</h3>
      {description && <p className="text-xs text-text-secondary max-w-md mx-auto mb-4">{description}</p>}
      {action && actionLabel && (
        <button type="button" onClick={action} className="btn-primary text-xs">
          {actionLabel}
        </button>
      )}
    </div>
  )
}

export function AuthRequiredCard({ title, description, onSignIn }) {
  return (
    <div className="card border-l-4 border-l-primary-700">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="p-2 rounded-lg bg-primary-50 text-primary-700 flex-shrink-0">
            <Lock className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-text-primary">{title || 'Operator Authentication Required'}</h3>
            <p className="text-xs text-text-secondary mt-1">
              {description || 'Sign in with an authenticated analyst or admin account to view and manage security records.'}
            </p>
          </div>
        </div>
        {onSignIn && (
          <button type="button" onClick={onSignIn} className="btn-primary text-xs flex-shrink-0">
            Sign In
          </button>
        )}
      </div>
    </div>
  )
}
