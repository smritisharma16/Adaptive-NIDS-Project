import React, { useState } from 'react'
import { Shield, X, Lock } from 'lucide-react'
import { useAuth } from '../context/AuthContext'

export default function LoginModal() {
  const { loginModalOpen, closeLoginModal, login } = useAuth()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  if (!loginModalOpen) return null

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    try {
      setSubmitting(true)
      await login(email.trim(), password)
      setEmail('')
      setPassword('')
    } catch (err) {
      setError(err.response?.data?.error?.message || 'Authentication failed. Check your credentials.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center theme-backdrop p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="login-modal-title"
    >
      <div className="w-full max-w-md bg-surface-100 rounded-lg border border-surface-200 shadow-card-hover p-6">
        <div className="flex items-center justify-between pb-4 border-b border-surface-200">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg nidsy-icon-badge text-primary-700 dark:text-primary-300">
              <Shield className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 id="login-modal-title" className="text-base font-semibold text-text-primary">
                Operator Sign In
              </h2>
              <p className="text-xs text-text-muted">Authenticate to manage alerts, events, and configuration</p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeLoginModal}
            className="p-1.5 rounded-lg text-text-muted hover:bg-surface-200 hover:text-text-primary"
            aria-label="Close sign in dialog"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          {error && (
            <div className="rounded-lg border border-danger-200 bg-danger-50 px-3 py-2 text-xs text-danger-700">
              {error}
            </div>
          )}

          <div>
            <label htmlFor="login-email" className="label">Email or Username</label>
            <input
              id="login-email"
              type="text"
              required
              autoComplete="username"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@cloudids.local"
              className="input"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="label">Password</label>
            <input
              id="login-password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
              className="input"
            />
          </div>

          <div className="rounded-lg bg-surface-50 border border-surface-200 px-3 py-2 text-xs text-text-secondary">
            Default local dev admin: <span className="font-mono text-text-primary">admin@cloudids.local</span> / <span className="font-mono text-text-primary">Admin@12345</span>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={closeLoginModal} className="btn-secondary">
              Cancel
            </button>
            <button type="submit" disabled={submitting} className="btn-primary">
              <Lock className="w-4 h-4" aria-hidden="true" />
              {submitting ? 'Signing in...' : 'Sign In'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
