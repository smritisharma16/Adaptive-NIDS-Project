import { Link } from 'react-router-dom'
import { useTheme } from '../context/ThemeContext'
import { Home, ArrowLeft, AlertTriangle } from 'lucide-react'

export default function NotFound() {
  const { theme } = useTheme()
  return (
    <div className="min-h-[65vh] flex items-center justify-center px-4">
      <div className="text-center max-w-md card p-8">
        <div className="inline-flex items-center justify-center w-14 h-14 rounded-lg bg-danger-50 border border-danger-200 text-danger-600 mb-4">
          <AlertTriangle className="w-7 h-7" aria-hidden="true" />
        </div>
        <h1 className="text-4xl font-bold text-text-primary mb-2">404</h1>
        <h2 className="text-base font-semibold text-text-secondary mb-2">Page Not Found</h2>
        <p className="text-xs text-text-muted mb-6">
          The requested dashboard route does not exist.
        </p>

        <div className="flex flex-col sm:flex-row gap-2.5 justify-center">
          <Link to="/overview" className="btn-primary text-xs">
            <Home className="w-3.5 h-3.5" aria-hidden="true" />
            Go to Overview
          </Link>
          <button
            type="button"
            onClick={() => window.history.back()}
            className="btn-secondary text-xs"
          >
            <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
            Go Back
          </button>
        </div>
      </div>
    </div>
  )
}
