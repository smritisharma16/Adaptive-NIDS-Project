import React, { useState, useEffect, useContext } from 'react'
import { Outlet, NavLink, useLocation } from 'react-router-dom'
import {
  LayoutDashboard,
  Activity,
  ListChecks,
  AlertTriangle,
  BarChart3,
  Cpu,
  Settings,
  Menu,
  Shield,
  ChevronDown,
  User,
  LogOut,
  LogIn,
  Moon,
  Sun
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import api from '../lib/api'
import LoginModal from './LoginModal'
import { useTheme } from '../context/ThemeContext'
import { NIDSyProvider, NIDSyContext } from '../context/NIDSyContext'
import NIDSyFloatingCompanion from './NIDSyFloatingCompanion'
import NIDSyChatPanel from './NIDSyChatPanel'
import '../components/NIDSyCharacter.css'

const navigation = [
  { name: 'Overview', href: '/overview', icon: LayoutDashboard },
  { name: 'Live Monitoring', href: '/live', icon: Activity },
  { name: 'Security Alerts', href: '/alerts', icon: AlertTriangle },
  { name: 'Analytics', href: '/analytics', icon: BarChart3 },
  { name: 'Detection Engine', href: '/engine', icon: Cpu },
  { name: 'Configuration', href: '/config', icon: Settings },
  { name: 'Event Logs', href: '/events', icon: ListChecks },
]

function LayoutContent() {
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [userMenuOpen, setUserMenuOpen] = useState(false)
  const [health, setHealth] = useState(null)
  const location = useLocation()
  const { user, isAuthenticated, logout, openLoginModal } = useAuth()
  const { theme, toggleTheme } = useTheme()
  const { state: nidsyState, refreshEngineHealth, refreshAlerts } = useContext(NIDSyContext)

  useEffect(() => {
    let active = true
    async function checkHealth() {
      try {
        const res = await api.getHealth()
        if (active) setHealth(res.data)
      } catch {
        if (active) setHealth({ status: 'offline', database: 'disconnected', engine: { ready: false } })
      }
    }
    checkHealth()
    const interval = setInterval(checkHealth, 10000)
    return () => {
      active = false
      clearInterval(interval)
    }
  }, [])

  const engineOnline = Boolean(health?.engine?.ready && health?.database === 'connected')

  // Sync NIDSy context with engine health
  useEffect(() => {
    if (nidsyState.isAuthenticated && health) {
      refreshEngineHealth()
      refreshAlerts()
    }
  }, [health, nidsyState.isAuthenticated, refreshEngineHealth, refreshAlerts])

  return (
    <div className="min-h-screen bg-surface-50 text-text-primary">
      <LoginModal />

      {sidebarOpen && (
        <div
          className="fixed inset-0 z-40 theme-backdrop lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-surface-100 border-r border-surface-200 transform transition-transform duration-200 ease-out lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
        aria-label="Main navigation"
      >
        <div className="flex flex-col h-full">
          <div className="flex items-center gap-3 px-5 py-4 border-b border-surface-200">
            <div className="p-2 rounded-lg nidsy-icon-badge">
              <Shield className="w-6 h-6 text-primary-700 dark:text-primary-300" aria-hidden="true" />
            </div>
            <div>
              <span className="block text-base font-bold text-text-primary tracking-tight">Cloud IDS</span>
              <span className="block text-xs text-text-muted">Adaptive Detection</span>
            </div>
          </div>

          <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto" aria-label="Main">
            <ul className="space-y-1" role="list">
              {navigation.map((item) => {
                const Icon = item.icon
                const isActive = location.pathname === item.href
                return (
                  <li key={item.name}>
                    <NavLink
                      to={item.href}
                      className={`sidebar-link ${isActive ? 'sidebar-link-active' : ''}`}
                      aria-current={isActive ? 'page' : undefined}
                      onClick={() => setSidebarOpen(false)}
                    >
                      <Icon className="w-4 h-4 flex-shrink-0" aria-hidden="true" />
                      {item.name}
                    </NavLink>
                  </li>
                )
              })}
            </ul>
          </nav>

          <div className="p-4 border-t border-surface-200">
            <div className="flex items-center justify-between text-xs text-text-muted">
              <span>Statistical Engine</span>
              <span className="font-mono">v2.0</span>
            </div>
          </div>
        </div>
      </aside>

      <div className="lg:pl-64">
        <header className="sticky top-0 z-30 bg-surface-100 border-b border-surface-200">
          <div className="flex items-center justify-between h-14 px-4 sm:px-6 lg:px-8">
            <div className="flex items-center gap-3">
              <button
                className="lg:hidden p-2 rounded-lg text-text-secondary hover:bg-surface-200 hover:text-text-primary"
                onClick={() => setSidebarOpen(true)}
                aria-label="Open navigation menu"
                aria-expanded={sidebarOpen}
              >
                <Menu className="w-5 h-5" aria-hidden="true" />
              </button>

              <h1 className="text-sm font-semibold text-text-primary">
                {navigation.find(n => location.pathname === n.href)?.name || 'Dashboard'}
              </h1>
            </div>

            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={toggleTheme}
                className="p-2 rounded-lg text-text-secondary hover:bg-surface-200 hover:text-text-primary focus:outline-none focus:ring-2 focus:ring-primary-500"
                aria-label="Toggle theme"
                aria-pressed={theme === 'dark'}
                title="Toggle light/dark mode"
              >
                {theme === 'dark' ? (
                  <Sun className="w-5 h-5" aria-hidden="true" />
                ) : (
                  <Moon className="w-5 h-5" aria-hidden="true" />
                )}
              </button>

              <div
                className={`hidden sm:inline-flex items-center gap-2 px-2.5 py-1 rounded-md border text-xs font-medium ${
                  engineOnline
                    ? 'bg-success-50 text-success-700 border-success-200'
                    : 'bg-warning-50 text-warning-700 border-warning-200'
                }`}
                title="C++ Engine and MongoDB connectivity"
              >
                <span
                  className={`w-2 h-2 rounded-full ${
                    engineOnline ? 'bg-success-600 animate-pulse' : 'bg-warning-600'
                  }`}
                />
                <span>
                  {engineOnline
                    ? `Engine Online · Seq #${health?.engine?.next_sequence ?? 0}`
                    : health
                      ? 'Engine Degraded'
                      : 'Checking Engine'}
                </span>
              </div>

              {isAuthenticated ? (
                <div className="relative">
                  <button
                    type="button"
                    className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg border border-surface-200 text-text-secondary hover:bg-surface-50 hover:text-text-primary"
                    onClick={() => setUserMenuOpen(!userMenuOpen)}
                    aria-expanded={userMenuOpen}
                    aria-haspopup="true"
                    aria-label="User menu"
                  >
                    <div className="w-6 h-6 rounded-md nidsy-icon-badge flex items-center justify-center">
                      <User className="w-3.5 h-3.5 text-primary-700 dark:text-primary-300" aria-hidden="true" />
                    </div>
                    <span className="hidden sm:block text-xs font-medium text-text-primary">
                      {user?.username}
                    </span>
                    <span className="hidden md:inline-block px-1.5 py-0.5 rounded bg-surface-200 text-[10px] font-semibold uppercase text-text-secondary">
                      {user?.role}
                    </span>
                    <ChevronDown className="w-3.5 h-3.5 text-text-muted" aria-hidden="true" />
                  </button>

                  {userMenuOpen && (
                    <>
                      <div
                        className="fixed inset-0 z-40"
                        onClick={() => setUserMenuOpen(false)}
                        aria-hidden="true"
                      />
                      <div className="absolute right-0 mt-2 w-56 bg-surface-100 rounded-lg shadow-card-hover border border-surface-200 py-1 z-50">
                        <div className="px-4 py-2.5 border-b border-surface-200">
                          <p className="text-xs font-semibold text-text-primary">{user?.username}</p>
                          <p className="text-xs text-text-muted truncate">{user?.email}</p>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            setUserMenuOpen(false)
                            logout()
                          }}
                          className="w-full flex items-center gap-2 px-4 py-2 text-xs font-medium text-danger-600 hover:bg-danger-50"
                        >
                          <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                          Sign out
                        </button>
                      </div>
                    </>
                  )}
                </div>
              ) : (
                <button
                  type="button"
                  onClick={openLoginModal}
                  className="btn-primary py-1.5 px-3 text-xs"
                >
                  <LogIn className="w-3.5 h-3.5" aria-hidden="true" />
                  Sign In
                </button>
              )}
            </div>
          </div>
        </header>

        <main key={location.pathname} className="p-4 sm:p-6 lg:p-8 page-enter" role="main">
          <Outlet />
        </main>
      </div>

      {/* NIDSy Floating Companion & Chat Panel */}
      <NIDSyFloatingCompanion />
      <NIDSyChatPanel />
    </div>
  )
}

export default function Layout() {
  return (
    <NIDSyProvider>
      <LayoutContent />
    </NIDSyProvider>
  )
}
