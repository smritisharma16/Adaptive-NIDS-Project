import React from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuth } from './context/AuthContext'
import Layout from './components/Layout'
import { ProtectedRoute } from './components/ProtectedRoute'
import Overview from './pages/Overview'
import LiveMonitoring from './pages/LiveMonitoring'
import EventLogs from './pages/EventLogs'
import SecurityAlerts from './pages/SecurityAlerts'
import Analytics from './pages/Analytics'
import DetectionEngine from './pages/DetectionEngine'
import Configuration from './pages/Configuration'
import NotFound from './pages/NotFound'

function AuthAwareRedirect() {
  const { isAuthenticated } = useAuth()
  // Redirect to overview only when authenticated
  return isAuthenticated ? <Navigate to="/overview" replace /> : null
}

function App() {
  return (
    <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<AuthAwareRedirect />} />
          <Route
            path="overview"
            element={
              <ProtectedRoute>
                <Overview />
              </ProtectedRoute>
            }
          />
          <Route
            path="live"
            element={
              <ProtectedRoute>
                <LiveMonitoring />
              </ProtectedRoute>
            }
          />
          <Route
            path="events"
            element={
              <ProtectedRoute>
                <EventLogs />
              </ProtectedRoute>
            }
          />
          <Route
            path="alerts"
            element={
              <ProtectedRoute>
                <SecurityAlerts />
              </ProtectedRoute>
            }
          />
          <Route
            path="analytics"
            element={
              <ProtectedRoute>
                <Analytics />
              </ProtectedRoute>
            }
          />
          <Route
            path="engine"
            element={
              <ProtectedRoute>
                <DetectionEngine />
              </ProtectedRoute>
            }
          />
          <Route
            path="config"
            element={
              <ProtectedRoute allowedRoles={['admin']}>
                <Configuration />
              </ProtectedRoute>
            }
          />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
  )
}

export default App