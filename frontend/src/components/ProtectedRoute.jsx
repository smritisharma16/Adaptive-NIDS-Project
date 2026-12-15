import React from 'react'
import { Navigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'

export function ProtectedRoute({ children, allowedRoles }) {
  const { isAuthenticated, user } = useAuth()

  // If not authenticated, redirect to home ("/").
  // Auth in this app is modal-based (Sign In button + LoginModal in Layout);
  // there is no /login route. The "/" index route is auth-aware
  // (AuthAwareRedirect in App.jsx), so this cannot loop.
  if (!isAuthenticated) {
    return <Navigate to="/" replace />
  }

  // If role-based access is required and user doesn't have the required role
  if (allowedRoles && !allowedRoles.includes(user.role)) {
    return <Navigate to="/overview" replace />
  }

  return children
}