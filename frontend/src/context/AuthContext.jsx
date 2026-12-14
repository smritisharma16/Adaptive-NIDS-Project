import React, { createContext, useContext, useState, useEffect, useCallback } from 'react'
import { authApi, TOKEN_STORAGE_KEY, USER_STORAGE_KEY } from '../lib/api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem(USER_STORAGE_KEY)
      return saved ? JSON.parse(saved) : null
    } catch {
      return null
    }
  })
  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_STORAGE_KEY))
  const [checking, setChecking] = useState(Boolean(localStorage.getItem(TOKEN_STORAGE_KEY)))
  const [loginModalOpen, setLoginModalOpen] = useState(false)

  const clearSession = useCallback(() => {
    localStorage.removeItem(TOKEN_STORAGE_KEY)
    localStorage.removeItem(USER_STORAGE_KEY)
    setToken(null)
    setUser(null)
  }, [])

  useEffect(() => {
    const handleUnauthorized = () => {
      clearSession()
    }
    window.addEventListener('cloudids:unauthorized', handleUnauthorized)
    return () => window.removeEventListener('cloudids:unauthorized', handleUnauthorized)
  }, [clearSession])

  useEffect(() => {
    let active = true
    async function verifySession() {
      if (!token) {
        setChecking(false)
        return
      }
      try {
        const res = await authApi.me()
        if (active && res.data?.success) {
          setUser(res.data.data)
          localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(res.data.data))
        }
      } catch {
        if (active) clearSession()
      } finally {
        if (active) setChecking(false)
      }
    }
    verifySession()
    return () => {
      active = false
    }
  }, [token, clearSession])

  const login = async (email, password) => {
    const res = await authApi.login({ email, password })
    const { token: nextToken, user: nextUser } = res.data.data
    localStorage.setItem(TOKEN_STORAGE_KEY, nextToken)
    localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(nextUser))
    setToken(nextToken)
    setUser(nextUser)
    setLoginModalOpen(false)
    return nextUser
  }

  const logout = async () => {
    try {
      await authApi.logout()
    } catch {
      // Ignore network error on client logout
    } finally {
      clearSession()
    }
  }

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        checking,
        isAuthenticated: Boolean(token && user),
        isAdmin: user?.role === 'admin',
        login,
        logout,
        loginModalOpen,
        openLoginModal: () => setLoginModalOpen(true),
        closeLoginModal: () => setLoginModalOpen(false),
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used within AuthProvider')
  }
  return ctx
}
