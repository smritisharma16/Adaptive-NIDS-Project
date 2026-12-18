import React, { createContext, useContext, useState, useEffect } from 'react'

const ThemeContext = createContext(null)

const THEME_STORAGE_KEY = 'cloudids_theme'

export function ThemeProvider({ children }) {
  const [theme, setTheme] = useState(() => {
    // Try to get saved theme, default to 'light'
    if (typeof window !== 'undefined') {
      try {
        const saved = localStorage.getItem(THEME_STORAGE_KEY)
        return saved || 'light'
      } catch {
        return 'light'
      }
    }
    return 'light'
  })

  const resolvedTheme = theme

  useEffect(() => {
    const root = window.document.documentElement
    root.classList.remove('light', 'dark')
    root.classList.add(resolvedTheme)
    try {
      localStorage.setItem(THEME_STORAGE_KEY, resolvedTheme)
    } catch {
      // LocalStorage may not be available in all environments
    }
  }, [resolvedTheme])

  const toggleTheme = () => {
    setTheme(prev => prev === 'light' ? 'dark' : 'light')
  }

  const setThemeValue = (newTheme) => {
    setTheme(newTheme)
  }

  return (
    <ThemeContext.Provider
      value={{
        theme,
        resolvedTheme,
        toggleTheme,
        setTheme: setThemeValue
      }}
    >
      {children}
    </ThemeContext.Provider>
  )
}

export function useTheme() {
  const ctx = useContext(ThemeContext)
  if (!ctx) {
    throw new Error('useTheme must be used within ThemeProvider')
  }
  return ctx
}