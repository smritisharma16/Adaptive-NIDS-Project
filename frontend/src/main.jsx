import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import { AuthProvider } from './context/AuthContext'
import { ThemeProvider } from './context/ThemeContext'
import './index.css'

// Pre-apply theme class to prevent flash of wrong theme (FOWT prevention)
const savedTheme = localStorage.getItem('cloudids_theme') || 'light'
const htmlEl = document.documentElement
if (savedTheme === 'dark') {
  htmlEl.classList.add('dark')
} else {
  // Ensure light theme is explicitly set for default/fallback case
  htmlEl.classList.add('light')
}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <BrowserRouter>
      <AuthProvider>
        <ThemeProvider>
          <App />
        </ThemeProvider>
      </AuthProvider>
    </BrowserRouter>
  </React.StrictMode>,
)