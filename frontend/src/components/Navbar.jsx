import { useNavigate } from 'react-router-dom'
import { authAPI } from '../api/client'
import { useState, useEffect } from 'react'

export default function Navbar({ tab, onTabChange }) {
  const navigate = useNavigate()
  const [user, setUser] = useState('')

  useEffect(() => {
    (async () => {
      try {
        const { data } = await authAPI.me()
        setUser(data.username)
      } catch { /* ignore */ }
    })()
  }, [])

  const tabs = [
    { key: 'dashboard', label: 'Dashboard', icon: '📊' },
    { key: 'upload', label: 'Upload', icon: '📤' },
    { key: 'logs', label: 'Logs', icon: '📋' },
    { key: 'alerts', label: 'Alerts', icon: '🚨' },
    { key: 'live', label: 'Live', icon: '📡' },
  ]

  return (
    <nav className="bg-gray-900 border-b border-gray-800 sticky top-0 z-50">
      <div className="max-w-7xl mx-auto px-4">
        <div className="flex items-center justify-between h-16">
          <div className="flex items-center gap-6">
            <div className="flex items-center gap-2.5">
              <span className="text-2xl">🛡️</span>
              <div>
                <span className="text-base font-bold text-white">CyberAnalyzer</span>
                <span className="text-[10px] text-red-500 block leading-none">AI Security</span>
              </div>
            </div>
            <div className="flex gap-0.5">
              {tabs.map((t) => (
                <button
                  key={t.key}
                  onClick={() => onTabChange(t.key)}
                  className={`flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-sm font-medium transition-all ${
                    tab === t.key
                      ? 'bg-red-600 text-white shadow-lg shadow-red-600/30'
                      : 'text-gray-400 hover:text-white hover:bg-gray-800'
                  }`}
                >
                  <span className="text-base">{t.icon}</span>
                  {t.label}
                </button>
              ))}
            </div>
          </div>
          <div className="flex items-center gap-3">
            {user && (
              <div className="flex items-center gap-2">
                <div className="w-7 h-7 rounded-full bg-red-600 flex items-center justify-center text-xs font-bold text-white">
                  {user[0].toUpperCase()}
                </div>
                <span className="text-sm text-gray-400">{user}</span>
              </div>
            )}
            <button
              onClick={() => { navigate('/logout') }}
              className="text-sm text-gray-500 hover:text-red-400 transition px-2 py-1 rounded"
            >
              Logout
            </button>
          </div>
        </div>
      </div>
    </nav>
  )
}
