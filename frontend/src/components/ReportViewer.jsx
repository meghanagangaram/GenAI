import { useState, useEffect } from 'react'

const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'

export default function ReportViewer({ logId }) {
  const [html, setHtml] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!logId) return
    setLoading(true)
    setError('')
    const token = localStorage.getItem('token')
    if (!token) {
      setError('Not authenticated. Please log in.')
      setLoading(false)
      return
    }
    fetch(`${API_BASE}/analysis/report/${logId}`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => {
        if (!r.ok) throw new Error(r.status === 404 ? 'Log not found' : r.status === 401 ? 'Session expired' : `Server error (${r.status})`)
        return r.text()
      })
      .then((data) => {
        if (data && data.length > 0) setHtml(data)
        else setError('Report is empty. Analyze the log first.')
      })
      .catch((e) => setError(e.message || 'Failed to load report'))
      .finally(() => setLoading(false))
  }, [logId])

  const openInNewTab = () => {
    const token = localStorage.getItem('token')
    if (!token) return
    window.open(`${API_BASE}/analysis/report/${logId}?token=${encodeURIComponent(token)}`, '_blank')
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20">
        <div className="text-center">
          <div className="w-12 h-12 border-4 border-red-500/30 border-t-red-500 rounded-full animate-spin mx-auto mb-4" />
          <p className="text-gray-400">Generating report...</p>
        </div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="bg-gray-900 border border-red-800/50 rounded-xl p-8 text-center">
        <div className="text-4xl mb-3">⚠️</div>
        <h3 className="text-lg font-semibold text-red-400 mb-2">Report Error</h3>
        <p className="text-gray-400">{error}</p>
        <p className="text-gray-600 text-sm mt-4">Upload and analyze a log file first.</p>
      </div>
    )
  }

  if (!html) return null

  return (
    <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
      <div className="flex items-center justify-between px-4 py-3 border-b border-gray-800">
        <h3 className="text-sm font-medium text-gray-300">Report Preview</h3>
        <div className="flex gap-2">
          <button
            onClick={openInNewTab}
            className="px-4 py-1.5 bg-gray-700 text-white text-xs font-medium rounded-lg hover:bg-gray-600 transition"
          >
            Open in New Tab
          </button>
        </div>
      </div>
      <iframe srcDoc={html} className="w-full h-[600px]" title="Report" style={{ background: 'white' }} />
    </div>
  )
}
