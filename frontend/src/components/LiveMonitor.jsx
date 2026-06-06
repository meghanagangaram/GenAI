import { useState, useEffect, useRef } from 'react'

export default function LiveMonitor({ alerts }) {
  const [notifications, setNotifications] = useState([])
  const [paused, setPaused] = useState(false)
  const prevCount = useRef(alerts.length)
  const containerRef = useRef()

  useEffect(() => {
    if (paused) return
    const newAlerts = alerts.slice(0, prevCount.current ? undefined : 50)
    if (alerts.length > prevCount.current && prevCount.current > 0) {
      const diff = alerts.slice(0, alerts.length - prevCount.current)
      setNotifications(prev => [...diff, ...prev].slice(0, 100))
    } else if (alerts.length > 0 && prevCount.current === 0) {
      setNotifications(alerts.slice(0, 50))
    }
    prevCount.current = alerts.length
  }, [alerts, paused])

  useEffect(() => {
    if (containerRef.current && !paused) {
      containerRef.current.scrollTop = 0
    }
  }, [notifications, paused])

  const severityBar = (sev) => {
    const colors = { critical: 'bg-red-600', high: 'bg-orange-500', medium: 'bg-yellow-500', low: 'bg-green-500', info: 'bg-gray-500' }
    return <span className={`inline-block w-1.5 h-8 rounded-full ${colors[sev] || 'bg-gray-500'} mr-2`} />
  }

  return (
    <div className="bg-gray-950">
      <div className="flex items-center justify-between mb-4">
        <h2 className="text-xl font-semibold text-white flex items-center gap-2">
          <span className="w-3 h-3 rounded-full bg-green-500 animate-pulse" />
          Live Alert Feed
        </h2>
        <div className="flex items-center gap-3">
          <span className="text-sm text-gray-500">{alerts.length} total</span>
          <button
            onClick={() => setPaused(!paused)}
            className={`px-3 py-1 text-xs rounded-lg ${paused ? 'bg-yellow-600 text-white' : 'bg-gray-800 text-gray-400 hover:bg-gray-700'}`}
          >
            {paused ? '▶ Resume' : '⏸ Pause'}
          </button>
          <button
            onClick={() => setNotifications([])}
            className="px-3 py-1 text-xs bg-gray-800 text-gray-400 rounded-lg hover:bg-gray-700"
          >
            Clear
          </button>
        </div>
      </div>

      {notifications.length === 0 ? (
        <div className="text-center py-16 text-gray-600">
          <div className="text-4xl mb-3">📡</div>
          <p className="text-lg">Waiting for alerts...</p>
          <p className="text-sm mt-1">Upload and analyze a log file to see activity</p>
        </div>
      ) : (
        <div
          ref={containerRef}
          className="space-y-1.5 max-h-[600px] overflow-y-auto pr-2 font-mono text-sm"
        >
          {notifications.map((a, i) => (
            <div
              key={a.id || i}
              className="flex items-start p-2 rounded-lg bg-gray-900/50 hover:bg-gray-800/50 transition group"
            >
              {severityBar(a.severity || 'medium')}
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className={`text-xs font-medium px-1.5 py-0.5 rounded ${
                    a.threat_type === 'brute_force' ? 'bg-red-900/50 text-red-300' :
                    a.threat_type === 'exploitation' ? 'bg-orange-900/50 text-orange-300' :
                    a.threat_type === 'malware' ? 'bg-red-900/70 text-red-200' :
                    a.threat_type === 'dos_ddos' ? 'bg-yellow-900/50 text-yellow-300' :
                    a.threat_type === 'reconnaissance' ? 'bg-indigo-900/50 text-indigo-300' :
                    a.threat_type === 'scanning' ? 'bg-yellow-900/30 text-yellow-300' :
                    'bg-gray-800 text-gray-400'
                  }`}>{a.threat_type?.replace(/_/g, ' ')}</span>
                  {a.source_ip && <span className="text-gray-500 text-xs">{a.source_ip}</span>}
                  <span className="text-gray-600 text-xs ml-auto">
                    {Math.round(a.confidence_score * 100)}%
                  </span>
                </div>
                <p className="text-gray-500 text-xs mt-0.5 truncate">{a.explanation?.slice(0, 120)}</p>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
