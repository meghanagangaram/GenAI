import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import Navbar from '../components/Navbar'
import Dashboard from '../components/Dashboard'
import UploadLog from '../components/UploadLog'
import LogTable from '../components/LogTable'
import AlertsTable from '../components/AlertsTable'
import LiveMonitor from '../components/LiveMonitor'
import ThreatDetails from '../components/ThreatDetails'
import { logsAPI, analysisAPI } from '../api/client'
import toast from 'react-hot-toast'

export default function DashboardPage() {
  const navigate = useNavigate()
  const [tab, setTab] = useState('dashboard')
  const [logs, setLogs] = useState([])
  const [alerts, setAlerts] = useState([])
  const [stats, setStats] = useState(null)
  const [selectedAlert, setSelectedAlert] = useState(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const [analyzing, setAnalyzing] = useState(null)

  const fetchData = async () => {
    try {
      const [logsRes, alertsRes, statsRes] = await Promise.all([
        logsAPI.list(),
        analysisAPI.alerts(),
        analysisAPI.stats(),
      ])
      setLogs(logsRes.data)
      setAlerts(alertsRes.data)
      setStats(statsRes.data)
    } catch { /* handled by interceptor */ }
  }

  useEffect(() => { fetchData() }, [refreshKey])

  useEffect(() => {
    if (tab === 'live') {
      const interval = setInterval(() => {
        analysisAPI.alerts().then(r => setAlerts(r.data)).catch(() => {})
        analysisAPI.stats().then(r => setStats(r.data)).catch(() => {})
      }, 5000)
      return () => clearInterval(interval)
    }
  }, [tab])

  const handleAnalyze = async (logId) => {
    setAnalyzing(logId)
    try {
      const res = await analysisAPI.analyze(logId)
      toast.success(`Analysis complete! ${res.data.alerts_created} alerts found.`)
      setRefreshKey(k => k + 1)
    } catch { /* handled */ }
    setAnalyzing(null)
  }

  const handleDelete = async (logId) => {
    await logsAPI.delete(logId)
    toast.success('Log deleted')
    setRefreshKey(k => k + 1)
  }

  const handleSelectAlert = (alert) => {
    setSelectedAlert(alert)
    setTab('alert')
  }

  return (
    <div className="min-h-screen bg-gray-950">
      <Navbar tab={tab} onTabChange={setTab} />

      <main className="max-w-7xl mx-auto px-4 py-6">
        {tab === 'dashboard' && (
          <>
            <Dashboard logs={logs} alerts={alerts} stats={stats} />
            {alerts.length > 0 && (
              <div className="mt-8">
                <h2 className="text-lg font-semibold text-white mb-3">Recent Alerts</h2>
                <div className="grid gap-2.5">
                  {alerts.slice(0, 8).map((a) => (
                    <div
                      key={a.id}
                      onClick={() => handleSelectAlert(a)}
                      className="p-4 bg-gray-900 border border-gray-800 rounded-xl cursor-pointer hover:border-red-500/40 transition-all hover:shadow-lg hover:shadow-red-600/5 group"
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-3">
                          <span className={`px-2.5 py-0.5 rounded-full text-xs font-medium ${
                            a.threat_type === 'brute_force' ? 'bg-red-900/50 text-red-300 border border-red-700/30' :
                            a.threat_type === 'exploitation' ? 'bg-orange-900/50 text-orange-300 border border-orange-700/30' :
                            a.threat_type === 'malware' ? 'bg-red-900/70 text-red-200 border border-red-700/50' :
                            a.threat_type === 'scanning' ? 'bg-yellow-900/50 text-yellow-300 border border-yellow-700/30' :
                            a.threat_type === 'reconnaissance' ? 'bg-indigo-900/50 text-indigo-300 border border-indigo-700/30' :
                            a.threat_type === 'dos_ddos' ? 'bg-orange-900/50 text-orange-300 border border-orange-700/30' :
                            'bg-gray-800 text-gray-300 border border-gray-700/30'
                          }`}>{a.threat_type?.replace(/_/g, ' ')}</span>
                          <span className="text-gray-400 text-sm font-mono">{a.source_ip}</span>
                          {a.geo?.country && a.geo.country !== 'Unknown' && (
                            <span className="text-gray-600 text-xs">{a.geo.country}</span>
                          )}
                        </div>
                        <div className="flex items-center gap-4">
                          <span className={`text-xs font-medium px-1.5 py-0.5 rounded ${
                            a.severity === 'critical' ? 'bg-red-900/50 text-red-300' :
                            a.severity === 'high' ? 'bg-orange-900/50 text-orange-300' :
                            a.severity === 'medium' ? 'bg-yellow-900/30 text-yellow-300' :
                            'bg-gray-800 text-gray-400'
                          }`}>{a.severity}</span>
                          <span className="text-sm text-gray-500">{Math.round(a.confidence_score * 100)}%</span>
                        </div>
                      </div>
                      <p className="mt-2 text-sm text-gray-500 line-clamp-1 group-hover:text-gray-400 transition">
                        {a.explanation?.slice(0, 100)}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </>
        )}

        {tab === 'upload' && <UploadLog onUpload={() => { setTab('logs'); setRefreshKey(k => k + 1) }} />}
        {tab === 'logs' && (
          <LogTable
            logs={logs}
            onAnalyze={handleAnalyze}
            onDelete={handleDelete}
            onReport={(id) => navigate(`/report/${id}`)}
            onAnalysis={(id) => navigate(`/analysis/${id}`)}
            analyzing={analyzing}
          />
        )}
        {tab === 'alerts' && (
          <AlertsTable alerts={alerts} onSelectAlert={handleSelectAlert} />
        )}
        {tab === 'live' && <LiveMonitor alerts={alerts} />}
        {tab === 'alert' && selectedAlert && (
          <ThreatDetails alert={selectedAlert} onBack={() => { setSelectedAlert(null); setTab('alerts') }} />
        )}
      </main>
    </div>
  )
}
