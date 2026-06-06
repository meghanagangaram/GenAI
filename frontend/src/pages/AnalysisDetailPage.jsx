import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { analysisAPI } from '../api/client'

export default function AnalysisDetailPage() {
  const { logId } = useParams()
  const navigate = useNavigate()
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState('all')

  useEffect(() => {
    setLoading(true)
    analysisAPI.detail(logId).then(r => {
      setData(r.data)
      setLoading(false)
    }).catch(() => setLoading(false))
  }, [logId])

  if (loading) {
    return (
      <div className="min-h-screen bg-gray-950 flex items-center justify-center">
        <div className="text-gray-500 text-lg">Loading analysis...</div>
      </div>
    )
  }

  if (!data) {
    return (
      <div className="min-h-screen bg-gray-950 flex items-center justify-center">
        <div className="text-center">
          <div className="text-red-400 text-lg mb-4">Failed to load analysis</div>
          <button onClick={() => navigate('/dashboard')} className="text-red-400 hover:text-red-300">&larr; Back to Dashboard</button>
        </div>
      </div>
    )
  }

  const entries = filter === 'threats'
    ? data.entries.filter(e => e.verdict === 'threat')
    : filter === 'normal'
    ? data.entries.filter(e => e.verdict === 'normal')
    : data.entries

  const threats = data.entries.filter(e => e.verdict === 'threat').length
  const threatTypes = [...new Set(data.entries.map(e => e.threat_type).filter(t => t !== 'normal'))]
  const uniqueIps = [...new Set(data.entries.filter(e => e.verdict === 'threat').map(e => e.source_ip).filter(Boolean))]

  return (
    <div className="min-h-screen bg-gray-950">
      <div className="max-w-7xl mx-auto px-4 py-6">
        <button onClick={() => navigate('/dashboard')} className="text-red-400 hover:text-red-300 mb-4 flex items-center gap-1">
          &larr; Back to Dashboard
        </button>

        <div className="bg-gray-900 rounded-xl border border-gray-800 p-6 mb-6">
          <div className="flex items-start justify-between">
            <div>
              <h1 className="text-2xl font-bold text-white">Per-Entry Analysis</h1>
              <p className="text-gray-500 mt-1">{data.filename}</p>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => window.open(`/report/${logId}`, '_blank')}
                className="px-4 py-2 bg-gray-800 text-gray-300 text-sm rounded-xl hover:bg-gray-700 transition"
              >
                Report
              </button>
            </div>
          </div>

          <div className="grid grid-cols-4 gap-4 mt-6">
            <div className="bg-gray-800/50 rounded-lg p-4 text-center">
              <div className="text-3xl font-bold text-white">{data.total_entries}</div>
              <div className="text-xs text-gray-500 mt-1">Total Entries</div>
            </div>
            <div className="bg-gray-800/50 rounded-lg p-4 text-center">
              <div className="text-3xl font-bold text-red-400">{threats}</div>
              <div className="text-xs text-gray-500 mt-1">Threats</div>
            </div>
            <div className="bg-gray-800/50 rounded-lg p-4 text-center">
              <div className="text-3xl font-bold text-orange-400">{threatTypes.length}</div>
              <div className="text-xs text-gray-500 mt-1">Threat Types</div>
            </div>
            <div className="bg-gray-800/50 rounded-lg p-4 text-center">
              <div className="text-3xl font-bold text-yellow-400">{uniqueIps.length}</div>
              <div className="text-xs text-gray-500 mt-1">Suspicious IPs</div>
            </div>
          </div>
        </div>

        <div className="flex gap-2 mb-4">
          {[
            { key: 'all', label: `All (${data.entries.length})` },
            { key: 'threats', label: `Threats (${threats})` },
            { key: 'normal', label: `Normal (${data.entries.length - threats})` },
          ].map(f => (
            <button key={f.key} onClick={() => setFilter(f.key)}
              className={`px-3 py-1.5 text-sm rounded-lg transition ${filter === f.key ? 'bg-red-600 text-white' : 'bg-gray-800 text-gray-400 hover:text-white'}`}>
              {f.label}
            </button>
          ))}
        </div>

        <div className="overflow-x-auto bg-gray-900 rounded-xl border border-gray-800">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-gray-800 text-gray-400 text-xs uppercase tracking-wider">
                <th className="p-3">#</th>
                <th className="p-3">Timestamp</th>
                <th className="p-3">Source IP</th>
                <th className="p-3">Message</th>
                <th className="p-3">Threat Type</th>
                <th className="p-3">Conf.</th>
                <th className="p-3">Verdict</th>
                <th className="p-3">Origin</th>
              </tr>
            </thead>
            <tbody>
              {entries.map(e => (
                <tr key={e.entry_index} className="border-b border-gray-800/30 hover:bg-gray-800/40 transition">
                  <td className="p-3 text-gray-500 font-mono text-xs">{e.entry_index + 1}</td>
                  <td className="p-3 text-gray-400 font-mono text-xs whitespace-nowrap">{e.timestamp}</td>
                  <td className="p-3 text-gray-300 font-mono text-xs">{e.source_ip}
                    {e.geo?.country && e.geo.country !== 'Unknown' && (
                      <span className="text-gray-600 ml-1">({e.geo.country})</span>
                    )}
                  </td>
                  <td className="p-3 text-gray-400 max-w-xs truncate" title={e.message}>{e.message}</td>
                  <td className="p-3">
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${
                      e.threat_type === 'normal' ? 'bg-green-900/30 text-green-400' :
                      e.threat_type === 'brute_force' ? 'bg-red-900/50 text-red-300' :
                      e.threat_type === 'suspicious_ip' ? 'bg-yellow-900/50 text-yellow-300' :
                      e.threat_type === 'exploitation' ? 'bg-orange-900/50 text-orange-300' :
                      e.threat_type === 'malware' ? 'bg-red-900/70 text-red-200' :
                      e.threat_type === 'reconnaissance' ? 'bg-indigo-900/50 text-indigo-300' :
                      e.threat_type === 'dos_ddos' ? 'bg-orange-900/50 text-orange-300' :
                      'bg-gray-800 text-gray-300'
                    }`}>{e.threat_type.replace(/_/g, ' ')}</span>
                  </td>
                  <td className="p-3 text-gray-400 text-xs">{Math.round(e.confidence * 100)}%</td>
                  <td className="p-3">
                    <span className={`px-2 py-0.5 rounded text-xs font-medium ${
                      e.verdict === 'threat' ? 'bg-red-900/50 text-red-300' : 'bg-green-900/30 text-green-400'
                    }`}>{e.verdict}</span>
                  </td>
                  <td className="p-3">
                    <div className="flex gap-1 flex-wrap">
                      {e.matched_detectors?.map(d => (
                        <span key={d} className="px-1.5 py-0.5 rounded text-[10px] bg-gray-800 text-gray-400 border border-gray-700">
                          {d.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {entries.length === 0 && (
          <div className="text-center py-16 text-gray-500">
            <p className="text-lg">No entries match the current filter.</p>
          </div>
        )}
      </div>
    </div>
  )
}