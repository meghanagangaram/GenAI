import { useState, useMemo } from 'react'
import { useNavigate } from 'react-router-dom'

export default function AlertsTable({ alerts, onSelectAlert }) {
  const [search, setSearch] = useState('')
  const [sortKey, setSortKey] = useState('created_at')
  const [sortDir, setSortDir] = useState('desc')
  const [filterType, setFilterType] = useState('all')
  const [filterSeverity, setFilterSeverity] = useState('all')

  const threatTypes = useMemo(() => {
    const types = new Set(alerts.map(a => a.threat_type))
    return ['all', ...Array.from(types)]
  }, [alerts])

  const filtered = useMemo(() => {
    return alerts
      .filter(a => {
        if (filterType !== 'all' && a.threat_type !== filterType) return false
        if (filterSeverity !== 'all' && a.severity !== filterSeverity) return false
        if (!search) return true
        const s = search.toLowerCase()
        return (
          a.threat_type?.toLowerCase().includes(s) ||
          a.source_ip?.toLowerCase().includes(s) ||
          a.explanation?.toLowerCase().includes(s) ||
          a.severity?.toLowerCase().includes(s)
        )
      })
      .sort((a, b) => {
        let va = a[sortKey]
        let vb = b[sortKey]
        if (typeof va === 'string') va = va.toLowerCase()
        if (typeof vb === 'string') vb = vb.toLowerCase()
        if (va < vb) return sortDir === 'asc' ? -1 : 1
        if (va > vb) return sortDir === 'asc' ? 1 : -1
        return 0
      })
  }, [alerts, search, sortKey, sortDir, filterType, filterSeverity])

  const toggleSort = (key) => {
    if (sortKey === key) setSortDir(d => d === 'asc' ? 'desc' : 'asc')
    else { setSortKey(key); setSortDir('desc') }
  }

  const sortIcon = (key) => {
    if (sortKey !== key) return ' ↕'
    return sortDir === 'asc' ? ' ↑' : ' ↓'
  }

  const severityColor = (sev) => {
    const colors = { critical: 'bg-red-900/50 text-red-300', high: 'bg-orange-900/50 text-orange-300', medium: 'bg-yellow-900/50 text-yellow-300', low: 'bg-green-900/50 text-green-300', info: 'bg-gray-800 text-gray-400' }
    return colors[sev] || 'bg-gray-800 text-gray-400'
  }

  const typeColor = (type) => {
    const colors = {
      brute_force: 'bg-red-900/50 text-red-300',
      exploitation: 'bg-orange-900/50 text-orange-300',
      scanning: 'bg-yellow-900/50 text-yellow-300',
      malware: 'bg-red-900/70 text-red-200',
      dos_ddos: 'bg-orange-900/60 text-orange-200',
      reconnaissance: 'bg-indigo-900/50 text-indigo-300',
      suspicious: 'bg-blue-900/50 text-blue-300',
      suspicious_ip: 'bg-purple-900/50 text-purple-300',
      normal: 'bg-green-900/50 text-green-300',
    }
    return colors[type] || 'bg-gray-800 text-gray-400'
  }

  return (
    <div>
      <div className="flex flex-wrap items-center gap-3 mb-4">
        <input
          type="text"
          placeholder="Search alerts (type, IP, text)..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          className="flex-1 min-w-[200px] px-4 py-2.5 bg-gray-900 border border-gray-800 rounded-xl text-white placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-red-500 text-sm"
        />
        <select value={filterType} onChange={(e) => setFilterType(e.target.value)}
          className="px-3 py-2.5 bg-gray-900 border border-gray-800 rounded-xl text-gray-300 text-sm focus:outline-none focus:ring-2 focus:ring-red-500">
          {threatTypes.map(t => <option key={t} value={t}>{t === 'all' ? 'All Types' : t.replace(/_/g, ' ')}</option>)}
        </select>
        <select value={filterSeverity} onChange={(e) => setFilterSeverity(e.target.value)}
          className="px-3 py-2.5 bg-gray-900 border border-gray-800 rounded-xl text-gray-300 text-sm focus:outline-none focus:ring-2 focus:ring-red-500">
          {['all', 'critical', 'high', 'medium', 'low', 'info'].map(s => <option key={s} value={s}>{s === 'all' ? 'All Severities' : s.charAt(0).toUpperCase() + s.slice(1)}</option>)}
        </select>
        <span className="text-sm text-gray-500">{filtered.length} results</span>
      </div>

      {filtered.length === 0 ? (
        <div className="text-center py-16 text-gray-600">
          <div className="text-4xl mb-3">🔍</div>
          <p className="text-lg">No alerts match your search</p>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-gray-800 text-gray-400 text-xs uppercase tracking-wider">
                <th className="pb-3 px-3 cursor-pointer hover:text-white" onClick={() => toggleSort('threat_type')}>Threat{sortIcon('threat_type')}</th>
                <th className="pb-3 px-3 cursor-pointer hover:text-white" onClick={() => toggleSort('source_ip')}>Source IP{sortIcon('source_ip')}</th>
                <th className="pb-3 px-3 cursor-pointer hover:text-white" onClick={() => toggleSort('severity')}>Severity{sortIcon('severity')}</th>
                <th className="pb-3 px-3 cursor-pointer hover:text-white" onClick={() => toggleSort('confidence_score')}>Conf.{sortIcon('confidence_score')}</th>
                <th className="pb-3 px-3">Explanation</th>
                <th className="pb-3 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((a) => (
                <tr key={a.id} className="border-b border-gray-800/30 hover:bg-gray-900/50 transition">
                  <td className="py-3 px-3">
                    <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium ${typeColor(a.threat_type)}`}>
                      {a.threat_type?.replace(/_/g, ' ')}
                    </span>
                  </td>
                  <td className="py-3 px-3">
                    <span className="text-gray-300 font-mono text-sm">{a.source_ip || '—'}</span>
                    {a.geo?.country && a.geo.country !== 'Unknown' && (
                      <span className="text-gray-500 text-xs ml-1">({a.geo.country})</span>
                    )}
                  </td>
                  <td className="py-3 px-3">
                    <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium ${severityColor(a.severity)}`}>
                      {a.severity || 'medium'}
                    </span>
                  </td>
                  <td className="py-3 px-3">
                    <div className="flex items-center gap-2">
                      <div className="w-16 bg-gray-800 rounded-full h-1.5">
                        <div className="h-full rounded-full bg-red-500" style={{ width: `${Math.round(a.confidence_score * 100)}%` }} />
                      </div>
                      <span className="text-gray-400 text-xs">{Math.round(a.confidence_score * 100)}%</span>
                    </div>
                  </td>
                  <td className="py-3 px-3">
                    <p className="text-gray-400 text-sm truncate max-w-xs">{a.explanation?.slice(0, 80)}...</p>
                  </td>
                  <td className="py-3 px-3 text-right">
                    <button
                      onClick={() => onSelectAlert(a)}
                      className="px-3 py-1.5 bg-red-600/20 text-red-400 text-xs rounded-lg hover:bg-red-600/40 transition"
                    >
                      View
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
