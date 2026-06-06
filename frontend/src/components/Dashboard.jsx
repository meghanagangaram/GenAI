import { useState, useEffect } from 'react'
import { logsAPI, analysisAPI } from '../api/client'
import {
  PieChart, Pie, Cell, Tooltip, Legend, ResponsiveContainer,
  BarChart, Bar, XAxis, YAxis, CartesianGrid,
  AreaChart, Area,
} from 'recharts'

const THREAT_COLORS = {
  brute_force: '#e94560',
  exploitation: '#ff6b35',
  scanning: '#ffd700',
  suspicious: '#4ecdc4',
  suspicious_ip: '#a78bfa',
  malware: '#ef4444',
  dos_ddos: '#f97316',
  reconnaissance: '#6366f1',
  normal: '#22c55e',
}

const SEVERITY_COLORS = {
  critical: '#e94560',
  high: '#ff6b35',
  medium: '#ffd700',
  low: '#4ecdc4',
  info: '#6b7280',
}

export default function Dashboard({ logs, alerts, stats }) {
  const [animated, setAnimated] = useState(false)

  useEffect(() => {
    const t = setTimeout(() => setAnimated(true), 100)
    return () => clearTimeout(t)
  }, [])

  const threatCounts = {}
  const severityCounts = {}
  alerts.forEach((a) => {
    threatCounts[a.threat_type] = (threatCounts[a.threat_type] || 0) + 1
    const sev = a.severity || 'medium'
    severityCounts[sev] = (severityCounts[sev] || 0) + 1
  })

  const pieData = Object.entries(threatCounts).map(([name, value]) => ({
    name: name.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase()),
    value,
    color: THREAT_COLORS[name] || '#6b7280',
  }))

  const sevData = Object.entries(SEVERITY_COLORS).map(([key, color]) => ({
    name: key.charAt(0).toUpperCase() + key.slice(1),
    value: severityCounts[key] || 0,
    color,
  })).filter(d => d.value > 0)

  const cards = [
    { label: 'Total Logs', value: logs.length, color: 'from-blue-600 to-blue-800', icon: '📊' },
    { label: 'Total Alerts', value: alerts.length, color: 'from-red-600 to-red-800', icon: '🚨' },
    { label: 'Unique IPs', value: stats?.unique_ips || new Set(alerts.map(a => a.source_ip)).size, color: 'from-purple-600 to-purple-800', icon: '🌐' },
    { label: 'Risk Score', value: stats?.risk_score || 0, color: stats?.risk_score > 50 ? 'from-orange-600 to-red-800' : 'from-yellow-600 to-yellow-800', icon: '🎯', suffix: '/100' },
    { label: 'Critical', value: severityCounts.critical || 0, color: 'from-red-700 to-red-900', icon: '🔴' },
    { label: 'High', value: severityCounts.high || 0, color: 'from-orange-600 to-orange-800', icon: '🟠' },
  ]

  const timelineData = alerts.slice(0, 20).reverse().map((a, i) => ({
    index: i + 1,
    confidence: Math.round(a.confidence_score * 100),
    threat: a.threat_type.replace(/_/g, ' '),
    ip: a.source_ip,
  }))

  return (
    <>
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 mb-6">
        {cards.map((c) => (
          <div
            key={c.label}
            className={`p-4 rounded-xl bg-gradient-to-br ${c.color} shadow-lg transform transition-all duration-500 ${animated ? 'translate-y-0 opacity-100' : 'translate-y-4 opacity-0'}`}
          >
            <div className="flex items-center justify-between mb-1">
              <span className="text-lg">{c.icon}</span>
            </div>
            <div className="text-2xl font-bold text-white">{c.value}{c.suffix || ''}</div>
            <div className="text-xs text-white/70 mt-0.5">{c.label}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        {pieData.length > 0 && (
          <div className="bg-gray-900 border border-gray-800 rounded-xl p-6">
            <h3 className="text-lg font-semibold text-white mb-4">Threat Distribution</h3>
            <ResponsiveContainer width="100%" height={280}>
              <PieChart>
                <Pie
                  data={pieData}
                  cx="50%"
                  cy="50%"
                  outerRadius={100}
                  innerRadius={55}
                  dataKey="value"
                  animationBegin={200}
                  animationDuration={1200}
                >
                  {pieData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} stroke="transparent" />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{ background: '#1a1a2e', border: '1px solid #333', borderRadius: '8px' }}
                  labelStyle={{ color: '#fff' }}
                />
                <Legend
                  formatter={(value) => <span className="text-gray-300 text-sm">{value}</span>}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}

        {sevData.length > 0 && (
          <div className="bg-gray-900 border border-gray-800 rounded-xl p-6">
            <h3 className="text-lg font-semibold text-white mb-4">Severity Breakdown</h3>
            <ResponsiveContainer width="100%" height={280}>
              <BarChart data={sevData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#333" />
                <XAxis dataKey="name" stroke="#888" tick={{ fill: '#888', fontSize: 12 }} />
                <YAxis stroke="#888" tick={{ fill: '#888' }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ background: '#1a1a2e', border: '1px solid #333', borderRadius: '8px' }}
                  labelStyle={{ color: '#fff' }}
                />
                <Bar dataKey="value" name="Count" animationBegin={400} animationDuration={1000}>
                  {sevData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>

      {timelineData.length > 1 && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6 mb-6">
          <h3 className="text-lg font-semibold text-white mb-4">Alert Timeline (Last 20)</h3>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={timelineData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#333" />
              <XAxis dataKey="index" stroke="#888" tick={{ fill: '#888', fontSize: 11 }} label={{ value: 'Alert #', position: 'insideBottom', fill: '#888' }} />
              <YAxis stroke="#888" tick={{ fill: '#888' }} domain={[0, 100]} label={{ value: 'Confidence %', angle: -90, fill: '#888' }} />
              <Tooltip
                contentStyle={{ background: '#1a1a2e', border: '1px solid #333', borderRadius: '8px' }}
                labelStyle={{ color: '#fff' }}
                formatter={(value, name) => [`${value}%`, 'Confidence']}
              />
              <Area type="monotone" dataKey="confidence" stroke="#e94560" fill="#e94560" fillOpacity={0.2} strokeWidth={2} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}

      {Object.keys(threatCounts).length > 0 && (
        <div className="bg-gray-900 border border-gray-800 rounded-xl p-6">
          <h3 className="text-lg font-semibold text-white mb-4">Threat Detail Breakdown</h3>
          <div className="space-y-3">
            {Object.entries(threatCounts)
              .sort(([, a], [, b]) => b - a)
              .map(([type, count]) => {
                const total = alerts.length
                const pct = Math.round((count / total) * 100)
                const color = THREAT_COLORS[type] || '#6b7280'
                return (
                  <div key={type}>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="text-gray-300 capitalize flex items-center gap-2">
                        <span className="w-3 h-3 rounded-full inline-block" style={{ background: color }} />
                        {type.replace('_', ' ')}
                      </span>
                      <span className="text-gray-400">{count} ({pct}%)</span>
                    </div>
                    <div className="w-full bg-gray-800 rounded-full h-2.5 overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all duration-1000 ease-out"
                        style={{ width: animated ? `${pct}%` : '0%', background: color }}
                      />
                    </div>
                  </div>
                )
              })}
          </div>
        </div>
      )}
    </>
  )
}
