import { useNavigate } from 'react-router-dom'

const threatStyles = {
  brute_force: { bg: 'bg-red-900/30', text: 'text-red-300', border: 'border-red-700', label: 'Brute Force Attack', icon: '🔑' },
  exploitation: { bg: 'bg-orange-900/30', text: 'text-orange-300', border: 'border-orange-700', label: 'Exploitation Attempt', icon: '💥' },
  scanning: { bg: 'bg-yellow-900/30', text: 'text-yellow-300', border: 'border-yellow-700', label: 'Port Scanning', icon: '🔎' },
  suspicious_ip: { bg: 'bg-purple-900/30', text: 'text-purple-300', border: 'border-purple-700', label: 'Suspicious IP', icon: '🌐' },
  suspicious: { bg: 'bg-blue-900/30', text: 'text-blue-300', border: 'border-blue-700', label: 'Suspicious Activity', icon: '⚠️' },
  malware: { bg: 'bg-red-900/50', text: 'text-red-200', border: 'border-red-700', label: 'Malware / Webshell', icon: '🦠' },
  reconnaissance: { bg: 'bg-indigo-900/30', text: 'text-indigo-300', border: 'border-indigo-700', label: 'Reconnaissance', icon: '🔍' },
  dos_ddos: { bg: 'bg-orange-900/30', text: 'text-orange-300', border: 'border-orange-700', label: 'DoS / DDoS Attack', icon: '🌊' },
  normal: { bg: 'bg-green-900/30', text: 'text-green-300', border: 'border-green-700', label: 'Normal Activity', icon: '✅' },
}

const severityConfig = {
  critical: { color: 'text-red-300', bg: 'bg-red-900/50', bar: 'bg-red-500' },
  high: { color: 'text-orange-300', bg: 'bg-orange-900/50', bar: 'bg-orange-500' },
  medium: { color: 'text-yellow-300', bg: 'bg-yellow-900/30', bar: 'bg-yellow-500' },
  low: { color: 'text-green-300', bg: 'bg-green-900/30', bar: 'bg-green-500' },
  info: { color: 'text-gray-300', bg: 'bg-gray-800', bar: 'bg-gray-500' },
}

export default function ThreatDetails({ alert, onBack }) {
  const style = threatStyles[alert.threat_type] || threatStyles.suspicious
  const sevConfig = severityConfig[alert.severity] || severityConfig.medium
  const navigate = useNavigate()

  const handleExportPDF = async () => {
    const { default: html2canvas } = await import('html2canvas')
    const { default: jsPDF } = await import('jspdf')
    const element = document.getElementById('alert-detail-card')
    if (!element) return
    const canvas = await html2canvas(element, { scale: 2, backgroundColor: '#111827' })
    const imgData = canvas.toDataURL('image/png')
    const pdf = new jsPDF('p', 'mm', 'a4')
    const imgProps = pdf.getImageProperties(imgData)
    const pdfW = pdf.internal.pageSize.getWidth()
    const pdfH = (imgProps.height * pdfW) / imgProps.width
    pdf.addImage(imgData, 'PNG', 0, 0, pdfW, pdfH)
    pdf.save(`alert-${alert.threat_type}-${alert.source_ip || 'unknown'}.pdf`)
  }

  return (
    <div className="max-w-4xl mx-auto">
      <div className="flex items-center justify-between mb-6">
        <button onClick={onBack} className="text-red-400 hover:text-red-300 flex items-center gap-1 transition">
          &larr; Back to Alerts
        </button>
        <div className="flex gap-2">
          <button
            onClick={handleExportPDF}
            className="px-4 py-2 bg-gray-800 text-gray-300 text-sm rounded-xl hover:bg-gray-700 transition"
          >
            Export PDF
          </button>
          <button
            onClick={() => window.open(`/report/${alert.log_entry_id}`, '_blank')}
            className="px-4 py-2 bg-red-600 text-white text-sm rounded-xl hover:bg-red-700 transition"
          >
            Full Report
          </button>
        </div>
      </div>

      <div id="alert-detail-card" className={`${style.bg} ${style.border} border rounded-2xl p-8 shadow-2xl`}>
        <div className="flex items-center justify-between mb-6">
          <div>
            <div className="flex items-center gap-3 mb-1">
              <span className="text-2xl">{style.icon}</span>
              <span className={`${style.text} text-sm font-semibold uppercase tracking-wider`}>{style.label}</span>
              <span className={`px-2.5 py-0.5 rounded text-xs font-medium ${sevConfig.bg} ${sevConfig.color}`}>
                {alert.severity?.toUpperCase()}
              </span>
            </div>
            <h1 className="text-2xl font-bold text-white mt-1 capitalize">{alert.threat_type?.replace(/_/g, ' ')}</h1>
          </div>
          <div className="text-right">
            <div className="flex items-center gap-2 justify-end">
              <div className={`w-16 h-2 rounded-full bg-gray-700 overflow-hidden`}>
                <div className={`h-full rounded-full ${sevConfig.bar}`} style={{ width: `${Math.round(alert.confidence_score * 100)}%` }} />
              </div>
              <div className="text-3xl font-bold text-white">{Math.round(alert.confidence_score * 100)}%</div>
            </div>
            <div className="text-sm text-gray-400 mt-0.5">Confidence Score</div>
          </div>
        </div>

        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-6">
          <div className="bg-black/30 rounded-xl p-4">
            <div className="text-xs text-gray-500 uppercase tracking-wide">Source IP</div>
            <div className="text-base font-mono text-white mt-1">{alert.source_ip || 'N/A'}</div>
            {alert.geo?.country && alert.geo.country !== 'Unknown' && (
              <div className="text-xs text-gray-500 mt-0.5">{alert.geo.country}{alert.geo.city ? `, ${alert.geo.city}` : ''}</div>
            )}
          </div>
          <div className="bg-black/30 rounded-xl p-4">
            <div className="text-xs text-gray-500 uppercase tracking-wide">Timestamp</div>
            <div className="text-base text-white mt-1">{alert.timestamp || 'N/A'}</div>
          </div>
          <div className="bg-black/30 rounded-xl p-4">
            <div className="text-xs text-gray-500 uppercase tracking-wide">Severity</div>
            <div className={`text-base font-semibold mt-1 ${sevConfig.color}`}>
              {alert.severity?.charAt(0).toUpperCase() + alert.severity?.slice(1) || 'Medium'}
            </div>
          </div>
          <div className="bg-black/30 rounded-xl p-4">
            <div className="text-xs text-gray-500 uppercase tracking-wide">ISP / Origin</div>
            <div className="text-base text-white mt-1 truncate" title={alert.geo?.isp || ''}>
              {alert.geo?.isp || alert.geo?.org || 'N/A'}
            </div>
          </div>
        </div>

        <div className="space-y-5">
          <div>
            <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-2">Original Log Line</h3>
            <pre className="bg-black/40 rounded-xl p-4 text-sm text-gray-300 font-mono overflow-x-auto whitespace-pre-wrap border border-gray-800">{alert.log_line}</pre>
          </div>
          <div>
            <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-2">AI Explanation</h3>
            <div className="bg-black/40 rounded-xl p-4 text-gray-200 leading-relaxed border border-gray-800">{alert.explanation}</div>
          </div>
          <div>
            <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-2">Security Recommendation</h3>
            <div className="bg-red-900/10 border border-red-800/30 rounded-xl p-4 text-gray-200 leading-relaxed">
              {alert.recommendation}
            </div>
          </div>
          {alert.details && Object.keys(alert.details).length > 0 && (
            <div>
              <h3 className="text-xs font-semibold text-gray-500 uppercase tracking-wider mb-2">Additional Details</h3>
              <div className="bg-black/40 rounded-xl p-4 border border-gray-800">
                <pre className="text-sm text-gray-400 font-mono">{JSON.stringify(alert.details, null, 2)}</pre>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
