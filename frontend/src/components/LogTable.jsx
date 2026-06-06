import toast from 'react-hot-toast'

export default function LogTable({ logs, onAnalyze, onDelete, onReport, onAnalysis, analyzing }) {
  if (logs.length === 0) {
    return (
      <div className="text-center py-20 text-gray-500">
        <div className="text-5xl mb-4">📭</div>
        <p className="text-xl text-gray-400">No logs uploaded yet.</p>
        <p className="text-sm mt-2 text-gray-600">Upload a server log file to begin analysis.</p>
      </div>
    )
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left">
        <thead>
          <tr className="border-b border-gray-800 text-gray-400 text-xs uppercase tracking-wider">
            <th className="pb-3 px-4">Filename</th>
            <th className="pb-3 px-4">Entries</th>
            <th className="pb-3 px-4">Uploaded</th>
            <th className="pb-3 px-4 text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {logs.map((log) => (
            <tr key={log.id} className="border-b border-gray-800/30 hover:bg-gray-900/40 transition">
              <td className="py-4 px-4">
                <div className="flex items-center gap-2">
                  <span className="text-lg">📄</span>
                  <span className="text-gray-200 font-medium">{log.filename}</span>
                </div>
              </td>
              <td className="py-4 px-4">
                <span className="text-gray-400 font-mono">{log.entry_count}</span>
              </td>
              <td className="py-4 px-4 text-gray-500 text-sm">{new Date(log.uploaded_at).toLocaleString()}</td>
              <td className="py-4 px-4 text-right">
                <div className="flex items-center justify-end gap-2">
                  <button
                    onClick={() => onAnalyze(log.id)}
                    disabled={analyzing === log.id}
                    className="px-4 py-2 bg-red-600 text-white text-sm font-medium rounded-xl hover:bg-red-700 disabled:opacity-50 transition shadow-lg shadow-red-600/20"
                  >
                    {analyzing === log.id ? (
                      <span className="flex items-center gap-1.5">
                        <span className="w-3 h-3 border-2 border-white/30 border-t-white rounded-full animate-spin" />
                        Analyzing
                      </span>
                    ) : 'Analyze'}
                  </button>
                  <button
                    onClick={() => onAnalysis ? onAnalysis(log.id) : window.location.href = `/analysis/${log.id}`}
                    className="px-4 py-2 bg-gray-800 text-gray-300 text-sm font-medium rounded-xl hover:bg-gray-700 transition"
                  >
                    Analysis
                  </button>
                  <button
                    onClick={() => onReport(log.id)}
                    className="px-4 py-2 bg-gray-800 text-gray-300 text-sm font-medium rounded-xl hover:bg-gray-700 transition"
                  >
                    Report
                  </button>
                  <button
                    onClick={() => onDelete(log.id)}
                    className="px-3 py-2 bg-gray-800 text-gray-500 text-sm rounded-xl hover:text-red-400 hover:bg-gray-700 transition"
                  >
                    ✕
                  </button>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
