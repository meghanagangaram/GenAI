import { useState, useRef } from 'react'
import toast from 'react-hot-toast'
import { logsAPI } from '../api/client'

export default function UploadLog({ onUpload }) {
  const [file, setFile] = useState(null)
  const [loading, setLoading] = useState(false)
  const [dragging, setDragging] = useState(false)
  const inputRef = useRef()

  const handleUpload = async () => {
    if (!file) { toast.error('Select a file first'); return }
    setLoading(true)
    try {
      await logsAPI.upload(file)
      toast.success('Log uploaded & ready for analysis!')
      setFile(null)
      onUpload()
    } catch { /* handled by interceptor */ }
    setLoading(false)
  }

  const handleDrop = (e) => {
    e.preventDefault()
    setDragging(false)
    const f = e.dataTransfer.files[0]
    if (f) {
      if (!f.name.match(/\.(log|txt|csv)$/i)) {
        toast.error('Please upload .log, .txt, or .csv files')
        return
      }
      setFile(f)
    }
  }

  return (
    <div className="max-w-3xl mx-auto">
      <div
        onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={handleDrop}
        onClick={() => inputRef.current?.click()}
        className={`border-2 border-dashed rounded-2xl p-20 text-center cursor-pointer transition-all ${
          dragging
            ? 'border-red-500 bg-red-500/10 scale-[1.02]'
            : 'border-gray-700 hover:border-gray-500 hover:bg-gray-900/50'
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".log,.txt,.csv"
          hidden
          onChange={(e) => setFile(e.target.files[0])}
        />
        <div className={`text-6xl mb-4 transition-transform ${dragging ? 'scale-110' : ''}`}>
          {file ? '📄' : '📂'}
        </div>
        <p className="text-gray-300 text-lg mb-2 font-medium">
          {file ? file.name : 'Drop your log file here'}
        </p>
        <p className="text-gray-500 text-sm">
          {file
            ? `${(file.size / 1024).toFixed(1)} KB — click Upload below`
            : 'Supports .log, .txt, .csv from servers, firewalls, and IDS'}
        </p>
      </div>

      {file && (
        <div className="mt-6 flex items-center justify-center gap-4">
          <button
            onClick={() => { setFile(null); if (inputRef.current) inputRef.current.value = '' }}
            className="px-6 py-3 bg-gray-800 text-gray-400 font-medium rounded-xl hover:bg-gray-700 transition"
          >
            Cancel
          </button>
          <button
            onClick={handleUpload}
            disabled={loading}
            className="px-8 py-3 bg-gradient-to-r from-red-600 to-red-800 text-white font-semibold rounded-xl hover:from-red-700 hover:to-red-900 transition disabled:opacity-50 shadow-lg shadow-red-600/25"
          >
            {loading ? 'Uploading...' : `Upload & Analyze`}
          </button>
        </div>
      )}
    </div>
  )
}
