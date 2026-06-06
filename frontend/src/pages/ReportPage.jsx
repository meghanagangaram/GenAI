import { useParams, useNavigate } from 'react-router-dom'
import ReportViewer from '../components/ReportViewer'

export default function ReportPage() {
  const { logId } = useParams()
  const navigate = useNavigate()

  return (
    <div className="min-h-screen bg-gray-950">
      <div className="max-w-5xl mx-auto px-4 py-6">
        <button onClick={() => navigate('/dashboard')} className="text-red-400 hover:text-red-300 mb-4 flex items-center gap-1">
          &larr; Back to Dashboard
        </button>
        <ReportViewer logId={logId} />
      </div>
    </div>
  )
}
