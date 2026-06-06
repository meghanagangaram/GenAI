import { Routes, Route, Navigate } from 'react-router-dom'
import { Toaster } from 'react-hot-toast'
import Login from './pages/Login'
import DashboardPage from './pages/DashboardPage'
import ReportPage from './pages/ReportPage'
import AnalysisDetailPage from './pages/AnalysisDetailPage'

function PrivateRoute({ children }) {
  const token = localStorage.getItem('token')
  return token ? children : <Navigate to="/login" replace />
}

function Logout() {
  localStorage.removeItem('token')
  localStorage.removeItem('user')
  return <Navigate to="/login" replace />
}

export default function App() {
  return (
    <>
      <Toaster position="top-right" toastOptions={{ style: { background: '#1a1a2e', color: '#fff', border: '1px solid #e94560' } }} />
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="/logout" element={<Logout />} />
        <Route path="/dashboard" element={<PrivateRoute><DashboardPage /></PrivateRoute>} />
        <Route path="/report/:logId" element={<PrivateRoute><ReportPage /></PrivateRoute>} />
        <Route path="/analysis/:logId" element={<PrivateRoute><AnalysisDetailPage /></PrivateRoute>} />
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Routes>
    </>
  )
}
