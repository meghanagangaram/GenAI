import axios from 'axios'
import toast from 'react-hot-toast'

const API_BASE = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'

const api = axios.create({
  baseURL: API_BASE,
  headers: { 'Content-Type': 'application/json' },
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    const msg = err.response?.data?.detail || err.message || 'Something went wrong'
    toast.error(msg)
    if (err.response?.status === 401) {
      localStorage.removeItem('token')
      localStorage.removeItem('user')
      window.location.href = '/login'
    }
    return Promise.reject(err)
  }
)

export default api

export const authAPI = {
  register: (data) => api.post('/auth/register', data),
  login: (data) => api.post('/auth/login', data),
  me: () => api.get('/auth/me'),
}

export const logsAPI = {
  upload: (file) => {
    const form = new FormData()
    form.append('file', file)
    return api.post('/logs/upload', form, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  list: () => api.get('/logs/'),
  get: (id) => api.get(`/logs/${id}`),
  delete: (id) => api.delete(`/logs/${id}`),
}

export const analysisAPI = {
  analyze: (logId) => api.post(`/analysis/analyze/${logId}`),
  alerts: (search) => api.get('/analysis/alerts', { params: { search } }),
  alert: (id) => api.get(`/analysis/alerts/${id}`),
  stats: () => api.get('/analysis/stats'),
  report: (logId) => api.get(`/analysis/report/${logId}`, { responseType: 'text' }),
  detail: (logId) => api.get(`/analysis/detail/${logId}`),
}
