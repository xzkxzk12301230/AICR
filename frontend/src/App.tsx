import { lazy, Suspense, useEffect, useState } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuthStore } from '@/store/auth'
import { authAPI } from '@/lib/api'

const Login = lazy(() => import('@/pages/Login'))
const Register = lazy(() => import('@/pages/Register'))
const OAuthCallback = lazy(() => import('@/pages/OAuthCallback'))
const Activation = lazy(() => import('@/pages/Activation'))
const Setup = lazy(() => import('@/pages/Setup'))
const DashboardLayout = lazy(() => import('@/layouts/DashboardLayout'))
const Dashboard = lazy(() => import('@/pages/Dashboard'))
const Projects = lazy(() => import('@/pages/Projects'))
const ProjectDetail = lazy(() => import('@/pages/ProjectDetail'))
const Scans = lazy(() => import('@/pages/Scans'))
const AgentTasks = lazy(() => import('@/pages/AgentTasks'))
const InstantAnalysis = lazy(() => import('@/pages/InstantAnalysis'))
const Findings = lazy(() => import('@/pages/Findings'))
const SBOM = lazy(() => import('@/pages/SBOM'))
const Reports = lazy(() => import('@/pages/Reports'))
const Rules = lazy(() => import('@/pages/Rules'))
const Prompts = lazy(() => import('@/pages/Prompts'))
const SSHCredentials = lazy(() => import('@/pages/SSHCredentials'))
const RecycleBin = lazy(() => import('@/pages/RecycleBin'))
const Members = lazy(() => import('@/pages/Members'))
const Departments = lazy(() => import('@/pages/Departments'))
const Settings = lazy(() => import('@/pages/Settings'))
const Sandbox = lazy(() => import('@/pages/Sandbox'))
const Maintenance = lazy(() => import('@/pages/Maintenance'))
const Profile = lazy(() => import('@/pages/Profile'))
const AuditLogs = lazy(() => import('@/pages/AuditLogs'))

function AuthBootstrap({ children }: { children: React.ReactNode }) {
  const [ready, setReady] = useState(false)

  useEffect(() => {
    let active = true

    const restoreSession = async () => {
      const state = useAuthStore.getState()
      if (!state.isAuthenticated) {
        if (active) setReady(true)
        return
      }

      if (!state.token && !state.refreshToken) {
        state.logout()
        if (active) setReady(true)
        return
      }

      try {
        if (state.refreshToken) {
          const refreshed: any = await authAPI.refresh(state.refreshToken)
          if (!refreshed?.access_token) throw new Error('Refresh response did not contain an access token')
          useAuthStore.getState().updateTokens(refreshed.access_token, refreshed.refresh_token)
          if (refreshed.user) useAuthStore.getState().updateUser(refreshed.user)
        }

        const user: any = await authAPI.me()
        useAuthStore.getState().updateUser(user)
      } catch (error: any) {
        const status = error?.response?.status
        if (status === 401 || status === 404) useAuthStore.getState().logout()
      } finally {
        if (active) setReady(true)
      }
    }

    void restoreSession()
    return () => {
      active = false
    }
  }, [])

  if (!ready) return <div style={{ padding: 24 }}>Loading...</div>
  return <>{children}</>
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated)
  if (!isAuthenticated) return <Navigate to="/login" replace />
  return <>{children}</>
}

function PublicRoute({ children }: { children: React.ReactNode }) {
  const isAuthenticated = useAuthStore((s) => s.isAuthenticated)
  if (isAuthenticated) return <Navigate to="/dashboard" replace />
  return <>{children}</>
}

export default function App() {
  return (
    <AuthBootstrap>
      <Suspense fallback={<div style={{ padding: 24 }}>Loading…</div>}>
        <Routes>
          <Route path="/activate" element={<Activation />} />
          <Route path="/setup" element={<Setup />} />
          <Route path="/login" element={<PublicRoute><Login /></PublicRoute>} />
          <Route path="/register" element={<PublicRoute><Register /></PublicRoute>} />
          <Route path="/oauth/callback" element={<PublicRoute><OAuthCallback /></PublicRoute>} />
          <Route path="/" element={<ProtectedRoute><DashboardLayout /></ProtectedRoute>}>
            <Route index element={<Navigate to="/dashboard" replace />} />
            <Route path="dashboard" element={<Dashboard />} />
            <Route path="projects" element={<Projects />} />
            <Route path="projects/:id" element={<ProjectDetail />} />
            <Route path="scans" element={<Scans />} />
            <Route path="agent-tasks" element={<AgentTasks />} />
            <Route path="instant" element={<InstantAnalysis />} />
            <Route path="sbom" element={<SBOM />} />
            <Route path="findings" element={<Findings />} />
            <Route path="reports" element={<Reports />} />
            <Route path="rules" element={<Rules />} />
            <Route path="prompts" element={<Prompts />} />
            <Route path="ssh-credentials" element={<SSHCredentials />} />
            <Route path="recycle-bin" element={<RecycleBin />} />
            <Route path="members" element={<Members />} />
            <Route path="departments" element={<Departments />} />
            <Route path="settings" element={<Settings />} />
            <Route path="sandbox" element={<Sandbox />} />
            <Route path="maintenance" element={<Maintenance />} />
            <Route path="profile" element={<Profile />} />
            <Route path="audit-logs" element={<AuditLogs />} />
          </Route>
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </Suspense>
    </AuthBootstrap>
  )
}
