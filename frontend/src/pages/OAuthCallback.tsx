import { useEffect } from 'react'
import { Alert, Spin } from 'antd'
import { useNavigate } from 'react-router-dom'
import { useAuthStore } from '@/store/auth'

export default function OAuthCallback() {
  const navigate = useNavigate()
  const login = useAuthStore((s) => s.login)
  useEffect(() => {
    const params = new URLSearchParams(window.location.hash.replace(/^#/, ''))
    const access = params.get('access_token')
    const refresh = params.get('refresh_token') || undefined
    const rawUser = params.get('user')
    if (!access || !rawUser) return
    try { login(access, JSON.parse(rawUser), refresh); window.history.replaceState(null, '', '/oauth/callback'); navigate('/dashboard', { replace: true }) } catch { /* rendered below */ }
  }, [login, navigate])
  const valid = new URLSearchParams(window.location.hash.replace(/^#/, '')).has('access_token')
  return <div className="min-h-screen flex items-center justify-center gradient-bg">{valid ? <Spin size="large" tip="正在完成登录…" /> : <Alert type="error" showIcon message="OAuth 登录失败" description="回调缺少有效登录信息，请返回登录页重试。" />}</div>
}