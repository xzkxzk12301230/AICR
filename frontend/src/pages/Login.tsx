import { useState, useEffect } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Card, Input, Button, Tabs, Form, message, Alert } from 'antd'
import {
  LockOutlined,
  MailOutlined,
  UserOutlined,
  SafetyCertificateOutlined,
  MobileOutlined,
  SafetyOutlined,
  ThunderboltOutlined,
  FileSearchOutlined,
} from '@ant-design/icons'
import { authAPI, setupAPI } from '@/lib/api'
import { useAuthStore } from '@/store/auth'
import { useTranslation } from 'react-i18next'
import { usePublicSettings } from '@/hooks/usePublicSettings'

export default function Login() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const login = useAuthStore((s) => s.login)
  const [loading, setLoading] = useState(false)
  const [twoFAMode, setTwoFAMode] = useState(false)
  const [ldapTwoFAMode, setLdapTwoFAMode] = useState(false)
  const [checking, setChecking] = useState(true)
  const publicSettings = usePublicSettings()

  // 检查系统初始化状态，决定跳转
  useEffect(() => {
    const checkStatus = async () => {
      try {
        const res: any = await setupAPI.getStatus()
        if (res.step === 'license') {
          navigate('/activate', { replace: true })
          return
        }
        if (res.step === 'setup') {
          navigate('/setup', { replace: true })
          return
        }
      } catch {
        // 忽略错误，继续显示登录页
      } finally {
        setChecking(false)
      }
    }
    checkStatus()
  }, [navigate])

  // 本地登录
  const handleLocalLogin = async (values: any) => {
    setLoading(true)
    try {
      const res: any = await authAPI.login(values.email, values.password, values.totp_code)
      login(res.access_token, res.user, res.refresh_token)
      message.success(t('login.loginSuccess', '登录成功'))
      navigate('/dashboard')
    } catch (err: any) {
      // 处理 TOTP 双因素认证要求
      const data = err?.response?.data
      if (data?.requires_2fa || data?.error === 'totp_required') {
        setTwoFAMode(true)
        message.info(t('login.totpPrompt', '请输入双因素验证码'))
      }
      // 其他错误已由拦截器处理
    } finally {
      setLoading(false)
    }
  }

  // LDAP 登录
  const handleLDAPLogin = async (values: any) => {
    setLoading(true)
    try {
      const res: any = await authAPI.ldapLogin(values.username, values.password, values.totp_code)
      login(res.access_token, res.user, res.refresh_token)
      message.success(t('login.ldapSuccess', 'LDAP 登录成功'))
      navigate('/dashboard')
    } catch (err: any) {
      const data = err?.response?.data
      if (data?.requires_2fa || data?.error === 'totp_required') {
        setLdapTwoFAMode(true)
        message.info(t('login.totpPrompt', '请输入双因素验证码'))
      }
    } finally {
      setLoading(false)
    }
  }

  if (checking) {
    return (
      <div className="min-h-screen flex items-center justify-center gradient-bg">
        <div className="text-white/60">{t('common.loading', '加载中...')}</div>
      </div>
    )
  }

  return (
    <div className="auth-layout">
      {/* 左侧品牌区 */}
      <div className="auth-brand">
        <div className="auth-brand-glow" />

        {/* Logo 与标题 */}
        <div className="relative z-10">
          <div className="flex items-center gap-3">
            <div className="app-logo-mark auth-logo-mark flex items-center justify-center w-11 h-11 rounded-xl">
              <SafetyCertificateOutlined className="text-xl text-white" />
            </div>
            <div>
              <div className="text-white font-semibold text-lg leading-tight">{publicSettings.appName}</div>
              <div className="text-white/50 text-xs">{t('login.appDesc', 'AI 代码审计平台')}</div>
            </div>
          </div>

          <h1 className="auth-brand-headline">
            {t('login.brandHeadline', '让代码安全')}
            <br />
            {t('login.brandHeadline2', '成为交付的底线')}
          </h1>
          <p className="auth-brand-subtitle">
            {t('login.brandSubtitle', '深度融合 AI 智能体与静态分析技术，为研发团队提供自动化、可解释、可落地的代码安全审计。')}
          </p>
        </div>

        {/* 特性列表 */}
        <div className="relative z-10 flex flex-col gap-5">
          <div className="auth-feature">
            <div className="auth-feature-icon"><SafetyOutlined /></div>
            <div>
              <div className="auth-feature-title">{t('login.feature1Title', '多智能体深度审计')}</div>
              <div className="auth-feature-desc">{t('login.feature1Desc', '规划、检索、验证多智能体协同，深度挖掘复杂漏洞链')}</div>
            </div>
          </div>
          <div className="auth-feature">
            <div className="auth-feature-icon"><FileSearchOutlined /></div>
            <div>
              <div className="auth-feature-title">{t('login.feature2Title', '精准漏洞定位')}</div>
              <div className="auth-feature-desc">{t('login.feature2Desc', '数据流与污点追踪，输出可复现的漏洞证据链')}</div>
            </div>
          </div>
          <div className="auth-feature">
            <div className="auth-feature-icon"><ThunderboltOutlined /></div>
            <div>
              <div className="auth-feature-title">{t('login.feature3Title', '秒级即时分析')}</div>
              <div className="auth-feature-desc">{t('login.feature3Desc', '粘贴代码片段即刻获得审计结论，快速响应安全事件')}</div>
            </div>
          </div>
        </div>

        {/* 版权信息 */}
        <div className="relative z-10 text-white/35 text-xs">
          © 2026 {publicSettings.appName}. {t('login.allRightsReserved', '保留所有权利。')}
        </div>
      </div>

      {/* 右侧表单区 */}
      <div className="auth-form-panel">
        <div className="w-full max-w-[420px]">
          {/* 移动端 Logo */}
          <div className="lg:hidden flex items-center justify-center gap-3 mb-8">
            <div className="app-logo-mark flex items-center justify-center w-11 h-11 rounded-xl">
              <SafetyCertificateOutlined className="text-xl text-white" />
            </div>
            <div>
              <div className="font-semibold text-lg text-slate-800">{publicSettings.appName}</div>
              <div className="text-slate-400 text-xs">{t('login.appDesc', 'AI 代码审计平台')}</div>
            </div>
          </div>

          <h2 className="auth-form-title">{t('login.formTitle', '登录您的账号')}</h2>
          <p className="auth-form-subtitle">
            {publicSettings.appDescription || t('login.formSubtitle', '开始您的代码安全审计之旅')}
          </p>

          <Card styles={{ body: { padding: '28px 28px 24px' } }} className="auth-card">
            <Tabs
              centered
              items={[
                {
                  key: 'local',
                  label: t('login.accountLogin', '账号登录'),
                  children: (
                    <Form layout="vertical" onFinish={handleLocalLogin} size="large">
                      <Form.Item name="email" rules={[{ required: true, message: t('login.emailRequired', '请输入邮箱或用户名') }]}>
                        <Input prefix={<MailOutlined className="text-slate-400" />} placeholder={t('login.emailPlaceholder', '邮箱或用户名')} />
                      </Form.Item>
                      <Form.Item name="password" rules={[{ required: true, message: t('login.passwordRequired', '请输入密码') }]}>
                        <Input.Password prefix={<LockOutlined className="text-slate-400" />} placeholder={t('login.passwordPlaceholder', '密码')} />
                      </Form.Item>
                      {twoFAMode && (
                        <Form.Item name="totp_code" rules={[{ required: true, message: t('login.totpPrompt', '请输入双因素验证码') }]}>
                          <Input
                            prefix={<SafetyCertificateOutlined className="text-slate-400" />}
                            placeholder={t('login.totpPlaceholder', '双因素验证码（6位数字）')}
                            maxLength={6}
                          />
                        </Form.Item>
                      )}
                      <Form.Item className="!mb-4">
                        <Button type="primary" htmlType="submit" loading={loading} block size="large">
                          {t('login.loginBtn', '登录')}
                        </Button>
                      </Form.Item>
                    </Form>
                  ),
                },
                {
                  key: 'ldap',
                  label: t('login.ldapLoginBtn', 'LDAP 登录'),
                  children: (
                    <Form layout="vertical" onFinish={handleLDAPLogin} size="large">
                      {ldapTwoFAMode && (
                        <Form.Item name="totp_code" rules={[{ required: true, message: t('login.totpPrompt', '请输入双因素验证码') }]}>
                          <Input
                            prefix={<SafetyCertificateOutlined className="text-slate-400" />}
                            placeholder={t('login.totpPlaceholder', '双因素验证码（6位数字）')}
                            maxLength={6}
                          />
                        </Form.Item>
                      )}
                      <Form.Item name="username" rules={[{ required: true, message: t('login.usernameRequired', '请输入用户名') }]}>
                        <Input prefix={<UserOutlined className="text-slate-400" />} placeholder={t('login.ldapUsername', 'LDAP 用户名')} />
                      </Form.Item>
                      <Form.Item name="password" rules={[{ required: true, message: t('login.passwordRequired', '请输入密码') }]}>
                        <Input.Password prefix={<LockOutlined className="text-slate-400" />} placeholder={t('login.passwordPlaceholder', '密码')} />
                      </Form.Item>
                      <Form.Item className="!mb-4">
                        <Button type="primary" htmlType="submit" loading={loading} block size="large">
                          {t('login.ldapLoginBtn', 'LDAP 登录')}
                        </Button>
                      </Form.Item>
                    </Form>
                  ),
                },
              ]}
            />

            {(publicSettings.oauthGoogleEnabled || publicSettings.oauthMicrosoftEnabled) && (
              <div className="auth-oauth-group">
                {publicSettings.oauthGoogleEnabled && <Button block size="large" className="auth-oauth-btn" onClick={() => { window.location.href = '/api/v1/auth/oauth/google/login' }}>{t('login.oauthGoogle', '使用 Google 登录')}</Button>}
                {publicSettings.oauthMicrosoftEnabled && <Button block size="large" className="auth-oauth-btn" onClick={() => { window.location.href = '/api/v1/auth/oauth/microsoft/login' }}>{t('login.oauthMicrosoft', '使用 Microsoft 登录')}</Button>}
              </div>
            )}
            {publicSettings.registrationEnabled && (
              <div className="text-center mb-4">
                {t('login.noAccount', '没有账号？')}<Link to="/register" className="font-medium">{t('login.registerNow', '立即注册')}</Link>
              </div>
            )}

            <Alert
              type="info"
              showIcon
              icon={<MobileOutlined />}
              message={t('login.totpSupportTitle', '支持 TOTP 双因素认证')}
              description={t('login.totpSupportDesc', '支持 Google Authenticator、Microsoft Authenticator 等标准 TOTP 应用。请在个人设置中绑定。')}
            />
          </Card>

          <p className="text-center text-slate-400 text-xs mt-6 lg:hidden">
            © 2026 {publicSettings.appName}. {t('login.allRightsReserved', '保留所有权利。')}
          </p>
        </div>
      </div>
    </div>
  )
}
