import { useEffect, useState } from 'react'
import { Card, Form, Input, Button, Select, message } from 'antd'
import { Link, useNavigate } from 'react-router-dom'
import { MailOutlined, UserOutlined, LockOutlined, IdcardOutlined, SafetyCertificateOutlined, ApartmentOutlined } from '@ant-design/icons'
import { authAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'
import { usePublicSettings } from '@/hooks/usePublicSettings'

export default function Register() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const publicSettings = usePublicSettings()
  const [departments, setDepartments] = useState<{ id: string; name: string }[]>([])
  const [departmentsLoading, setDepartmentsLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    authAPI
      .registrationDepartments()
      .then((result: any) => {
        if (!cancelled) setDepartments(Array.isArray(result?.items) ? result.items : [])
      })
      .catch(() => {
        if (!cancelled) setDepartments([])
      })
      .finally(() => {
        if (!cancelled) setDepartmentsLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  const submit = async (values: any) => {
    const result: any = await authAPI.register(values)
    message.success(result.message || '注册成功，请等待管理员启用账号后登录。')
    navigate('/login')
  }

  return (
    <div className="auth-layout">
      <div className="auth-form-panel">
        <div className="w-full max-w-[420px]">
          {/* Logo */}
          <div className="flex items-center justify-center gap-3 mb-8">
            <div className="app-logo-mark flex items-center justify-center w-11 h-11 rounded-xl">
              <SafetyCertificateOutlined className="text-xl text-white" />
            </div>
            <div className="text-left">
              <div className="font-semibold text-lg text-slate-800">{publicSettings.appName}</div>
              <div className="text-slate-400 text-xs">{t('login.appDesc', 'AI 代码审计平台')}</div>
            </div>
          </div>

          <h2 className="auth-form-title">{t('register.title', '创建账号')}</h2>
          <p className="auth-form-subtitle">注册后需由超级管理员或所属部门管理员启用账号</p>

          <Card styles={{ body: { padding: '28px 28px 24px' } }} className="auth-card page-card">
            <Form layout="vertical" onFinish={submit} size="large">
              <Form.Item name="email" label={t('register.email', '邮箱')} rules={[{ required: true, type: 'email' }]}>
                <Input prefix={<MailOutlined className="text-slate-400" />} placeholder={t('register.emailPlaceholder', '请输入邮箱')} />
              </Form.Item>
              <Form.Item name="username" label={t('register.username', '用户名')} rules={[{ required: true, min: 3 }]}>
                <Input prefix={<UserOutlined className="text-slate-400" />} placeholder={t('register.usernamePlaceholder', '请输入用户名')} />
              </Form.Item>
              <Form.Item name="full_name" label={t('register.fullName', '姓名')}>
                <Input prefix={<IdcardOutlined className="text-slate-400" />} placeholder={t('register.fullNamePlaceholder', '请输入姓名')} />
              </Form.Item>
              <Form.Item
                name="department_id"
                label={t('register.department', '所属部门')}
                rules={[{ required: true, message: t('register.departmentRequired', '请选择所属部门') }]}
                extra={!departmentsLoading && departments.length === 0 ? t('register.noDepartments', '暂无可选部门，请联系管理员创建部门后再注册') : undefined}
              >
                <Select
                  showSearch
                  optionFilterProp="label"
                  loading={departmentsLoading}
                  suffixIcon={<ApartmentOutlined className="text-slate-400" />}
                  placeholder={t('register.departmentPlaceholder', '请选择所属部门')}
                  options={departments.map((dept) => ({ value: dept.id, label: dept.name }))}
                />
              </Form.Item>
              <Form.Item name="password" label={t('register.password', '密码')} rules={[{ required: true, min: 8 }]}>
                <Input.Password prefix={<LockOutlined className="text-slate-400" />} placeholder={t('register.passwordPlaceholder', '请输入密码（至少 8 位）')} />
              </Form.Item>
              <Form.Item name="confirm" label={t('register.confirmPassword', '确认密码')} dependencies={['password']} rules={[{ required: true }, ({ getFieldValue }) => ({ validator: (_, value) => !value || getFieldValue('password') === value ? Promise.resolve() : Promise.reject(new Error(t('register.passwordMismatch', '两次密码不一致'))) })]}>
                <Input.Password prefix={<LockOutlined className="text-slate-400" />} placeholder={t('register.confirmPasswordPlaceholder', '请再次输入密码')} />
              </Form.Item>
              <Button type="primary" htmlType="submit" block size="large">
                提交注册申请
              </Button>
            </Form>
            <div className="text-center mt-4">
              {t('register.hasAccount', '已有账号？')}<Link to="/login" className="font-medium">{t('register.backToLogin', '返回登录')}</Link>
            </div>
          </Card>

          <p className="text-center text-slate-400 text-xs mt-6">
            © 2026 {publicSettings.appName}. {t('login.allRightsReserved', '保留所有权利。')}
          </p>
        </div>
      </div>
    </div>
  )
}
