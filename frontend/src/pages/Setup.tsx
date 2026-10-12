import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Card, Button, Input, Form, message, Steps, Typography, Alert, Spin } from 'antd'
import {
  SafetyCertificateOutlined,
  LockOutlined,
  MailOutlined,
  UserOutlined,
  CheckCircleOutlined,
} from '@ant-design/icons'
import { setupAPI } from '@/lib/api'
import { usePublicSettings } from '@/hooks/usePublicSettings'

const { Text, Paragraph, Title } = Typography

export default function Setup() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [form] = Form.useForm()
  const publicSettings = usePublicSettings()

  // 检查初始化状态
  useEffect(() => {
    const checkStatus = async () => {
      try {
        const res: any = await setupAPI.getStatus()
        // 如果 License 未激活，跳转到激活页
        if (!res.license_valid) {
          navigate('/activate', { replace: true })
          return
        }
        // 如果已完成设置，跳转到登录
        if (res.setup_completed) {
          navigate('/login', { replace: true })
          return
        }
      } catch {
        // 忽略错误，允许继续
      } finally {
        setLoading(false)
      }
    }
    checkStatus()
  }, [navigate])

  // 设置管理员密码
  const handleSubmit = async (values: any) => {
    setSubmitting(true)
    try {
      await setupAPI.setupAdmin({
        password: values.password,
        confirm_password: values.confirm_password,
        email: values.email,
        full_name: values.full_name || 'System Administrator',
      })
      message.success(t('setup.successMsg', '超级管理员设置成功！请使用 admin 账号登录'))
      navigate('/login', { replace: true })
    } catch {
      // 错误已由拦截器处理
    } finally {
      setSubmitting(false)
    }
  }

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center gradient-bg">
        <Spin size="large" />
      </div>
    )
  }

  return (
    <div className="min-h-screen flex items-center justify-center gradient-bg relative overflow-hidden">
      {/* 背景装饰 */}
      <div className="absolute inset-0 overflow-hidden">
        <div className="absolute -top-40 -right-40 w-96 h-96 bg-white/10 rounded-full blur-3xl"></div>
        <div className="absolute -bottom-40 -left-40 w-96 h-96 bg-white/10 rounded-full blur-3xl"></div>
      </div>

      <div className="relative z-10 w-full max-w-md px-4 py-8">
        {/* Logo */}
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 bg-white/20 backdrop-blur-md rounded-2xl mb-4">
            <SafetyCertificateOutlined className="text-3xl text-white" />
          </div>
          <h1 className="text-3xl font-bold text-white tracking-tight">{publicSettings.appName}</h1>
          <p className="text-white/70 mt-2">{t('setup.sysInit', '系统初始化')}</p>
        </div>

        <Card className="glass-effect border-white/20 shadow-2xl" styles={{ body: { padding: '32px' } }}>
          <Steps
            current={2}
            className="mb-8"
            items={[
              { title: t('setup.activateLicense', '激活 License'), icon: <CheckCircleOutlined /> },
              { title: t('setup.setAdmin', '设置管理员'), icon: <LockOutlined /> },
              { title: t('setup.complete', '完成'), icon: <CheckCircleOutlined /> },
            ]}
          />

          <Title level={4} className="!text-white mb-2">
            {t('setup.title', '设置超级管理员')}
          </Title>
          <Paragraph className="!text-white/60 text-sm mb-6">
            {t('setup.descPart1', '这是首次部署，请设置超级管理员账号密码。默认账号为')} <Text strong className="!text-white">admin</Text>。
          </Paragraph>

          <Alert
            className="mb-6"
            type="warning"
            showIcon
            message={t('setup.secPrompt', '安全提示')}
            description={t('setup.secDesc', '请设置强密码（至少8位，包含字母、数字、特殊字符），并妥善保管。此密码设置后无法通过此页面修改。')}
          />

          <Form
            form={form}
            layout="vertical"
            onFinish={handleSubmit}
            size="large"
            initialValues={{ full_name: 'System Administrator' }}
          >
            <Form.Item
              name="email"
              label={<span className="text-white">{t('setup.adminEmail', '管理员邮箱')}</span>}
              rules={[
                { required: true, message: t('setup.reqEmail', '请输入邮箱') },
                { type: 'email', message: t('setup.invEmail', '邮箱格式不正确') },
              ]}
            >
              <Input prefix={<MailOutlined />} placeholder="admin@example.com" />
            </Form.Item>

            <Form.Item
              name="full_name"
              label={<span className="text-white">{t('setup.name', '姓名')}</span>}
              rules={[{ required: true, message: t('setup.reqName', '请输入姓名') }]}
            >
              <Input prefix={<UserOutlined />} placeholder="System Administrator" />
            </Form.Item>

            <Form.Item
              name="password"
              label={<span className="text-white">{t('setup.password', '密码')}</span>}
              rules={[
                { required: true, message: t('setup.reqPwd', '请输入密码') },
                { min: 8, message: t('setup.pwdMin', '密码至少8位') },
              ]}
              hasFeedback
            >
              <Input.Password prefix={<LockOutlined />} placeholder={t('setup.pwdPlh', '至少8位密码')} />
            </Form.Item>

            <Form.Item
              name="confirm_password"
              label={<span className="text-white">{t('setup.confirmPwd', '确认密码')}</span>}
              dependencies={['password']}
              hasFeedback
              rules={[
                { required: true, message: t('setup.reqConfirmPwd', '请确认密码') },
                ({ getFieldValue }) => ({
                  validator(_, value) {
                    if (!value || getFieldValue('password') === value) {
                      return Promise.resolve()
                    }
                    return Promise.reject(new Error(t('setup.pwdMismatch', '两次输入的密码不一致')))
                  },
                }),
              ]}
            >
              <Input.Password prefix={<LockOutlined />} placeholder={t('setup.reenterPwd', '再次输入密码')} />
            </Form.Item>

            <Form.Item>
              <Button type="primary" htmlType="submit" loading={submitting} block size="large">
                {t('setup.completeSetup', '完成设置')}
              </Button>
            </Form.Item>
          </Form>

          <div className="text-center pt-4 border-t border-white/10">
            <Text className="!text-white/40 text-xs">
              {t('setup.footerPart1', '设置完成后，请使用账号')} <Text strong className="!text-white/70">admin</Text> {t('setup.footerPart2', '登录系统')}
            </Text>
          </div>
        </Card>

        <p className="text-center text-white/50 text-sm mt-6">
          © 2026 {publicSettings.appName}. All rights reserved.
        </p>
      </div>
    </div>
  )
}

