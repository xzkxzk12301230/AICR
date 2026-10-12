import { Card, Form, Input, Button, Avatar, Descriptions, Tag, message, Tabs, Modal } from 'antd'
import { UserOutlined, LockOutlined, SafetyCertificateOutlined, MailOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { useAuthStore, ROLE_LABELS } from '@/store/auth'
import { authAPI } from '@/lib/api'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

export default function Profile() {
  const { t } = useTranslation()
  const { user, updateUser } = useAuthStore()
  const [form] = Form.useForm()
  const [pwdForm] = Form.useForm()
  const [totpForm] = Form.useForm()
  const [loading, setLoading] = useState(false)
  const [totpSetup, setTotpSetup] = useState<{ secret: string; uri: string } | null>(null)

  useEffect(() => {
    form.setFieldsValue(user || {})
  }, [form, user])

  const handleSaveProfile = async () => {
    setLoading(true)
    try {
      const values = await form.validateFields()
      const res: any = await authAPI.updateMe({
        full_name: values.full_name,
        phone: values.phone,
        avatar_url: values.avatar_url,
      })
      updateUser(res)
      message.success(t('profile.saveSuccess', '保存成功'))
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    } finally {
      setLoading(false)
    }
  }

  const handleChangePassword = async () => {
    setLoading(true)
    try {
      const values = await pwdForm.validateFields()
      await authAPI.changePassword({
        old_password: values.old_password,
        new_password: values.new_password,
      })
      message.success(t('profile.passwordChangeSuccess', '密码修改成功'))
      pwdForm.resetFields()
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    } finally {
      setLoading(false)
    }
  }

  const handleSetup2FA = async () => {
    try {
      const res: any = await authAPI.setup2FA()
      setTotpSetup({ secret: res.secret, uri: res.uri })
      totpForm.resetFields()
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleVerify2FA = async () => {
    try {
      const values = await totpForm.validateFields()
      await authAPI.verify2FA(values.code)
      updateUser({ totp_enabled: true })
      setTotpSetup(null)
      message.success(t('profile.twoFactorEnabled', '双因素认证已启用'))
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    }
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<UserOutlined />}
        title={t('profile.title', '个人中心')}
        description={t('profile.description', '个人信息与安全设置')}
      />
      <Card className="page-card">
        <Tabs
          items={[
            {
              key: 'info',
              label: t('profile.personalInfo', '个人信息'),
              children: (
                <div style={{ maxWidth: 600 }}>
                <div className="dashboard-welcome mb-6">
                  <div className="flex items-center gap-4">
                    <Avatar size={72} icon={<UserOutlined />} style={{ backgroundColor: '#2563eb', border: '2px solid rgba(255, 255, 255, 0.25)' }} />
                    <div>
                      <h2>{user?.full_name || user?.username}</h2>
                      <p>{user?.email}</p>
                    </div>
                  </div>
                  <Tag color="blue">{ROLE_LABELS[user?.role || ''] || user?.role}</Tag>
                </div>

                <Descriptions column={2} bordered size="small" className="mb-6">
                  <Descriptions.Item label={t('profile.username', '用户名')}>{user?.username}</Descriptions.Item>
                  <Descriptions.Item label={t('profile.email', '邮箱')}>{user?.email}</Descriptions.Item>
                  <Descriptions.Item label={t('profile.role', '角色')}>{ROLE_LABELS[user?.role || '']}</Descriptions.Item>
                  <Descriptions.Item label={t('profile.department', '部门')}>{user?.department_id || '-'}</Descriptions.Item>
                </Descriptions>

                <Form form={form} layout="vertical" initialValues={user || {}}>
                  <Form.Item label={t('profile.name', '姓名')} name="full_name">
                    <Input prefix={<UserOutlined />} />
                  </Form.Item>
                  <Form.Item label={t('profile.email', '邮箱')} name="email">
                    <Input prefix={<MailOutlined />} disabled />
                  </Form.Item>
                  <Form.Item label={t('profile.phone', '手机号')} name="phone">
                    <Input placeholder={t('profile.phonePlaceholder', '手机号')} />
                  </Form.Item>
                  <Form.Item>
                    <Button type="primary" loading={loading} onClick={handleSaveProfile}>{t('profile.saveChanges', '保存修改')}</Button>
                  </Form.Item>
                </Form>
              </div>
            ),
          },
          {
            key: 'password',
            label: t('profile.changePassword', '修改密码'),
            children: (
              <Form form={pwdForm} layout="vertical" style={{ maxWidth: 400 }}>
                <Form.Item label={t('profile.currentPassword', '当前密码')} name="old_password" rules={[{ required: true }]}>
                  <Input.Password prefix={<LockOutlined />} />
                </Form.Item>
                <Form.Item label={t('profile.newPassword', '新密码')} name="new_password" rules={[{ required: true }, { min: 8 }]}>
                  <Input.Password prefix={<LockOutlined />} />
                </Form.Item>
                <Form.Item label={t('profile.confirmNewPassword', '确认新密码')} name="confirm_password" rules={[
                  { required: true },
                  ({ getFieldValue }) => ({
                    validator(_, value) {
                      if (!value || getFieldValue('new_password') === value) {
                        return Promise.resolve()
                      }
                      return Promise.reject(new Error(t('profile.passwordsDoNotMatch', '两次密码不一致')))
                    },
                  }),
                ]}>
                  <Input.Password prefix={<LockOutlined />} />
                </Form.Item>
                <Form.Item>
                  <Button type="primary" loading={loading} onClick={handleChangePassword}>
                    {t('profile.changePasswordBtn', '修改密码')}
                  </Button>
                </Form.Item>
              </Form>
            ),
          },
          {
            key: '2fa',
            label: t('profile.twoFactorAuth', '双因素认证'),
            children: (
              <div style={{ maxWidth: 400 }}>
                <div className="flex items-center justify-between p-4 bg-gray-50 rounded-lg mb-4">
                  <div className="flex items-center gap-3">
                    <SafetyCertificateOutlined className="text-2xl text-blue-500" />
                    <div>
                      <div className="font-medium">{t('profile.totpAuthenticator', 'TOTP 认证器')}</div>
                      <div className="text-sm text-gray-500">{t('profile.totpDescription', '使用 Google/Microsoft Authenticator')}</div>
                    </div>
                  </div>
                  <Tag color={user?.totp_enabled ? 'success' : 'default'}>
                    {user?.totp_enabled ? t('profile.enabled', '已启用') : t('profile.notEnabled', '未启用')}
                  </Tag>
                </div>
                <Button type="primary" icon={<SafetyCertificateOutlined />} onClick={handleSetup2FA}>
                  {user?.totp_enabled ? t('profile.rebindAuthenticator', '重新绑定认证器') : t('profile.enableTwoFactor', '启用双因素认证')}
                </Button>
              </div>
            ),
          },
        ]}
        />
      </Card>

      <Modal
        title={t('profile.bindTotp', '绑定 TOTP 认证器')}
        open={!!totpSetup}
        onCancel={() => setTotpSetup(null)}
        onOk={handleVerify2FA}
        okText={t('profile.verifyAndEnable', '验证并启用')}
        destroyOnClose
      >
        {totpSetup && (
          <div className="space-y-4">
            <Form layout="vertical" form={totpForm}>
              <Form.Item label={t('profile.secret', '密钥')}>
                <Input value={totpSetup.secret} readOnly />
              </Form.Item>
              <Form.Item label="URI">
                <Input.TextArea value={totpSetup.uri} readOnly autoSize={{ minRows: 2, maxRows: 4 }} />
              </Form.Item>
              <Form.Item label={t('profile.verificationCode', '验证码')} name="code" rules={[{ required: true, len: 6 }]}>
                <Input maxLength={6} prefix={<SafetyCertificateOutlined />} />
              </Form.Item>
            </Form>
          </div>
        )}
      </Modal>
    </div>
  )
}
