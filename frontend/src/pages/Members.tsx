import { useEffect, useState } from 'react'
import { Card, Table, Button, Modal, Form, Input, Select, Tag, Space, message, Popconfirm, Tabs, InputNumber, Avatar } from 'antd'
import { PlusOutlined, EditOutlined, DeleteOutlined, KeyOutlined, CopyOutlined, LockOutlined, TeamOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { StatusPill, PageStats, TableToolbar } from '@/components/Pills'
import { memberAPI } from '@/lib/api'
import { useAuthStore, ROLE_LABELS } from '@/store/auth'
import { useTranslation } from 'react-i18next'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'

const AVATAR_COLORS = ['#2b5cff', '#0891b2', '#e11d48', '#d97706', '#7c3aed', '#16a34a']

const avatarColor = (username: string | undefined, index: number) => {
  if (!username) return AVATAR_COLORS[index % AVATAR_COLORS.length]
  let hash = 0
  for (let i = 0; i < username.length; i++) {
    hash = (hash * 31 + username.charCodeAt(i)) >>> 0
  }
  return AVATAR_COLORS[hash % AVATAR_COLORS.length]
}

export default function Members() {
  const { t } = useTranslation()
  const { user } = useAuthStore()
  const [loading, setLoading] = useState(true)
  const [members, setMembers] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const { page, pageSize, handlePageChange } = useServerPagination(15)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<any>(null)
  const [form] = Form.useForm()
  const [tokens, setTokens] = useState<any[]>([])
  const [tokenModal, setTokenModal] = useState(false)
  const [newToken, setNewToken] = useState('')
  const [tokenForm] = Form.useForm()

  const isSuperAdmin = user?.role === 'super_admin'

  useEffect(() => {
    loadMembers()
  }, [page, pageSize])

  const loadMembers = async () => {
    setLoading(true)
    try {
      const res: any = await memberAPI.list({ page, page_size: pageSize })
      setMembers(res?.items || [])
      setTotal(res?.total || 0)
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  const loadTokens = async () => {
    try {
      const res: any = await memberAPI.listTokens()
      setTokens(res?.items || res || [])
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleCreate = () => {
    setEditing(null)
    form.resetFields()
    setModalOpen(true)
  }

  const handleEdit = (record: any) => {
    setEditing(record)
    form.setFieldsValue(record)
    setModalOpen(true)
  }

  const handleDelete = async (id: string) => {
    try {
      await memberAPI.delete(id)
      message.success(t('members.deleteSuccess', '删除成功'))
      loadMembers()
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleResetPassword = (record: any) => {
    Modal.confirm({
      title: t('members.resetPassword', '重置密码'),
      content: t('members.generateTempPassword', '为 {{name}} 生成临时密码？').replace('{{name}}', record.full_name || record.username),
      onOk: async () => {
        const res: any = await memberAPI.resetPasswordWithValue(record.id)
        Modal.info({
          title: t('members.tempPassword', '临时密码'),
          content: <Input.TextArea value={res.temporary_password || ''} readOnly autoSize />,
        })
      },
    })
  }

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields()
      if (editing) {
        await memberAPI.update(editing.id, values)
        message.success(t('members.updateSuccess', '更新成功'))
      } else {
        await memberAPI.create(values)
        message.success(t('members.createSuccess', '创建成功'))
      }
      setModalOpen(false)
      loadMembers()
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    }
  }

  const handleCreateToken = async () => {
    try {
      const values = await tokenForm.validateFields()
      const res: any = await memberAPI.createToken(values)
      setNewToken(res.token || res.plain_token || '')
      loadTokens()
      message.success(t('members.tokenCreateSuccess', 'Token 创建成功'))
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    }
  }

  const activeCount = members.filter((m) => m.is_active).length

  return (
    <div>
      <PageHeader
        icon={<TeamOutlined />}
        title={t('members.title', '成员管理')}
        description={t('members.description', '管理平台成员账号与 API Token')}
      />
      <PageStats
        items={[
          { label: t('members.totalMembers', '成员总数'), value: total, tone: 'blue' },
          { label: t('members.activeMembers', '启用中'), value: activeCount, tone: 'green' },
          { label: t('members.apiTokenCount', 'API Token 数'), value: tokens.length, tone: 'cyan' },
        ]}
      />
      <Card className="page-card">
        <Tabs
          items={[
            {
              key: 'members',
              label: t('members.memberManagement', '成员管理'),
              children: (
                <>
                  <TableToolbar
                    right={
                      <Button type="primary" icon={<PlusOutlined />} onClick={handleCreate}>
                        {t('members.addMember', '添加成员')}
                      </Button>
                    }
                  />
                  <Table
                    loading={loading}
                    dataSource={members}
                    rowKey="id"
                    pagination={{
                      current: page,
                      total,
                      pageSize,
                      showSizeChanger: true,
                      pageSizeOptions: [15, ...DEFAULT_PAGE_SIZE_OPTIONS.filter((size) => size > 15)],
                      onChange: handlePageChange,
                    }}
                    columns={[
                      {
                        title: t('members.name', '姓名'),
                        dataIndex: 'full_name',
                        key: 'full_name',
                        render: (_: any, r: any, index: number) => (
                          <div className="cell-user">
                            <Avatar size={34} style={{ backgroundColor: avatarColor(r.username, index) }}>
                              {(r.full_name || r.username || '?').charAt(0).toUpperCase()}
                            </Avatar>
                            <div>
                              <div className="cell-user-name">{r.full_name || r.username}</div>
                              <div className="cell-user-sub">{r.username}</div>
                            </div>
                          </div>
                        ),
                      },
                      { title: t('members.email', '邮箱'), dataIndex: 'email', key: 'email', render: (v: string) => <span className="table-sub-text">{v}</span> },
                      {
                        title: t('members.role', '角色'),
                        dataIndex: 'role',
                        key: 'role',
                        render: (v: string) => {
                          const colors: any = {
                            super_admin: 'red',
                            dept_admin: 'orange',
                            member: 'blue',
                            auditor: 'purple',
                          }
                          return <Tag color={colors[v]}>{ROLE_LABELS[v] || v}</Tag>
                        },
                      },
                      { title: t('members.department', '部门'), dataIndex: ['department', 'name'], key: 'department' },
                      {
                        title: t('members.status', '状态'),
                        dataIndex: 'is_active',
                        key: 'is_active',
                        render: (v: boolean) => <StatusPill status={v ? 'completed' : 'default'} label={v ? t('members.active', '启用') : t('members.inactive', '禁用')} />,
                      },
                      {
                        title: t('members.action', '操作'),
                        key: 'action',
                        width: 150,
                        render: (_: any, r: any) => (
                          <Space>
                            <Button size="small" icon={<EditOutlined />} onClick={() => handleEdit(r)} />
                            <Button size="small" icon={<LockOutlined />} onClick={() => handleResetPassword(r)} />
                            <Popconfirm title={t('members.deleteConfirm', '确定删除？')} onConfirm={() => handleDelete(r.id)}>
                              <Button size="small" danger icon={<DeleteOutlined />} />
                            </Popconfirm>
                          </Space>
                        ),
                      },
                    ]}
                  />
                </>
              ),
            },
            {
              key: 'tokens',
              label: t('members.apiToken', 'API Token'),
              children: (
                <>
                  <TableToolbar
                    right={
                      <Button type="primary" icon={<KeyOutlined />} onClick={() => { setTokenModal(true); setNewToken(''); tokenForm.resetFields() }}>
                        {t('members.createToken', '创建 Token')}
                      </Button>
                    }
                  />
                  <Table
                    dataSource={tokens}
                    rowKey="id"
                    pagination={false}
                    columns={[
                      { title: t('members.tokenName', '名称'), dataIndex: 'name', key: 'name' },
                      { title: 'Token', dataIndex: 'token_preview', key: 'token_preview', render: (v: string) => <code>{v}...</code> },
                      {
                        title: t('members.scopes', '权限'),
                        dataIndex: 'scopes',
                        key: 'scopes',
                        render: (v: string[]) => v?.map((s) => <Tag key={s}>{s}</Tag>),
                      },
                      {
                        title: t('members.lastUsed', '最后使用'),
                        dataIndex: 'last_used_at',
                        key: 'last_used_at',
                        render: (v: string) => v ? <span className="table-sub-text">{new Date(v).toLocaleString('zh-CN')}</span> : t('members.never', '从未'),
                      },
                      {
                        title: t('members.expiresAt', '过期时间'),
                        dataIndex: 'expires_at',
                        key: 'expires_at',
                        render: (v: string) => v ? <span className="table-sub-text">{new Date(v).toLocaleString('zh-CN')}</span> : t('members.neverExpires', '永不过期'),
                      },
                      {
                        title: t('members.action', '操作'),
                        key: 'action',
                        render: (_: any, r: any) => (
                          <Popconfirm title={t('members.deleteTokenConfirm', '确定删除此 Token？')} onConfirm={async () => { await memberAPI.deleteToken(r.id); loadTokens() }}>
                            <Button size="small" danger icon={<DeleteOutlined />} />
                          </Popconfirm>
                        ),
                      },
                    ]}
                  />
                </>
              ),
            },
          ]}
          onChange={(key) => { if (key === 'tokens') loadTokens() }}
        />
      </Card>

      {/* 成员表单 */}
      <Modal
        title={editing ? t('members.editMember', '编辑成员') : t('members.addMember', '添加成员')}
        open={modalOpen}
        onOk={handleSubmit}
        onCancel={() => setModalOpen(false)}
        width={600}
      >
        <Form form={form} layout="vertical">
          <Form.Item name="email" label={t('members.email', '邮箱')} rules={[{ required: true, type: 'email' }]}>
            <Input placeholder="user@example.com" />
          </Form.Item>
          <Form.Item name="username" label={t('members.username', '用户名')} rules={[{ required: true }]}>
            <Input placeholder={t('members.username', '用户名')} />
          </Form.Item>
          <Form.Item name="full_name" label={t('members.name', '姓名')} rules={[{ required: true }]}>
            <Input placeholder={t('members.name', '姓名')} />
          </Form.Item>
          <Form.Item name="phone" label={t('members.phone', '手机号')}>
            <Input placeholder={t('members.phone', '手机号')} />
          </Form.Item>
          <Form.Item name="role" label={t('members.role', '角色')} rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'super_admin', label: t('members.roleSuperAdmin', '超级管理员'), disabled: !isSuperAdmin },
                { value: 'dept_admin', label: t('members.roleDeptAdmin', '部门管理员') },
                { value: 'member', label: t('members.roleMember', '普通成员') },
                { value: 'auditor', label: t('members.roleAuditor', '审计员') },
              ]}
            />
          </Form.Item>
          <Form.Item name="department_id" label={t('members.department', '部门')}>
            <Select placeholder={t('members.selectDepartment', '选择部门')} allowClear />
          </Form.Item>
          {!editing && (
            <Form.Item name="password" label={t('members.initialPassword', '初始密码')} rules={[{ required: true, min: 8 }]}>
              <Input.Password placeholder={t('members.atLeast8Chars', '至少8位')} />
            </Form.Item>
          )}
        </Form>
      </Modal>

      {/* Token 表单 */}
      <Modal
        title={t('members.createApiToken', '创建 API Token')}
        open={tokenModal}
        onCancel={() => setTokenModal(false)}
        footer={newToken ? [<Button key="close" onClick={() => setTokenModal(false)}>{t('common.close', '关闭')}</Button>] : [
          <Button key="cancel" onClick={() => setTokenModal(false)}>{t('common.cancel', '取消')}</Button>,
          <Button key="create" type="primary" onClick={handleCreateToken}>{t('common.create', '创建')}</Button>,
        ]}
      >
        {newToken ? (
          <div className="space-y-3">
            <p className="text-orange-500 font-medium">⚠️ {t('members.tokenSaveWarning', '请妥善保存，此 Token 仅显示一次！')}</p>
            <Input.Group compact>
              <Input value={newToken} readOnly style={{ width: 'calc(100% - 80px)' }} />
              <Button type="primary" icon={<CopyOutlined />} onClick={() => { navigator.clipboard.writeText(newToken); message.success(t('members.copied', '已复制')) }}>
                {t('common.copy', '复制')}
              </Button>
            </Input.Group>
          </div>
        ) : (
          <Form form={tokenForm} layout="vertical">
            <Form.Item name="name" label={t('members.tokenNameLabel', 'Token 名称')} rules={[{ required: true }]}>
              <Input placeholder={t('members.tokenNamePlaceholder', '例如：CI/CD Pipeline')} />
            </Form.Item>
            <Form.Item name="scopes" label={t('members.scopesLabel', '权限范围')} rules={[{ required: true }]}>
              <Select
                mode="multiple"
                options={[
                  { value: 'scan:trigger', label: t('members.scopeScanTrigger', '触发扫描') },
                  { value: 'scan:read', label: t('members.scopeScanRead', '读取扫描结果') },
                  { value: 'project:read', label: t('members.scopeProjectRead', '读取项目') },
                  { value: 'finding:read', label: t('members.scopeFindingRead', '读取漏洞') },
                ]}
              />
            </Form.Item>
            <Form.Item name="expires_days" label={t('members.expiresDays', '有效期（天，0=永久）')}>
              <InputNumber min={0} max={365} placeholder="0" style={{ width: '100%' }} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </div>
  )
}
