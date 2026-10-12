import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button, Card, Form, Input, Modal, Popconfirm, Space, Table, message } from 'antd'
import { CheckCircleOutlined, ClearOutlined, DeleteOutlined, KeyOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { PageStats } from '@/components/Pills'
import { sshCredentialAPI } from '@/lib/api'

export default function SSHCredentials() {
  const { t } = useTranslation()
  const [items, setItems] = useState<any[]>([])
  const [loading, setLoading] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [form] = Form.useForm()

  const load = async () => {
    setLoading(true)
    try {
      const res: any = await sshCredentialAPI.list()
      setItems(res?.items || [])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const submit = async () => {
    const values = await form.validateFields()
    await sshCredentialAPI.create(values)
    message.success(t('ssh.created', 'SSH 凭证已创建'))
    setModalOpen(false)
    form.resetFields()
    load()
  }

  const remove = async (id: string) => {
    await sshCredentialAPI.delete(id)
    message.success(t('ssh.deleted', 'SSH 凭证已删除'))
    load()
  }

  const generateKey = async () => {
    const res: any = await sshCredentialAPI.generate()
    form.setFieldsValue({ private_key: res.private_key, username: form.getFieldValue('username') || 'git' })
    setModalOpen(true)
    Modal.info({
      title: t('ssh.pubKeyGen', '已生成公钥'),
      width: 720,
      content: <Input.TextArea value={res.public_key} rows={4} readOnly />,
    })
  }

  const testCredential = async (id: string) => {
    const res: any = await sshCredentialAPI.test(id)
    if (res?.ok) {
      message.success(res.fingerprint ? `${t('ssh.keyValidPrefix', 'SSH 私钥有效：')}${res.fingerprint}` : (res.message || t('ssh.keyFormatValid', 'SSH 私钥格式有效')))
    } else {
      message.error(res?.message || t('ssh.testFailed', 'SSH 凭证测试失败'))
    }
  }

  const clearKnownHosts = async () => {
    await sshCredentialAPI.clearKnownHosts()
    message.success(t('ssh.cacheCleared', '已清理 SSH known_hosts 缓存'))
  }

  const platformCounts = items.reduce<Record<string, number>>((acc, item) => {
    const host = String(item?.host || '').toLowerCase()
    const platform = host.includes('github') ? 'github' : host.includes('gitlab') ? 'gitlab' : host.includes('gitea') ? 'gitea' : 'other'
    acc[platform] = (acc[platform] || 0) + 1
    return acc
  }, {})
  const platformMeta: Record<string, { label: string; tone?: 'slate' | 'cyan' | 'green' }> = {
    github: { label: t('ssh.platformGithub', 'GitHub'), tone: 'slate' },
    gitlab: { label: t('ssh.platformGitlab', 'GitLab'), tone: 'cyan' },
    gitea: { label: t('ssh.platformGitea', 'Gitea'), tone: 'green' },
    other: { label: t('ssh.platformOther', '其它') },
  }
  const platformStats = Object.keys(platformMeta)
    .map((key) => ({ key, count: platformCounts[key] || 0 }))
    .filter(({ count }) => count > 0)
    .map(({ key, count }) => ({ label: platformMeta[key].label, value: count, tone: platformMeta[key].tone }))

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<KeyOutlined />}
        title={t('ssh.title', 'SSH 凭证')}
        description={t('ssh.description', 'Git 平台访问凭证管理')}
        extra={
          <Space>
            <Button icon={<ReloadOutlined />} onClick={load} />
            <Button icon={<KeyOutlined />} onClick={generateKey}>{t('ssh.genKey', '生成密钥')}</Button>
            <Popconfirm title={t('ssh.confirmClearCache', '清理 known_hosts 缓存？')} onConfirm={clearKnownHosts}>
              <Button icon={<ClearOutlined />}>{t('ssh.clearCache', '清理缓存')}</Button>
            </Popconfirm>
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setModalOpen(true)}>{t('ssh.newCred', '新建凭证')}</Button>
          </Space>
        }
      />
      <PageStats
        items={[
          { label: t('ssh.totalCredentials', '凭证总数'), value: items.length, tone: 'blue' },
          ...platformStats,
        ]}
      />
      <Card className="page-card">
      <Table
        loading={loading}
        dataSource={items}
        rowKey="id"
        columns={[
          { title: t('ssh.name', '名称'), dataIndex: 'name', key: 'name', render: (v: string) => <span className="table-main-link">{v}</span> },
          { title: t('ssh.host', '主机'), dataIndex: 'host', key: 'host' },
          { title: t('ssh.username', '用户名'), dataIndex: 'username', key: 'username' },
          { title: t('ssh.fingerprint', '指纹'), dataIndex: 'fingerprint', key: 'fingerprint', ellipsis: true, render: (v: string) => <span className="table-sub-text">{v || '-'}</span> },
          {
            title: t('ssh.action', '操作'),
            key: 'action',
            width: 150,
            render: (_: any, record: any) => (
              <Space>
                <Button size="small" icon={<CheckCircleOutlined />} onClick={() => testCredential(record.id)}>{t('ssh.test', '测试')}</Button>
                <Popconfirm title={t('ssh.confirmDel', '删除此凭证？')} onConfirm={() => remove(record.id)}>
                  <Button size="small" danger icon={<DeleteOutlined />} />
                </Popconfirm>
              </Space>
            ),
          },
        ]}
      />

      <Modal title={t('ssh.newCredTitle', '新建 SSH 凭证')} open={modalOpen} onOk={submit} onCancel={() => setModalOpen(false)} width={720}>
        <Form form={form} layout="vertical">
          <Form.Item name="name" label={t('ssh.name', '名称')} rules={[{ required: true }]}>
            <Input />
          </Form.Item>
          <Form.Item name="host" label={t('ssh.host', '主机')}>
            <Input placeholder="github.com / gitlab.example.com" />
          </Form.Item>
          <Form.Item name="username" label={t('ssh.username', '用户名')}>
            <Input placeholder="git" />
          </Form.Item>
          <Form.Item name="private_key" label={t('ssh.privateKey', '私钥')} rules={[{ required: true }]}>
            <Input.TextArea rows={10} />
          </Form.Item>
        </Form>
      </Modal>
      </Card>
    </div>
  )
}
