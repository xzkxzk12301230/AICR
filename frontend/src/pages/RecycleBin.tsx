import { useEffect, useState } from 'react'
import { Button, Card, Popconfirm, Space, Table, Tag, message } from 'antd'
import { DeleteOutlined, ReloadOutlined, RollbackOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { PageStats } from '@/components/Pills'
import { projectAPI } from '@/lib/api'
import { useTranslation } from 'react-i18next'

export default function RecycleBin() {
  const { t } = useTranslation()
  const [items, setItems] = useState<any[]>([])
  const [loading, setLoading] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const res: any = await projectAPI.deleted()
      setItems(res?.items || [])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const restore = async (id: string) => {
    await projectAPI.restore(id)
    message.success(t('recycleBin.projectRestored', '项目已恢复'))
    load()
  }

  const remove = async (id: string) => {
    await projectAPI.permanentDelete(id)
    message.success(t('recycleBin.projectDeleted', '项目已永久删除'))
    load()
  }

  const hasDeletedAt = items.some((item) => item?.deleted_at)
  const sevenDaysAgo = Date.now() - 7 * 24 * 60 * 60 * 1000
  const recentDeletedCount = items.filter((item) => item?.deleted_at && new Date(item.deleted_at).getTime() >= sevenDaysAgo).length
  const stats: { label: string; value: number; tone?: 'blue' | 'cyan' | 'red' | 'amber' | 'green' | 'slate' }[] = [
    { label: t('recycleBin.deletedTotal', '已删除项目'), value: items.length, tone: 'slate' },
  ]
  if (hasDeletedAt) {
    stats.push({ label: t('recycleBin.recentDeleted', '近 7 天删除'), value: recentDeletedCount, tone: 'amber' })
  }

  return (
    <div className="space-y-5">
      <PageHeader
        icon={<DeleteOutlined />}
        title={t('recycleBin.title', '项目回收站')}
        description={t('recycleBin.description', '已删除项目与数据的恢复管理')}
        extra={<Button icon={<ReloadOutlined />} onClick={load}>{t('common.refresh', '刷新')}</Button>}
      />
      <PageStats items={stats} />
      <Card className="page-card">
      <Table
        loading={loading}
        rowKey="id"
        dataSource={items}
        columns={[
          { title: t('common.project', '项目'), dataIndex: 'name', key: 'name' },
          { title: t('common.language', '语言'), dataIndex: 'language', key: 'language', width: 120 },
          { title: t('common.source', '来源'), dataIndex: 'repo_type', key: 'repo_type', width: 120, render: (v: string) => <Tag>{v}</Tag> },
          { title: t('recycleBin.deletedTime', '删除时间'), dataIndex: 'deleted_at', key: 'deleted_at', render: (v: string) => v ? new Date(v).toLocaleString('zh-CN') : '-' },
          {
            title: t('common.action', '操作'),
            key: 'action',
            width: 190,
            render: (_: any, r: any) => (
              <Space>
                <Button size="small" icon={<RollbackOutlined />} onClick={() => restore(r.id)}>{t('recycleBin.restore', '恢复')}</Button>
                <Popconfirm title={t('recycleBin.confirmDelete', '永久删除该项目？')} onConfirm={() => remove(r.id)}>
                  <Button size="small" danger icon={<DeleteOutlined />} />
                </Popconfirm>
              </Space>
            ),
          },
        ]}
      />
      </Card>
    </div>
  )
}
