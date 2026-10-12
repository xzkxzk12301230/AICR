import { useEffect, useState } from 'react'
import { Card, Table, Button, Modal, Form, Input, Select, Tag, Space, message, Popconfirm } from 'antd'
import { PlusOutlined, EditOutlined, DeleteOutlined, ApartmentOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { PageStats } from '@/components/Pills'
import { memberAPI } from '@/lib/api'
import { useAuthStore, hasPermission } from '@/store/auth'
import { useTranslation } from 'react-i18next'

interface Department {
  id: string
  name: string
  description: string
  parent_id: string | null
  manager_id: string | null
  users?: any[]
  children?: Department[]
}

export default function Departments() {
  const { t } = useTranslation()
  const { user } = useAuthStore()
  const [loading, setLoading] = useState(true)
  const [departments, setDepartments] = useState<Department[]>([])
  const [members, setMembers] = useState<any[]>([])
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<Department | null>(null)
  const [form] = Form.useForm()

  const canManage = hasPermission(user?.role, ['super_admin', 'dept_admin'])

  useEffect(() => {
    loadDepartments()
    loadMembers()
  }, [])

  const loadDepartments = async () => {
    setLoading(true)
    try {
      const res: any = await memberAPI.listDepartments()
      const items: Department[] = res?.items || res || []
      setDepartments(items)
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  const loadMembers = async () => {
    try {
      const res: any = await memberAPI.list({ page: 1, page_size: 200 })
      setMembers(res?.items || [])
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  // 构建树形结构
  const buildTree = (list: Department[]): Department[] => {
    const map = new Map<string, Department>()
    const roots: Department[] = []
    list.forEach((d) => {
      map.set(d.id, { ...d, children: [] })
    })
    list.forEach((d) => {
      const node = map.get(d.id)!
      if (d.parent_id && map.has(d.parent_id)) {
        map.get(d.parent_id)!.children!.push(node)
      } else {
        roots.push(node)
      }
    })
    return roots
  }

  // 扁平化（带层级缩进显示）
  const flatten = (tree: Department[], depth = 0): any[] => {
    const result: any[] = []
    tree.forEach((node) => {
      result.push({ ...node, _depth: depth })
      if (node.children && node.children.length > 0) {
        result.push(...flatten(node.children, depth + 1))
      }
    })
    return result
  }

  const treeData = buildTree(departments)
  const flatData = flatten(treeData)

  const handleCreate = () => {
    setEditing(null)
    form.resetFields()
    setModalOpen(true)
  }

  const handleEdit = (record: Department) => {
    setEditing(record)
    form.setFieldsValue(record)
    setModalOpen(true)
  }

  const handleDelete = async (id: string) => {
    try {
      await memberAPI.deleteDepartment(id)
      message.success(t('common.deleteSuccess'))
      loadDepartments()
    } catch (err: any) {
      const msg = err?.response?.data?.message
      message.error(msg || t('common.deleteFailed'))
    }
  }

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields()
      if (editing) {
        await memberAPI.updateDepartment(editing.id, values)
        message.success(t('common.updateSuccess'))
      } else {
        await memberAPI.createDepartment(values)
        message.success(t('common.createSuccess'))
      }
      setModalOpen(false)
      loadDepartments()
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    }
  }

  // 部门成员数统计
  const memberCount = (deptId: string) => {
    return members.filter((m) => m.department_id === deptId).length
  }

  // 含成员部门数统计
  const departmentsWithMembers = departments.filter((d) => memberCount(d.id) > 0).length

  // 管理员姓名
  const managerName = (managerId: string | null) => {
    if (!managerId) return '-'
    const m = members.find((u) => u.id === managerId)
    return m?.full_name || m?.username || '-'
  }

  return (
    <div>
      <PageHeader
        icon={<ApartmentOutlined />}
        title={t('departments.title')}
        description={t('departments.pageDescription', '组织部门架构管理')}
        extra={
          canManage && (
            <Button type="primary" icon={<PlusOutlined />} onClick={handleCreate}>
              {t('departments.create')}
            </Button>
          )
        }
      />
      <PageStats
        items={[
          { label: t('departments.totalDepartments', '部门总数'), value: departments.length, tone: 'blue' },
          { label: t('departments.departmentsWithMembers', '含成员部门'), value: departmentsWithMembers, tone: 'green' },
        ]}
      />
      <Card className="page-card">
        <Table
          loading={loading}
          dataSource={flatData}
          rowKey="id"
          pagination={false}
          columns={[
            {
              title: t('departments.name'),
              dataIndex: 'name',
              key: 'name',
              render: (name: string, record: any) => (
                <span style={{ paddingLeft: record._depth * 24 }}>
                  {record._depth > 0 && '└─ '}
                  <Tag color="blue">{name}</Tag>
                </span>
              ),
            },
            {
              title: t('departments.description'),
              dataIndex: 'description',
              key: 'description',
              render: (v: string) => (v ? <span className="table-sub-text">{v}</span> : '-'),
            },
            {
              title: t('departments.manager'),
              key: 'manager',
              render: (_: any, r: Department) => <span className="cell-user-name">{managerName(r.manager_id)}</span>,
            },
            {
              title: t('departments.memberCount'),
              key: 'member_count',
              render: (_: any, r: Department) => <span className="table-sub-text">{memberCount(r.id)}</span>,
            },
            {
              title: t('common.action'),
              key: 'action',
              width: 150,
              render: (_: any, r: Department) =>
                canManage && (
                  <Space>
                    <Button size="small" icon={<EditOutlined />} onClick={() => handleEdit(r)} />
                    <Popconfirm
                      title={t('departments.confirmDelete')}
                      description={t('departments.deleteHint')}
                      onConfirm={() => handleDelete(r.id)}
                    >
                      <Button size="small" danger icon={<DeleteOutlined />} />
                    </Popconfirm>
                  </Space>
                ),
            },
          ]}
        />
      </Card>

      <Modal
        title={editing ? t('departments.edit') : t('departments.create')}
        open={modalOpen}
        onOk={handleSubmit}
        onCancel={() => setModalOpen(false)}
        width={600}
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label={t('departments.name')} rules={[{ required: true }]}>
            <Input placeholder={t('departments.namePlaceholder')} />
          </Form.Item>
          <Form.Item name="description" label={t('departments.description')}>
            <Input.TextArea rows={3} placeholder={t('departments.descriptionPlaceholder')} />
          </Form.Item>
          <Form.Item name="parent_id" label={t('departments.parent')}>
            <Select placeholder={t('departments.parentPlaceholder')} allowClear>
              {departments.map((d) => (
                <Select.Option key={d.id} value={d.id}>
                  {d.name}
                </Select.Option>
              ))}
            </Select>
          </Form.Item>
          <Form.Item name="manager_id" label={t('departments.manager')}>
            <Select placeholder={t('departments.managerPlaceholder')} allowClear showSearch optionFilterProp="children">
              {members.map((m) => (
                <Select.Option key={m.id} value={m.id}>
                  {m.full_name || m.username} ({m.email})
                </Select.Option>
              ))}
            </Select>
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
