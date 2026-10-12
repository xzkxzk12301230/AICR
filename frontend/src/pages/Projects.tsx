import { useEffect, useState } from 'react'
import { Card, Table, Button, Modal, Form, Input, Select, Tag, Space, message, Popconfirm, Upload, Alert, InputNumber } from 'antd'
import { PlusOutlined, EditOutlined, DeleteOutlined, ScanOutlined, UploadOutlined, InboxOutlined, EyeOutlined, ReloadOutlined, CheckSquareOutlined, ClearOutlined, ProjectOutlined } from '@ant-design/icons'
import { useNavigate } from 'react-router-dom'
import PageHeader from '@/components/PageHeader'
import { PageStats, StatusPill, TableToolbar } from '@/components/Pills'
import { projectAPI, scanAPI } from '@/lib/api'
import { useAuthStore, hasPermission } from '@/store/auth'
import { useTranslation } from 'react-i18next'
import { DEFAULT_PAGE_SIZE_OPTIONS, useServerPagination } from '@/hooks/useServerPagination'

const { Dragger } = Upload

export default function Projects() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { user } = useAuthStore()
  const [loading, setLoading] = useState(true)
  const [projects, setProjects] = useState<any[]>([])
  const [total, setTotal] = useState(0)
  const { page, pageSize, handlePageChange } = useServerPagination(10)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<any>(null)
  const [form] = Form.useForm()
  const [uploadModalOpen, setUploadModalOpen] = useState(false)
  const [uploadProject, setUploadProject] = useState<any>(null)
  const [uploading, setUploading] = useState(false)
  const [scanModalOpen, setScanModalOpen] = useState(false)
  const [scanTargets, setScanTargets] = useState<any[]>([])
  const [scanSubmitting, setScanSubmitting] = useState(false)
  const [scanAllLoading, setScanAllLoading] = useState(false)
  const [selectedProjectIds, setSelectedProjectIds] = useState<string[]>([])
  const [selectedProjectMap, setSelectedProjectMap] = useState<Record<string, any>>({})
  const [scanForm] = Form.useForm()
  const [branchOptions, setBranchOptions] = useState<{ value: string; label: string }[]>([])
  const [branchLoading, setBranchLoading] = useState(false)
  const watchedRepoType = Form.useWatch('repo_type', form)
  const watchedRepoURL = Form.useWatch('repo_url', form)

  const canEdit = hasPermission(user?.role, ['super_admin', 'dept_admin', 'member'])

  useEffect(() => {
    loadProjects()
  }, [page, pageSize])

  const isGitRepoType = (repoType?: string) => ['github', 'gitlab', 'gitea'].includes(repoType || '')

  const setBranches = (branches: string[]) => {
    const unique = Array.from(new Set(branches.map((item) => item?.trim()).filter(Boolean)))
    const safe = unique.length > 0 ? unique : ['main']
    setBranchOptions(safe.map((branch) => ({ value: branch, label: branch })))
    const current = form.getFieldValue('repo_branch')
    if (!current || (unique.length > 0 && !safe.includes(current))) {
      form.setFieldsValue({ repo_branch: safe.includes('main') ? 'main' : safe[0] })
    }
  }

  const loadBranchOptions = async (repoTypeArg?: string, repoURLArg?: string, projectId?: string, forcePreview = false) => {
    const repoType = repoTypeArg || form.getFieldValue('repo_type')
    const repoURL = (repoURLArg || form.getFieldValue('repo_url') || '').trim()
    if (!isGitRepoType(repoType) || !repoURL) {
      setBranches(['main'])
      return
    }

    setBranchLoading(true)
    try {
      const res: any = projectId && !forcePreview
        ? await projectAPI.getBranches(projectId)
        : await projectAPI.previewBranches({
          repo_type: repoType,
          repo_url: repoURL,
          username: form.getFieldValue('preview_username'),
          token: form.getFieldValue('preview_token'),
        })
      const branches = (res?.items || []).filter(Boolean)
      setBranches(branches)
      if (res?.warning) {
        message.warning(res.warning)
      }
      if (branches.length === 0) {
        message.warning(t('projects.branchReadError', '未读取到远程分支，请检查仓库地址或 Git 凭证'))
      }
    } catch (err: any) {
      setBranches([form.getFieldValue('repo_branch') || 'main'])
      message.error(err?.response?.data?.message || t('projects.branchReadFail', '读取远程分支失败，请检查仓库地址或 Git 凭证'))
    } finally {
      setBranchLoading(false)
    }
  }

  useEffect(() => {
    if (!modalOpen || !isGitRepoType(watchedRepoType)) return
    const repoURL = String(watchedRepoURL || '').trim()
    if (repoURL.length < 8) return
    const timer = window.setTimeout(() => {
      loadBranchOptions(watchedRepoType, repoURL, undefined, true)
    }, 700)
    return () => window.clearTimeout(timer)
  }, [modalOpen, watchedRepoType, watchedRepoURL])

  const loadProjects = async () => {
    setLoading(true)
    try {
      const res: any = await projectAPI.list({ page, page_size: pageSize })
      setProjects(res?.items || [])
      setTotal(res?.total || 0)
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setLoading(false)
    }
  }

  const handleCreate = () => {
    setEditing(null)
    form.resetFields()
    form.setFieldsValue({ repo_branch: 'main' })
    setBranches(['main'])
    setModalOpen(true)
  }

  const handleEdit = (record: any) => {
    setEditing(record)
    form.setFieldsValue(record)
    setBranches([record.repo_branch || 'main'])
    setModalOpen(true)
    if (isGitRepoType(record.repo_type)) {
      loadBranchOptions(record.repo_type, record.repo_url, record.id)
    }
  }

  const handleDelete = async (id: string) => {
    try {
      await projectAPI.delete(id)
      setSelectedProjectIds((current) => current.filter((projectId) => projectId !== id))
      setSelectedProjectMap((current) => {
        const next = { ...current }
        delete next[id]
        return next
      })
      message.success(t('projects.deleteSuccess', '删除成功'))
      loadProjects()
    } catch {
      // The shared API interceptor reports the request error.
    }
  }

  const handleStartScan = (record: any) => {
    setScanTargets([record])
    scanForm.resetFields()
    scanForm.setFieldsValue({ scan_type: 'agent', priority: 0, llm_execution_mode: 'auto' })
    setScanModalOpen(true)
  }

  const clearProjectSelection = () => {
    setSelectedProjectIds([])
    setSelectedProjectMap({})
  }

  const handleSelectedScan = () => {
    const targets = selectedProjectIds
      .map((id) => selectedProjectMap[id] || projects.find((project) => project.id === id))
      .filter(Boolean)
    if (targets.length === 0) {
      message.warning(t('projects.selectBeforeScan', '请先勾选需要扫描的项目'))
      return
    }
    setScanTargets(targets)
    scanForm.resetFields()
    scanForm.setFieldsValue({ scan_type: 'agent', priority: 0, llm_execution_mode: 'auto' })
    setScanModalOpen(true)
  }

  const handleScanAllProjects = async () => {
    if (scanAllLoading) return
    setScanAllLoading(true)
    try {
      const res: any = await projectAPI.list({ page: 1, page_size: Math.max(total, 1000) })
      const targets = (res?.items || []).filter((project: any) => project.status === 'active')
      if (targets.length === 0) {
        message.warning(t('projects.noActiveProjects', '当前没有可扫描的活跃项目'))
        return
      }
      setSelectedProjectIds(targets.map((project: any) => project.id))
      setSelectedProjectMap(Object.fromEntries(targets.map((project: any) => [project.id, project])))
      setScanTargets(targets)
      scanForm.resetFields()
      scanForm.setFieldsValue({ scan_type: 'agent', priority: 0, llm_execution_mode: 'auto' })
      setScanModalOpen(true)
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setScanAllLoading(false)
    }
  }

  const handleScanSubmit = async () => {
    if (scanTargets.length === 0 || scanSubmitting) return
    try {
      const values = await scanForm.validateFields()
      setScanSubmitting(true)
      const config: any = {}
      config.llm_execution_mode = values.llm_execution_mode || 'auto'
      if (values.base_ref) config.base_ref = values.base_ref
      if (values.head_ref) config.head_ref = values.head_ref
      if (values.changed_files) {
        config.changed_files = values.changed_files
          .split(/[\n,]+/)
          .map((item: string) => item.trim())
          .filter(Boolean)
      }
      const succeeded: any[] = []
      const failed: any[] = []
      const concurrency = 4
      for (let index = 0; index < scanTargets.length; index += concurrency) {
        const batch = scanTargets.slice(index, index + concurrency)
        const results = await Promise.allSettled(batch.map((project) => scanAPI.create({
          project_id: project.id,
          scan_type: values.scan_type,
          priority: values.priority || 0,
          config: JSON.stringify(config),
        }, { silentError: scanTargets.length > 1 })))
        results.forEach((result, resultIndex) => {
          if (result.status === 'fulfilled') succeeded.push(batch[resultIndex])
          else failed.push(batch[resultIndex])
        })
      }

      if (failed.length === 0) {
        message.success(t('projects.batchScanStarted', '已成功下发 {{count}} 个扫描任务', { count: succeeded.length }))
      } else if (succeeded.length > 0) {
        message.warning(t('projects.batchScanPartial', '已下发 {{success}} 个，失败 {{failed}} 个：{{names}}', {
          success: succeeded.length,
          failed: failed.length,
          names: failed.slice(0, 5).map((project) => project.name).join('、'),
        }))
      } else {
        message.error(t('projects.batchScanFailed', '扫描任务下发失败：{{names}}', {
          names: failed.slice(0, 5).map((project) => project.name).join('、'),
        }))
      }

      if (succeeded.length > 0) {
        setScanModalOpen(false)
        setScanTargets([])
        clearProjectSelection()
        navigate('/scans')
      }
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    } finally {
      setScanSubmitting(false)
    }
  }

  const handleSubmit = async () => {
    try {
      const values = await form.validateFields()
      const payload = { ...values }
      delete payload.preview_username
      delete payload.preview_token
      if (editing) {
        await projectAPI.update(editing.id, payload)
        message.success(t('projects.updateSuccess', '更新成功'))
      } else {
        await projectAPI.create(payload)
        message.success(t('projects.createSuccess', '创建成功'))
      }
      setModalOpen(false)
      loadProjects()
    } catch {
      // Validation and request errors are presented by the form or API interceptor.
    }
  }

  // 上传代码
  const handleUploadCode = (record: any) => {
    setUploadProject(record)
    setUploadModalOpen(true)
  }

  const handleUploadSubmit = async (file: File) => {
    if (!uploadProject) return
    setUploading(true)
    try {
      await projectAPI.uploadCode(uploadProject.id, file)
      message.success(t('projects.uploadSuccess', '代码上传成功'))
      setUploadModalOpen(false)
      loadProjects()
    } catch {
      // The shared API interceptor reports the request error.
    } finally {
      setUploading(false)
    }
  }

  // 仓库类型选项
  const repoTypeOptions = [
    { value: 'upload', label: t('projects.uploadCode', '上传代码') },
    { value: 'github', label: 'GitHub' },
    { value: 'gitlab', label: 'GitLab' },
    { value: 'gitea', label: 'Gitea' },
  ]

  const totalScanCount = projects.reduce((sum, project) => sum + (Number(project?.scan_count) || 0), 0)
  const activeProjectCount = projects.filter((project) => project?.status === 'active').length
  const archivedProjectCount = projects.filter((project) => project?.status === 'archived').length

  return (
    <div>
      <PageHeader
        icon={<ProjectOutlined />}
        title={t('projects.management', '项目管理')}
        description={t('projects.pageDesc', '管理审计项目与代码来源')}
        extra={
          canEdit && (
            <Button type="primary" icon={<PlusOutlined />} onClick={handleCreate}>
              {t('projects.newProject', '新建项目')}
            </Button>
          )
        }
      />
      <PageStats
        items={[
          { label: t('projects.totalProjects', '项目总数'), value: total, tone: 'blue' },
          { label: t('projects.totalScans', '扫描总数'), value: totalScanCount, tone: 'cyan' },
          { label: t('projects.activeProjects', '活跃项目'), value: activeProjectCount, tone: 'green' },
          { label: t('projects.archivedProjects', '归档项目'), value: archivedProjectCount, tone: 'slate' },
        ]}
      />
      <Card className="page-card">
        {canEdit && (
          <TableToolbar
            left={
              <>
                <Space wrap>
                  <Button
                    type="primary"
                    icon={<ScanOutlined />}
                    disabled={selectedProjectIds.length === 0}
                    onClick={handleSelectedScan}
                  >
                    {t('projects.batchScan', '批量下发扫描')} {selectedProjectIds.length > 0 ? `(${selectedProjectIds.length})` : ''}
                  </Button>
                  <Button
                    icon={<CheckSquareOutlined />}
                    loading={scanAllLoading}
                    disabled={total === 0}
                    onClick={handleScanAllProjects}
                  >
                    {t('projects.scanAll', '一键扫描全部项目')}
                  </Button>
                  <Button
                    icon={<ClearOutlined />}
                    disabled={selectedProjectIds.length === 0}
                    onClick={clearProjectSelection}
                  >
                    {t('projects.clearSelection', '清空选择')}
                  </Button>
                </Space>
                <span style={{ color: '#64748b' }}>
                  {t('projects.selectedCount', '已选择 {{count}} 个项目', { count: selectedProjectIds.length })}
                </span>
              </>
            }
          />
        )}
        <Table
          loading={loading}
          dataSource={projects}
          rowKey="id"
          rowSelection={canEdit ? {
            selectedRowKeys: selectedProjectIds,
            preserveSelectedRowKeys: true,
            getCheckboxProps: (record: any) => ({
              disabled: record.status !== 'active',
              name: record.name,
            }),
            onChange: (keys, rows) => {
              const ids = keys.map(String)
              setSelectedProjectIds(ids)
              setSelectedProjectMap((current) => {
                const selected = new Set(ids)
                const next: Record<string, any> = {}
                Object.entries(current).forEach(([id, project]) => {
                  if (selected.has(id)) next[id] = project
                })
                rows.forEach((project: any) => {
                  if (selected.has(project.id)) next[project.id] = project
                })
                return next
              })
            },
          } : undefined}
          pagination={{
            current: page,
            total,
            pageSize,
            showSizeChanger: true,
            pageSizeOptions: DEFAULT_PAGE_SIZE_OPTIONS,
            onChange: handlePageChange,
            showTotal: (totalCount) => t('common.totalItems', '共 {{total}} 条', { total: totalCount }),
          }}
          columns={[
            { title: t('projects.projectName', '项目名称'), dataIndex: 'name', key: 'name', render: (v: string, r: any) => (
              <a className="table-main-link" onClick={() => navigate(`/projects/${r.id}`)}>{v}</a>
            )},
            { title: t('common.language', '语言'), dataIndex: 'language', key: 'language', render: (v: string) => <Tag>{v}</Tag> },
            { title: t('projects.repoType', '仓库类型'), dataIndex: 'repo_type', key: 'repo_type' },
            { title: t('projects.repoUrl', '仓库地址'), dataIndex: 'repo_url', key: 'repo_url', ellipsis: true, render: (v: string) => <span className="table-sub-text">{v}</span> },
            { title: t('projects.scanCount', '扫描次数'), dataIndex: 'scan_count', key: 'scan_count' },
            {
              title: t('common.status', '状态'),
              dataIndex: 'status',
              key: 'status',
              render: (v: string) => (
                <StatusPill
                  status={v === 'active' ? 'completed' : 'default'}
                  label={v === 'active' ? t('common.active', '活跃') : t('common.archived', '归档')}
                />
              ),
            },
            {
              title: t('common.action', '操作'),
              key: 'action',
              width: 320,
              render: (_: any, r: any) => (
                <Space>
                  <Button size="small" icon={<EyeOutlined />} onClick={() => navigate(`/projects/${r.id}`)}>
                    {t('common.details', '详情')}
                  </Button>
                  <Button size="small" type="primary" ghost icon={<ScanOutlined />} disabled={r.status !== 'active'} onClick={() => handleStartScan(r)}>
                    {t('common.scan', '扫描')}
                  </Button>
                  {r.repo_type === 'upload' && canEdit && (
                    <Button size="small" icon={<UploadOutlined />} onClick={() => handleUploadCode(r)}>
                      {t('projects.uploadCode', '上传代码')}
                    </Button>
                  )}
                  {canEdit && (
                    <>
                      <Button size="small" icon={<EditOutlined />} onClick={() => handleEdit(r)} />
                      <Popconfirm title={t('projects.deleteConfirm', '确定删除此项目？')} onConfirm={() => handleDelete(r.id)}>
                        <Button size="small" danger icon={<DeleteOutlined />} />
                      </Popconfirm>
                    </>
                  )}
                </Space>
              ),
            },
          ]}
        />
      </Card>

      {/* 新建/编辑项目 Modal */}
      <Modal
        title={editing ? t('projects.editProject', '编辑项目') : t('projects.newProject', '新建项目')}
        open={modalOpen}
        onOk={handleSubmit}
        onCancel={() => setModalOpen(false)}
        width={600}
      >
        <Form form={form} layout="vertical">
          <Form.Item name="name" label={t('projects.projectName', '项目名称')} rules={[{ required: true }]}>
            <Input placeholder={t('projects.namePlaceholder', '请输入项目名称')} />
          </Form.Item>
          <Form.Item name="description" label={t('projects.description', '项目描述')}>
            <Input.TextArea rows={2} placeholder={t('projects.description', '项目描述')} />
          </Form.Item>
          <Form.Item name="language" label={t('projects.primaryLanguage', '主要语言')} rules={[{ required: true }]}>
            <Select
              placeholder={t('projects.selectLanguage', '选择主要语言')}
              options={[
                { value: 'multi', label: t('projects.multiLanguage', '多语言') },
                { value: 'python', label: 'Python' },
                { value: 'javascript', label: 'JavaScript' },
                { value: 'typescript', label: 'TypeScript' },
                { value: 'java', label: 'Java' },
                { value: 'go', label: 'Go' },
                { value: 'c', label: 'C/C++' },
                { value: 'php', label: 'PHP' },
                { value: 'rust', label: 'Rust' },
              ]}
            />
          </Form.Item>
          <Form.Item name="repo_type" label={t('projects.repoType', '仓库类型')} rules={[{ required: true }]}>
            <Select
              options={repoTypeOptions}
              placeholder={t('projects.selectSource', '选择代码来源')}
              onChange={(value) => {
                setBranches(['main'])
                if (value === 'upload') {
                  form.setFieldsValue({ repo_url: undefined, repo_branch: 'main', preview_username: undefined, preview_token: undefined })
                } else {
                  form.setFieldsValue({ repo_branch: 'main' })
                }
              }}
            />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, cur) => prev.repo_type !== cur.repo_type}>
            {({ getFieldValue }) => {
              const repoType = getFieldValue('repo_type')
              if (repoType === 'upload') {
                return (
                  <Alert
                    message={t('projects.uploadCodeMethod', '上传代码方式')}
                    description={t('projects.uploadCodeDesc', '创建项目后，在项目列表点击「上传代码」按钮上传 zip/tar.gz 压缩包。')}
                    type="info"
                    showIcon
                    style={{ marginBottom: 16 }}
                  />
                )
              }
              if (['github', 'gitlab', 'gitea'].includes(repoType)) {
                return (
                  <>
                    <Form.Item
                      name="repo_url"
                      label={t('projects.repoUrl', '仓库地址')}
                      rules={[{ required: true, message: t('projects.fillRepoUrl', '请填写仓库地址') }]}
                    >
                      <Input.Search
                        placeholder="https://github.com/user/repo.git"
                        enterButton={<ReloadOutlined />}
                        loading={branchLoading}
                        onBlur={(event) => loadBranchOptions(repoType, event.target.value)}
                        onSearch={(value) => loadBranchOptions(repoType, value)}
                      />
                    </Form.Item>
                    <Form.Item name="preview_username" label={t('projects.tempUsername', '临时用户名（仅用于读取分支）')}>
                      <Input placeholder={t('projects.leaveEmptyForDefault', '留空使用平台默认用户名')} />
                    </Form.Item>
                    <Form.Item name="preview_token" label={t('projects.tempToken', '临时 Token（仅用于读取分支）')}>
                      <Input.Password placeholder={t('projects.privateRepoTokenHint', '私有仓库可填写，不会保存到项目')} />
                    </Form.Item>
                    <Form.Item name="repo_branch" label={t('projects.branch', '分支')}>
                      <Select
                        showSearch
                        allowClear
                        loading={branchLoading}
                        options={branchOptions}
                        placeholder={t('projects.selectBranch', '选择分支')}
                        onOpenChange={(open) => {
                          if (open) {
                            loadBranchOptions(repoType, form.getFieldValue('repo_url'), editing?.id)
                          }
                        }}
                        notFoundContent={branchLoading ? t('common.loading', '读取中...') : t('projects.noBranches', '暂无分支')}
                      />
                    </Form.Item>
                    <Alert
                      message={t('projects.accessCredentials', '访问凭证')}
                      description={t('projects.credentialsDesc', '临时凭证只用于本次分支读取；长期凭证可在「系统设置 → Git 凭证」中配置。')}
                      type="info"
                      showIcon
                    />
                  </>
                )
              }
              return null
            }}
          </Form.Item>
        </Form>
      </Modal>

      {/* 上传代码 Modal */}
      <Modal
        title={t('projects.uploadCodeFor', '上传代码 - {{name}}', { name: uploadProject?.name || '' })}
        open={uploadModalOpen}
        onCancel={() => setUploadModalOpen(false)}
        footer={null}
        width={500}
      >
        <Alert
          message={t('projects.uploadFormatHint', '支持 .zip / .tar.gz 格式压缩包，最大 10GB')}
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
        />
        <Dragger
          accept=".zip,.tar.gz,.tgz"
          maxCount={1}
          showUploadList
          beforeUpload={(file) => {
            handleUploadSubmit(file)
            return false
          }}
          disabled={uploading}
        >
          <p className="ant-upload-drag-icon">
            <InboxOutlined />
          </p>
          <p className="ant-upload-text">
            {uploading ? t('common.uploading', '上传中...') : t('projects.clickOrDragToUpload', '点击或拖拽文件到此区域上传')}
          </p>
          <p className="ant-upload-hint">{t('projects.uploadSingleHint', '支持单个 zip/tar.gz 压缩包')}</p>
        </Dragger>
      </Modal>

      <Modal
        title={scanTargets.length === 1
          ? t('projects.startScanFor', '启动扫描 - {{name}}', { name: scanTargets[0]?.name || '' })
          : t('projects.batchStartScan', '批量下发扫描 - {{count}} 个项目', { count: scanTargets.length })}
        open={scanModalOpen}
        onOk={handleScanSubmit}
        confirmLoading={scanSubmitting}
        okText={t('projects.dispatchScan', '下发扫描')}
        onCancel={() => {
          if (!scanSubmitting) {
            setScanModalOpen(false)
            setScanTargets([])
          }
        }}
        width={560}
      >
        {scanTargets.length > 1 && (
          <Alert
            type="info"
            showIcon
            message={t('projects.batchScanConfirm', '将使用同一配置下发 {{count}} 个扫描任务', { count: scanTargets.length })}
            description={
              <Space size={[4, 6]} wrap style={{ marginTop: 8 }}>
                {scanTargets.slice(0, 8).map((project) => <Tag key={project.id}>{project.name}</Tag>)}
                {scanTargets.length > 8 && <Tag>+{scanTargets.length - 8}</Tag>}
              </Space>
            }
            style={{ marginBottom: 16 }}
          />
        )}
        <Form form={scanForm} layout="vertical">
          <Form.Item name="scan_type" label={t('projects.scanType', '扫描类型')} rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'full', label: t('projects.fullScan', '完整扫描（规则 + 沙箱）') },
                { value: 'quick', label: t('projects.quickScan', '快速扫描（规则）') },
                { value: 'agent', label: t('projects.agentScan', 'Agent 扫描（规则 + RAG/AI + 沙箱）') },
                { value: 'incremental', label: t('projects.incrementalScan', '增量扫描（变更文件）') },
              ]}
            />
          </Form.Item>
          <Form.Item name="priority" label={t('projects.priority', '优先级')}>
            <InputNumber min={0} max={10} style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item
            name="llm_execution_mode"
            label="LLM 执行模式"
            tooltip="生产模式允许精确判定复用；稳定性测试始终实时复核，适合重复扫描对比。"
          >
            <Select options={[
              { value: 'auto', label: '生产模式（自动，推荐）' },
              { value: 'stability', label: '稳定性测试（禁用历史 LLM 判定复用）' },
            ]} />
          </Form.Item>
          <Form.Item noStyle shouldUpdate={(prev, cur) => prev.scan_type !== cur.scan_type}>
            {({ getFieldValue }) => getFieldValue('scan_type') === 'incremental' ? (
              <>
                <Form.Item label="Base Ref" name="base_ref">
                  <Input placeholder="main / base commit SHA" />
                </Form.Item>
                <Form.Item label="Head Ref" name="head_ref">
                  <Input placeholder="feature / head commit SHA" />
                </Form.Item>
                <Form.Item label="Changed Files" name="changed_files">
                  <Input.TextArea rows={4} placeholder={'src/app.ts\nbackend/main.go'} />
                </Form.Item>
              </>
            ) : null}
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
