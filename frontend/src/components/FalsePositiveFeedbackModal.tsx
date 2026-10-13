import { useEffect, useState } from 'react'
import { Alert, Form, Input, Modal, Select, message } from 'antd'
import { scanAPI } from '@/lib/api'

const REASONS = [
  { value: 'effective_sanitizer', label: '有效的净化/编码/强类型转换函数', needsDetail: true, detailLabel: '函数名（如 HtmlUtils.htmlEscape、Integer.parseInt）' },
  { value: 'global_filter', label: '全局过滤器 / 拦截器 / 中间件已防护', needsDetail: true, detailLabel: '类名或注册标识（如 XssFilter、SaInterceptor）' },
  { value: 'not_production', label: '该路径不随生产发布（示例、演示、脚本）', needsDetail: false, detailLabel: '' },
  { value: 'unreachable', label: '代码不可达 / 组件未被使用', needsDetail: false, detailLabel: '' },
  { value: 'intended_behavior', label: '业务预期行为（不生成防御条目）', needsDetail: false, detailLabel: '' },
  { value: 'other', label: '其他（不生成防御条目）', needsDetail: false, detailLabel: '' },
]

// Asks WHY a finding is a false positive. Reusable reasons become pending
// project defense entries that apply to future scans once approved.
export default function FalsePositiveFeedbackModal({ finding, onClose }: { finding: any; onClose: () => void }) {
  const [form] = Form.useForm()
  const [submitting, setSubmitting] = useState(false)
  const reason = Form.useWatch('reason', form)
  const selected = REASONS.find((item) => item.value === reason)

  useEffect(() => { if (finding) form.resetFields() }, [finding, form])

  const submit = async () => {
    const values = await form.validateFields()
    setSubmitting(true)
    try {
      const paths = String(values.paths || '').split(/[\n,]/).map((item) => item.trim()).filter(Boolean)
      const result: any = await scanAPI.submitFalsePositiveFeedback(finding.id, { reason: values.reason, detail: values.detail || '', paths, note: values.note || '' })
      message.success(result?.message || '已记录误报原因')
      onClose()
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Modal title="误报原因（可选，用于学习项目防御）" open={Boolean(finding)} onOk={submit} onCancel={onClose} confirmLoading={submitting} okText="提交原因" cancelText="跳过">
      <Alert className="mb-3" type="info" showIcon message="选择可复用的原因后会生成一条待审批的项目防御条目；审批通过后，后续扫描对同类代码统一生效，而不是只忽略这一处。" />
      <Form form={form} layout="vertical">
        <Form.Item name="reason" label="原因" rules={[{ required: true, message: '请选择原因' }]}>
          <Select options={REASONS.map(({ value, label }) => ({ value, label }))} />
        </Form.Item>
        {selected?.needsDetail && (
          <Form.Item name="detail" label={selected.detailLabel} rules={[{ required: true, message: '请填写准确名称' }]}>
            <Input />
          </Form.Item>
        )}
        {(reason === 'not_production' || reason === 'unreachable' || reason === 'global_filter') && (
          <Form.Item name="paths" label="适用路径（可选，每行一个，支持 dir/** 与 *.java；留空默认当前文件所在目录或文件）">
            <Input.TextArea rows={2} placeholder={finding?.file_path ? `${String(finding.file_path).split('/').slice(0, -1).join('/')}/**` : ''} />
          </Form.Item>
        )}
        <Form.Item name="note" label="说明（可选）">
          <Input.TextArea rows={2} />
        </Form.Item>
      </Form>
    </Modal>
  )
}
