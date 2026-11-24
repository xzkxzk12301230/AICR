import { FileTextOutlined } from '@ant-design/icons'
import { Navigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import PageHeader from '@/components/PageHeader'
import { AuditLogTab } from '@/pages/Settings'
import { useAuthStore, canReadAuditLogs } from '@/store/auth'

// 审计日志（操作审计）：超级管理员与审计员全局只读
export default function AuditLogs() {
  const { t } = useTranslation()
  const role = useAuthStore((s) => s.user?.role)
  if (!canReadAuditLogs(role)) return <Navigate to="/dashboard" replace />
  return (
    <div className="space-y-5">
      <PageHeader
        icon={<FileTextOutlined />}
        title={t('settings.audit', '审计日志')}
        description={t('auditLogs.desc', '操作审计记录，只读；绑定部门的审计员只显示本部门成员的操作')}
      />
      <AuditLogTab />
    </div>
  )
}
