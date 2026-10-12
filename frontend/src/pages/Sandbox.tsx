import { Card } from 'antd'
import { useTranslation } from 'react-i18next'
import { SafetyCertificateOutlined } from '@ant-design/icons'
import PageHeader from '@/components/PageHeader'
import { SandboxTab } from '@/pages/Settings'

export default function Sandbox() {
  const { t } = useTranslation()
  return (
    <div className="space-y-5">
      <PageHeader
        icon={<SafetyCertificateOutlined />}
        title={t('settings.sandbox')}
        description={t('sandbox.description', '沙箱环境与外部工具状态')}
      />
      <Card className="page-card">
        <SandboxTab />
      </Card>
    </div>
  )
}
