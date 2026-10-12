import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import { Card, Button, Input, message, Steps, Typography, Alert, Spin, Tag, Upload } from 'antd'
import type { UploadProps } from 'antd'
import {
  SafetyCertificateOutlined,
  CopyOutlined,
  UploadOutlined,
  CheckCircleOutlined,
  ReloadOutlined,
} from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { licenseAPI, setupAPI } from '@/lib/api'
import { usePublicSettings } from '@/hooks/usePublicSettings'

const { Text, Paragraph, Title } = Typography

export default function Activation() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const [loading, setLoading] = useState(true)
  const [machineCode, setMachineCode] = useState('')
  const [uploading, setUploading] = useState(false)
  const [copied, setCopied] = useState(false)
  const [step, setStep] = useState<'license' | 'setup' | 'done'>('license')
  const publicSettings = usePublicSettings()

  const loadData = async () => {
    setLoading(true)
    try {
      const statusRes: any = await setupAPI.getStatus()
      setStep(statusRes.step)
      setMachineCode('')
      if (statusRes.step === 'done') {
        navigate('/login', { replace: true })
      }
    } catch {
      message.error(t('activation.loadFailed', '加载信息失败'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadData()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(machineCode)
      setCopied(true)
      message.success(t('activation.copySuccess', '机器码已复制到剪贴板'))
      setTimeout(() => setCopied(false), 2000)
    } catch {
      message.error(t('activation.copyFailed', '复制失败，请手动选择复制'))
    }
  }

  const uploadProps: UploadProps = {
    accept: '.aicr,.lic,.txt',
    showUploadList: false,
    maxCount: 1,
    beforeUpload: (file) => {
      setUploading(true)
      licenseAPI
        .activate(file)
        .then(() => {
          message.success(t('activation.activateSuccess', 'License 激活成功！'))
          loadData()
        })
        .catch(() => {
        })
        .finally(() => {
          setUploading(false)
        })
      return false
    },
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
      <div className="absolute inset-0 overflow-hidden">
        <div className="absolute -top-40 -right-40 w-96 h-96 bg-white/10 rounded-full blur-3xl"></div>
        <div className="absolute -bottom-40 -left-40 w-96 h-96 bg-white/10 rounded-full blur-3xl"></div>
      </div>

      <div className="relative z-10 w-full max-w-2xl px-4 py-8">
        <div className="text-center mb-8">
          <div className="inline-flex items-center justify-center w-16 h-16 bg-white/20 backdrop-blur-md rounded-2xl mb-4">
            <SafetyCertificateOutlined className="text-3xl text-white" />
          </div>
          <h1 className="text-3xl font-bold text-white tracking-tight">{publicSettings.appName}</h1>
          <p className="text-white/70 mt-2">{t('activation.title', 'License 激活')}</p>
        </div>

        <Card className="glass-effect border-white/20 shadow-2xl" styles={{ body: { padding: '32px' } }}>
          <Steps
            current={step === 'license' ? 0 : step === 'setup' ? 1 : 2}
            className="mb-8"
            items={[
              { title: t('activation.step1.title', '获取机器码'), description: t('activation.step1.desc', '复制机器码') },
              { title: t('activation.step2.title', '激活 License'), description: t('activation.step2.desc', '上传授权文件') },
              { title: t('activation.step3.title', '初始化系统'), description: t('activation.step3.desc', '设置管理员') },
            ]}
          />

          <div className="mb-6">
            <Alert type="info" showIcon className="mb-3" message="为保护服务器指纹，未登录页面不再读取机器码。请部署管理员在后端服务器运行后端程序 --machine-code（容器部署请在后端容器内执行），获取机器码后申请授权文件。" />
            <Title level={5} className="!text-white mb-2">
              {t('activation.step1.header', '第一步：复制机器码')}
            </Title>
            <Paragraph className="!text-white/60 text-sm mb-3">
              {t('activation.step1.hint', '请将下方机器码发送给 {{appName}} 授权方，您将收到一个 License 文件（.aicr 或 .lic）。', { appName: publicSettings.appName })}
            </Paragraph>

            <div className="bg-black/30 rounded-lg p-4 border border-white/10">
              <div className="flex items-center justify-between mb-2">
                <Text className="!text-white/50 text-xs">{t('activation.machineCode', '机器码（Machine Code）')}</Text>
                <Tag color="blue">{t('activation.hardwareBound', '硬件绑定')}</Tag>
              </div>
              <div className="flex items-center gap-2">
                <Input
                  value={machineCode}
                  readOnly
                  className="!bg-transparent !text-white !border-white/20 font-mono text-sm"
                  style={{ color: 'white' }}
                />
                <Button
                  icon={copied ? <CheckCircleOutlined /> : <CopyOutlined />}
                  onClick={handleCopy}
                  disabled={!machineCode}
                  type="primary"
                >
                  {copied ? t('common.copied', '已复制') : t('common.copy', '复制')}
                </Button>
              </div>
            </div>
          </div>

          <div className="mb-6">
            <Title level={5} className="!text-white mb-2">
              {t('activation.step2.header', '第二步：上传 License 文件激活')}
            </Title>
            <Paragraph className="!text-white/60 text-sm mb-3">
              {t('activation.step2.hint', '收到授权方提供的 License 文件后，点击下方按钮上传激活。')}
            </Paragraph>

            <Upload {...uploadProps}>
              <Button
                icon={<UploadOutlined />}
                type="primary"
                size="large"
                loading={uploading}
                block
              >
                {uploading ? t('activation.uploading', '正在激活...') : t('activation.uploadBtn', '上传 License 文件激活')}
              </Button>
            </Upload>

            <Alert
              className="mt-4"
              type="info"
              showIcon
              message={t('activation.instructions.title', '激活说明')}
              description={
                <ul className="list-disc pl-4 text-sm space-y-1">
                  <li>{t('activation.instructions.line1', 'License 文件与当前机器硬件绑定，不可在其他机器使用')}</li>
                  <li>{t('activation.instructions.line2', '激活后如需更换机器，请联系授权方重新签发')}</li>
                  <li>{t('activation.instructions.line3', 'License 过期后系统将无法使用，请及时续期')}</li>
                </ul>
              }
            />
          </div>

          <div className="flex justify-between items-center pt-4 border-t border-white/10">
            <Button
              icon={<ReloadOutlined />}
              onClick={loadData}
              className="!text-white/60"
              type="text"
            >
              {t('activation.refresh', '刷新状态')}
            </Button>
            <Text className="!text-white/40 text-xs">{t('activation.support', '技术支持：support@aicr.security')}</Text>
          </div>
        </Card>

        <p className="text-center text-white/50 text-sm mt-6">
          © {new Date().getFullYear()} {publicSettings.appName}. All rights reserved.
        </p>
      </div>
    </div>
  )
}
