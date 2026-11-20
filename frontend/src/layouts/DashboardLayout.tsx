import { useEffect, useMemo, useState } from 'react'
import { Outlet, useNavigate, useLocation } from 'react-router-dom'
import { Layout, Menu, Drawer, Grid, Avatar, Dropdown, Badge, Button, Empty, Popover, Spin, Tag, theme as antdTheme } from 'antd'
import {
  DashboardOutlined,
  MenuOutlined,
  AppstoreOutlined,
  ProjectOutlined,
  ScanOutlined,
  BugOutlined,
  FileTextOutlined,
  TeamOutlined,
  ApartmentOutlined,
  SettingOutlined,
  LogoutOutlined,
  UserOutlined,
  BellOutlined,
  SafetyCertificateOutlined,
  ProfileOutlined,
  DeleteOutlined,
  GlobalOutlined,
  CheckOutlined,
  ThunderboltOutlined,
  BookOutlined,
  KeyOutlined,
  CheckCircleOutlined,
} from '@ant-design/icons'
import { useTranslation } from 'react-i18next'
import { useAuthStore, hasPermission, canModifyProjects, canViewFindingDetail, canReadAuditLogs } from '@/store/auth'
import { notificationAPI, systemAPI } from '@/lib/api'
import { useLanguageStore } from '@/store/language'

const { Header, Sider, Content } = Layout

type MenuItem = {
  key: string
  icon: React.ReactNode
  label: string
}

type NotificationItem = {
  id: string
  type: string
  title: string
  message: string
  link?: string
  read_at?: string | null
  created_at: string
}

export default function DashboardLayout() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const compactMenu = Grid.useBreakpoint().md === false
  const [menuOpen, setMenuOpen] = useState(false)
  const location = useLocation()
  const { user, logout } = useAuthStore()
  const { language, setLanguage } = useLanguageStore()
  const { token: themeToken } = antdTheme.useToken()
  const [appSettings, setAppSettings] = useState({ app_name: 'AICR', app_description: '' })
  const [notifications, setNotifications] = useState<NotificationItem[]>([])
  const [unreadCount, setUnreadCount] = useState(0)
  const [notificationsLoading, setNotificationsLoading] = useState(false)
  const [notificationsOpen, setNotificationsOpen] = useState(false)

  const loadAppSettings = async () => {
    try {
      const res: any = await systemAPI.getPublicSettings()
      const settings = res?.settings || res || {}
      const appName = settings.app_name || 'AICR'
      setAppSettings({
        app_name: appName,
        app_description: settings.app_description || '',
      })
      document.title = appName
      if (!localStorage.getItem('aicr-language') && settings.default_language && settings.default_language !== language) {
        setLanguage(settings.default_language)
      }
    } catch {
      // Keep the current language when settings are temporarily unavailable.
    }
  }

  useEffect(() => {
    loadAppSettings()
    const listener = () => loadAppSettings()
    window.addEventListener('aicr-settings-updated', listener)
    return () => window.removeEventListener('aicr-settings-updated', listener)
  }, [])

  const loadNotifications = async (showLoading = false) => {
    if (showLoading) setNotificationsLoading(true)
    try {
      const res: any = await notificationAPI.list({ page: 1, page_size: 10 }, { silentError: true })
      setNotifications(res?.items || [])
      setUnreadCount(Number(res?.unread_count || 0))
    } catch {
      // A transient refresh failure must not replace real notification state
      // with a fabricated badge value.
    } finally {
      if (showLoading) setNotificationsLoading(false)
    }
  }

  useEffect(() => {
    loadNotifications()
    const refresh = () => {
      if (document.visibilityState === 'visible') loadNotifications()
    }
    const timer = window.setInterval(refresh, 30_000)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [user?.id])

  // 角色标签映射
  const roleLabels: Record<string, string> = {
    super_admin: t('role.super_admin'),
    dept_admin: t('role.dept_admin'),
    member: t('role.member'),
    auditor: t('role.auditor'),
    security_officer: t('role.security_officer', '安全运营'),
  }

  // 菜单按功能分组，符合商业产品信息架构
  const menuSections = useMemo(() => {
    const role = user?.role
    const writer = canModifyProjects(role)
    // 审计员：只看漏洞统计和操作日志，不显示项目/扫描/漏洞详情/报告入口
    const auditItems: MenuItem[] = canViewFindingDetail(role)
      ? [
          { key: '/projects', icon: <ProjectOutlined />, label: t('menu.projects') },
          { key: '/scans', icon: <ScanOutlined />, label: t('menu.scans') },
          { key: '/agent-tasks', icon: <SafetyCertificateOutlined />, label: t('menu.agentTasks') },
          // 即时分析会发起扫描，安全运营不显示
          ...(writer ? [{ key: '/instant', icon: <ThunderboltOutlined />, label: t('menu.instantAnalysis') }] : []),
          { key: '/findings', icon: <BugOutlined />, label: t('menu.findings') },
          { key: '/sbom', icon: <AppstoreOutlined />, label: t('menu.sbom') },
          { key: '/reports', icon: <FileTextOutlined />, label: t('menu.reports') },
        ]
      : [{ key: '/findings', icon: <BugOutlined />, label: t('menu.findingStats', '漏洞统计') }]
    if (canReadAuditLogs(role) && role !== 'super_admin') {
      // 超管仍在系统设置里查看审计日志
      auditItems.push({ key: '/audit-logs', icon: <FileTextOutlined />, label: t('settings.audit', '审计日志') })
    }
    const knowledgeItems: MenuItem[] = [
      { key: '/rules', icon: <BookOutlined />, label: t('menu.rules') },
      { key: '/prompts', icon: <FileTextOutlined />, label: t('menu.prompts') },
      ...(writer
        ? [
            { key: '/ssh-credentials', icon: <KeyOutlined />, label: t('menu.sshCredentials') },
            { key: '/recycle-bin', icon: <DeleteOutlined />, label: t('menu.recycleBin') },
          ]
        : []),
    ]
    const adminItems: MenuItem[] = []
    if (hasPermission(user?.role, ['super_admin', 'dept_admin'])) {
      adminItems.push(
        { key: '/members', icon: <TeamOutlined />, label: t('menu.members') },
        { key: '/departments', icon: <ApartmentOutlined />, label: t('menu.departments') },
      )
    }
    if (hasPermission(user?.role, ['super_admin', 'dept_admin'])) {
      adminItems.push(
        { key: '/settings', icon: <SettingOutlined />, label: t('menu.settings') },
        { key: '/sandbox', icon: <SafetyCertificateOutlined />, label: t('menu.sandbox') },
      )
    }
    if (hasPermission(user?.role, ['super_admin'])) {
      adminItems.push({ key: '/maintenance', icon: <SettingOutlined />, label: t('menu.maintenance') })
    }

    const sections: { key: string; label: string; items: MenuItem[] }[] = [
      {
        key: 'overview',
        label: t('menu.group.overview', '概览'),
        items: [{ key: '/dashboard', icon: <DashboardOutlined />, label: t('menu.dashboard') }],
      },
      { key: 'audit', label: t('menu.group.securityAudit', '安全审计'), items: auditItems },
      { key: 'knowledge', label: t('menu.group.knowledge', '知识与配置'), items: knowledgeItems },
    ]
    if (adminItems.length > 0) {
      sections.push({ key: 'admin', label: t('menu.group.administration', '组织管理'), items: adminItems })
    }
    return sections
  }, [t, user?.role])

  // 所有菜单项（用于标题显示）
  const flatMenuItems = useMemo(
    () => menuSections.flatMap((s) => s.items),
    [menuSections],
  )

  // 子路由高亮对应菜单项（如 /projects/123 → /projects）
  const activeMenuKey = useMemo(() => {
    const path = location.pathname
    const direct = flatMenuItems.find((m) => m.key === path)
    if (direct) return direct.key
    const matched = flatMenuItems
      .filter((m) => path.startsWith(m.key + '/'))
      .sort((a, b) => b.key.length - a.key.length)[0]
    return matched?.key || '/dashboard'
  }, [location.pathname, flatMenuItems])

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  const userMenu = {
    items: [
      {
        key: 'header',
        label: (
          <div className="py-1">
            <div className="font-semibold text-slate-800">{user?.full_name || user?.username}</div>
            <div className="text-xs text-slate-400">{roleLabels[user?.role || ''] || user?.role}</div>
          </div>
        ),
        disabled: true,
      },
      { type: 'divider' as const },
      {
        key: 'profile',
        icon: <ProfileOutlined />,
        label: t('menu.profile'),
        onClick: () => navigate('/profile'),
      },
      { type: 'divider' as const },
      {
        key: 'logout',
        icon: <LogoutOutlined />,
        label: t('menu.logout'),
        danger: true,
        onClick: handleLogout,
      },
    ],
  }

  const languageMenu = {
    items: [
      {
        key: 'zh-CN',
        label: (
          <span className="flex items-center justify-between gap-3">
            简体中文
            {language === 'zh-CN' && <CheckOutlined className="text-xs" />}
          </span>
        ),
        onClick: () => setLanguage('zh-CN'),
      },
      {
        key: 'en-US',
        label: (
          <span className="flex items-center justify-between gap-3">
            English
            {language === 'en-US' && <CheckOutlined className="text-xs" />}
          </span>
        ),
        onClick: () => setLanguage('en-US'),
      },
    ],
  }

  const openNotification = async (item: NotificationItem) => {
    if (!item.read_at) {
      try {
        const res: any = await notificationAPI.markRead(item.id)
        const readAt = new Date().toISOString()
        setNotifications((current) => current.map((entry) => entry.id === item.id ? { ...entry, read_at: readAt } : entry))
        setUnreadCount(Number(res?.unread_count ?? Math.max(0, unreadCount - 1)))
      } catch {
        return
      }
    }
    setNotificationsOpen(false)
    if (item.link) navigate(item.link)
  }

  const markAllNotificationsRead = async () => {
    try {
      await notificationAPI.markAllRead()
      const readAt = new Date().toISOString()
      setNotifications((current) => current.map((item) => ({ ...item, read_at: item.read_at || readAt })))
      setUnreadCount(0)
    } catch {
      // The shared API error handler presents the failure to the user.
    }
  }

  const notificationColor: Record<string, string> = {
    completed: 'success',
    completed_with_warnings: 'warning',
    failed: 'error',
    cancelled: 'default',
  }
  const notificationStatusLabel: Record<string, string> = {
    completed: t('notifications.status.completed', '已完成'),
    completed_with_warnings: t('notifications.status.completed_with_warnings', '有警告'),
    failed: t('notifications.status.failed', '失败'),
    cancelled: t('notifications.status.cancelled', '已取消'),
  }

  const notificationPanel = (
    <div className="header-notification-panel">
      <div className="header-notification-heading">
        <div>
          <strong>{t('notifications.title', '消息通知')}</strong>
          <span>{unreadCount > 0 ? t('notifications.unreadCount', '{{count}} 条未读', { count: unreadCount }) : t('notifications.allRead', '全部已读')}</span>
        </div>
        <Button type="link" size="small" disabled={unreadCount === 0} onClick={markAllNotificationsRead}>
          {t('notifications.markAllRead', '全部已读')}
        </Button>
      </div>
      <Spin spinning={notificationsLoading}>
        {notifications.length === 0 ? (
          <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={t('notifications.empty', '暂无通知')} />
        ) : (
          <div className="header-notification-list">
            {notifications.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`header-notification-item${item.read_at ? '' : ' header-notification-item--unread'}`}
                onClick={() => openNotification(item)}
              >
                <span className="header-notification-state">
                  {item.read_at ? <CheckCircleOutlined /> : <span className="header-notification-dot" />}
                </span>
                <span className="header-notification-copy">
                  <span className="header-notification-title-row">
                    <strong>{item.title}</strong>
                    <Tag color={notificationColor[item.type] || 'default'} bordered={false}>{notificationStatusLabel[item.type] || item.type}</Tag>
                  </span>
                  <span className="header-notification-message">{item.message}</span>
                  <time>{new Date(item.created_at).toLocaleString(language === 'en-US' ? 'en-US' : 'zh-CN')}</time>
                </span>
              </button>
            ))}
          </div>
        )}
      </Spin>
    </div>
  )

  const sidebar = (
      <Sider
        width={248}
        className="app-sider"
        style={{
          height: compactMenu ? '100%' : '100vh',
          position: compactMenu ? 'relative' : 'fixed',
          left: 0,
          top: 0,
          bottom: 0,
        }}
      >
        {/* Logo */}
        <div className="flex items-center gap-3 h-16 px-6 app-sider-logo">
          <div className="app-logo-mark flex items-center justify-center w-10 h-10 rounded-xl">
            <SafetyCertificateOutlined className="text-lg text-white" />
          </div>
          <div className="min-w-0">
            <div className="text-white font-semibold text-[17px] leading-tight tracking-tight truncate">
              {appSettings.app_name}
            </div>
            {appSettings.app_description ? (
              <div className="text-[11px] text-white/40 truncate max-w-[150px]">{appSettings.app_description}</div>
            ) : (
              <div className="text-[11px] text-white/40">{t('login.appDesc', 'AI 代码审计平台')}</div>
            )}
          </div>
        </div>

        <div className="app-sider-menu">
          <Menu
            theme="dark"
            mode="inline"
            selectedKeys={[activeMenuKey]}
            items={menuSections.map((section) => ({
              key: section.key,
              type: 'group' as const,
              label: section.label,
              children: section.items,
            }))}
            onClick={({ key }) => { setMenuOpen(false); navigate(key) }}
            style={{ borderRight: 0, background: 'transparent' }}
          />
        </div>

        {/* 底部版本信息 */}
        <div className="app-sider-footer">
          <div className="flex items-center gap-2">
            <span className="inline-block w-1.5 h-1.5 rounded-full bg-emerald-400 status-dot-pulse" />
            <span className="text-[11px] text-white/40">{t('menu.systemRunning', '系统运行正常')}</span>
          </div>
        </div>
      </Sider>
  )

  return (
    <Layout style={{ minHeight: '100vh' }}>
      {compactMenu ? <Drawer placement="left" title={t('menu.navigation')} open={menuOpen} onClose={() => setMenuOpen(false)} width={248}
        styles={{ body: { padding: 0 } }}>{sidebar}</Drawer> : sidebar}
      <Layout className="app-shell" style={{ marginLeft: compactMenu ? 0 : 248, minWidth: 0 }}>
        {/* 顶部栏 */}
        <Header
          className="app-header"
          style={{
            position: 'sticky',
            top: 0,
            zIndex: 10,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <div className="flex items-center gap-2 min-w-0">
            {compactMenu && <Button type="text" aria-label={t('menu.navigation')} aria-expanded={menuOpen} icon={<MenuOutlined />} onClick={() => setMenuOpen(true)} />}
            <div className="text-[17px] font-semibold text-slate-800 tracking-tight truncate">
              {flatMenuItems.find((m) => m.key === activeMenuKey)?.label || appSettings.app_name}
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* 语言切换 */}
            <Dropdown menu={languageMenu} placement="bottomRight" trigger={['click']}>
              <div className="app-header-action">
                <GlobalOutlined className="text-base" />
              </div>
            </Dropdown>

            {/* 通知 */}
            <Popover
              content={notificationPanel}
              trigger="click"
              placement="bottomRight"
              open={notificationsOpen}
              onOpenChange={(open) => {
                setNotificationsOpen(open)
                if (open) loadNotifications(true)
              }}
            >
              <Badge count={unreadCount} overflowCount={99} size="small" offset={[-2, 4]}>
                <button type="button" className="app-header-action" aria-label={t('notifications.title', '消息通知')}>
                  <BellOutlined className="text-base" />
                </button>
              </Badge>
            </Popover>

            {/* 用户菜单 */}
            <Dropdown menu={userMenu} placement="bottomRight">
              <div className="app-header-user">
                <Avatar
                  size={32}
                  icon={<UserOutlined />}
                  style={{
                    background: `linear-gradient(135deg, ${themeToken.colorPrimary}, #6ea1ff)`,
                    flex: 'none',
                  }}
                />
                <div className="hidden md:block text-left">
                  <div className="text-[13px] font-medium text-slate-800 leading-tight">
                    {user?.full_name || user?.username}
                  </div>
                  <div className="text-[11px] text-slate-400 leading-tight">
                    {roleLabels[user?.role || ''] || user?.role}
                  </div>
                </div>
              </div>
            </Dropdown>
          </div>
        </Header>

        {/* 内容区 */}
        <Content style={{ minHeight: 280 }}>
          <div className="app-content">
            <Outlet />
          </div>
        </Content>
      </Layout>
    </Layout>
  )
}
