import { create } from 'zustand'
import { persist } from 'zustand/middleware'
import i18n from '@/i18n'

interface User {
  id: string
  username: string
  email: string
  full_name: string
  phone?: string
  role: string
  department_id?: string
  avatar_url?: string
  totp_enabled?: boolean
}

interface AuthState {
  user: User | null
  token: string | null
  refreshToken: string | null
  isAuthenticated: boolean
  login: (token: string, user: User, refreshToken?: string) => void
  updateTokens: (token: string, refreshToken?: string) => void
  logout: () => void
  updateUser: (user: Partial<User>) => void
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set) => ({
      user: null,
      token: null,
      refreshToken: null,
      isAuthenticated: false,
      login: (token, user, refreshToken) => {
        localStorage.setItem('aicr_token', token)
        set({ token, refreshToken: refreshToken || null, user, isAuthenticated: true })
      },
      updateTokens: (token, refreshToken) => {
        localStorage.setItem('aicr_token', token)
        set((state) => ({ token, refreshToken: refreshToken || state.refreshToken }))
      },
      logout: () => {
        localStorage.removeItem('aicr_token')
        set({ token: null, refreshToken: null, user: null, isAuthenticated: false })
      },
      updateUser: (userData) =>
        set((state) => ({
          user: state.user ? { ...state.user, ...userData } : null,
        })),
    }),
    {
      name: 'aicr-auth',
    }
  )
)

// 角色权限映射
export const ROLE_LABELS: Record<string, string> = {
  super_admin: i18n.t('role.superAdmin', '超级管理员'),
  dept_admin: i18n.t('role.deptAdmin', '部门管理员'),
  member: i18n.t('role.member', '普通成员'),
  auditor: i18n.t('role.auditor', '审计员'),
  security_officer: i18n.t('role.security_officer', '安全运营'),
}

export const hasPermission = (role: string | undefined, required: string[]): boolean => {
  if (!role) return false
  return required.includes(role)
}

// Mirrors backend/internal/handlers/access_scope.go. The backend enforces
// these; the UI only hides what a role cannot use.
// 能建/改/删项目、发起扫描、改配置的角色（安全运营与审计员不能）
export const PROJECT_WRITER_ROLES = ['super_admin', 'dept_admin', 'member']
// 能做漏洞审计（复核、确认、驳回、关闭误报、改状态、写复核意见）的角色
export const FINDING_AUDIT_ROLES = ['super_admin', 'dept_admin', 'member', 'security_officer']

export const canModifyProjects = (role?: string) => hasPermission(role, PROJECT_WRITER_ROLES)
export const canAuditFindings = (role?: string) => hasPermission(role, FINDING_AUDIT_ROLES)
// 审计员只能看漏洞统计，不能看漏洞列表、详情、代码片段和报告
export const canViewFindingDetail = (role?: string) => !!role && role !== 'auditor'
export const canReadAuditLogs = (role?: string) => hasPermission(role, ['super_admin', 'auditor'])
// 审计员只拿到全局项目名精简列表（id、名称、部门、创建时间），不能进入项目详情
export const canListProjectNamesOnly = (role?: string) => role === 'auditor'
// 能通过审计接口改严重级别的角色（安全运营只能改状态、严重级别、置信度、复核意见）
export const canEditFindingSeverity = (role?: string) => canAuditFindings(role)
