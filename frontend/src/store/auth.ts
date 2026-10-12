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
}

export const hasPermission = (role: string | undefined, required: string[]): boolean => {
  if (!role) return false
  return required.includes(role)
}
