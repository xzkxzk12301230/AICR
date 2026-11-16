// Mirrors the backend member rules (backend/internal/handlers/access_scope.go)
// so the members page only shows actions the server will accept. The server
// stays authoritative; these helpers only hide buttons.

export interface MemberActor {
  id?: string
  role?: string
  department_id?: string | null
}

export interface MemberTarget {
  id?: string
  role?: string
  department_id?: string | null
}

const DEPT_MANAGED_ROLES = ['member', 'auditor']

// dept_admin manages member and auditor accounts of its own department.
const deptAdminManages = (actor: MemberActor, target: MemberTarget) =>
  actor.role === 'dept_admin' &&
  DEPT_MANAGED_ROLES.includes(target.role || '') &&
  Boolean(actor.department_id) &&
  target.department_id === actor.department_id

// canToggleMemberStatus: super_admin for everyone, dept_admin for member and
// auditor accounts of its own department; never for the actor itself.
export function canToggleMemberStatus(actor: MemberActor | null | undefined, target: MemberTarget): boolean {
  if (!actor || !target.id || target.id === actor.id) return false
  if (actor.role === 'super_admin') return true
  return deptAdminManages(actor, target)
}

// canDeleteMember: super_admin for everyone else, dept_admin for member
// accounts of its own department only (auditors can only be disabled).
export function canDeleteMember(actor: MemberActor | null | undefined, target: MemberTarget): boolean {
  if (!actor || !target.id || target.id === actor.id) return false
  if (actor.role === 'super_admin') return true
  return deptAdminManages(actor, target) && target.role === 'member'
}

// creatableRoles: roles the actor may give a new account. dept_admin creates
// member and auditor accounts (placed in its own department by the server).
export function creatableRoles(actor: MemberActor | null | undefined): string[] {
  if (actor?.role === 'super_admin') return ['super_admin', 'dept_admin', 'member', 'security_officer', 'auditor']
  if (actor?.role === 'dept_admin') return ['member', 'auditor']
  return []
}
