import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const source = await readFile(new URL('./memberPermissions.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const { canToggleMemberStatus, canDeleteMember, creatableRoles } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

const superAdmin = { id: 's', role: 'super_admin' }
const deptAdmin = { id: 'd', role: 'dept_admin', department_id: 'A' }
const user = (id, role, department_id = 'A') => ({ id, role, department_id })

test('super_admin toggles everyone but itself', () => {
  for (const role of ['super_admin', 'dept_admin', 'member', 'security_officer', 'auditor']) {
    assert.equal(canToggleMemberStatus(superAdmin, user('x', role, 'B')), true, role)
  }
  assert.equal(canToggleMemberStatus(superAdmin, user('s', 'super_admin')), false)
  assert.equal(canToggleMemberStatus(superAdmin, user('x', 'member', null)), true)
})

test('dept_admin toggles member and auditor of its own department only', () => {
  assert.equal(canToggleMemberStatus(deptAdmin, user('m', 'member')), true)
  assert.equal(canToggleMemberStatus(deptAdmin, user('a', 'auditor')), true)
  assert.equal(canToggleMemberStatus(deptAdmin, user('m', 'member', 'B')), false)
  assert.equal(canToggleMemberStatus(deptAdmin, user('m', 'member', null)), false)
  for (const role of ['super_admin', 'dept_admin', 'security_officer']) {
    assert.equal(canToggleMemberStatus(deptAdmin, user('x', role)), false, role)
  }
  assert.equal(canToggleMemberStatus(deptAdmin, user('d', 'dept_admin')), false)
  assert.equal(canToggleMemberStatus({ ...deptAdmin, department_id: undefined }, user('m', 'member', undefined)), false)
})

test('other roles never toggle', () => {
  for (const role of ['member', 'auditor', 'security_officer']) {
    assert.equal(canToggleMemberStatus({ id: 'u', role, department_id: 'A' }, user('m', 'member')), false, role)
  }
  assert.equal(canToggleMemberStatus(null, user('m', 'member')), false)
})

test('dept_admin deletes members but not auditors', () => {
  assert.equal(canDeleteMember(deptAdmin, user('m', 'member')), true)
  assert.equal(canDeleteMember(deptAdmin, user('a', 'auditor')), false)
  assert.equal(canDeleteMember(deptAdmin, user('m', 'member', 'B')), false)
  assert.equal(canDeleteMember(superAdmin, user('a', 'auditor', 'B')), true)
  assert.equal(canDeleteMember(superAdmin, user('s', 'super_admin')), false)
})

test('dept_admin creates member and auditor accounts', () => {
  assert.deepEqual(creatableRoles(deptAdmin), ['member', 'auditor'])
  assert.equal(creatableRoles(superAdmin).length, 5)
  assert.deepEqual(creatableRoles({ role: 'member' }), [])
})
