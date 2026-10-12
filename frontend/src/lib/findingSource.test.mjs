import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import ts from 'typescript'

const source = await readFile(new URL('./findingSource.ts', import.meta.url), 'utf8')
const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } })
const { findingIsTrivy, findingRemediationView, findingSourceText } = await import(`data:text/javascript;base64,${Buffer.from(outputText).toString('base64')}`)

test('complete source remains copyable with indentation and every line intact', () => {
  const code = `  function validateInput(value) {\n${Array.from({ length: 350 }, (_, index) => `    check(value, ${index});`).join('\n')}\n  }\n`
  assert.equal(findingSourceText('', code), code)
  assert.equal(findingSourceText(null, ' \n', code), code)
  assert.equal(findingSourceText(null, undefined, '  '), '')
})

test('Trivy findings are recognized from their primary scanner or original tool', () => {
  assert.equal(findingIsTrivy({ scanner: ' TRIVY ' }), true)
  assert.equal(findingIsTrivy({ scanner: 'ai', evidence_json: { tool: 'trivy' } }), true)
  assert.equal(findingIsTrivy({ scanner: 'ai', evidence_json: '{"tool":"Trivy"}' }), true)
})

test('merged Trivy evidence does not hide a source scanner fix', () => {
  assert.equal(findingIsTrivy({ scanner: 'ai', evidence_scanners: ['ai', 'trivy'], evidence_json: { tool: 'semgrep', scanners: ['trivy'] } }), false)
  assert.equal(findingIsTrivy({ scanner: 'semgrep', evidence_json: 'invalid-json' }), false)
})

test('valid detail code wins over stale failed remediation metadata', () => {
  const code = '  const read = async (req, res) => {\n    return requireOwner(req.user, req.params.id);\n  };\n'
  const view = findingRemediationView({ fix_code: code, fix_description: '校验对象归属', finding_metadata: JSON.stringify({ remediation: { status: 'unavailable', reason: '旧模型未返回完整函数' } }) })
  assert.equal(view.status, 'ready')
  assert.equal(view.code, code)
  assert.equal(view.description, '校验对象归属')
  assert.equal(view.reason, '')
})

test('generation failure reasons remain retryable status text, never copyable code', () => {
  const reason = '模型未返回完整修复函数，函数签名与原始源码不一致。'
  const view = findingRemediationView({ fix_code: reason, finding_metadata: { remediation: { status: 'unavailable', reason } } })
  assert.equal(view.status, 'unavailable')
  assert.equal(view.code, '')
  assert.equal(view.reason, reason)
  assert.equal(view.retryable, true)
  const invalidReady = findingRemediationView({}, { status: 'ready', fix_code: reason })
  assert.equal(invalidReady.code, '')
  assert.equal(invalidReady.reason, reason)
})

test('unconfigured and network failures can retry and newest failure reason is shown', () => {
  const finding = { finding_metadata: { remediation: { status: 'unavailable', reason: '未配置可用模型' } } }
  assert.equal(findingRemediationView(finding).retryable, true)
  assert.equal(findingRemediationView(finding).status, 'unavailable')
  const network = findingRemediationView(finding, { status: 'unavailable', reason: '旧错误' }, '本次模型请求失败')
  assert.equal(network.status, 'failed')
  assert.equal(network.reason, '本次模型请求失败')
  assert.equal(network.retryable, true)
})

test('metadata code cleared by the detail endpoint is not restored in the UI', () => {
  const view = findingRemediationView({ fix_code: '', finding_metadata: { remediation: { status: 'ready', fix_code: 'function unsafeLegacySnippet() {}' } } })
  assert.equal(view.code, '')
  assert.equal(view.status, 'unavailable')
  assert.equal(view.retryable, true)
})

test('not applicable results stop retry while an actual ready code remains visible', () => {
  const finding = { finding_metadata: { remediation: { status: 'not_applicable', reason: '未确认候选' } } }
  assert.equal(findingRemediationView(finding).retryable, false)
  assert.equal(findingRemediationView({ ...finding, fix_code: 'requireOwner(actor, object);' }).status, 'ready')
})
