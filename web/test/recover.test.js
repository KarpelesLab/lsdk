import test from 'node:test'
import assert from 'node:assert/strict'
import { markRaw } from 'vue'
import { panel } from './component.js'
const { state } = await import('../src/lib/store.js')

const selected = (...objects) => ({
  target: { files: objects.map((obj) => ({ text: async () => JSON.stringify(obj) })) },
})
const config = (id) => selected({ backup_info: { backup_id: id } })
const share = { valid: true }

test('backup verification works disconnected, rejects bad shares and stale file reads', async (t) => {
  const recover = await panel(t, 'advanced/RecoverPanel')
  await recover.importConf(selected({}))
  assert.equal(recover.conf.value, null)
  await recover.importConf(config('first'))
  await recover.pickRestore(selected(share, share))
  assert.equal(recover.verification.value.words, 24)
  await recover.pickRestore(selected(share, {}))
  assert.equal(recover.verification.value, null)
  assert.deepEqual(recover.restoreFiles.value, [])
  assert.match(recover.error.value, /invalid shares/)
  const pending = Promise.withResolvers()
  const read = recover.pickRestore({ target: { files: Array(2).fill({ text: () => pending.promise }) } })
  recover.changeConfig()
  await recover.importConf(config('second'))
  pending.resolve(JSON.stringify(share))
  await read
  assert.equal(recover.verification.value, null)
  assert.deepEqual(recover.restoreFiles.value, [])
})

test('a new configuration clears old provider downloads and restore and deletion selections', async (t) => {
  const recover = await panel(t, 'advanced/RecoverPanel')
  state.device = markRaw({ recoverBackup: async () => [{ provider: 'one' }] })
  state.connected = true
  await recover.importConf(config('first'))
  await recover.backup()
  assert.equal(recover.results.value.length, 1)
  assert.match(recover.generation.value, /^first-/)
  await recover.pickRestore(selected(share, share))
  await recover.pickDelete(selected({ one: {} }))
  globalThis.confirm = () => false
  recover.changeConfig()
  assert.equal(recover.backupId.value, 'first')
  globalThis.confirm = () => true
  recover.changeConfig()
  await recover.importConf(config('second'))
  assert.equal(recover.results.value, null)
  assert.equal(recover.generation.value, '')
  assert.equal(recover.verification.value, null)
  assert.deepEqual(recover.restoreFiles.value, [])
  assert.deepEqual(recover.deleteFiles.value, [])
})
