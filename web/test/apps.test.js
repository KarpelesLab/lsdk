import test from 'node:test'
import assert from 'node:assert/strict'
import { markRaw } from 'vue'
import { panel } from './component.js'
const { state } = await import('../src/lib/store.js')

const plan = {
  name: 'Child', firmware: '2.0.1', targetId: 1, provider: 1,
  remove: ['Child'], install: ['Parent', 'Child'],
  oldHashes: ['abc'], newHashes: ['def', 'aaa'], versions: ['1.0', '2.0'],
}
const entry = (name) => ({ installed: { name } })
async function setup(t, methods) {
  const apps = await panel(t, 'AppsTab')
  state.device = markRaw({ planAppUpdate: async () => plan, ...methods })
  state.connected = true
  apps.installed.value = [entry('Child')]
  return apps
}

test('preview has no writes and a partial failure refreshes the installed list', async (t) => {
  const actions = []
  const apps = await setup(t, {
    applyAppUpdate: async (selected) => {
      actions.push(selected.name)
      throw new Error('Child removed, install failed')
    },
    listApps: async () => {
      actions.push('refresh')
      return [entry('Parent')]
    },
  })
  await apps.update('Child')
  assert.deepEqual(actions, [])
  assert.deepEqual(apps.plan.value.install, plan.install)
  await apps.applyUpdate()
  assert.deepEqual(actions, ['Child', 'refresh'])
  assert.equal(apps.plan.value, null)
  assert.match(apps.error.value, /Child removed/)
  assert.deepEqual(apps.installed.value, [entry('Parent')])
})

test('refresh failure clears guessed app state and preserves the original error', async (t) => {
  const apps = await setup(t, {
    applyAppUpdate: async () => { throw new Error('interrupted') },
    listApps: async () => { throw new Error('denied') },
  })
  await apps.update('Child')
  await apps.applyUpdate()
  assert.equal(apps.installed.value, null)
  assert.match(apps.error.value, /interrupted.*denied/)
})

test('uses the reviewed versions and hashes in dependency order after successful update', async (t) => {
  const apps = await setup(t, {
    applyAppUpdate: async (approved) => assert.deepEqual(approved, plan),
  })
  await apps.update('Child')
  await apps.applyUpdate()
  assert.equal(apps.error.value, null)
  for (const [i, name] of plan.install.entries()) {
    const app = apps.installedByName.value.get(name.toLowerCase())
    assert.equal(app.installed.hash, plan.newHashes[i])
    assert.equal(app.catalog.version, plan.versions[i])
  }
})
