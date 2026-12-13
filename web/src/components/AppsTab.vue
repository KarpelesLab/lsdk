<script setup>
import { ref, computed, nextTick } from 'vue'
import { state, run, hsmEvent, log, errorText } from '../lib/store.js'

const error = ref(null)
const installed = ref(null)
const plan = ref(null)
const preview = ref(null)
const catalog = ref(null)
const query = ref('')
const showDev = ref(false)

const kb = (b) => (b == null ? '' : (b / 1024).toFixed(1) + ' KB')

const installedByName = computed(() => {
  const m = new Map()
  for (const a of installed.value || []) m.set(a.installed.name.toLowerCase(), a)
  return m
})

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  return (catalog.value || [])
    .filter((a) => showDev.value || !a.isDevTools)
    .filter((a) => !q || a.versionName.toLowerCase().includes(q) || (a.description || '').toLowerCase().includes(q))
    .sort((a, b) => a.versionName.localeCompare(b.versionName))
})

function statusOf(app) {
  const inst = installedByName.value.get(app.versionName.toLowerCase())
  if (!inst) return null
  return inst.installed.hash.toLowerCase() === app.hash.toLowerCase() ? 'installed' : 'update'
}

async function guard(fn) {
  error.value = null
  try { await fn() } catch (e) { error.value = errorText(e) }
}

async function refreshInstalled() {
  plan.value = null
  installed.value = await run('list apps', async (d) => {
    state.prompt = 'Allow the app list on the device if asked'
    return d.listApps()
  })
  log('info', `${installed.value.length} apps installed`)
}
const loadInstalled = () => guard(refreshInstalled)

// A failure may follow a successful removal or dependency installation.
// Never retain a guessed list or prompt for a refresh on another wallet.
async function mutate(action) {
  const session = state.session
  plan.value = null
  try {
    await action()
  } catch (e) {
    installed.value = null
    if (state.connected && state.session === session) {
      try {
        await refreshInstalled()
      } catch (refresh) {
        throw new Error(`${errorText(e)}. App state unknown. Refresh failed: ${errorText(refresh)}`)
      }
    }
    throw e
  }
}

const loadCatalog = () => guard(async () => {
  catalog.value = await run('load catalog', (d) => d.catalog())
})

// Listing apps requires an approval on the device, so after installs and
// uninstalls the list is updated locally instead of being listed again.
const catalogEntry = (name) => (catalog.value || []).find((c) => c.versionName.toLowerCase() === name.toLowerCase())
const installedNames = () => (installed.value ? installed.value.map((a) => a.installed.name) : undefined)

function markInstalled(name, app = catalogEntry(name)) {
  if (!installed.value) return
  installed.value = installed.value.filter((a) => a.installed.name.toLowerCase() !== name.toLowerCase())
  installed.value.push({
    installed: { name: app?.versionName ?? name, hash: app?.hash ?? '', hashCodeData: '', blocks: 0, flags: 0 },
    catalog: app ?? null,
  })
  installed.value.sort((x, y) => x.installed.name.localeCompare(y.installed.name))
}

function markUninstalled(name) {
  if (installed.value) installed.value = installed.value.filter((a) => a.installed.name.toLowerCase() !== name.toLowerCase())
}

async function doInstall(name) {
  const done = new Set()
  await run(`install ${name}`, (d) => d.installApp(name, (ev) => {
    if (ev.type === 'opened') log('info', `installing ${ev.app}`)
    if (ev.type === 'progress' && ev.index === ev.total) done.add(ev.app)
    hsmEvent(ev)
  }, installedNames()))
  // The parent app may have been installed along the way.
  for (const app of done) markInstalled(app)
  markInstalled(name)
}

const install = (name) => guard(async () => {
  await mutate(() => doInstall(name))
  log('ok', `${name} installed`)
})

const update = (name) => guard(async () => {
  plan.value = await run(`plan update for ${name}`, (d) => {
    state.prompt = 'Approve reading installed apps to preview the update'
    return d.planAppUpdate(name)
  })
  await nextTick()
  preview.value?.scrollIntoView({ block: 'nearest' })
})

const applyUpdate = () => guard(async () => {
  const selected = plan.value
  if (!selected) return
  await mutate(() => run(`update ${selected.name}`, (d) => {
    state.prompt = 'Approve checking the app list again before any changes'
    return d.applyAppUpdate(selected, hsmEvent)
  }))
  for (const name of selected.remove) markUninstalled(name)
  selected.install.forEach((name, i) => {
    const entry = catalogEntry(name)
    const hash = selected.newHashes[i]
    markInstalled(name, entry?.hash === hash ? entry : { versionName: name, hash, version: selected.versions[i] })
  })
  log('ok', `${selected.name} updated`)
})

const uninstall = (name) => guard(async () => {
  if (!confirm(`Uninstall ${name}? Your funds are not affected (they live on the blockchain), you can reinstall it any time.`)) return
  await mutate(() => run(`uninstall ${name}`, (d) => d.uninstallApp(name, hsmEvent)))
  markUninstalled(name)
  log('ok', `${name} uninstalled`)
})

const loadAll = async () => {
  await loadCatalog()
  if (!error.value) await loadInstalled()
}
</script>

<template>
  <div class="grid">
    <p v-if="error" class="error">{{ error }}</p>

    <div v-if="plan" ref="preview" class="panel">
      <h2>Review update for {{ plan.name }}</h2>
      <dl class="kv">
        <dt>Firmware</dt><dd>{{ plan.firmware }}</dd>
        <dt>Remove first</dt><dd>{{ plan.remove.join(', ') || 'None' }}</dd>
        <dt>Install in order</dt>
        <dd>
          <div v-for="(name, i) in plan.install" :key="name">
            {{ i + 1 }}. {{ name }} {{ plan.versions[i] }}
            <span class="muted small-text">{{ plan.newHashes[i] }}</span>
          </div>
        </dd>
      </dl>
      <p class="note">The device may request approval to read the app list again. An interrupted update can leave apps removed. Check the refreshed list before continuing.</p>
      <div class="row">
        <button :disabled="!!state.busy" @click="plan = null">Cancel</button>
        <button v-if="plan.install.length" class="primary" :disabled="!!state.busy" @click="applyUpdate">Apply update</button>
      </div>
    </div>

    <div class="panel">
      <div class="row">
        <h2>Installed apps</h2>
        <div class="spacer"></div>
        <button v-if="!catalog" class="primary" :disabled="!!state.busy" @click="loadAll">Load apps</button>
        <button v-else class="small" :disabled="!!state.busy" @click="loadInstalled">Refresh</button>
      </div>
      <p v-if="!installed" class="muted small-text">Listing apps needs the dashboard, and your approval on the device unless the secure connection was already allowed.</p>
      <p v-else-if="!installed.length" class="muted">No apps installed.</p>
      <table v-else>
        <thead><tr><th>App</th><th>Version</th><th>Size</th><th></th></tr></thead>
        <tbody>
          <tr v-for="a in installed" :key="a.installed.hash">
            <td><strong>{{ a.installed.name }}</strong></td>
            <td class="mono">{{ a.catalog?.version || 'unknown' }}</td>
            <td class="mono muted">{{ kb(a.catalog?.bytes) }}</td>
            <td style="text-align:right">
              <button v-if="catalogEntry(a.installed.name) && statusOf(catalogEntry(a.installed.name)) === 'update'" class="small" :disabled="!!state.busy || !!plan" @click="update(a.installed.name)">Preview update</button>
              <button class="small danger" :disabled="!!state.busy || !!plan" @click="uninstall(a.installed.name)">Uninstall</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="panel" v-if="catalog && installed">
      <div class="row">
        <h2>Catalog</h2>
        <span class="badge">{{ filtered.length }} apps</span>
        <div class="spacer"></div>
        <label class="check"><input type="checkbox" v-model="showDev" /> developer apps</label>
        <input v-model="query" placeholder="Search…" style="max-width:240px" />
      </div>
      <table>
        <thead><tr><th>App</th><th>Version</th><th>Size</th><th></th></tr></thead>
        <tbody>
          <tr v-for="a in filtered" :key="a.versionId">
            <td>
              <strong>{{ a.versionDisplayName || a.versionName }}</strong>
              <span v-if="a.parentName" class="muted small-text"> · needs {{ a.parentName }}</span>
              <div v-if="a.warning" class="small-text" style="color:var(--warn)">{{ a.warning }}</div>
            </td>
            <td class="mono">{{ a.version }}</td>
            <td class="mono muted">{{ kb(a.bytes) }}</td>
            <td style="text-align:right">
              <span v-if="statusOf(a) === 'installed'" class="badge ok">installed</span>
              <button v-else class="small" :class="{ primary: statusOf(a) === 'update' }" :disabled="!!state.busy || !!plan" @click="statusOf(a) === 'update' ? update(a.versionName) : install(a.versionName)">{{ statusOf(a) === 'update' ? 'Preview update' : 'Install' }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
