<script setup>
import { ref, reactive, computed, watch } from 'vue'
import { state, run, log, errorText } from '../../lib/store.js'
import { recoverGenerateConfig, recoverVerify, recoverValidateConfig } from '../../pkg/lsdk.js'

const error = ref(null)
const conf = ref(null)
const user = reactive({ first_name: '', last_name: '', birth: '', city: '' })
const backupName = ref('lsdk backup')
let storedKey = ''
try { storedKey = localStorage.getItem('lsdk.caKey') || '' } catch { /* none */ }
const caKey = ref(storedKey)
const results = ref(null)
const restoreFiles = ref([])
const deleteFiles = ref([])
const verification = ref(null)
const generation = ref('')
const backupId = computed(() => conf.value?.backup_info.backup_id)
const offline = computed(() => !state.connected)
let configRequest = 0
watch(conf, () => {
  results.value = verification.value = null
  generation.value = ''
  restoreFiles.value = []
  deleteFiles.value = []
}, { flush: 'sync' })

function changeConfig() {
  if (results.value && !confirm('Clear the backup downloads? Save every provider file first.')) return
  configRequest++
  conf.value = null
  error.value = null
}

const onboarded = computed(() => state.info?.version?.flags?.isOnboarded)

async function guard(fn) {
  error.value = null
  try { await fn() } catch (e) { error.value = errorText(e) }
}

function save(name, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2) + '\n'], { type: 'application/json' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = name
  a.click()
  URL.revokeObjectURL(a.href)
}

const generate = () => guard(async () => {
  if (!user.first_name || !user.last_name || !user.birth) throw new Error('first name, last name and birth date are required')
  configRequest++
  conf.value = recoverGenerateConfig({ ...user }, backupName.value)
  save(`conf-${backupId.value}.json`, conf.value)
  log('info', 'configuration generated and downloaded (it holds the provider keys: keep it secret)')
})

async function readJson(file) {
  return JSON.parse(await file.text())
}

const importConf = (e) => guard(async () => {
  const f = e.target.files?.[0]
  if (!f) return
  e.target.value = ''
  const request = ++configRequest
  const candidate = await readJson(f)
  if (request !== configRequest) return
  recoverValidateConfig(candidate)
  conf.value = candidate
})

function events(ev) {
  if (ev.type === 'channel') {
    const c = ev.event
    if (c.type === 'permissionRequested') { state.prompt = 'Allow the orchestrator (your CA) on the device'; state.promptDetail = c.hostPublicKey }
    if (c.type === 'permissionGranted') { state.prompt = null; state.promptDetail = null }
  } else if (ev.type === 'confirmOnDevice') {
    state.prompt = 'Check the identity shown on the device and confirm'
  } else if (ev.type === 'provider') {
    log('info', `provider ${ev.name}`)
  } else if (ev.type === 'shareVerified') {
    state.prompt = null
    log('ok', `${ev.name}: done`)
  }
}

const backup = () => guard(async () => {
  const config = conf.value
  if (!config || results.value) return
  recoverValidateConfig(config)
  const files = await run('seed backup', (d) => d.recoverBackup(config, caKey.value.trim(), events))
  if (conf.value !== config) return
  generation.value = `${backupId.value}-${crypto.randomUUID()}`
  results.value = files
  log('ok', `${files.length} shares created`)
})

const pickFiles = (target) => (e) => guard(async () => {
  const config = conf.value
  target.value = []
  if (target === restoreFiles) verification.value = null
  const request = target.value
  const selected = [...(e.target.files || [])]
  if (!selected.length) return
  try {
    const files = await Promise.all(selected.map(readJson))
    if (config !== conf.value || request !== target.value) return
    if (target === restoreFiles) verification.value = recoverVerify(config, files)
    target.value = files
  } catch (e) {
    if (config === conf.value && request === target.value) throw e
  }
})
const pickRestore = pickFiles(restoreFiles)
const pickDelete = pickFiles(deleteFiles)

const restore = () => guard(async () => {
  recoverVerify(conf.value, restoreFiles.value)
  await run('seed restore', (d) => d.recoverRestore(conf.value, caKey.value.trim(), restoreFiles.value, events))
  log('ok', 'seed restored')
})

const del = () => guard(async () => {
  if (!confirm('Delete these backups (the device proves each deletion)?')) return
  await run('delete backups', (d) => d.recoverDelete(conf.value, caKey.value.trim(), deleteFiles.value, events))
  log('ok', 'backups deleted')
})
</script>

<template>
  <div class="grid">
    <p v-if="!offline" class="note" style="margin:0">
      Self-hosted seed backup with the device's Recover protocol: <b>you are the backup service</b>. The seed is split
      into 3 shares (any 2 restore it), each handed to a "provider" certified by your custom CA. What is split is the
      seed encrypted with a key common to all devices, so restoring always needs a device. Requirements:
      your CA installed <b>through the Recover channel</b> (Developer tab, recovery mode). While a custom CA is
      installed, installing apps from the vendor fails: remove it when done.
    </p>
    <p v-if="error" class="error">{{ error }}</p>

    <div class="panel">
      <h2>{{ offline ? 'Verify Recover backup offline' : 'Configuration' }}</h2>
      <p class="muted small-text" style="margin-top:0">Identity shown on the device, a backup id, and the orchestrator / provider keys (same format as the legacy <code>conf.json</code>).</p>
      <div v-if="!conf && !offline" class="grid cols-2">
        <div><label>First name</label><input v-model="user.first_name" /></div>
        <div><label>Last name</label><input v-model="user.last_name" /></div>
        <div><label>Date of birth</label><input v-model="user.birth" placeholder="12 January 1980" /></div>
        <div><label>City of birth (optional)</label><input v-model="user.city" /></div>
        <div><label>Backup name</label><input v-model="backupName" /></div>
      </div>
      <div class="row" style="margin-top:10px">
        <button v-if="!conf && !offline" class="primary" :disabled="!!state.busy" @click="generate">Generate &amp; download</button>
        <label v-if="!conf" class="check" style="cursor:pointer"><input type="file" accept=".json" style="display:none" :disabled="!!state.busy" @change="importConf" /><span class="badge">Load configuration…</span></label>
        <span v-if="conf" class="small-text">{{ conf.user_info.first_name }} {{ conf.user_info.last_name }} · {{ conf.backup_info.backup_name }} · {{ conf.providers.length }} providers · {{ backupId }}</span>
        <button v-if="conf" class="small" :disabled="!!state.busy" @click="changeConfig">Change</button>
        <button v-if="conf && !offline" class="small" @click="save('conf-' + backupId + '.json', conf)">Download configuration</button>
      </div>
      <label v-if="!offline" style="margin-top:10px">CA private key (hex)</label>
      <input v-if="!offline" v-model="caKey" :disabled="!!state.busy" type="password" class="mono" autocomplete="off" />
    </div>

    <div v-if="conf && !offline" class="panel">
      <h2>Backup</h2>
      <p class="muted small-text" style="margin-top:0">Device onboarded and on the dashboard.</p>
      <button class="primary" :disabled="!!state.busy || !!results || !caKey || !onboarded" @click="backup">Back up the seed</button>
      <div v-if="results" style="margin-top:10px">
        <p class="small-text">Before disconnecting, download the matching configuration and every provider file. Keep the shares and deletion keys encrypted in separate places. The same prefix identifies each file in this set.</p>
        <div v-for="r in results" :key="r.provider" class="row" style="margin-bottom:6px">
          <strong style="min-width:90px">{{ r.provider }}</strong>
          <button class="small" @click="save(generation + '-' + r.provider + '.json', r.backupFile)">{{ r.provider }}.json</button>
          <button class="small" @click="save(generation + '-Delete' + r.provider + '.json', r.deleteFile)">Delete{{ r.provider }}.json</button>
        </div>
      </div>
    </div>

    <div v-if="conf" :key="backupId" class="grid" :class="{ 'cols-2': !offline }">
      <div class="panel">
        <h2>Check shares{{ offline ? '' : ' and restore' }}</h2>
        <p class="muted small-text">Select two or three provider shares from one backup. Local verification checks providers, share indices, commitments, hashes and word counts. Legacy shares cannot authenticate the configuration, the CA or the wallet. No device or network is used for this check.</p>
        <p v-if="!offline" class="muted small-text" style="margin-top:0">Onboard the device (PIN, then "restore from a backup"): this erases the custom CA, so reboot into
          recovery mode, install the CA again (Developer tab) and restore from there.</p>
        <input type="file" accept=".json" multiple :disabled="!!state.busy" @change="pickRestore" />
        <p v-if="verification" class="badge ok">Consistent shares · {{ verification.words }} words · {{ verification.providers.join(', ') }}</p>
        <div v-if="!offline" class="row" style="margin-top:8px"><button class="primary" :disabled="!!state.busy || !verification || !caKey" @click="restore">Restore ({{ restoreFiles.length }})</button></div>
      </div>
      <div v-if="!offline" class="panel">
        <h2>Delete backups</h2>
        <p class="muted small-text" style="margin-top:0">Select the provider deletion files from this backup. The device proves each deletion.</p>
        <input type="file" accept=".json" multiple :disabled="!!state.busy" @change="pickDelete" />
        <div class="row" style="margin-top:8px"><button class="danger" :disabled="!!state.busy || !deleteFiles.length || !caKey" @click="del">Delete ({{ deleteFiles.length }})</button></div>
      </div>
    </div>
  </div>
</template>
