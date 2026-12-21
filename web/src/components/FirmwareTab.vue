<script setup>
import { ref, computed } from 'vue'
import { state, run, log, errorText, finishBootloaderUpdate, bootloaderReportsFirmware, startFirmwareUpdate, rememberPlan, discardPlan, needsFinalInstall, mcuReady, ENTER_BOOTLOADER, RESTART_OS } from '../lib/store.js'
import { renderMarkdown } from '../lib/markdown.js'

const error = ref(null)
const upToDate = ref(false)
const update = computed(() => state.fwPlan?.update)
const phase = computed(() => state.fwPhase)
const v = computed(() => state.info?.version)
const needsFinal = computed(() => needsFinalInstall(update.value))
const notesHtml = computed(() => renderMarkdown(update.value?.osu?.notes))
const disabled = computed(() => !state.connected || state.busy || state.probing || phase.value)
const verifyOnly = computed(() => {
  const version = v.value
  if (!state.fwPlan?.started || version?.isOsu || version?.isBootloader) return false
  const target = update.value.final
  return !version || ![target.name, target.version].includes(version.seVersion) || mcuReady(update.value, version)
})
const action = computed(() => verifyOnly.value ? 'Verify result' : state.fwPlan?.started ? 'Resume update' : 'Update firmware')

async function guard(fn) {
  error.value = null
  try { await fn() } catch (e) { error.value = errorText(e) }
}

const check = () => guard(async () => {
  upToDate.value = false
  discardPlan()
  const u = await run('check firmware', (d) => d.checkFirmware())
  if (u) rememberPlan(u)
  else if (v.value?.isOsu) throw new Error('the updater is still running, no matching plan was found')
  else upToDate.value = true
  log('info', u ? `firmware ${u.final.name} available` : 'firmware is up to date')
})

const start = () => guard(async () => {
  const u = update.value
  if (!verifyOnly.value &&
      !confirm(`${action.value} to ${u.final.name} on the same device? Keep it plugged in until instructed and have your recovery phrase ready.`)) return
  await startFirmwareUpdate({ verifyOnly: verifyOnly.value })
})

const stuck = computed(() => state.bootloaderStuck)
const knows = computed(() => bootloaderReportsFirmware(v.value))
const finish = (force = false) => guard(async () => {
  await finishBootloaderUpdate({ force })
})
</script>

<template>
  <div class="grid">
    <p v-if="error || state.fwError" class="error">{{ error || state.fwError }}</p>
    <div class="panel">
      <div class="row">
        <div>
          <h2>Firmware</h2>
          <p class="muted small-text" style="margin:0">Current: <span class="mono">{{ v?.seVersion || v?.rawVersion || 'unknown' }}</span> · MCU <span class="mono">{{ v?.mcuSephVersion || '—' }}</span></p>
        </div>
        <div class="spacer"></div>
        <button :disabled="!!disabled || !!state.fwPlan || !v || v.isBootloader" @click="check">Check for updates</button>
      </div>
      <p v-if="state.connected && !v && !state.probing" class="note">Unlock the device or quit the running app on the Device tab.</p>
    </div>

    <div v-if="v?.isBootloader && !phase && !update" class="panel">
      <div class="row">
        <div>
          <h2>Device in bootloader mode</h2>
          <p v-if="knows" class="muted small-text" style="margin:0">A firmware update is waiting for its MCU (installed firmware <span class="mono">{{ v.seVersion }}</span>, bootloader <span class="mono">{{ v.mcuBootloaderVersion }}</span>). <b>Flash MCU</b> installs the MCU this firmware needs. If you entered bootloader mode on purpose, restart the device instead.</p>
          <p v-else class="muted small-text" style="margin:0">A firmware update may be in progress (installed firmware <span class="mono">{{ v.seVersion || '?' }}</span>, bootloader <span class="mono">{{ v.mcuBootloaderVersion }}</span>). The bootloader does not tell which MCU the firmware needs: restart the device into its OS first.</p>
        </div>
        <div class="spacer"></div>
        <button v-if="stuck || knows" :class="{ primary: knows }" :disabled="!!state.busy" @click="finish(true)">Flash MCU</button>
        <button :class="{ primary: !knows }" :disabled="!!state.busy" @click="finish(false)">{{ stuck ? 'Restart again' : 'Restart device' }}</button>
      </div>
      <p v-if="stuck && !knows" class="note">The device restarted in bootloader mode again: its OS cannot start without an MCU update. <b>Flash MCU</b> installs the MCU this bootloader supports.</p>
    </div>

    <div v-if="phase === 'restartOs'" class="panel">
      <p class="note" style="margin:0"><b>{{ RESTART_OS }}.</b> If the page does not pick it up, click <b>Select device</b> in the header and pick it.</p>
    </div>

    <div v-if="v?.isOsu && !phase && update === undefined" class="panel">
      <p class="muted small-text" style="margin:0">The device runs the OS updater: a firmware update is in progress. <b>Check for updates</b>, then <b>Update firmware</b> to finish it.</p>
    </div>

    <div v-if="upToDate" class="panel"><span class="badge ok">✓ up to date</span></div>

    <div v-if="update" class="panel">
      <div class="row">
        <h2>Target {{ update.final.display_name || update.final.name }}</h2>
        <span v-if="update.shouldFlashMcu" class="badge warn">MCU update needed</span>
        <div class="spacer"></div>
        <button :disabled="!!phase" @click="discardPlan(); error = null">Discard plan</button>
        <button class="primary" :disabled="!!disabled" @click="start">{{ action }}</button>
      </div>
      <dl class="kv">
        <dt>Device</dt><dd>{{ state.fwPlan.model }} · from {{ state.fwPlan.from }}</dd>
        <dt>Last observed</dt><dd>{{ state.fwVerified }}</dd>
        <dt>Updater hash</dt><dd>{{ update.expectedHash || 'Unavailable' }}</dd>
      </dl>
      <p v-if="update.expectedHash" class="note">Compare this hash with the one shown on your device. Reject the update if they differ.</p>
      <p class="small-text muted">This plan stays in this tab until you discard it or reload. Discarding it cannot undo a device change.</p>
      <ol class="steps small-text">
        <li v-if="!v?.isOsu" :class="{ on: phase === 'osu' }">Install the OS updater (confirm on the device)</li>
        <li :class="{ on: phase === 'reboot' }">Reconnect the same device after each restart</li>
        <li v-if="update.shouldFlashMcu" :class="{ on: phase === 'enterBootloader' || phase === 'mcu' }">Flash the MCU from bootloader mode</li>
        <li v-if="needsFinal" :class="{ on: phase === 'final' }">Install firmware {{ update.final.name }} from the OS updater (the device shows "Update")</li>
      </ol>
      <p v-if="phase === 'enterBootloader'" class="note">
        <b>{{ ENTER_BOOTLOADER }}.</b> It shows up as a new USB device the browser has not authorized
        yet: click <b>Select device</b> in the header and pick it (it may be listed as a "Bootloader").
        If the device enters bootloader mode by itself, there is nothing to do.
      </p>
      <p v-if="phase === 'reboot'" class="note">
        Waiting for the device… When it restarts in bootloader mode it shows up as a new USB device the
        browser has not authorized yet: click <b>Select device</b> in the header and pick it (it may be
        listed as a "Bootloader"). The update then continues automatically.
      </p>
      <h3 v-if="update.osu.notes">Release notes</h3>
      <div v-if="update.osu.notes" class="notes md" v-html="notesHtml"></div>
    </div>

    <div v-if="state.fwResult" class="panel"><span class="badge ok">✓ Verified firmware {{ state.fwResult }}</span></div>
  </div>
</template>

<style scoped>
.steps { margin: 12px 0; padding-left: 20px; color: var(--ink-2); }
.steps li { padding: 2px 0; }
.steps li.on { color: var(--accent); font-weight: 600; }
.notes { max-height: 420px; overflow: auto; background: var(--panel-2); border-radius: 8px; padding: 4px 16px; font-size: 13.5px; line-height: 1.6; }
.md :deep(h1), .md :deep(h2), .md :deep(h3) { font-size: 14px; margin: 14px 0 6px; text-transform: none; letter-spacing: 0; color: var(--ink); }
.md :deep(p) { margin: 8px 0; }
.md :deep(ul), .md :deep(ol) { margin: 6px 0; padding-left: 22px; }
.md :deep(li) { margin: 2px 0; }
.md :deep(em) { color: var(--ink-2); }
.md :deep(code) { background: var(--panel); padding: 1px 4px; border-radius: 4px; }
.md :deep(hr) { border: 0; border-top: 1px solid var(--line); margin: 12px 0; }
</style>
