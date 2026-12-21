<script setup>
// Shown on any tab when the connected device is in bootloader mode (an
// interrupted or ongoing firmware update): offers to finish it right away.
import { ref, computed, watch } from 'vue'
import { state, finishBootloaderUpdate, bootloaderReportsFirmware, errorText, connect, cancel, ENTER_BOOTLOADER, RESTART_OS } from '../lib/store.js'

const running = ref(false)
const done = ref(false)
// The device restarted in bootloader mode again: its OS cannot start.
const stuck = computed(() => state.bootloaderStuck)
// The bootloader reports the installed firmware: its MCU is known.
const knows = computed(() => bootloaderReportsFirmware(state.info?.version))
const error = ref(null)

const v = computed(() => state.info?.version)
const inBootloader = computed(() => state.connected && v.value?.isBootloader)
// Another flow (Firmware tab) is already handling it.
const handledElsewhere = computed(() => state.fwPlan || state.fwPhase)
watch(() => state.session, () => {
  done.value = false
  error.value = null
})
const visible = computed(
  () => running.value || done.value || error.value || (inBootloader.value && !state.bootloaderDismissed && !handledElsewhere.value),
)
const phaseText = computed(() => {
  if (state.fwPhase === 'restartOs') return `${RESTART_OS}.`
  if (state.fwPhase === 'enterBootloader') return `${ENTER_BOOTLOADER}.`
  if (state.fwPhase === 'reboot' || state.reconnecting) return 'Waiting for the device to restart…'
  if (state.busy) return state.busy
  return 'Working…'
})

async function repair(force = false) {
  error.value = null
  running.value = true
  try {
    const r = await finishBootloaderUpdate({ force })
    done.value = r === 'running'
  } catch (e) {
    error.value = errorText(e)
  } finally {
    running.value = false
  }
}

// The device may come back under a USB id the browser has not authorized yet.
async function pick() {
  try { await connect() } catch (e) { if (e?.name !== 'NotFoundError') error.value = errorText(e) }
}

function close() {
  if (running.value) return
  done.value = false
  error.value = null
  if (inBootloader.value) state.bootloaderDismissed = true
}
</script>

<template>
  <div v-if="visible" class="backdrop" @click.self="close">
    <div class="modal panel" role="dialog" aria-modal="true" aria-labelledby="bl-title">
      <template v-if="done">
        <h2 id="bl-title">Device restarted</h2>
        <p>Your device is running firmware <span class="mono">{{ v?.seVersion || '' }}</span>. No planned target was available to verify.</p>
        <div class="row"><div class="spacer"></div><button class="primary" @click="close">Close</button></div>
      </template>
      <template v-else>
        <h2 id="bl-title">Finish the firmware update</h2>
        <p v-if="inBootloader">
          Your {{ state.info?.model || 'device' }} is in <b>bootloader mode</b>: a firmware update
          (<span class="mono">{{ v?.seVersion || 'unknown' }}</span>) may be waiting for its MCU to be updated.
        </p>
        <p v-if="inBootloader && knows && !running">
          <b>Flash MCU</b> installs the MCU firmware <span class="mono">{{ v.seVersion }}</span> needs, which
          finishes the update. If you entered bootloader mode on purpose, restart the device instead.
        </p>
        <p v-if="inBootloader && !knows && !stuck && !running">
          The bootloader does not tell which MCU the firmware needs, so nothing is flashed from here.
          Click <b>Restart device</b>, then <b>{{ RESTART_OS.toLowerCase() }}</b>: the firmware reports
          its MCU. Review any pending update on the Firmware tab.
        </p>
        <p v-if="stuck && !knows" class="note">
          The device restarted in bootloader mode again: its OS cannot start without an MCU update.
          <b>Flash MCU</b> installs the MCU this bootloader supports; check the activity log for the version first.
        </p>
        <div v-if="running" class="progress">
          <div class="row">
            <span class="spinner"></span>
            <span>{{ phaseText }}</span>
          </div>
          <div v-if="state.prompt" class="badge accent" style="margin-top:8px">{{ state.prompt }}</div>
          <div v-if="state.progress !== null" class="bar"><div :style="{ width: (state.progress * 100).toFixed(1) + '%' }"></div></div>
          <div v-if="state.reconnecting && !state.connected" class="row note small-text" style="margin-top:10px">
            <span>If nothing happens once the device has restarted, select it again.</span>
            <button class="small" @click="pick">Select device</button>
          </div>
        </div>
        <p v-if="error" class="error">{{ error }}</p>
        <div class="row">
          <button v-if="!running" @click="close">Close</button>
          <button v-else @click="cancel">Stop waiting</button>
          <div class="spacer"></div>
          <button v-if="inBootloader && (stuck || knows)" :class="{ primary: knows }" :disabled="running || !!state.busy" @click="repair(true)">Flash MCU</button>
          <button v-if="inBootloader" :class="{ primary: !knows }" :disabled="running || !!state.busy" @click="repair(false)">{{ error || stuck ? 'Restart again' : 'Restart device' }}</button>
        </div>
      </template>
    </div>
  </div>
</template>

<style scoped>
.backdrop { position: fixed; inset: 0; background: rgba(0, 0, 0, .45); display: grid; place-items: center; z-index: 10; padding: 16px; }
.modal { max-width: 520px; width: 100%; box-shadow: 0 20px 60px rgba(0, 0, 0, .3); }
.modal p { margin: 8px 0 14px; }
.progress { background: var(--panel-2); border-radius: 8px; padding: 12px; margin-bottom: 14px; }
.bar { height: 6px; background: var(--panel); border-radius: 99px; margin-top: 10px; overflow: hidden; }
.bar div { height: 100%; background: var(--accent); transition: width .2s; }
.spinner { width: 14px; height: 14px; border: 2px solid var(--accent-soft); border-top-color: var(--accent); border-radius: 50%; animation: spin .8s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
</style>
