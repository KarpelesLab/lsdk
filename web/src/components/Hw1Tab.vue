<script setup>
import { ref, reactive, computed, watch } from 'vue'
import { state, run, log, errorText, refreshInfo, waitDevice } from '../lib/store.js'
import { Hw1TxSigner } from '../pkg/lsdk.js'

const error = ref(null)
const hw1 = computed(() => state.info?.hw1)
const setUp = computed(() => !!hw1.value?.setUp)

// PIN kept in memory only, sent before each operation (this device has no
// screen: the PIN is typed on the computer).
const pin = ref('')

const setup = reactive({ pin: '1111', mode: 'generate', words: '', passphrase: '', legacy: false, testnet: false, ack: false })
const addr = reactive({ path: "44'/0'/0'/0/0", result: null })
const msg = reactive({ path: "44'/0'/0'/0/0", text: '', signature: null, address: null })
const tx = reactive({ inputs: '', to: '', amount: '', fee: '', changePath: "44'/0'/0'/1/0", result: null, summary: null })

// Pending keyboard confirmation: { what: 'message' | 'tx', signer? }
const pending = ref(null)
const code = ref('')

async function guard(fn) {
  error.value = null
  try { await fn() } catch (e) { error.value = errorText(e) }
}

const refresh = () => guard(() => run('refresh', () => refreshInfo()))

async function unlock(d) {
  if (!pin.value) throw new Error('enter the PIN first')
  if (hw1.value?.pinAttempts !== null && hw1.value?.pinAttempts < 3) {
    if (!confirm(`Only ${hw1.value.pinAttempts} PIN attempt(s) left before the dongle erases itself. Continue?`)) throw new Error('cancelled')
  }
  await d.hw1VerifyPin(pin.value)
}

const doSetup = () => guard(async () => {
  const words = setup.mode === 'restore' ? setup.words.trim().split(/\s+/).join(' ') : null
  if (words !== null && !words) throw new Error('enter the recovery phrase')
  if (words && !setup.ack) throw new Error('acknowledge that the phrase travels in clear first')
  const typed = await run('HW.1 setup', (d) => d.hw1Setup(setup.pin, words, setup.passphrase, setup.testnet, setup.legacy), { retryOnDisconnect: false })
  log('ok', 'HW.1 set up')
  if (typed || !words) log('warn', 'the dongle generated a seed: on the next power-ups it types it as a keyboard until the PIN is entered, have a text editor focused and back it up')
  pin.value = setup.pin
  setup.ack = false
  await refreshInfo().catch(() => {})
})

const getAddress = () => guard(async () => {
  addr.result = await run('HW.1 address', async (d) => { await unlock(d); return d.hw1Address(addr.path) }, { retryOnDisconnect: false })
  log('info', `HW.1 address ${addr.result.address}`)
})

const signMessage = () => guard(async () => {
  msg.signature = null
  const c = await run('HW.1 sign message', async (d) => {
    await unlock(d)
    msg.address = (await d.hw1Address(msg.path)).address
    return d.hw1SignMessagePrepare(msg.path, msg.text)
  }, { retryOnDisconnect: false })
  if (!c) {
    msg.signature = await run('HW.1 sign message', (d) => d.hw1SignMessageFinish(''), { retryOnDisconnect: false })
    return
  }
  if (c.kind !== 1) throw new Error('only keyboard confirmation is supported')
  pending.value = { what: 'message', session: state.session }
})

function parseInputs() {
  return tx.inputs.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const m = l.match(/^([0-9a-fA-F]+):(\d+):(.+)$/)
    if (!m) throw new Error(`input line "${l.slice(0, 20)}…": expected RAW_TX_HEX:VOUT:PATH`)
    return { rawTx: m[1], vout: Number(m[2]), path: m[3] }
  })
}

let signer = null
const signTx = () => guard(async () => {
  tx.result = null
  signer = new Hw1TxSigner(parseInputs(), {
    to: tx.to.trim(), amount: Number(tx.amount), fee: Number(tx.fee), changePath: tx.changePath,
  })
  tx.summary = signer.summary()
  const r = await run('HW.1 sign transaction', async (d) => { await unlock(d); return signer.step(d) }, { retryOnDisconnect: false })
  if (r.tx) { tx.result = r.tx; return }
  if (r.confirm.kind !== 1) throw new Error('only keyboard confirmation is supported')
  pending.value = { what: 'tx', session: state.session }
})

// After the power cycles: reconnect to the replugged dongle and finish.
const finish = () => guard(async () => {
  const c = code.value.trim()
  if (!c) throw new Error('enter the code the dongle typed')
  if (!state.connected || pending.value.session === state.session || !state.device.isLegacy) {
    throw new Error('replug and select the same dongle first')
  }
  if (pending.value.what === 'message') {
    msg.signature = await run('HW.1 sign message', (d) => d.hw1SignMessageFinish(c), { retryOnDisconnect: false })
    log('ok', 'message signed')
  } else {
    signer.setCode(c)
    const r = await run('HW.1 sign transaction', async (d) => {
      try {
        return await signer.step(d)
      } catch (e) {
        if (e?.statusCode !== '0x6982') throw e
        await unlock(d)
        return signer.step(d)
      }
    }, { retryOnDisconnect: false })
    if (!r.tx) throw new Error('the dongle asked for another confirmation')
    tx.result = r.tx
    log('ok', 'transaction signed')
  }
  pending.value = null
  code.value = ''
})

const sat = (n) => `${n} sat (${(n / 1e8).toFixed(8)} BTC)`

// ---- Firmware update (port of the Chrome wallet updater, see btchip_update)
const upd = reactive({ erase: false, running: false, phase: '', needReplug: false, done: null })
const bootloader = computed(() => !!state.info?.bootloader)
const REBOOTS = ['reloadBootloaderFromOs', 'loadBootloaderReloader', 'loadBootloader', 'loadOs']
// A keyboard confirmation and a firmware reboot deliberately span USB
// sessions. Preserve only that workflow, and require re-entry of any PIN.
watch([pending, () => upd.running], () => {
  state.hw1Pending = !!pending.value || upd.running
}, { flush: 'sync' })
watch(() => state.session, () => {
  pin.value = code.value = setup.pin = setup.words = setup.passphrase = ''
  setup.ack = false
  addr.result = msg.signature = tx.result = null
  if (!pending.value) msg.address = tx.summary = null
}, { flush: 'sync' })

// 3 wrong PINs, replugging after each (the dongle halts until then).
async function eraseDongle({ version, architecture }) {
  let attempts = 4
  for (let i = 0; i < 4; i++) {
    const info = await run('update: check the PIN state', (d) => d.hw1Info(), { retryOnDisconnect: false })
    if (info.firmware.version !== version || info.firmware.architecture !== architecture) throw new Error('dongle firmware changed during erase')
    if (!info.setUp) { log('ok', 'the dongle is erased'); return }
    if (i === 3) break
    if (!Number.isInteger(info.pinAttempts) || info.pinAttempts <= 0 || info.pinAttempts >= attempts) {
      throw new Error('unexpected PIN counter during erase, check the dongle before continuing')
    }
    attempts = info.pinAttempts
    const wrong = String(Math.floor(Math.random() * 100)).padStart(2, '0') // never a valid PIN
    await run('update: erase (wrong PIN)', (d) => d.hw1VerifyPin(wrong)).catch((e) => {
      if (e?.kind !== 'WrongPin' && e?.statusCode !== '0x6983') throw e
    })
    log('info', `wrong PIN sent (${info.pinAttempts} attempt(s) were left): replug the dongle`)
    upd.needReplug = true
    await waitDevice('legacy', 10 * 60000, { goneTimeout: 30 * 60000 })
    upd.needReplug = false
  }
  throw new Error('the dongle is still set up after 3 wrong PINs')
}

const doUpdate = () => guard(async () => {
  if (!confirm('Update the dongle firmware to 1.0.4? Keep it plugged in, except when asked to replug it.')) return
  upd.running = true
  upd.done = null
  let osLoaded = false
  try {
    for (let round = 0; round < 12; round++) {
      const plan = await run('update: check', (d) => d.hw1UpdatePlan(osLoaded), { retryOnDisconnect: false })
      log('info', plan.mode === 'bootloader'
        ? `bootloader ${plan.version}, customer id ${plan.customerId}`
        : `OS ${plan.version}${plan.setUp ? ', set up' : ''}`)
      let next = false
      for (const step of plan.steps) {
        if (step.step === 'upToDate') { upd.done = 'Already on the latest firmware (1.0.4).'; return }
        if (step.step === 'erase') {
          if (!upd.erase) throw new Error('the dongle is set up: updating erases it first. Tick "erase it", with its recovery phrase at hand.')
          const files = plan.steps.map((s) => s.file).filter(Boolean)
          if (!plan.version || !files.length || !plan.steps.some((s) => s.step === 'reloadBootloaderFromOs')) {
            throw new Error('cannot erase without a verified update path')
          }
          if (!confirm(`Erase this dongle running ${plan.version}? All keys will be lost. Verified scripts include ${files.join(', ')}. Later steps depend on bootloader identification.`)) return
          await eraseDongle(plan)
          next = true
          break
        }
        upd.phase = step.file
        await run(`update: ${step.file}`, (d) => d.hw1RunStep(step, plan.slow, (i, n) => { state.progress = i / n }), { allowReboot: REBOOTS.includes(step.step) })
        log('ok', `${step.file} sent`)
        if (step.step === 'loadOs') osLoaded = true
        if (step.step === 'initOs') {
          await refreshInfo()
          if (hw1.value?.firmware?.version !== '1.0.4') throw new Error('cannot verify firmware 1.0.4')
          upd.done = 'Updated to 1.0.4. Set it up again below.'
          return
        }
        if (REBOOTS.includes(step.step)) {
          log('info', 'the dongle reboots…')
          await waitDevice('legacy', 10 * 60000)
          next = true
          break
        }
      }
      if (!next) throw new Error('unexpected update plan')
    }
    throw new Error('the update did not finish')
  } finally {
    upd.running = false
    upd.phase = ''
    upd.erase = false
    upd.needReplug = false
  }
})
</script>

<template>
  <div class="grid">
    <p class="note" style="margin-top:0">
      <b>Ledger HW.1 / original Nano</b> (BTChip firmware): no screen and no apps. The PIN is typed here, and
      operations are confirmed by unplugging the dongle, which then <b>types</b> a summary and a one-time code
      as a keyboard. Addresses are legacy (Base58, P2PKH).
    </p>
    <p v-if="error" class="error">{{ error }}</p>

    <div class="panel">
      <div class="row"><h2 style="margin:0">Dongle</h2><div class="spacer"></div><button class="small" :disabled="!!state.busy" @click="refresh">Refresh</button></div>
      <div v-if="hw1" class="grid cols-2 small-text" style="margin-top:10px">
        <div>Firmware <b>{{ hw1.firmware.version }}</b><span v-if="hw1.firmware.loader">, loader {{ hw1.firmware.loader }}</span></div>
        <div>{{ hw1.firmware.compressedKeys ? 'compressed keys' : 'uncompressed keys' }}</div>
        <div>
          <span class="badge" :class="setUp ? 'ok' : 'warn'">{{ setUp ? 'set up' : 'not set up' }}</span>
          <span v-if="setUp" class="muted"> mode 0x{{ hw1.operationMode.toString(16).padStart(2, '0') }}</span>
        </div>
        <div v-if="hw1.pinAttempts !== null">PIN attempts left: <b>{{ hw1.pinAttempts }}</b></div>
        <div v-if="hw1.attestation">Attestation batch {{ hw1.attestation.batchId }}, key {{ hw1.attestation.derivationIndex }}</div>
      </div>
    </div>

    <div v-if="(hw1 || bootloader || upd.running) && !pending" class="panel">
      <h2>Firmware update</h2>
      <p class="muted small-text" style="margin-top:0">
        To OS 1.0.4, the last release, with Ledger's signed images (fetched from its Chrome wallet repository, each
        file checked against a pinned hash) through the dongle's bootloader. The dongle reboots a few times.
        Before any erase, the updater checks the known OS scripts. Bootloader files can only be selected after reading the bootloader ID.
        Select the same dongle each time its USB identity changes.
      </p>
      <div class="row">
        <span v-if="hw1">Current: <b>{{ hw1.firmware.version }}</b></span>
        <span v-else class="badge warn">in bootloader mode</span>
        <label class="check"><input v-model="upd.erase" type="checkbox" :disabled="upd.running" /> erase it if set up (needs 3 replugs)</label>
        <div class="spacer"></div>
        <button class="primary" :disabled="!!state.busy || upd.running" @click="doUpdate">{{ bootloader ? 'Resume update' : 'Update' }}</button>
      </div>
      <p v-if="bootloader && !upd.running" class="small-text">Replug the dongle before resuming if anything was sent to it since it rebooted.</p>
      <div v-if="upd.needReplug" class="confirm-box">Unplug the dongle and plug it back.</div>
      <p v-if="upd.done" class="ok-text">{{ upd.done }}</p>
    </div>

    <div v-if="pending" class="panel confirm">
      <h2>Confirm on the dongle</h2>
      <ol class="small-text">
        <li>Unplug the dongle and open a text editor (ideally on another computer), cursor in it.</li>
        <li>Plug the dongle in: it types a summary of the {{ pending.what === 'tx' ? 'transaction' : 'message' }} and a 4-digit code. Check the summary.</li>
        <li>Plug it back into this computer, select the same dongle, re-enter your PIN if needed and enter the code.</li>
      </ol>
      <div class="row">
        <input v-model="code" class="mono" style="max-width:8em" inputmode="numeric" autocomplete="off" placeholder="code" />
        <button class="primary" :disabled="!!state.busy || !state.connected" @click="finish">Continue</button>
        <button class="small" :disabled="!!state.busy" @click="pending = null; code = ''">Cancel</button>
      </div>
    </div>

    <div v-if="hw1 && !setUp" class="panel">
      <h2>Set up</h2>
      <p class="muted small-text" style="margin-top:0">A new or wiped dongle (3 wrong PINs wipe it). Ledger's defaults: standard wallet mode, deterministic signatures.</p>
      <div class="grid cols-2">
        <div><label>PIN (4 to 32 characters)</label><input v-model="setup.pin" class="mono" autocomplete="off" /></div>
        <div style="align-self:end"><label class="check"><input v-model="setup.testnet" type="checkbox" /> Bitcoin testnet</label></div>
      </div>
      <div class="row" style="margin-top:10px">
        <label class="check"><input v-model="setup.mode" type="radio" value="generate" /> let the dongle generate the seed</label>
        <label class="check"><input v-model="setup.mode" type="radio" value="restore" /> restore a recovery phrase</label>
      </div>
      <p v-if="setup.mode === 'generate'" class="muted small-text">On the next power-ups the dongle types its seed as a keyboard until the PIN is entered: have a text editor focused and back it up.</p>
      <template v-else>
        <div class="danger-box small-text" style="margin-top:8px"><b>Test devices only:</b> the phrase is turned into a seed here and sent in clear over USB.</div>
        <label style="margin-top:8px">Recovery phrase</label>
        <textarea v-model="setup.words" class="mono" rows="2" spellcheck="false" autocomplete="off"></textarea>
        <label>Passphrase (optional)</label><input v-model="setup.passphrase" autocomplete="off" />
        <label class="check" style="margin-top:8px"><input v-model="setup.legacy" type="checkbox" /> Reproduce an older lsdk wallet using the original passphrase bytes. Leave off for standard BIP39 normalization.</label>
        <label class="check" style="margin-top:8px"><input v-model="setup.ack" type="checkbox" /> I understand the seed travels in clear over USB, this is a test device</label>
      </template>
      <div class="row" style="margin-top:10px"><button class="primary" :disabled="!!state.busy || (setup.mode === 'restore' && !setup.ack)" @click="doSetup">Set up</button></div>
    </div>

    <template v-if="setUp && !upd.running">
      <div class="panel">
        <h2>PIN</h2>
        <p class="muted small-text" style="margin-top:0">Sent before each operation. <b>3 wrong PINs erase the dongle</b>; after a wrong one, replug it.</p>
        <input v-model="pin" type="password" class="mono" style="max-width:14em" autocomplete="off" />
      </div>

      <div v-if="!pending" class="grid cols-2">
        <div class="panel">
          <h2>Address</h2>
          <label>Path</label><input v-model="addr.path" class="mono" />
          <div class="row" style="margin-top:8px"><button class="primary" :disabled="!!state.busy" @click="getAddress">Get address</button></div>
          <div v-if="addr.result" class="small-text" style="margin-top:8px">
            <div class="mono">{{ addr.result.address }}</div>
            <div class="muted mono wrap">{{ addr.result.publicKey }}</div>
          </div>
        </div>
        <div class="panel">
          <h2>Sign a message</h2>
          <label>Path</label><input v-model="msg.path" class="mono" />
          <label>Message (ASCII, up to 140 characters)</label><input v-model="msg.text" maxlength="140" />
          <div class="row" style="margin-top:8px"><button class="primary" :disabled="!!state.busy || !msg.text" @click="signMessage">Sign</button></div>
          <div v-if="msg.signature" class="small-text" style="margin-top:8px">
            <div class="mono">{{ msg.address }}</div>
            <div class="mono wrap">{{ msg.signature }}</div>
          </div>
        </div>
      </div>

      <div v-if="!pending" class="panel">
        <h2>Sign a transaction</h2>
        <p class="muted small-text" style="margin-top:0">Legacy P2PKH: one destination, the change goes back to the change path. Nothing is broadcast.</p>
        <label>Inputs, one per line: <span class="mono">RAW_PREVIOUS_TX_HEX:VOUT:PATH</span></label>
        <textarea v-model="tx.inputs" class="mono" rows="3" spellcheck="false"></textarea>
        <div class="grid cols-2">
          <div><label>Destination (Base58)</label><input v-model="tx.to" class="mono" /></div>
          <div><label>Change path</label><input v-model="tx.changePath" class="mono" /></div>
          <div><label>Amount (sat)</label><input v-model="tx.amount" inputmode="numeric" /></div>
          <div><label>Fee (sat)</label><input v-model="tx.fee" inputmode="numeric" /></div>
        </div>
        <div class="row" style="margin-top:8px"><button class="primary" :disabled="!!state.busy || !tx.inputs || !tx.to || !tx.amount || !tx.fee" @click="signTx">Sign</button></div>
        <p v-if="tx.summary" class="small-text">Inputs {{ sat(tx.summary.total) }}, change {{ sat(tx.summary.change) }}</p>
        <div v-if="tx.result" class="small-text">
          <label>Signed transaction</label>
          <textarea class="mono" rows="4" readonly :value="tx.result"></textarea>
        </div>
      </div>
    </template>
  </div>
</template>

<style scoped>
.confirm { border: 2px solid var(--accent); }
.confirm-box { margin-top: 10px; padding: 10px 12px; border-radius: 8px; border: 2px solid var(--accent); }
.ok-text { color: var(--ok, inherit); font-weight: 600; }
.danger-box { border: 1px solid var(--err); border-left-width: 4px; border-radius: 8px; padding: 8px 12px; }
.wrap { word-break: break-all; }
textarea { width: 100%; box-sizing: border-box; }
ol { padding-left: 1.4em; }
</style>
