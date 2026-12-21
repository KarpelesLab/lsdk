// Global app state + device lifecycle (connect, re-enumeration, busy lock).
import { reactive, markRaw } from 'vue'
import init, { HwDevice, isSupported } from '../pkg/lsdk.js'

export const state = reactive({
  ready: false,
  supported: false,
  device: null, // HwDevice (raw)
  info: null,
  connected: false,
  reconnecting: false,
  picking: false,
  waiting: false,
  probing: false,
  probeTimeout: 10,
  session: 0,
  hw1Pending: false,
  busy: null, // label of the running operation
  progress: null, // 0..1 or null
  prompt: null, // message asking for an action on the device
  promptDetail: null, // value to compare with what the device displays
  log: [],
  // Keep the update plan across expected reboots, separately from the
  // current operation and its last verified result.
  fwPhase: null,
  fwPlan: null,
  fwResult: null,
  fwError: null,
  fwVerified: null,
  // Hide the bootloader modal until the device reconnects.
  bootloaderDismissed: false,
  bootloaderStuck: false,
})

let seq = 0
export function log(level, msg) {
  state.log.unshift({ id: ++seq, t: new Date(), level, msg })
  if (state.log.length > 300) state.log.length = 300
}

export function errorText(e) {
  if (!e) return 'unknown error'
  const base = e.message || String(e)
  return e.statusCode && !base.includes(e.statusCode) ? `${base} (${e.statusCode})` : base
}

let lockPoll = null
let selection = 0
let cancellation = 0
let cancelRun = null

function detached(dev) {
  if (state.device !== dev || !state.connected) return
  clearTimeout(lockPoll)
  state.connected = false
  state.info = null
  state.session++
  state.bootloaderDismissed = state.bootloaderStuck = false
  if (!state.fwPhase) state.fwResult = null
  log('warn', 'device disconnected')
}

async function attach(dev, quiet = false) {
  const old = state.device
  if (old && old !== dev) {
    detached(old)
    old.free()
  }
  state.device = markRaw(dev)
  state.connected = true
  if (!quiet) log('info', `connected to ${dev.productName}`)
  await refreshInfo()
  return dev
}

export async function boot() {
  await init()
  state.supported = isSupported()
  state.ready = true
  if (!state.supported) return
  navigator.hid.addEventListener('disconnect', (ev) => {
    const d = state.device
    if (d && ev.device === d.hidDevice) detached(d)
  })
  navigator.hid.addEventListener('connect', () => {
    if (state.device && !state.connected && !state.probing && !state.reconnecting && !state.waiting && !state.busy) {
      reconnect({ timeout: 1500, quiet: true }).catch(() => {})
    }
  })
  // Only an initial connection may use the sole authorized device. A
  // pending operation must find its original handle or wait for the picker.
  if ((await HwDevice.grantedCount()) === 1 && !state.device && !state.picking) {
    await reconnect({ timeout: 1500, quiet: true }).catch(() => {})
  }
}

export async function connect() {
  if (state.picking || state.connected || state.busy || state.probing) throw new Error('connection already in use')
  const ticket = ++selection
  state.picking = true
  try {
    const dev = await HwDevice.request()
    const resuming = state.hw1Pending || state.fwPhase || state.waiting
    if (ticket !== selection || (resuming && dev.isLegacy !== state.device.isLegacy)) {
      await dev.close().catch(() => {})
      dev.free()
      throw new Error('select the same device to continue')
    }
    await attach(dev)
  } finally {
    state.picking = false
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function checkCancelled(token) {
  if (token !== cancellation) throw Object.assign(new Error('cancelled'), { kind: 'Cancelled' })
}

export async function reconnect({ timeout = 30000, quiet = false, exclude = null, settleMs = 0 } = {}) {
  if (state.reconnecting) throw new Error('already reconnecting')
  const token = cancellation
  const previous = state.device?.hidDevice
  const until = Date.now() + timeout
  state.reconnecting = true
  try {
    if (settleMs) await sleep(settleMs)
    do {
      checkCancelled(token)
      const cur = state.device
      if (state.connected && cur && cur !== exclude && !cur.disconnected && !state.picking) return cur
      if (!state.picking && !state.connected) {
        const ticket = selection
        const dev = await (previous ? HwDevice.reconnectSame(previous) : HwDevice.reconnect()).catch(() => null)
        if (dev) {
          if (ticket === selection && token === cancellation) {
            await attach(dev, quiet)
            checkCancelled(token)
            return dev
          }
          // A user selection superseded the automatic connection. They may
          // share an HIDDevice, so only detach our listeners in that case.
          if (token !== cancellation) await dev.close().catch(() => {})
          dev.free()
        }
      }
      await sleep(400)
    } while (Date.now() < until)
    checkCancelled(token)
    throw new Error('device not found, reconnect it or select the same device again')
  } finally {
    state.reconnecting = false
  }
}

export async function disconnect() {
  const d = state.device
  if (!d) return
  selection++
  detached(d)
  state.device = null
  await d.close().catch(() => {})
  d.free()
}

// Closing invalidates this transport, including queued commands. A lost
// reply cannot establish whether a write reached the device.
export function cancel() {
  cancellation++
  selection++
  cancelRun?.()
}

export async function refreshInfo() {
  const d = state.device
  if (!d || !state.connected) throw new Error('no device connected')
  if (state.probing) throw new Error('device probe in progress')
  const previous = state.info
  state.probing = true
  const seconds = Math.min(120, Math.max(1, Number(state.probeTimeout) || 10))
  d.setTimeoutMs(seconds * 1000)
  try {
    let info
    if (d.isLegacy) {
      // A stray command would leave the bootloader accepting only load
      // commands until replugged.
      info = { legacy: true, model: 'HW.1 / Nano (2014)' }
      if (d.productId === 0x1807) info.bootloader = true
      else info.hw1 = await d.hw1Info()
    } else {
      info = await d.info()
    }
    if (d !== state.device || !state.connected || d.disconnected) throw new Error('device changed during probe')
    state.info = info
    if (info.locked) {
      if (!previous?.locked) log('warn', 'device is locked: enter your PIN on the device')
      clearTimeout(lockPoll)
      lockPoll = setTimeout(() => {
        if (!state.busy && state.connected && state.device === d) refreshInfo().catch(() => {})
      }, 2000)
    } else if (previous?.locked) {
      log('info', 'device unlocked')
    }
  } catch (e) {
    if (state.device === d) {
      state.info = d.isLegacy && state.connected ? { legacy: true } : null
      if (d.disconnected) detached(d)
    }
    throw e
  } finally {
    if (state.device === d) d.setTimeoutMs(300000)
    state.probing = false
  }
}

// No write is replayed after a lost reply. Only explicitly marked,
// repeatable reads can opt into one retry on the same HID object.
export async function run(label, fn, { retryOnDisconnect = false, allowReboot = false } = {}) {
  if (state.busy || state.waiting || state.probing || state.reconnecting) throw new Error(`busy: ${state.busy || 'waiting for device'}`)
  if (!state.connected || !state.device) throw new Error('no device connected')
  state.busy = label
  let d = state.device
  const token = cancellation
  const cancelled = new Promise((_, reject) => {
    cancelRun = () => {
      const active = state.device
      detached(active)
      active.close().catch(() => {})
      reject(Object.assign(new Error('cancelled'), { kind: 'Cancelled' }))
    }
  })
  try {
    for (let attempt = 0; ; attempt++) {
      try {
        checkCancelled(token)
        const value = await Promise.race([fn(d), cancelled])
        checkCancelled(token)
        if (!allowReboot && (!state.connected || d.disconnected || d !== state.device)) {
          throw Object.assign(new Error('device disconnected'), { kind: 'Disconnected' })
        }
        return value
      } catch (e) {
        if (e?.kind === 'Disconnected' || d.disconnected) detached(d)
        if (!retryOnDisconnect || attempt || e?.kind !== 'Disconnected') throw e
        d = await reconnect({ timeout: 3000 })
      }
    }
  } catch (e) {
    if (!retryOnDisconnect && (!state.connected || ['Disconnected', 'Cancelled', 'Timeout'].includes(e?.kind))) {
      const msg = `${errorText(e)}. The outcome is unknown. Check the device before trying again.`
      e = Object.assign(new Error(msg), { kind: e?.kind })
    }
    log('error', `${label}: ${errorText(e)}`)
    if (e?.kind === 'Locked') setTimeout(() => refreshInfo().catch(() => {}), 0)
    throw e
  } finally {
    cancelRun = null
    state.busy = null
    state.progress = null
    state.prompt = null
    state.promptDetail = null
  }
}

// Callback for HSM events (genuine check, install, firmware).
export function hsmEvent(ev) {
  switch (ev.type) {
    case 'installing':
      log('info', `installing ${ev.name}`)
      break
    case 'permissionRequested':
      state.prompt = 'Allow the secure connection on your device'
      break
    case 'permissionGranted':
      state.prompt = null
      log('info', 'secure connection allowed')
      break
    case 'progress':
      state.prompt = null
      state.progress = ev.total ? ev.index / ev.total : 0
      if (ev.index === 0) log('info', `streaming ${ev.total} APDUs, ${ev.totalBytes} bytes`)
      else if (ev.index === ev.total) log('info', `sent ${ev.totalBytes} bytes`)
      break
    case 'warning':
      log('warn', ev.message)
      break
  }
}

// Open an app, then wait for the device to come back.
export async function openApp(name) {
  await run(`open ${name}`, async (d) => {
    state.prompt = `Confirm opening ${name} on the device`
    await d.openApp(name)
  }, { retryOnDisconnect: false }).catch((e) => {
    if (e?.kind !== 'Disconnected') throw e
  })
  await reconnect({ settleMs: 300 })
  await refreshInfo()
  if (state.info?.app?.name !== name) throw new Error(`could not verify that ${name} opened`)
  log('info', `${name} is open`)
}

export async function quitApp() {
  await run('quit app', (d) => d.quitApp(), { retryOnDisconnect: false }).catch((e) => {
    if (e?.kind !== 'Disconnected') throw e
  })
  await reconnect({ settleMs: 300 })
  await refreshInfo()
  if (!isDashboard(state.info?.app?.name)) throw new Error('could not verify the dashboard')
}

export const isDashboard = (name) => name === 'BOLOS' || name === 'OLOS\u0000'

// Make sure a given app is running (opening it if on the dashboard).
export async function ensureApp(name) {
  const session = state.session
  const cur = await run('check app', (d) => d.appAndVersion(), { retryOnDisconnect: true })
  if (session !== state.session) throw new Error('the device reconnected, check the app again')
  if (cur.name === name) return
  if (!isDashboard(cur.name)) await quitApp()
  if (session !== state.session) throw new Error('the device reconnected, select the app again')
  await openApp(name)
}

// Run an app command, opening `app` first if something else is running
// (the dashboard answers app commands with 0x6511).
export async function runInApp(app, label, fn, opts) {
  const session = state.session
  try {
    await ensureApp(app)
  } catch (e) {
    if (e?.kind === 'NotFound') {
      throw new Error(`the ${app} app is not installed: use "Open ${app}" above to install it`)
    }
    throw e
  }
  if (session !== state.session) {
    log('warn', 'device reconnected, review the selected account and repeat the operation')
    throw new Error('device changed, repeat the operation')
  }
  return run(label, fn, opts)
}

// Wait for an observed reboot. Only a new probe can advance an update.
// Legacy keyboard and onboarding re-enumerations share the wait, never the
// firmware state machine.
export async function waitDevice(phase = 'reboot', timeout = 600000, { goneTimeout = 30000 } = {}) {
  const token = cancellation
  const old = state.device
  state.waiting = phase
  if (['reboot', 'enterBootloader', 'restartOs'].includes(phase)) state.fwPhase = phase
  try {
    const gone = Date.now() + goneTimeout
    while (state.device === old && state.connected && !old.disconnected) {
      checkCancelled(token)
      if (Date.now() >= gone) throw new Error('no restart observed, check the device')
      await sleep(250)
    }
    if (state.device === old) detached(old)
    checkCancelled(token)
    const d = await reconnect({ timeout, exclude: old })
    checkCancelled(token)
    if (d.isLegacy) return
    for (let i = 0; i < 5; i++) {
      if (state.info?.version || state.info?.app || state.info?.locked) return
      await sleep(1000)
      checkCancelled(token)
      await refreshInfo()
    }
    throw new Error('cannot read the device state after restart')
  } finally {
    state.waiting = false
  }
}

export const ENTER_BOOTLOADER =
  'Unplug the device, then hold its left button while plugging it back in, until it shows "Bootloader"'
export const RESTART_OS = 'Unplug the device and plug it back in without touching its buttons'

export function needsFinalInstall(u) {
  const name = !!u?.final?.firmware?.trim()
  const key = !!u?.final?.firmware_key?.trim()
  if (name !== key) throw new Error('incomplete firmware image in the update catalog')
  return name
}

export function rememberPlan(u) {
  needsFinalInstall(u)
  const v = state.info.version
  state.fwPlan = {
    update: u, targetId: u.source?.targetId ?? v.targetId, model: state.info.model,
    from: v.seVersion, session: state.session, started: false,
  }
  state.fwVerified = v.seVersion
}

export function discardPlan() {
  if (state.fwPhase) return
  state.fwPlan = state.fwVerified = state.fwResult = state.fwError = null
}

function observedVersion(plan) {
  const v = state.info?.version
  if (!state.connected || state.info?.locked || !v) {
    throw new Error('firmware unverified, unlock the device and return to its dashboard')
  }
  if (plan) {
    const target = v.isBootloader ? v.seTargetId : v.targetId
    const differentTarget = (!v.isBootloader || target != null) && target !== plan.targetId
    const differentModel = plan.model && state.info.model && state.info.model !== plan.model
    if (differentTarget || differentModel) {
      throw new Error('the connected hardware does not match the firmware plan')
    }
    if ((v.isOsu || v.seVersion?.includes('-osu')) && v.seVersion !== plan.update.osu.name && v.seVersion !== plan.update.osu.name.replace(/-hidden$/, '')) {
      throw new Error(`expected updater ${plan.update.osu.name}, found ${v.seVersion}`)
    }
  }
  state.fwVerified = v.isBootloader ? `bootloader ${v.mcuBootloaderVersion}` : v.seVersion
  return v
}

export function mcuReady(u, v) {
  return !u.shouldFlashMcu || (v.mcuSephVersion && u.acceptedMcus?.includes(v.mcuSephVersion))
}

export function verifyFirmware(plan) {
  const v = observedVersion(plan)
  const target = plan?.update.final
  if (v.isBootloader || v.isOsu || !v.seVersion ||
      (target && ![target.name, target.version].includes(v.seVersion))) {
    throw new Error(`expected ${target?.name || 'normal firmware'}, found ${state.fwVerified || 'unknown'}`)
  }
  if (plan) {
    if (!mcuReady(plan.update, v)) throw new Error('MCU version unverified, check the device')
    state.fwResult = v.seVersion
    state.fwPlan = null
    log('ok', `verified firmware ${v.seVersion}`)
  } else {
    log('info', `running firmware ${v.seVersion}, no update target to compare`)
  }
}

// Each HSM session may report a reboot only at the final transfer APDU.
// An exception is an interruption, never permission to advance the plan.
async function flashWhileBootloader(plan) {
  const visited = new Set()
  let flashedMcu = false
  while (observedVersion(plan).isBootloader) {
    const version = state.info.version.mcuBootloaderVersion
    if (plan && !plan.update.shouldFlashMcu) throw new Error('an MCU flash was not part of this plan')
    if (flashedMcu || visited.has(version) || visited.size >= 6) {
      throw new Error('bootloader state did not advance, stopped before repeating a flash')
    }
    visited.add(version)
    state.fwPhase = 'mcu'
    const kind = await run('flash MCU', (d) => {
      state.prompt = 'Allow the secure connection on the device if asked'
      return plan ? d.flashMcu(plan.update, hsmEvent) : d.repairMcu(hsmEvent)
    }, { allowReboot: true })
    if (!kind) throw new Error('no MCU flash performed')
    flashedMcu = kind === 'mcu'
    log('info', `${kind} sent, waiting for restart`)
    await waitDevice()
  }
}

export async function finishFirmwareUpdate(plan) {
  const u = plan.update
  const v = observedVersion(plan)
  if (v.isBootloader) {
    await flashWhileBootloader(plan)
  } else if (!mcuReady(u, v) && (v.isOsu || [u.final.version, u.final.name].includes(v.seVersion))) {
    log('info', ENTER_BOOTLOADER)
    await waitDevice('enterBootloader', 15 * 60000, { goneTimeout: 15 * 60000 })
    if (!observedVersion(plan).isBootloader) throw new Error('the device did not enter bootloader mode')
    await flashWhileBootloader(plan)
  }
  const current = observedVersion(plan)
  if (current.isOsu && needsFinalInstall(u)) {
    if (!mcuReady(u, current)) throw new Error('cannot verify the MCU version before the final installation')
    state.fwPhase = 'final'
    await run(`install firmware ${u.final.name}`, (d) => {
      state.prompt = 'Allow the secure connection on the device if asked'
      return d.installFinalFirmware(u, hsmEvent)
    }, { allowReboot: true })
    await waitDevice()
  }
  verifyFirmware(plan)
}

export async function startFirmwareUpdate({ verifyOnly = false } = {}) {
  const plan = state.fwPlan
  if (!plan || state.fwPhase) throw new Error('no idle firmware plan')
  state.fwPhase = 'checking'
  state.fwError = null
  try {
    await run('verify firmware context', refreshInfo)
    const v = observedVersion(plan)
    if (verifyOnly) return verifyFirmware(plan)
    if (!v.isOsu && !v.isBootloader) {
      if (plan.started) return await finishFirmwareUpdate(plan)
      if (state.session !== plan.session || v.seVersion !== plan.from) {
        throw new Error('device or firmware changed, discard this plan and check again')
      }
      state.fwPhase = 'osu'
      plan.started = true
      await run('install OS updater', (d) => {
        state.prompt = 'Allow the secure connection, then compare the updater hash before confirming'
        return d.installOsu(plan.update, hsmEvent)
      }, { allowReboot: true })
      await waitDevice()
    } else if (!plan.started && (v.isBootloader || state.session !== plan.session || v.seVersion !== plan.from)) {
      throw new Error('firmware context changed, discard this plan and check again')
    }
    plan.started = true
    await finishFirmwareUpdate(plan)
  } catch (e) {
    if (e?.kind === 'UserRefused' && state.fwPhase === 'osu') plan.started = false
    state.fwError = errorText(e)
    log('warn', `firmware update unverified: ${state.fwError}`)
    throw e
  } finally {
    state.fwPhase = null
  }
}

// Recent bootloaders report the installed SE firmware (version and target),
// from which the MCU it needs is known without starting the OS.
export function bootloaderReportsFirmware(v) {
  return !!(v?.isBootloader && v.seVersion && v.seTargetId != null)
}

// An unplanned bootloader restart can establish that normal firmware runs.
// It cannot establish that a particular update succeeded. Flashing an MCU
// requires the separate repair button, even when an OS updater appears.
export async function finishBootloaderUpdate({ force = false } = {}) {
  if (state.fwPlan) throw new Error('review or discard the pending plan on the Firmware tab')
  try {
    if (force) {
      const v = state.info?.version
      if (!v?.isBootloader || !(state.bootloaderStuck || bootloaderReportsFirmware(v))) {
        throw new Error('restart the device first to check whether it can start normally')
      }
      await flashWhileBootloader(null)
    } else {
      await waitDevice('restartOs', 15 * 60000, { goneTimeout: 15 * 60000 })
      if (observedVersion(null).isBootloader) {
        state.bootloaderStuck = true
        return
      }
    }
    if (observedVersion(null).isOsu) {
      throw new Error('OS updater detected, check for updates on the Firmware tab to continue')
    }
    verifyFirmware(null)
    return 'running'
  } finally {
    state.fwPhase = null
  }
}
