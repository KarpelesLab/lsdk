import { test, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { markRaw } from 'vue'
import './component.js'
import { HwDevice } from './wasm.js'
const {
  state, boot, cancel, run, waitDevice, reconnect, refreshInfo, rememberPlan, discardPlan,
  startFirmwareUpdate, verifyFirmware, needsFinalInstall, finishBootloaderUpdate,
} = await import('../src/lib/store.js')

const original = { version: { seVersion: '1.0', targetId: 123 } }
const next = { version: { seVersion: '2.0', targetId: 123 } }
const update = { final: { name: '2.0' }, osu: { name: '2.0-osu' }, expectedHash: 'abc' }
const hidDevice = {}
function device(info) {
  return markRaw({
    hidDevice, info: async () => info, setTimeoutMs() {},
    close: async () => {}, free() {},
  })
}
const disconnected = () => Object.assign(new Error('lost reply'), { kind: 'Disconnected' })

beforeEach(() => {
  Object.assign(state, { device: device(original), connected: true, info: original })
  discardPlan()
  HwDevice.reconnectSame = async (d) => {
    assert.equal(d, hidDevice)
    return device(next)
  }
})

test('two grants do not auto-select, an interrupted write never replays on either device', async () => {
  let opens = 0
  state.device = null
  state.connected = false
  Object.defineProperty(navigator, 'hid', { configurable: true, value: new EventTarget() })
  HwDevice.grantedCount = async () => 2
  HwDevice.reconnect = async () => { opens++; return device(original) }
  await boot()
  assert.equal(state.device, null)
  state.device = device(original)
  state.connected = true
  let writes = 0
  await assert.rejects(run('seed backup', async () => {
    writes++
    throw disconnected()
  }), /outcome is unknown/)
  assert.equal(writes, 1)
  assert.equal(state.info, null)
  await reconnect()
  assert.equal(state.info.version.seVersion, '2.0')
  assert.equal(opens, 0)
  const session = state.session
  navigator.hid.dispatchEvent(Object.assign(new Event('disconnect'), { device: {} }))
  assert.equal(state.connected, true)
  navigator.hid.dispatchEvent(Object.assign(new Event('disconnect'), { device: hidDevice }))
  assert.equal(state.connected, false)
  assert.equal(state.session, session + 1)
})

test('only an opted-in read retries, with the original HID object', async () => {
  let count = 0
  const value = await run('read app', async () => {
    if (!count++) throw disconnected()
    return 1
  }, { retryOnDisconnect: true })
  assert.equal(value, 1)
  assert.equal(count, 2)
})

test('short probe timeout is restored, cancellation closes a stalled transport without replay', async () => {
  const times = []
  state.device.setTimeoutMs = (ms) => times.push(ms)
  state.probeTimeout = 3
  await refreshInfo()
  assert.deepEqual(times, [3000, 300000])
  const stalled = run('restore', () => new Promise(() => {}))
  cancel()
  await assert.rejects(stalled, /outcome is unknown/)
  assert.equal(state.connected, false)
  assert.equal(state.busy, null)
})

test('firmware keeps the plan on an early interruption, refuses the old OS, verifies only the target', async () => {
  rememberPlan(update)
  state.device.installOsu = async () => { throw disconnected() }
  await assert.rejects(startFirmwareUpdate(), /lost reply/)
  assert.equal(state.fwResult, null)
  assert.equal(state.fwPlan.update.expectedHash, 'abc')
  state.connected = true
  state.device = device(original)
  await assert.rejects(startFirmwareUpdate(), /expected 2.0/)
  for (const info of [{ locked: true }, {}, { version: { ...next.version, targetId: 124 } },
    { version: { ...next.version, isBootloader: true } },
    { version: { ...next.version, isOsu: true, seVersion: '2.0-osu' } }]) {
    state.info = info
    assert.throws(() => verifyFirmware(state.fwPlan))
    assert.equal(state.fwResult, null)
  }
  state.device = device(next)
  await startFirmwareUpdate()
  assert.equal(state.fwPlan, null)
  assert.equal(state.fwResult, '2.0')
  assert.equal(state.fwPhase, null)
})

test('onboarding and consecutive successful firmware transfers leave update controls idle', async () => {
  state.device.disconnected = true
  await waitDevice('onboarding')
  assert.equal(state.fwPhase, null)
  for (const name of ['3.0', '4.0']) {
    discardPlan()
    HwDevice.reconnectSame = async () => device({ version: { targetId: 123, seVersion: name } })
    state.device.installOsu = async () => { state.device.disconnected = true }
    rememberPlan({ ...update, final: { name } })
    await startFirmwareUpdate()
    assert.equal(state.fwResult, name)
    assert.equal(state.fwPhase, null)
  }
})

test('MCU and image metadata must agree with the plan', () => {
  assert.equal(needsFinalInstall({ final: { firmware: '', firmware_key: '' } }), false)
  assert.throws(() => needsFinalInstall({ final: { firmware: 'file' } }))
  rememberPlan({ ...update, shouldFlashMcu: true, acceptedMcus: ['accepted'] })
  state.info = next
  assert.throws(() => verifyFirmware(state.fwPlan), /MCU/)
  state.info = { version: { ...next.version, mcuSephVersion: 'accepted' } }
  verifyFirmware(state.fwPlan)
  assert.equal(state.fwResult, '2.0')
})

test('an unplanned restart cannot trigger a flash and repair requires the observed bootloader', async () => {
  await assert.rejects(finishBootloaderUpdate({ force: true }), /restart the device first/)
  const bootloader = { version: { isBootloader: true, mcuBootloaderVersion: 'B' } }
  state.device = device(bootloader)
  state.device.disconnected = true
  HwDevice.reconnectSame = async () => device(bootloader)
  await finishBootloaderUpdate()
  assert.equal(state.bootloaderStuck, true)
  assert.equal(state.fwPhase, null)
  state.device.disconnected = true
  HwDevice.reconnectSame = async () => device(next)
  assert.equal(await finishBootloaderUpdate(), 'running')
  assert.equal(state.bootloaderStuck, false)
  assert.equal(state.fwResult, null)
})

test('a bootloader reporting its firmware repairs the MCU without a restart', async () => {
  state.info = { version: { isBootloader: true, mcuBootloaderVersion: 'B' } }
  await assert.rejects(finishBootloaderUpdate({ force: true }), /restart the device first/)
  const bootloader = {
    version: { isBootloader: true, mcuBootloaderVersion: '3.12', seVersion: '1.1.1', seTargetId: 0x33100004 },
  }
  let repairs = 0
  state.device = Object.assign(device(bootloader), {
    async repairMcu() {
      repairs++
      this.disconnected = true
      return 'mcu'
    },
  })
  state.info = bootloader
  HwDevice.reconnectSame = async () => device(next)
  assert.equal(await finishBootloaderUpdate({ force: true }), 'running')
  assert.equal(repairs, 1)
  assert.equal(state.fwPhase, null)
})

test('cancelled restart does not activate the next step', async () => {
  const pending = Promise.withResolvers()
  HwDevice.reconnectSame = () => pending.promise
  state.device.disconnected = true
  const waiting = waitDevice('onboarding')
  cancel()
  pending.resolve(device(next))
  await assert.rejects(waiting, { kind: 'Cancelled' })
  assert.equal(state.waiting, false)
  assert.equal(state.connected, false)
})

test('a read-only verification cannot start a pending flash or advance an updater', async () => {
  rememberPlan({ ...update, shouldFlashMcu: true })
  state.fwPlan.started = true
  const bootloader = { version: { isBootloader: true, mcuBootloaderVersion: 'B' } }
  state.device = device(bootloader)
  let flashes = 0
  state.device.flashMcu = async () => { flashes++ }
  await assert.rejects(startFirmwareUpdate({ verifyOnly: true }), /expected 2.0/)
  assert.equal(flashes, 0)
})

test('firmware never repeats a flash after a reboot to the same bootloader or flashes outside the plan', async () => {
  const bootloader = { version: { isBootloader: true, mcuBootloaderVersion: 'B' } }
  let flashes = 0
  const boot = () => Object.assign(device(bootloader), {
    async flashMcu() {
      flashes++
      this.disconnected = true
      return 'bootloader'
    },
  })
  rememberPlan({ ...update })
  state.fwPlan.started = true
  state.device = boot()
  HwDevice.reconnectSame = async () => boot()
  await assert.rejects(startFirmwareUpdate(), /not part of this plan/)
  assert.equal(flashes, 0)
  state.fwPlan.update.shouldFlashMcu = true
  await assert.rejects(startFirmwareUpdate(), /repeating a flash/)
  assert.equal(flashes, 1)
  assert.equal(state.fwResult, null)
})
