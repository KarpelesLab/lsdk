import test from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'

// Exercise the generated Rust bindings in CI with fake browser HID objects.
// Source-only UI tests can run before wasm-pack has generated the package.
const wasm = new URL('../src/pkg/lsdk_bg.wasm', import.meta.url)
const skip = !existsSync(wasm) && 'run npm run wasm to test the WebHID transport'

class Wallet extends EventTarget {
  vendorId = 0x2c97
  productId = 0x1011
  opened = false
  sends = 0
  async open() { this.opened = true }
  async close() { this.opened = false }
  async sendReport() { this.sends++ }
}

test('WebHID refuses ambiguous grants, binds the selected device and expires a lost reply', { skip, timeout: 5000 }, async () => {
  const { default: init, HwDevice } = await import('../src/pkg/lsdk.js')
  const first = new Wallet()
  const second = new Wallet()
  const hid = Object.assign(new EventTarget(), { getDevices: async () => [first, second] })
  Object.defineProperty(navigator, 'hid', { value: hid, configurable: true })
  await init({ module_or_path: readFileSync(wasm) })
  await assert.rejects(HwDevice.reconnect(), /multiple authorized devices/)
  await assert.rejects(HwDevice.reconnectSame(new Wallet()), { kind: 'NoDevice' })
  const d = await HwDevice.reconnectSame(second)
  assert.equal(d.hidDevice, second)
  d.setTimeoutMs(10)
  await assert.rejects(d.apdu('0000000000'), { kind: 'Timeout' })
  await assert.rejects(d.apdu('0000000000'), { kind: 'Disconnected' })
  assert.equal(first.opened, false)
  assert.equal(second.opened, false)
  assert.equal(second.sends, 1)
  d.free()

  const reopened = await HwDevice.reconnectSame(second)
  const started = Promise.withResolvers()
  second.sendReport = () => {
    started.resolve()
    return new Promise(() => {})
  }
  const request = reopened.apdu('0000000000')
  await started.promise
  const interrupted = assert.rejects(request, { kind: 'Cancelled' })
  await reopened.close()
  await interrupted
  assert.equal(reopened.disconnected, true)
  reopened.free()
})
