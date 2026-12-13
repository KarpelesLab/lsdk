import test from 'node:test'
import assert from 'node:assert/strict'
import { markRaw } from 'vue'
import { panel } from './component.js'
import { btcToSats, gweiStr } from '../src/lib/net.js'

const { state } = await import('../src/lib/store.js')

test('BTC parsing consumes the whole decimal and rejects precision loss', () => {
  assert.equal(btcToSats(' 1.23456789 '), 123456789)
  assert.equal(btcToSats('.00000001'), 1)
  for (const s of ['1.2.3', '.', '', '1e2', '-1', '0.000000001', '90071992.54740992']) {
    assert.throws(() => btcToSats(s))
  }
})

test('gas price formatting preserves all nine fractional digits', () => {
  assert.equal(gweiStr(0n), '0')
  assert.equal(gweiStr(1n), '0.000000001')
  assert.equal(gweiStr(100000n), '0.0001')
  assert.equal(gweiStr(10000000000n), '10')
  assert.equal(gweiStr(12345678912345678912n), '12345678912.345678912')
})

async function wallet(t, name, app, methods) {
  state.device = markRaw({ appAndVersion: () => ({ name: app }), ...methods })
  state.connected = true
  return panel(t, 'advanced/' + name + 'Panel')
}

test('EVM binds review details and bytes to one submission, discards edits during signing', async (t) => {
  const tx = { hash: 'hash', raw: '0xabcd' }
  const eth = await wallet(t, 'Eth', 'Ethereum', { ethSignTx: () => tx })
  const fetch = t.mock.method(globalThis, 'fetch', async () => ({ ok: true, json: () => ({ result: 'hash' }) }))
  Object.assign(eth.tx, { to: 'A', value: '1', maxFee: '1.2', nonce: '2' })
  await eth.sign()
  assert.equal(eth.signed.value.to, 'A')
  assert.equal(eth.signed.value.maxFee, '1.2')
  eth.tx.to = 'B'
  await eth.broadcast()
  assert.equal(fetch.mock.callCount(), 0)
  const pending = Promise.withResolvers()
  const started = Promise.withResolvers()
  state.device.ethSignTx = () => { started.resolve(); return pending.promise }
  const signing = eth.sign()
  await started.promise
  eth.tx.to = 'A'
  eth.tx.to = 'B'
  pending.resolve(tx)
  await signing
  assert.equal(eth.signed.value, null)
  await eth.sign()
  await Promise.all([eth.broadcast(), eth.broadcast()])
  assert.equal(fetch.mock.callCount(), 1)
  assert.deepEqual(JSON.parse(fetch.mock.calls[0].arguments[1].body).params, [tx.raw])
  eth.rpc.value = 'https://example.invalid/'
  assert.equal(eth.signed.value, null)
  assert.equal(eth.sent.value, null)
  assert.equal(eth.tx.nonce, '')
})

test('Solana rejects a stale blockhash and resets signatures on network or amount changes', async (t) => {
  const sol = await wallet(t, 'Sol', 'Solana', { solTransfer: () => ({ base64: 'tx' }) })
  const pending = Promise.withResolvers()
  t.mock.method(globalThis, 'fetch', () => pending.promise)
  const request = sol.fetchBlockhash()
  sol.cluster.value = 'devnet'
  pending.resolve({ ok: true, json: () => ({ result: { value: { blockhash: 'stale' } } }) })
  await request
  assert.equal(sol.tx.blockhash, '')
  Object.assign(sol.tx, { to: 'A', amount: '1', blockhash: 'fresh' })
  await sol.sign()
  assert.equal(sol.signed.value.network, 'devnet')
  sol.tx.amount = '2'
  assert.equal(sol.signed.value, null)
  await sol.sign()
  sol.cluster.value = 'testnet'
  assert.equal(sol.signed.value, null)
  assert.equal(sol.tx.blockhash, '')
})

test('Bitcoin invalidates funds, scans, addresses and signatures on account changes', async (t) => {
  const btc = await wallet(t, 'Btc', 'Bitcoin', {
    btcAccount: (kind, index) => ({ xpub: 'account' + index }),
    btcSend: () => ({ tx: 'abc' }),
  })
  await btc.loadAccount()
  assert.equal(btc.nextReceive.value.address, 'account0/0/0')
  const pending = Promise.withResolvers()
  t.mock.method(globalThis, 'fetch', () => pending.promise)
  const scan = btc.scan()
  btc.accountIdx.value++
  pending.resolve({ ok: true, json: () => ({ chain_stats: {}, mempool_stats: {} }) })
  await scan
  assert.equal(btc.scanned.value, false)
  assert.equal(btc.nextReceive.value, undefined)
  await btc.loadAccount()
  btc.scanned.value = true
  btc.utxos.value = [{ value: 10000 }]
  Object.assign(btc.send, { to: 'destination', max: true, feeRate: '2' })
  await btc.build()
  assert.equal(btc.result.value.amount, 9760)
  btc.send.feeRate = '3'
  assert.equal(btc.result.value, null)
  await btc.build()
  btc.kind.value = 'nested'
  assert.equal(btc.balance.value, 0)
  assert.equal(btc.scanned.value, false)
  assert.equal(btc.result.value, null)
  assert.equal(btc.account.value, null)
  await btc.loadAccount()
  state.connected = false
  assert.equal(btc.nextReceive.value, undefined)
})
