<script setup>
import { ref, reactive, computed, watch } from 'vue'
import { state, runInApp, log, errorText } from '../../lib/store.js'
import { Esplora, satsToBtc, btcToSats } from '../../lib/net.js'
import { btcDeriveAddresses, btcEstimateVsize } from '../../pkg/lsdk.js'
import { trackChanges, useTransaction } from '../../lib/transaction.js'
import AppGate from './AppGate.vue'

const networks = [
  { id: 'main', name: 'Bitcoin mainnet', testnet: false, api: 'https://mempool.space/api', explorer: 'https://mempool.space/tx/' },
  { id: 'testnet4', name: 'Testnet4', testnet: true, api: 'https://mempool.space/testnet4/api', explorer: 'https://mempool.space/testnet4/tx/' },
  { id: 'signet', name: 'Signet', testnet: true, api: 'https://mempool.space/signet/api', explorer: 'https://mempool.space/signet/tx/' },
]
const kinds = [
  { id: 'segwit', name: 'Native SegWit (BIP84, bc1q…)', purpose: 84 },
  { id: 'taproot', name: 'Taproot (BIP86, bc1p…)', purpose: 86 },
  { id: 'nested', name: 'Nested SegWit (BIP49, 3…)', purpose: 49 },
  { id: 'legacy', name: 'Legacy (BIP44, 1…)', purpose: 44 },
]
const DUST = 546
const GAP = 10

const error = ref(null)
const netId = ref('main')
const kind = ref('segwit')
const accountIdx = ref(0)
const apiUrl = ref(networks[0].api)
const account = ref(null)
const addrs = ref({ receive: [], change: [] })
const utxos = ref([])
const scanning = ref(false)
const send = reactive({ to: '', amount: '', feeRate: '', max: false })
const scanned = ref(false)
const message = reactive({ index: 0, text: '', sig: null })
const psbt = reactive({ input: '', out: null })

const net = computed(() => networks.find((n) => n.id === netId.value))
const appName = computed(() => (net.value.testnet ? 'Bitcoin Test' : 'Bitcoin'))
const balance = computed(() => utxos.value.reduce((s, u) => s + u.value, 0))
const coin = computed(() => (net.value.testnet ? 1 : 0))
const msgPath = computed(() => `m/${kinds.find((k) => k.id === kind.value).purpose}'/${coin.value}'/${accountIdx.value}'/0/${message.index}`)

watch(netId, () => { apiUrl.value = net.value.api }, { flush: 'sync' })
const selection = [netId, kind, accountIdx, apiUrl, () => state.device, () => state.connected]
const capture = trackChanges(selection, () => {
  account.value = null
  utxos.value = []
  addrs.value = { receive: [], change: [] }
  scanning.value = false
  scanned.value = false
  send.feeRate = ''
})
const transaction = useTransaction([...selection, account, utxos, send])
const { signed: result, sent: broadcastId, sending } = transaction
const captureMessage = trackChanges([...selection, msgPath, () => message.text], () => { message.sig = null })
const capturePsbt = trackChanges([...selection, () => psbt.input], () => { psbt.out = null })

function index() {
  if (!Number.isInteger(accountIdx.value) || accountIdx.value < 0 || accountIdx.value > 0x7fffffff) {
    throw new Error('invalid account index')
  }
  return accountIdx.value
}

async function guard(fn) {
  error.value = null
  try { await fn() } catch (e) { error.value = errorText(e) }
}

const loadAccount = () => guard(async () => {
  const current = capture()
  const loaded = await runInApp(appName.value, 'load account', (d) => {
    if (!current()) throw new Error('account changed')
    return d.btcAccount(kind.value, index(), net.value.testnet)
  })
  if (!current()) return
  account.value = loaded
  log('info', `account ${account.value.path}`)
  // Local derivation only: nothing is sent anywhere until "Scan" is clicked.
  addrs.value = {
    receive: btcDeriveAddresses(account.value.xpub, kind.value, net.value.testnet, 0, 0, 1).map((address, index) => ({ index, address, txs: 0, balance: 0 })),
    change: [],
  }
  utxos.value = []
  scanned.value = false
})

const apiHost = computed(() => { try { return new URL(apiUrl.value).host } catch { return apiUrl.value } })

async function scanChain(api, change, current) {
  const out = []
  let unused = 0
  for (let start = 0; unused < GAP && start < 200; start += GAP) {
    const list = btcDeriveAddresses(account.value.xpub, kind.value, net.value.testnet, change, start, GAP)
    const infos = await Promise.all(list.map((a) => api.addressInfo(a)))
    if (!current()) return []
    infos.forEach((info, i) => {
      const txs = info.chain_stats.tx_count + info.mempool_stats.tx_count
      const bal = info.chain_stats.funded_txo_sum - info.chain_stats.spent_txo_sum + info.mempool_stats.funded_txo_sum - info.mempool_stats.spent_txo_sum
      out.push({ index: start + i, address: list[i], txs, balance: bal })
      unused = txs ? 0 : unused + 1
    })
  }
  return out
}

const scan = () => guard(async () => {
  if (scanning.value || !account.value) return
  const current = capture()
  scanning.value = true
  scanned.value = false
  utxos.value = []
  try {
    const api = new Esplora(apiUrl.value)
    const [receive, change] = await Promise.all([scanChain(api, 0, current), scanChain(api, 1, current)])
    if (!current()) return
    const found = []
    for (const [chain, list] of [[0, receive], [1, change]]) {
      for (const a of list.filter((a) => a.txs > 0)) {
        if (!current()) return
        for (const u of await api.utxos(a.address)) found.push({ ...u, change: chain, index: a.index, address: a.address })
      }
    }
    // Previous transactions (needed by the device for non-taproot inputs),
    // fetched now so that building and signing stays offline.
    if (kind.value !== 'taproot') {
      for (const u of found) {
        if (!current()) return
        u.prevTx = await api.txHex(u.txid)
      }
    }
    if (!current()) return
    addrs.value = { receive, change }
    utxos.value = found
    scanned.value = true
    log('info', `${found.length} UTXOs, ${satsToBtc(balance.value)} BTC (via ${apiHost.value})`)
    if (!send.feeRate) {
      const f = await api.fees().catch(() => null)
      if (current() && f && !send.feeRate) send.feeRate = String(f.halfHourFee)
    }
  } catch (e) {
    if (current()) throw e
  } finally {
    if (current()) scanning.value = false
  }
})

const nextReceive = computed(() => addrs.value.receive.find((a) => a.txs === 0))
const nextChange = computed(() => addrs.value.change.find((a) => a.txs === 0) ?? { index: 0 })

const verify = (a, change) => guard(async () => {
  const current = capture()
  const shown = await runInApp(appName.value, 'verify address', (d) => {
    if (!current()) throw new Error('account changed')
    state.prompt = 'Compare the address on the device'
    return d.btcAddress(kind.value, index(), net.value.testnet, change, a.index, true)
  })
  if (!current()) return
  if (shown !== a.address) throw new Error(`device returned ${shown}, expected ${a.address}`)
  log('ok', `address ${a.index} verified`)
})

function selectCoins(amount, rate, max) {
  const sorted = [...utxos.value].sort((a, b) => b.value - a.value)
  if (max) {
    const fee = Math.ceil(btcEstimateVsize(kind.value, sorted.length, 1) * rate)
    return { inputs: sorted, amount: balance.value - fee, fee, change: 0 }
  }
  const inputs = []
  let total = 0
  for (const u of sorted) {
    inputs.push(u)
    total += u.value
    const fee = Math.ceil(btcEstimateVsize(kind.value, inputs.length, 2) * rate)
    if (total >= amount + fee) {
      let change = total - amount - fee
      if (change < DUST) {
        return { inputs, amount, fee: total - amount, change: 0 }
      }
      return { inputs, amount, fee, change }
    }
  }
  throw new Error('insufficient funds')
}

const build = () => guard(async () => {
  if (!account.value || !scanned.value) throw new Error('scan the account first')
  const rate = Number(send.feeRate)
  if (!Number.isFinite(rate) || rate <= 0) throw new Error('set a fee rate')
  const sel = selectCoins(send.max ? 0 : btcToSats(send.amount), rate, send.max)
  if (sel.amount < DUST) throw new Error('amount too small')
  const inputs = sel.inputs.map((u) => ({
    txid: u.txid, vout: u.vout, amount: u.value, change: u.change, index: u.index, prevTx: u.prevTx,
  }))
  const req = {
    kind: kind.value, account: index(), testnet: net.value.testnet,
    utxos: inputs, payments: [{ address: send.to.trim(), amount: sel.amount }],
    changeIndex: sel.change ? nextChange.value.index : undefined, changeAmount: sel.change || undefined,
  }
  log('info', `sending ${satsToBtc(sel.amount)} BTC, fee ${sel.fee} sat, change ${sel.change} sat`)
  await transaction.sign({
    to: req.payments[0].address, network: net.value.name, endpoint: apiUrl.value,
    fee: sel.fee, amount: sel.amount, change: sel.change,
  }, (check) => runInApp(appName.value, 'sign transaction', (d) => {
    check()
    state.prompt = 'Review the outputs and fee, then approve on the device'
    return d.btcSend(req)
  }))
  log('ok', `signed ${result.value.txid}`)
})

const broadcast = () => guard(async () => {
  const id = await transaction.broadcast((s) => new Esplora(s.endpoint).broadcast(s.tx))
  if (id) log('ok', `broadcast ${id}`)
})

const signMessage = () => guard(async () => {
  const current = captureMessage()
  const sig = await runInApp(appName.value, 'sign message', (d) => {
    if (!current()) throw new Error('message changed')
    state.prompt = 'Review and sign the message on the device'
    return d.btcSignMessage(msgPath.value, message.text)
  })
  if (current()) message.sig = sig
})

const signPsbt = () => guard(async () => {
  const current = capturePsbt()
  const out = await runInApp(appName.value, 'sign PSBT', (d) => {
    if (!current()) throw new Error('PSBT changed')
    state.prompt = 'Review and approve on the device'
    return d.btcSignPsbt(kind.value, index(), net.value.testnet, psbt.input)
  })
  if (current()) psbt.out = out
})
</script>

<template>
  <div class="grid">
    <AppGate :app="appName" />
    <p v-if="error" class="error">{{ error }}</p>

    <div class="panel">
      <h2>Account</h2>
      <div class="grid cols-3">
        <div><label>Network</label><select v-model="netId"><option v-for="n in networks" :key="n.id" :value="n.id">{{ n.name }}</option></select></div>
        <div><label>Address type</label><select v-model="kind"><option v-for="k in kinds" :key="k.id" :value="k.id">{{ k.name }}</option></select></div>
        <div><label>Account</label><input v-model.number="accountIdx" type="number" min="0" /></div>
      </div>
      <div style="margin-top:10px"><label>Esplora API (UTXOs, fees, broadcast)</label><input v-model="apiUrl" class="mono" /></div>
      <div class="row" style="margin-top:12px">
        <button class="primary" :disabled="!!state.busy || scanning" @click="loadAccount">Load account</button>
        <button v-if="account" :disabled="!!state.busy || scanning" @click="scan">{{ scanning ? 'Scanning…' : (scanned ? 'Rescan' : 'Scan') + ' via ' + apiHost }}</button>
        <span v-if="scanned" class="badge accent">{{ satsToBtc(balance) }} BTC</span>
      </div>
      <p v-if="account && !scanned" class="muted small-text">
        Scanning sends your account's addresses to <b>{{ apiHost }}</b> (balances, UTXOs, previous transactions,
        fee rates), which can link them together and to your IP. Use your own Esplora instance for privacy.
      </p>
      <dl v-if="account" class="kv" style="margin-top:12px">
        <dt>Key</dt><dd>{{ account.key }}</dd>
        <dt>Descriptor</dt><dd>{{ account.descriptor }}</dd>
      </dl>
    </div>

    <div v-if="account" class="panel">
      <div class="row"><h2>Receive</h2><div class="spacer"></div>
        <button v-if="nextReceive" class="small" :disabled="!!state.busy" @click="verify(nextReceive, false)">Verify next address on device</button>
      </div>
      <p v-if="nextReceive" class="mono">{{ nextReceive.address }} <span class="muted">(#{{ nextReceive.index }})</span></p>
      <details>
        <summary class="muted small-text">Used addresses ({{ addrs.receive.filter(a => a.txs).length + addrs.change.filter(a => a.txs).length }})</summary>
        <table>
          <thead><tr><th>Chain</th><th>#</th><th>Address</th><th>Balance</th><th></th></tr></thead>
          <tbody>
            <template v-for="(list, chain) in [addrs.receive, addrs.change]" :key="chain">
              <tr v-for="a in list.filter(a => a.txs)" :key="chain + '-' + a.index">
                <td class="muted">{{ chain ? 'change' : 'receive' }}</td><td>{{ a.index }}</td>
                <td class="mono">{{ a.address }}</td><td class="mono">{{ satsToBtc(a.balance) }}</td>
                <td><button class="small" :disabled="!!state.busy" @click="verify(a, !!chain)">Verify</button></td>
              </tr>
            </template>
          </tbody>
        </table>
      </details>
    </div>

    <div v-if="account" class="panel">
      <h2>Send</h2>
      <div class="grid cols-3">
        <div><label>To address</label><input v-model="send.to" class="mono" /></div>
        <div><label>Amount (BTC)</label><input v-model="send.amount" :disabled="send.max" placeholder="0.0" /></div>
        <div><label>Fee rate (sat/vB)</label><input v-model="send.feeRate" /></div>
      </div>
      <div class="row" style="margin-top:12px">
        <label class="check"><input type="checkbox" v-model="send.max" /> send everything</label>
        <div class="spacer"></div>
        <button class="primary" :disabled="!!state.busy || !send.to || (!send.amount && !send.max) || !utxos.length" @click="build">Build &amp; sign</button>
        <button v-if="result" :disabled="sending || !!broadcastId" @click="broadcast">Broadcast via {{ apiHost }}</button>
        <a v-if="broadcastId" :href="net.explorer + broadcastId" target="_blank" rel="noopener">view on explorer</a>
      </div>
      <template v-if="result">
        <h3>Signed transaction</h3>
        <dl class="kv">
          <dt>Network</dt><dd>{{ result.network }} · {{ result.endpoint }}</dd>
          <dt>To</dt><dd>{{ result.to }}</dd>
          <dt>Txid</dt><dd>{{ result.txid }}</dd>
          <dt>Amount</dt><dd>{{ satsToBtc(result.amount) }} BTC</dd>
          <dt>Fee</dt><dd>{{ result.fee }} sat</dd>
          <dt>Change</dt><dd>{{ result.change ? satsToBtc(result.change) + ' BTC' : 'none' }}</dd>
        </dl>
        <div class="out" style="margin-top:8px">{{ result.tx }}</div>
        <details style="margin-top:8px"><summary class="muted small-text">Signed PSBT</summary><div class="out">{{ result.signedPsbt }}</div></details>
      </template>
    </div>

    <div class="grid cols-2">
      <div class="panel">
        <h2>Sign message</h2>
        <label>Address index (receive chain) · <span class="mono">{{ msgPath }}</span></label>
        <input v-model.number="message.index" type="number" min="0" />
        <label style="margin-top:8px">Message</label>
        <textarea v-model="message.text" rows="3"></textarea>
        <div class="row" style="margin-top:8px"><button :disabled="!!state.busy || !message.text" @click="signMessage">Sign</button></div>
        <div v-if="message.sig" class="out" style="margin-top:8px">{{ message.sig }}</div>
      </div>
      <div class="panel">
        <h2>Sign PSBT</h2>
        <p class="muted small-text" style="margin-top:0">Base64 PSBT spending from the account above (default single-sig policy).</p>
        <textarea v-model="psbt.input" rows="4" placeholder="cHNidP8B…"></textarea>
        <div class="row" style="margin-top:8px"><button :disabled="!!state.busy || !psbt.input" @click="signPsbt">Sign</button></div>
        <template v-if="psbt.out">
          <label style="margin-top:8px">Signed PSBT</label><div class="out">{{ psbt.out.signedPsbt }}</div>
          <template v-if="psbt.out.tx"><label style="margin-top:8px">Final transaction</label><div class="out">{{ psbt.out.tx }}</div></template>
        </template>
      </div>
    </div>
  </div>
</template>
