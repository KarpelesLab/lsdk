<script setup>
import { ref, reactive, computed, watch } from 'vue'
import { state, runInApp, log, errorText } from '../../lib/store.js'
import { jsonRpc } from '../../lib/net.js'
import { trackChanges, useTransaction } from '../../lib/transaction.js'
import AppGate from './AppGate.vue'

const clusters = [
  { id: 'mainnet', rpc: 'https://api.mainnet-beta.solana.com', explorer: '' },
  { id: 'devnet', rpc: 'https://api.devnet.solana.com', explorer: '?cluster=devnet' },
  { id: 'testnet', rpc: 'https://api.testnet.solana.com', explorer: '?cluster=testnet' },
]

const error = ref(null)
const path = ref("m/44'/501'/0'")
const cluster = ref('mainnet')
const rpc = ref(clusters[0].rpc)
const address = ref(null)
const balance = ref(null)
const config = ref(null)
const tx = reactive({ to: '', amount: '', blockhash: '' })

watch(cluster, () => {
  rpc.value = clusters.find((c) => c.id === cluster.value).rpc
}, { flush: 'sync' })

const selection = [path, rpc, cluster, () => state.device, () => state.connected]
const capture = trackChanges(selection, () => {
  address.value = config.value = balance.value = null
  tx.blockhash = ''
})

const transaction = useTransaction([...selection, address, tx])
const { signed, sent, sending } = transaction
const captureBalance = trackChanges([...selection, address], () => { balance.value = null })

async function guard(fn) {
  error.value = null
  try { await fn() } catch (e) { error.value = errorText(e) }
}

const getAddress = (display) => guard(async () => {
  const current = capture()
  const a = await runInApp('Solana', display ? 'verify address' : 'get address', (d) => {
    if (!current()) throw new Error('selection changed')
    if (display) state.prompt = 'Compare the address on the device'
    return d.solAddress(path.value, display)
  })
  if (!current()) return
  address.value = a
  log('info', `SOL address ${address.value}`)
  const info = await runInApp('Solana', 'app config', (d) => d.solConfig()).catch(() => null)
  if (current()) config.value = info
})

const host = computed(() => { try { return new URL(rpc.value).host } catch { return rpc.value } })

const refreshBalance = () => guard(async () => {
  balance.value = null
  const current = captureBalance()
  const r = await jsonRpc(rpc.value, 'getBalance', [address.value])
  if (current()) balance.value = (r.value / 1e9).toFixed(6)
})

const fetchBlockhash = () => guard(async () => {
  const current = transaction.capture()
  const r = await jsonRpc(rpc.value, 'getLatestBlockhash', [{ commitment: 'finalized' }])
  if (current()) tx.blockhash = r.value.blockhash
})

const fee = ref(null)
watch(signed, () => { fee.value = null }, { flush: 'sync' })

const sign = () => guard(async () => {
  const details = { ...tx, to: tx.to.trim(), network: cluster.value, endpoint: rpc.value }
  await transaction.sign(details, (check) => runInApp('Solana', 'sign transfer', (d) => {
    check()
    state.prompt = 'Review and approve the transfer on the device'
    return d.solTransfer(path.value, details.to, details.amount, details.blockhash)
  }))
  log('ok', `signed ${signed.value.signature}`)
})

// This transfer has one signature. Send just the message to the RPC so a
// fee lookup never discloses a transaction that could be broadcast.
const lookupFee = () => guard(async () => {
  const snapshot = signed.value
  const raw = atob(snapshot.base64)
  if (raw.charCodeAt(0) !== 1 || raw.length <= 65) throw new Error('invalid transfer')
  const result = await jsonRpc(snapshot.endpoint, 'getFeeForMessage', [btoa(raw.slice(65))])
  if (snapshot !== signed.value) return
  if (result.value == null) throw new Error('fee unavailable, the blockhash may have expired')
  fee.value = result.value
})

const broadcast = () => guard(async () => {
  const id = await transaction.broadcast((s) => jsonRpc(s.endpoint, 'sendTransaction', [s.base64, { encoding: 'base64' }]))
  if (id) log('ok', `broadcast ${id}`)
})

const explorer = (sig) => `https://explorer.solana.com/tx/${sig}${clusters.find((c) => c.id === cluster.value).explorer}`
</script>

<template>
  <div class="grid">
    <AppGate app="Solana" />
    <p v-if="error" class="error">{{ error }}</p>

    <div class="panel">
      <h2>Account</h2>
      <div class="grid cols-3">
        <div><label>Derivation path</label><input v-model="path" class="mono" /></div>
        <div><label>Cluster</label><select v-model="cluster"><option v-for="c in clusters" :key="c.id" :value="c.id">{{ c.id }}</option></select></div>
        <div><label>RPC URL</label><input v-model="rpc" class="mono" /></div>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="primary" :disabled="!!state.busy" @click="getAddress(false)">Get address</button>
        <button :disabled="!!state.busy" @click="getAddress(true)">Verify on device</button>
        <span v-if="address" class="mono">{{ address }}</span>
        <button v-if="address" class="small" :title="`sends your address to ${host}`" @click="refreshBalance">Balance via {{ host }}</button>
        <span v-if="balance !== null" class="badge">{{ balance }} SOL</span>
        <span v-if="config" class="badge">app {{ config.version }}</span>
      </div>
    </div>

    <div class="panel">
      <h2>Transfer SOL</h2>
      <div class="grid cols-2">
        <div><label>To</label><input v-model="tx.to" class="mono" /></div>
        <div><label>Amount (SOL)</label><input v-model="tx.amount" placeholder="0.0" /></div>
      </div>
      <div style="margin-top:10px">
        <label>Recent blockhash</label>
        <div class="row"><input v-model="tx.blockhash" class="mono" style="flex:1" placeholder="paste one, or fetch it" /><button class="small" @click="fetchBlockhash">Fetch from {{ host }}</button></div>
      </div>
      <div class="row" style="margin-top:12px">
        <button class="primary" :disabled="!!state.busy || !tx.to || !tx.amount || !tx.blockhash" @click="sign">Sign transfer</button>
        <button v-if="signed" :disabled="!rpc || sending || !!sent" @click="broadcast">Broadcast via {{ host }}</button>
        <a v-if="sent" :href="explorer(sent)" target="_blank" rel="noopener">view on explorer</a>
      </div>
      <p class="muted small-text">A blockhash expires after ~60 seconds: broadcast promptly after signing.</p>
      <template v-if="signed">
        <h3>Signed transaction</h3>
        <dl class="kv">
          <dt>Cluster</dt><dd>{{ signed.network }} · {{ signed.endpoint }}</dd>
          <dt>From</dt><dd>{{ signed.from }}</dd>
          <dt>To</dt><dd>{{ signed.to }}</dd>
          <dt>Amount</dt><dd>{{ signed.amount }} SOL</dd>
          <dt>Blockhash</dt><dd>{{ signed.blockhash }}</dd>
          <dt>Network fee</dt><dd>
            <span v-if="fee !== null">{{ fee }} lamports</span>
            <button v-else class="small" @click="lookupFee">Check via {{ host }} (sends unsigned message)</button>
          </dd>
          <dt>Signature</dt><dd>{{ signed.signature }}</dd>
        </dl>
        <div class="out" style="margin-top:8px">{{ signed.base64 }}</div>
      </template>
    </div>
  </div>
</template>
