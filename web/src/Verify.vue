<script setup>
// Verifies a message signed with a device attestation key, entirely in the
// browser. The data travels in the URL fragment (#...), which browsers never
// send to the server:
//
//   verify.html#key=<device pubkey>&header=<cert header>&cert=<cert signature>
//              &msg=<message, URL-encoded>&sig=<message signature>[&issuer=<issuer pubkey>]
//
// Binary fields are hex. Without `issuer`, the pinned vendor issuer keys are tried.
import { ref, reactive, computed, onMounted, onUnmounted } from 'vue'
import init, { verifyDeviceMessage } from './pkg/lsdk.js'

const FIELDS = [
  { id: 'key', label: 'Device public key', hint: 'hex, uncompressed (04…)' },
  { id: 'header', label: 'Certificate header', hint: 'hex' },
  { id: 'cert', label: 'Certificate signature', hint: 'hex DER, by the issuer' },
  { id: 'msg', label: 'Message', hint: 'text, signed as UTF-8', text: true },
  { id: 'sig', label: 'Message signature', hint: 'hex DER, ECDSA over sha256(message)' },
  { id: 'issuer', label: 'Issuer public key', hint: 'optional: defaults to the pinned vendor keys' },
]

const ready = ref(false)
const loadError = ref(null)
const params = ref(null)
const result = ref(null)
const error = ref(null)
const form = reactive(Object.fromEntries(FIELDS.map((f) => [f.id, ''])))
const copied = ref(false)

function readHash() {
  const p = new URLSearchParams(location.hash.slice(1))
  const v = Object.fromEntries(FIELDS.map((f) => [f.id, p.get(f.id) ?? '']))
  params.value = v.key || v.msg || v.sig ? v : null
  if (params.value) Object.assign(form, v)
  check()
}

function check() {
  result.value = null
  error.value = null
  const p = params.value
  if (!ready.value || !p) return
  const missing = FIELDS.filter((f) => f.id !== 'issuer' && !p[f.id]).map((f) => f.label.toLowerCase())
  if (missing.length) { error.value = `The link is missing: ${missing.join(', ')}.`; return }
  try {
    result.value = verifyDeviceMessage(p.key, p.header, p.cert, p.msg, p.sig, p.issuer || null)
  } catch (e) {
    error.value = e?.message ?? String(e)
  }
}

function linkFor(v) {
  const p = new URLSearchParams()
  for (const f of FIELDS) {
    const x = f.text ? v[f.id] : v[f.id].trim().replace(/^0x/, '').toLowerCase()
    if (x) p.set(f.id, x)
  }
  return location.origin + location.pathname + '#' + p.toString()
}

const link = computed(() => (params.value ? linkFor(params.value) : ''))

function buildLink() {
  history.replaceState(null, '', linkFor(form))
  readHash()
}

async function copyLink() {
  try {
    await navigator.clipboard.writeText(link.value)
    copied.value = true
    setTimeout(() => (copied.value = false), 1500)
  } catch { /* clipboard denied: the link is shown for manual copy */ }
}

function clear() {
  history.replaceState(null, '', location.pathname)
  for (const f of FIELDS) form[f.id] = ''
  readHash()
}

const group = (s) => (s ? s.match(/.{1,8}/g).join(' ') : '')

onMounted(async () => {
  window.addEventListener('hashchange', readHash)
  try {
    await init()
    ready.value = true
  } catch (e) {
    loadError.value = e?.message ?? String(e)
  }
  readHash()
})
onUnmounted(() => window.removeEventListener('hashchange', readHash))
</script>

<template>
  <header class="top">
    <a class="brand" href="./">
      <svg viewBox="0 0 32 32" width="26" height="26" aria-hidden="true"><rect x="3" y="9" width="26" height="14" rx="3" fill="var(--accent)"/><rect x="19" y="12" width="7" height="8" rx="1.5" fill="var(--bg)"/></svg>
      <strong>lsdk</strong>
      <span class="muted small-text">signed message</span>
    </a>
  </header>

  <main class="page grid">
    <p v-if="loadError" class="error">Could not load the verifier: {{ loadError }}</p>
    <div v-else-if="!ready" class="panel muted">Loading…</div>

    <template v-else-if="params">
      <p v-if="error" class="error">{{ error }}</p>

      <section v-if="result" class="panel verdict" :class="result.valid ? (result.issuerPinned ? 'ok' : 'warn') : 'bad'">
        <div class="status">
          <span class="mark" aria-hidden="true">{{ result.valid ? (result.issuerPinned ? '✓' : '!') : '✗' }}</span>
          <div>
            <h1 v-if="result.valid && result.issuerPinned">Signed by a genuine device key</h1>
            <h1 v-else-if="result.valid">Signed by a key certified by an unpinned issuer</h1>
            <h1 v-else>Not verified</h1>
            <p v-if="result.valid && result.issuerPinned" class="sub">
              The key below was certified at manufacturing by the vendor issuer key, and the message was signed with it.
            </p>
            <p v-else-if="result.valid" class="sub">
              The issuer key comes from the link itself and is not one of the pinned vendor keys:
              this does not show the key belongs to a genuine device.
            </p>
            <p v-else class="sub">
              <template v-if="!result.issuer && !result.signatureValid">Neither the device certificate nor the message signature is valid.</template>
              <template v-else-if="!result.issuer">The device certificate is not signed by a trusted issuer key.</template>
              <template v-else>The message signature does not match the message and device key.</template>
            </p>
          </div>
        </div>

        <blockquote class="message">{{ params.msg }}</blockquote>

        <ul class="checks">
          <li :class="result.issuer ? 'ok' : 'bad'">
            <span>{{ result.issuer ? '✓' : '✗' }}</span>
            <span>
              Device certificate: {{ result.issuer ? `signed by ${result.issuer}` : 'not signed by a trusted issuer key' }}
              <span v-if="result.issuer && !result.issuerPinned" class="badge warn">not pinned</span>
            </span>
          </li>
          <li :class="result.signatureValid ? 'ok' : 'bad'">
            <span>{{ result.signatureValid ? '✓' : '✗' }}</span>
            <span>Message signature: {{ result.signatureValid ? 'valid for the device key' : 'invalid' }}</span>
          </li>
        </ul>
      </section>

      <section v-if="result" class="panel">
        <h2>Details</h2>
        <dl class="kv">
          <dt>Device key</dt><dd>{{ group(params.key) }}</dd>
          <dt>Key fingerprint</dt><dd>sha256 {{ group(result.deviceKeySha256) }}</dd>
          <dt>Certificate header</dt><dd>{{ params.header }}</dd>
          <dt>Certificate signature</dt><dd>{{ params.cert }}</dd>
          <dt>Issuer key</dt><dd>{{ result.issuerPublicKey ? group(result.issuerPublicKey) : (params.issuer ? group(params.issuer) : 'pinned vendor keys (no match)') }}</dd>
          <dt>Message signature</dt><dd>{{ params.sig }}</dd>
        </dl>
        <p class="note small-text" style="margin:14px 0 0">
          Checked in your browser: the issuer signature over sha256(0x02 ‖ header ‖ device key), then the device key
          signature over sha256(message). This link's data sits after the <code>#</code> and is never sent to the server.
          A device only signs its own structured data with this key (certificates and handshake keys), never free text:
          a valid signature over a message like this one was made with the private key outside the device.
        </p>
        <div class="row" style="margin-top:14px">
          <button class="small" @click="copyLink">{{ copied ? 'Copied' : 'Copy link' }}</button>
          <button class="small" @click="clear">Check another message</button>
        </div>
      </section>
    </template>

    <section v-else class="panel">
      <h2>Verify a message signed with a device key</h2>
      <p class="muted small-text" style="margin-top:0">
        Paste the device certificate and the signed message to check them and get a shareable link.
        Everything is checked locally, and the link keeps its data in the fragment (after <code>#</code>), which is not sent to the server.
      </p>
      <form class="grid" @submit.prevent="buildLink">
        <div v-for="f in FIELDS" :key="f.id">
          <label :for="'f-' + f.id">{{ f.label }} <span class="muted">· {{ f.hint }}</span></label>
          <textarea :id="'f-' + f.id" v-model="form[f.id]" :rows="f.text ? 3 : 2" :class="{ prose: f.text }" spellcheck="false"></textarea>
        </div>
        <div class="row"><button class="primary" type="submit">Verify and make link</button></div>
      </form>
    </section>
  </main>
</template>

<style scoped>
.top { display: flex; align-items: center; padding: 12px 24px; border-bottom: 1px solid var(--line); background: var(--panel); }
.brand { display: flex; align-items: center; gap: 10px; color: inherit; text-decoration: none; }
.brand strong { font-size: 16px; letter-spacing: .02em; }
.page { grid-template-columns: minmax(0, 1fr); max-width: 820px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 20px; margin: 0; line-height: 1.3; }
.sub { margin: 4px 0 0; color: var(--ink-2); }
.verdict { border-width: 1px 1px 1px 4px; }
.verdict.ok { border-left-color: var(--ok); }
.verdict.warn { border-left-color: var(--warn); }
.verdict.bad { border-left-color: var(--err); }
.status { display: flex; gap: 14px; align-items: flex-start; }
.mark { flex: none; width: 34px; height: 34px; border-radius: 50%; display: grid; place-items: center; font-weight: 700; font-size: 18px; background: var(--panel-2); }
.ok .mark { color: var(--ok); }
.warn .mark { color: var(--warn); }
.bad .mark { color: var(--err); background: var(--err-soft); }
.message { margin: 18px 0 14px; padding: 14px 16px; background: var(--panel-2); border-radius: 8px; font-size: 16px; line-height: 1.5; white-space: pre-wrap; overflow-wrap: anywhere; }
.checks { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; font-size: 13px; }
.checks li { display: flex; gap: 8px; align-items: baseline; }
.checks li > span:first-child { flex: none; font-weight: 700; width: 14px; }
.checks li.ok > span:first-child { color: var(--ok); }
.checks li.bad > span:first-child { color: var(--err); }
textarea.prose { font-family: var(--sans); font-size: 14px; }
@media (max-width: 560px) {
  .top { padding: 12px 16px; }
  .kv { grid-template-columns: 1fr; gap: 2px; }
  .kv dd { margin-bottom: 8px; }
}
</style>
