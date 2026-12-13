import { ref, shallowRef, watch, onScopeDispose } from 'vue'

// A request becomes stale as soon as its inputs change, even if the user
// changes them back before the device or RPC replies.
export function trackChanges(sources, reset) {
  let revision = 0
  watch(sources, () => {
    revision++
    reset?.()
  }, { flush: 'sync', deep: true })
  onScopeDispose(() => { revision++ })
  return () => {
    const start = revision
    return () => revision === start
  }
}

// Bind the bytes, review details and broadcast endpoint to one signing
// request. Never read the editable form when sending the transaction.
export function useTransaction(sources) {
  const signed = shallowRef(null)
  const sent = ref(null)
  const sending = ref(false)
  function clear() {
    signed.value = null
    sent.value = null
  }
  const capture = trackChanges(sources, clear)
  async function sign(details, request) {
    clear()
    const current = capture()
    const output = await request(() => {
      if (!current()) throw new Error('selection changed before signing')
    })
    if (!current()) throw new Error('selection changed during signing, discarded the result')
    signed.value = Object.freeze({ ...output, ...details })
  }
  async function broadcast(send) {
    const snapshot = signed.value
    if (!snapshot || sending.value || sent.value) return
    sending.value = true
    try {
      const id = await send(snapshot)
      if (snapshot === signed.value) sent.value = id
      return id
    } finally {
      sending.value = false
    }
  }
  return { signed, sent, sending, sign, broadcast, capture }
}
