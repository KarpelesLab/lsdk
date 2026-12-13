import test from 'node:test'
import assert from 'node:assert/strict'
import { createECDH, createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'

const wasm = new URL('../src/pkg/lsdk_bg.wasm', import.meta.url)
const skip = !existsSync(wasm) && 'run npm run wasm to test the offline verifier'

// Synthetic shares of (1 + index, 0) with Q = G. Compute the expected
// commitments independently of the verifier, using Node's curve arithmetic.
const scalar = (n, size) => n.toString(16).padStart(size * 2, '0')
function point(n) {
  const curve = createECDH('secp384r1')
  curve.setPrivateKey(scalar(n, 48), 'hex')
  return curve.getPublicKey('hex', 'uncompressed').slice(2)
}
const commitments = point(1).repeat(2)
const config = {
  user_info: { first_name: 'Test', last_name: 'User', birth: '', city: '' },
  backup_info: { backup_id: '01'.repeat(16), backup_name: 'test' },
  orchestrator: { key: scalar(1, 32) },
  providers: [1, 2, 3].map((i) => ({ name: 'Backup_' + i, key: scalar(i + 1, 32) })),
}
const share = (i) => ({
  ['Backup_' + i]: {
    index: scalar(i, 1) + '000000',
    share: scalar(i + 1, 48) + scalar(0, 48),
    words_number: 24,
    point: point(1),
    commitments,
    share_commit: point(i + 1),
    hash: createHash('sha256').update(commitments, 'hex').digest('hex'),
  },
})

test('generated wasm validates legacy Recover JSON with no browser or device', { skip }, async () => {
  const { default: init, recoverValidateConfig, recoverVerify } = await import('../src/pkg/lsdk.js')
  await init({ module_or_path: readFileSync(wasm) })
  recoverValidateConfig(config)
  const files = [share(1), share(2)]
  assert.deepEqual(recoverVerify(config, files), { providers: ['Backup_1', 'Backup_2'], words: 24 })
  assert.throws(() => recoverVerify(config, [...files, share(1)]), /duplicate provider/)
  files[1].Backup_2.share = scalar(0, 96)
  assert.throws(() => recoverVerify(config, files), /commitments/)
})
