export default async function init() {}
export const isSupported = () => true
export const HwDevice = {}
export const btcDeriveAddresses = (xpub, kind, testnet, change, start, count) =>
  Array.from({ length: count }, (_, i) => xpub + '/' + change + '/' + (start + i))
export const btcEstimateVsize = () => 120
export const parseUnits = (value, decimals) => BigInt(value) * 10n ** BigInt(decimals)
export const recoverGenerateConfig = () => ({ backup_info: { backup_id: 'id' } })
export function recoverValidateConfig(conf) {
  if (!conf?.backup_info?.backup_id) throw new Error('invalid config')
}
export function recoverVerify(conf, shares) {
  recoverValidateConfig(conf)
  if (shares.length < 2 || shares.some((s) => !s.valid)) throw new Error('invalid shares')
  return { providers: ['one', 'two'], words: 24 }
}
