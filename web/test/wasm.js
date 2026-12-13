export default async function init() {}
export const isSupported = () => true
export const HwDevice = {}
export const btcDeriveAddresses = (xpub, kind, testnet, change, start, count) =>
  Array.from({ length: count }, (_, i) => xpub + '/' + change + '/' + (start + i))
export const btcEstimateVsize = () => 120
export const parseUnits = (value, decimals) => BigInt(value) * 10n ** BigInt(decimals)
