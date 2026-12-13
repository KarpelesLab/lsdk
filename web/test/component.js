// Exercise the real Vue setup functions in isolated effect scopes, with
// only the generated wasm module replaced. No browser or wallet required.
import { registerHooks } from 'node:module'
import { readFileSync } from 'node:fs'
import { effectScope } from 'vue'
import { parse, compileScript } from 'vue/compiler-sfc'

registerHooks({
  resolve(specifier, context, next) {
    if (specifier.endsWith('/pkg/lsdk.js')) {
      return { url: new URL('./wasm.js', import.meta.url).href, shortCircuit: true }
    }
    return next(specifier, context)
  },
  load(url, context, next) {
    if (!url.endsWith('.vue')) return next(url, context)
    const source = readFileSync(new URL(url), 'utf8')
    const { descriptor } = parse(source, { filename: url })
    return { format: 'module', source: compileScript(descriptor, { id: url }).content, shortCircuit: true }
  },
})

export async function panel(t, name) {
  const component = await import(`../src/components/${name}.vue`)
  const scope = effectScope()
  t.after(() => scope.stop())
  return scope.run(() => component.default.setup({}, { expose() {} }))
}
