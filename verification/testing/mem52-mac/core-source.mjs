// Source-only adapter for the Mac Core lane. Resolve workspace exports from
// this checkout's manifest so the gateway verifier uses the same Core classes.
import { registerHooks } from 'node:module';
import { readFileSync } from 'node:fs';
const root = new URL('../../../packages/core/', import.meta.url);
const pkg = JSON.parse(readFileSync(new URL('package.json', root)));
registerHooks({resolve(name, context, next) {
  if (name === pkg.name || name.startsWith(pkg.name + '/')) {
    const entry = pkg.exports['.' + name.slice(pkg.name.length)];
    const target = entry?.default ?? entry?.['irontrellis-test'];
    if (target?.startsWith('./dist/')) return {shortCircuit: true,
      url: new URL(target.replace('./dist/', './src/').replace(/\.js$/, '.ts'), root).href};
  }
  return next(name, context);
}});
