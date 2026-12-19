// Runs before installation using only Node built-ins.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'

const read = name => JSON.parse(readFileSync(new URL(name, import.meta.url), 'utf8'))
const manifest = read('package.json')
const {lockfileVersion, packages} = read('package-lock.json')
assert.equal(lockfileVersion, 3)
for (const group of ['dependencies', 'devDependencies']) {
  assert.deepEqual(packages[''][group], manifest[group])
  for (const [name, version] of Object.entries(manifest[group])) {
    assert.match(version, /^\d+\.\d+\.\d+$/, name + ' needs an exact version')
    assert.equal(packages['node_modules/' + name].version, version, name)
  }
}
for (const [path, entry] of Object.entries(packages)) {
  if (!path) continue
  assert.match(entry.resolved, /^https:\/\/registry\.npmjs\.org\//, path)
  assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]{86}==$/, path)
  if (entry.hasInstallScript) {
    assert.ok(['node_modules/esbuild', 'node_modules/fsevents'].includes(path),
      'Review new lifecycle script in ' + path)
  }
}
