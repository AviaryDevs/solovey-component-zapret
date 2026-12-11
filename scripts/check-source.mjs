import assert from 'node:assert/strict'
import fs from 'node:fs'
import crypto from 'node:crypto'
import path from 'node:path'
import {fileURLToPath} from 'node:url'
import {execFileSync} from 'node:child_process'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = name => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'))
const {version, references, registryProjectionSHA256} = read('.github/solovey-sources.json')
assert.equal(version, 1)
assert.equal(crypto.createHash('sha256').update(JSON.stringify({version, references})).digest('hex'), registryProjectionSHA256)
const own = references['component-zapret.module'], host = references['host.module']
assert.match(own, /^github\.com\/[A-Za-z0-9-]+\/solovey-component-zapret$/)
assert.match(host, /^github\.com\/[A-Za-z0-9-]+\/solovey-host$/)
assert.deepEqual(read('SOURCE_PROVENANCE.json').sourceOwners, [`${own}/strategy`, `${own}/binding`, own])
const mod = JSON.parse(execFileSync('go', ['mod', 'edit', '-json'], {cwd: root, encoding: 'utf8'}))
assert.equal(mod.Module.Path, own)
assert.ok(!mod.Replace?.length, 'module source substitution is forbidden')
const ownerModules = [host, references['platform.module'], references['runtime.module']].sort()
assert.ok(ownerModules.every(module => module && module.startsWith('github.com/')))
const goOwners = mod.Require.filter(item => /\/solovey-(?:host|platform|runtime)$/.test(item.Path))
assert.deepEqual(goOwners.map(item => item.Path).sort(), ownerModules)
assert.ok(goOwners.every(item => !item.Indirect && /^v\d+\.\d+\.\d+$/.test(item.Version)))
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'component.json'), 'utf8'))
assert.equal(manifest.id, 'zapret')
assert.equal(manifest.delivery, 'in-process')
assert.equal(manifest.defaultEnabled, false)
assert.deepEqual(manifest.frontend.entries, ['frontend/index.ts'])
assert.deepEqual(manifest.hostAPI, {version: 'solovey.component-host/v1', api: ['http.request']})
const upstream = JSON.parse(fs.readFileSync(path.join(root, 'upstream/zapret2.json'), 'utf8'))
assert.equal(upstream.repository, 'https://github.com/bol-van/zapret2.git')
assert.match(upstream.commit, /^[a-f0-9]{40}$/)
assert.match(upstream.tree, /^[a-f0-9]{40}$/)
assert.equal(upstream.tag, 'v1.0.7')
assert.match(upstream.archiveSHA256, /^[a-f0-9]{64}$/)
assert.equal(upstream.license, 'MIT')
for (const filename of ['component.json', 'manifest.go', 'lifecycle.go', 'strategy/static.go', 'binding/resolve.go', 'binding/nftables/zapret_installed_linux.go', 'LICENSE', 'NOTICE', 'SOURCE_PROVENANCE.json']) {
  assert.ok(fs.statSync(path.join(root, filename)).isFile(), `missing source file: ${filename}`)
}
const source = fs.readFileSync(path.join(root, 'strategy/static.go'), 'utf8') + fs.readFileSync(path.join(root, 'binding/resolve.go'), 'utf8')
assert.ok(!/os\/exec|syscall|net\.Listen|iptables|nft\s/.test(source), 'semantic component owns a privileged executor')
assert.ok(!/go\s+func|time\.NewTicker|net\.Dial/.test(source), 'semantic component owns a background worker or network client')
assert.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(root, 'LICENSE'))).digest('hex'), '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986')
console.log(JSON.stringify({status: 'PASS', component: manifest.id, upstreamCommit: upstream.commit, upstreamTag: upstream.tag}))
