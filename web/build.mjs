import {build} from 'esbuild'
import {execFileSync} from 'node:child_process'
import {readFileSync,writeFileSync, mkdirSync} from 'node:fs'
import {deepStrictEqual} from 'node:assert'
import {dirname} from 'node:path'

execFileSync(process.env.PYTHON || 'python3',
  ['../tools/notices.py','Linux','--output','../build/bin/NOTICES.txt'], {stdio:'inherit'})
const {web} = JSON.parse(readFileSync('../licenses/inventory.json','utf8'))
const result = await build({
  entryPoints:['app.jsx'], loader:{'.help.css':'text','.html':'text','.svg':'dataurl','.txt':'text'},
  bundle:true, minify:true, outfile:'../cmd/server/static/app.js',
  define:{'process.env.NODE_ENV':'"production"'}, metafile:true, write:false
})
const used = new Set()
for (const output of Object.values(result.metafile.outputs)) {
  for (const [path,entry] of Object.entries(output.inputs)) {
    if (!entry.bytesInOutput || !path.includes('node_modules/')) continue
    const root = path.match(/^(.*node_modules\/(?:@[^/]+\/)?[^/]+)\//)?.[1]
    if (!root) throw new Error('Unrecognized dependency path: '+path)
    const pkg = JSON.parse(readFileSync(root+'/package.json','utf8'))
    used.add(pkg.name+'@'+pkg.version+' '+pkg.license)
  }
}
deepStrictEqual([...used].sort(), Object.entries(web).map(([name,p]) =>
  name+'@'+p.version+' '+p.license).sort(), 'Review changed web dependencies in licenses/inventory.json')
for (const file of result.outputFiles) {
  mkdirSync(dirname(file.path),{recursive:true})
  writeFileSync(file.path,file.contents)
}
console.log('Checked '+used.size+' bundled web packages')
