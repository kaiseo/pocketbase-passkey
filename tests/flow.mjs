import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { resolve, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import puppeteer from 'puppeteer-core'

const current = resolve(process.argv[2])
const previous = process.argv[3] ? resolve(process.argv[3]) : current
const port = 19548
const origin = 'http://localhost:' + port
const data = await mkdtemp(join(tmpdir(), 'passkey-test-'))
const dir = '--dir=' + data
const admin = { identity: 'admin@example.test', password: randomUUID() }
let child, browser
async function stop() {
  if (!child || child.exitCode !== null || child.signalCode) return
  const done = once(child, 'exit')
  child.kill('SIGTERM')
  await done
}
async function start(bin) {
  child = spawn(bin, ['serve', '--http=127.0.0.1:' + port, dir], {
    stdio: 'ignore', env: { ...process.env, PASSKEY_RPID: 'localhost', PASSKEY_RP_ORIGINS: origin }
  })
  for (let i = 0; i < 100; i++) {
    await delay(100)
    assert.equal(child.exitCode, null, 'Test server stopped')
    if ((await fetch(origin + '/api/health').catch(() => null))?.ok) return
  }
  throw Error('Test server did not start')
}
async function api(path, method, body, token = '') {
  const res = await fetch(origin + '/api/' + path, {
    method, headers: { 'Content-Type': 'application/json', Connection: 'close', Authorization: token },
    body: JSON.stringify(body)
  })
  assert.ok(res.ok, path + ' returned ' + res.status)
  return res.json()
}
try {
  execFileSync(previous, ['superuser', 'create', admin.identity, admin.password, dir], {stdio:'ignore'})
  await start(previous)
  const {token} = await api('collections/_superusers/auth-with-password','POST',admin)
  const password = randomUUID()
  const email = 'test@example.test'
  const user = await api('collections/users/records','POST',{email,password,passwordConfirm:password},token)
  const session = await api('collections/users/auth-with-password','POST',{identity:email,password})
  if (previous === current) {
    const preflight = await fetch(origin + '/api/passkey/register/begin', {
      method: 'POST', headers: {'Content-Type':'application/json', Authorization: session.token},
      body: JSON.stringify({userId:user.id})
    })
    assert.equal(preflight.status, 503, 'Missing storage should fail before the browser prompt')
    assert.match((await preflight.json()).error, /storage/i)
  }
  const users = await api('collections/users','GET',undefined,token)
  if (!users.fields.some(f => f.name === 'passkey_credentials')) {
    await api('collections/users','PATCH',{fields:[...users.fields,
      {name:'passkey_credentials',type:'json',hidden:true}]},token)
  }
  browser = await puppeteer.launch({executablePath:process.env.CHROME_BIN ||
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    args:['--host-resolver-rules=MAP localhost 127.0.0.1']})
  const page = await browser.newPage()
  page.setDefaultTimeout(10000)
  const cdp = await page.createCDPSession()
  await cdp.send('WebAuthn.enable')
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{
    protocol:'ctap2',transport:'internal',hasResidentKey:true,
    hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}})
  await page.goto(origin+'/api/health')
  const source = await readFile(new URL('../sdk/dist/index.mjs',import.meta.url),'utf8')
  await page.evaluate(async (src) => {
    const mod = await import('data:text/javascript;base64,' + src)
    window.sdk = new mod.PocketBasePasskey({apiUrl:location.origin})
  },Buffer.from(source).toString('base64'))
  await page.evaluate(id=>window.sdk.register(id),user.id)
  console.log('Registered')
  async function login() {
    const result = await page.evaluate(id=>window.sdk.login(id),user.id)
    assert.equal(result.record.id,user.id)
    assert.ok(result.token)
    const refreshed = await api('collections/users/auth-refresh','POST',{},result.token)
    assert.equal(refreshed.record.id,user.id)
    console.log('Sign-in and token refresh passed')
  }
  await login()
  await stop()
  await start(current)
  await login()
  console.log('Credential survived restart/upgrade')
} finally {
  await browser?.close()
  await stop()
  await rm(data,{recursive:true,force:true})
}
