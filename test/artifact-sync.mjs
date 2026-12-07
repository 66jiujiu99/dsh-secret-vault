/**
 * Cloud-synced artifact directories. Kept separate from harness.mjs because it needs a
 * second plugin instance whose allowlist contains cloud-synced directories, and because it
 * replaces the OneDrive environment variable for the duration of the run.
 *
 * What it proves (2026-12-07: a `vault_save` without `dir` put seven files into the user's
 * OneDrive notes folder, where the sync client uploaded them):
 *  - a sync root is recognised from the environment, from the folder name under the home
 *    directory, and from the operator's `artifactSyncDirs`;
 *  - an `artifactAllowDirs` entry inside a sync root is rejected until it is opted in
 *    through `artifactAllowedSyncDirs`, and an opted-in directory is explicit-only;
 *  - `artifactDefaultDir` may never point into a sync root, and the single-directory
 *    fallback never picks a sync root;
 *  - an ordinary local directory is not affected, and the model can see all of it through
 *    `vault_transports` before anything is written.
 *
 * Run: node test/artifact-sync.mjs
 */
import { createServer } from 'node:http'
import { realpathSync } from 'node:fs'
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import { createArtifactSink, detectSyncRoots } from '../artifacts.js'

const home = await mkdtemp(join(tmpdir(), 'sv-sync-home-'))
process.env.DSH_HOME = home
const root = await mkdtemp(join(tmpdir(), 'sv-sync-'))
const localDir = join(root, 'local-out')                // purely local
const cloud = join(root, 'OneDrive - Test')             // stands in for %OneDrive%
const extraCloud = join(root, 'Nutstore')               // stands in for a client named only in config
const cloudOptedIn = join(cloud, '文档', '笔记', '账单')   // listed and opted in: explicit `dir` only
const cloudSilent = join(cloud, 'Documents', 'bills')   // listed, never opted in
const cloudUnknown = join(cloud, 'Elsewhere')           // not listed at all
const extraCloudDir = join(extraCloud, 'exports')       // listed, never opted in
for (const dir of [localDir, cloudOptedIn, cloudSilent, cloudUnknown, extraCloudDir]) {
  await mkdir(dir, { recursive: true })
}
const savedOneDrive = process.env.OneDrive
process.env.OneDrive = cloud

const handlers = {}
const tools = {}
const guards = []
const routes = []
const indexTaps = []
const webServer = {
  register(route) {
    routes.push(route)
    return () => {}
  },
  tapIndex(transform) {
    indexTaps.push(transform)
    return () => {}
  },
}
const ctx = {
  logger: { warn: (message) => console.error('WARN:', message) },
  effect(fn) { const disposer = fn(); return typeof disposer === 'function' ? disposer : () => {} },
  on(event, listener) { handlers[event] = listener; return () => { delete handlers[event] } },
  tools: {
    register(definition) { tools[definition.name] = definition; return () => { delete tools[definition.name] } },
    guard(guard) { guards.push(guard); return () => { guards.splice(guards.indexOf(guard), 1) } },
  },
  get(name) { return name === 'webServer' ? webServer : undefined },
  inject(_deps, callback) { callback(this); return () => {} },
  systemPrompt: { section: () => () => {} },
  webServer,
}
const { apply } = await import('../index.js')
// `root` is a purely local allowlist root that merely *contains* both sync roots: being
// inside it must not count as consent to upload into them.
apply(ctx, {
  artifactAllowDirs: [localDir, root, cloudOptedIn, cloudSilent, extraCloudDir],
  artifactAllowedSyncDirs: [cloudOptedIn],
  artifactSyncDirs: [extraCloud],
  artifactDefaultDir: localDir,
  artifactMaxBytes: 1024 * 1024,
  httpTimeoutMs: 5000,
})

function uiToken() {
  const html = indexTaps.reduce((current, transform) => transform(current), '<html><head></head><body></body></html>')
  const match = /name="dsh-secret-vault-token" content="([^"]+)"/.exec(html)
  return match === null ? '' : match[1]
}
function callApi(method, params) {
  const body = JSON.stringify({ method, params })
  const req = Readable.from([Buffer.from(body, 'utf8')])
  req.method = 'POST'
  req.headers = {
    host: '127.0.0.1:7335',
    'content-type': 'application/json',
    origin: 'http://127.0.0.1:7335',
    'x-secret-vault-request': '1',
    'x-secret-vault-token': uiToken(),
  }
  req.socket = { remoteAddress: '127.0.0.1' }
  return new Promise((resolvePromise) => {
    const res = {
      statusCode: 0,
      setHeader() {},
      end(data) { resolvePromise({ status: res.statusCode, body: JSON.parse(data) }) },
    }
    routes[0].handler(req, res)
  })
}

let failures = 0
function check(label, ok, detail = '') {
  console.log(`${ok ? 'PASS' : 'FAIL'} ${label}${ok ? '' : ` :: ${detail}`}`)
  if (!ok) failures += 1
}

/** Path equality that tolerates case on Windows, where the filesystem does too. */
function samePath(a, b) {
  return process.platform === 'win32' ? String(a).toLowerCase() === String(b).toLowerCase() : a === b
}

async function exists(path) {
  return readFile(path).then(() => true, () => false)
}

/** Minimal JSON-Schema check for the subset this plugin declares (no dependencies). */
function schemaErrors(schema, value, at = '$') {
  if (schema.enum && !schema.enum.includes(value)) return [`${at}: not one of ${JSON.stringify(schema.enum)}`]
  const errors = []
  if (schema.type === 'object') {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return [`${at}: expected object`]
    for (const key of schema.required ?? []) {
      if (!(key in value)) errors.push(`${at}.${key}: required`)
    }
    for (const [key, entry] of Object.entries(value)) {
      if (schema.properties && key in schema.properties) errors.push(...schemaErrors(schema.properties[key], entry, `${at}.${key}`))
      else if (schema.additionalProperties === false) errors.push(`${at}.${key}: not declared`)
    }
  } else if (schema.type === 'array') {
    if (!Array.isArray(value)) return [`${at}: expected array`]
    value.forEach((entry, index) => errors.push(...schemaErrors(schema.items ?? {}, entry, `${at}[${index}]`)))
  } else if (schema.type === 'string') {
    if (typeof value !== 'string') errors.push(`${at}: expected string`)
  } else if (schema.type === 'boolean') {
    if (typeof value !== 'boolean') errors.push(`${at}: expected boolean`)
  } else if (schema.type === 'number') {
    if (typeof value !== 'number') errors.push(`${at}: expected number`)
  }
  return errors
}

const TOKEN = 'sv-sync-test-token-0123456789'
const PDF_BYTES = Buffer.from('%PDF-1.4\nSYNC-SENTINEL-0123456789\n', 'utf8')
const server = createServer((_req, res) => {
  res.setHeader('content-type', 'application/pdf')
  res.setHeader('content-disposition', 'attachment; filename="http-bill.pdf"')
  res.end(PDF_BYTES)
})
await new Promise((resolvePromise) => server.listen(0, '127.0.0.1', resolvePromise))
const port = server.address().port

const sinkHost = {
  toInt: (value, fallback, min, max) => {
    const parsed = Number.parseInt(String(value ?? fallback), 10)
    return Number.isFinite(parsed) ? Math.min(max, Math.max(min, Math.trunc(parsed))) : fallback
  },
  findSecret: () => null,
}
const produced = { data: PDF_BYTES, filename: 'sink.pdf', contentType: 'application/pdf' }
const fail = (promise) => promise.then(() => null, (error) => error.message)

let detectHome = null
try {
  const credential = await callApi('save', {
    id: 'sync-token', label: 'sync test', level: 'controlled', kind: 'token',
    secret: TOKEN, hosts: ['127.0.0.1'], methods: ['GET'],
  })
  check('sync test credential saved', credential.body.ok === true, JSON.stringify(credential.body).slice(0, 200))

  // ── 识别：环境变量 / 用户目录下的同步盘文件夹 / 配置补充 ─────────────────────
  detectHome = await mkdtemp(join(tmpdir(), 'sv-sync-detect-'))
  const syncNames = ['OneDrive - Contoso', 'onedrive-personal', 'Dropbox', 'Dropbox (Old)', 'Google Drive', 'iCloudDrive', 'Nutstore', '坚果云']
  const plainNames = ['Documents', 'Downloads', 'My Dropbox Notes', 'OneNote']
  for (const name of [...syncNames, ...plainNames]) await mkdir(join(detectHome, name))
  await writeFile(join(detectHome, 'OneDrive-shortcuts.txt'), 'a plain file is not a sync root')
  const detected = detectSyncRoots({
    env: { OneDrive: cloud, OneDriveCommercial: cloud, OneDriveConsumer: extraCloud },
    home: detectHome,
    extra: [localDir, '', '   ', 42],
  })
  const detectedNames = detected.map((entry) => entry.slice(detectHome.length + 1))
  check(
    'detectSyncRoots takes the OneDrive environment roots, deduplicated',
    detected.filter((entry) => samePath(entry, cloud)).length === 1 && detected.some((entry) => samePath(entry, extraCloud)),
    JSON.stringify(detected),
  )
  check(
    'detectSyncRoots recognises sync client folders under the home directory',
    syncNames.every((name) => detectedNames.includes(name)),
    JSON.stringify(detectedNames),
  )
  check(
    'detectSyncRoots ignores ordinary folders and plain files',
    plainNames.every((name) => !detectedNames.includes(name)) && detectedNames.every((name) => !name.endsWith('.txt')),
    JSON.stringify(detectedNames),
  )
  check(
    'detectSyncRoots honours the operator list and skips blank entries',
    detected.some((entry) => samePath(entry, localDir)) && detected.length === 2 + syncNames.length + 1,
    JSON.stringify(detected),
  )
  check(
    'detectSyncRoots works without environment and home',
    JSON.stringify(detectSyncRoots({ env: {}, home: '', extra: [extraCloud] })) === JSON.stringify([realpathSync(extraCloud)]),
  )

  // ── 模型可见：vault_transports 在落盘前回显生效目录 ─────────────────────────
  const info = await tools.vault_transports.execute({}, {})
  const policy = info.artifacts
  check(
    'vault_transports reports the effective default directory',
    policy?.defaultDir?.ok === true && policy.defaultDir.source === 'config' && samePath(policy.defaultDir.path, localDir),
    JSON.stringify(policy?.defaultDir),
  )
  check(
    'vault_transports lists the local and the opted-in directories as writable',
    policy?.allowed?.length === 3 && [localDir, root, cloudOptedIn].every((dir) => policy.allowed.some((entry) => samePath(entry, dir))),
    JSON.stringify(policy?.allowed),
  )
  check(
    'vault_transports marks the opted-in cloud directory as explicit-only',
    policy?.syncAllowed?.length === 1 && samePath(policy.syncAllowed[0], cloudOptedIn),
    JSON.stringify(policy?.syncAllowed),
  )
  check(
    'vault_transports lists cloud directories that were not opted in as rejected, with the reason',
    policy?.rejected?.length === 2
      && [cloudSilent, extraCloudDir].every((dir) => policy.rejected.some((item) => samePath(item.path, dir)))
      && policy.rejected.every((item) => item.sync === true && item.ancestorsOnly === false && item.reason.includes('云同步目录')),
    JSON.stringify(policy?.rejected),
  )
  const transportsSchemaErrors = schemaErrors(tools.vault_transports.output.schema, info)
  check('vault_transports value conforms to its declared schema', transportsSchemaErrors.length === 0, transportsSchemaErrors.join('; '))
  const rendered = tools.vault_transports.output.render({}, info).map((block) => block.text).join('\n')
  check(
    'vault_transports render shows where a file lands before anything is written',
    rendered.includes('默认目录') && rendered.includes(policy.defaultDir.path)
      && rendered.includes('云同步目录') && rendered.includes(policy.rejected[0].path)
      && rendered.includes(policy.rejected[0].reason)
      && rendered.includes(TOKEN) === false,
    rendered,
  )

  // ── 落盘：默认不进云盘，显式放行才可写 ────────────────────────────────────
  const exec = () => ({ signal: new AbortController().signal, callId: 'sync-call' })
  const source = { transport: 'http', url: `http://127.0.0.1:${port}/artifact.pdf`, method: 'GET' }
  const save = (args) => tools.vault_save.execute({ id: 'sync-token', source, ...args }, exec())
  const saveError = (args) => fail(save(args))

  const byDefault = await save({ filename: 'default.pdf' })
  check(
    'vault_save without dir lands in the local default directory',
    samePath(byDefault.path, join(localDir, 'default.pdf')) && byDefault.sync === undefined
      && (await readFile(byDefault.path)).equals(PDF_BYTES),
    JSON.stringify(byDefault),
  )
  check(
    'the default save wrote nothing into any cloud directory',
    (await readdir(cloudOptedIn)).length === 0 && (await readdir(cloudSilent)).length === 0,
  )

  const optedIn = await save({ dir: cloudOptedIn, filename: 'opted-in.pdf' })
  check(
    'vault_save writes into an opted-in cloud directory with an explicit dir',
    samePath(optedIn.path, join(cloudOptedIn, 'opted-in.pdf')) && (await readFile(optedIn.path)).equals(PDF_BYTES),
    JSON.stringify(optedIn),
  )
  check(
    'the result says that the file went to a cloud-synced directory',
    optedIn.note.includes('云同步目录') && optedIn.note.includes(cloud) && JSON.stringify(optedIn).includes(PDF_BYTES.toString('utf8')) === false,
    JSON.stringify(optedIn),
  )
  const saveSchemaErrors = schemaErrors(tools.vault_save.output.schema, optedIn)
  check('vault_save value conforms to its declared schema', saveSchemaErrors.length === 0, saveSchemaErrors.join('; '))

  const nestedDir = join(cloudOptedIn, '2026')
  await mkdir(nestedDir)
  const nested = await save({ dir: nestedDir, filename: 'nested.pdf' })
  check(
    'a subdirectory of an opted-in cloud directory is covered by the opt-in',
    samePath(nested.path, join(nestedDir, 'nested.pdf')) && nested.note.includes('云同步目录'),
    JSON.stringify(nested),
  )

  const silentError = await saveError({ dir: cloudSilent, filename: 'silent.pdf' })
  check(
    'vault_save rejects a listed cloud directory that was not opted in',
    silentError !== null && silentError.includes('云同步目录') && (await readdir(cloudSilent)).length === 0,
    String(silentError).slice(0, 240),
  )
  const unknownError = await saveError({ dir: cloudUnknown, filename: 'unknown.pdf' })
  check(
    'vault_save rejects an unlisted cloud directory even below a local allowlist root',
    unknownError !== null && unknownError.includes('云同步目录') && unknownError.includes('artifactAllowedSyncDirs')
      && (await readdir(cloudUnknown)).length === 0,
    String(unknownError).slice(0, 240),
  )
  const extraError = await saveError({ dir: extraCloudDir, filename: 'extra.pdf' })
  check(
    'vault_save rejects a directory of a client named only in artifactSyncDirs',
    extraError !== null && extraError.includes('云同步目录') && (await readdir(extraCloudDir)).length === 0,
    String(extraError).slice(0, 240),
  )

  // ── 落盘层：默认目录规则与普通本地目录（直接构造 sink，沿用 fsOps 注入）──────
  const defaultCloud = createArtifactSink({
    config: {
      artifactAllowDirs: [localDir, cloudOptedIn], artifactAllowedSyncDirs: [cloudOptedIn],
      artifactDefaultDir: cloudOptedIn, artifactSyncDirs: [cloud],
    },
    host: sinkHost,
  })
  const defaultCloudStatus = defaultCloud.status()
  check(
    'status marks a cloud-synced artifactDefaultDir as rejected even when the directory is opted in',
    defaultCloudStatus.defaultDir.ok === false && defaultCloudStatus.defaultDir.source === 'config'
      && samePath(defaultCloudStatus.defaultDir.path, cloudOptedIn) && defaultCloudStatus.defaultDir.reason.includes('默认目录不能是云同步目录'),
    JSON.stringify(defaultCloudStatus.defaultDir),
  )
  const defaultCloudError = await fail(defaultCloud.saveBuffer(produced, { filename: 'never-written.pdf' }))
  check(
    'sink refuses a cloud-synced artifactDefaultDir at save time',
    defaultCloudError !== null && defaultCloudError.includes('artifactDefaultDir 指向云同步目录')
      && (await exists(join(cloudOptedIn, 'never-written.pdf'))) === false,
    String(defaultCloudError).slice(0, 240),
  )

  const onlyCloud = createArtifactSink({
    config: {
      artifactAllowDirs: [cloudOptedIn], artifactAllowedSyncDirs: [cloudOptedIn], artifactSyncDirs: [cloud],
    },
    host: sinkHost,
  })
  const onlyCloudStatus = onlyCloud.status()
  check(
    'with no default, the only directory being cloud-synced leaves no default',
    onlyCloudStatus.allowed.length === 1 && onlyCloudStatus.defaultDir.ok === false
      && onlyCloudStatus.defaultDir.path === '' && onlyCloudStatus.defaultDir.reason.includes('云同步目录'),
    JSON.stringify(onlyCloudStatus.defaultDir),
  )
  const fallbackError = await fail(onlyCloud.saveBuffer(produced, { filename: 'no-fallback.pdf' }))
  check(
    'sink does not fall back to the only directory when it is cloud-synced',
    fallbackError !== null && fallbackError.includes('显式') && (await exists(join(cloudOptedIn, 'no-fallback.pdf'))) === false,
    String(fallbackError).slice(0, 240),
  )
  const onlyCloudSaved = await onlyCloud.saveBuffer(produced, { dir: cloudOptedIn, filename: 'explicit-only.pdf' })
  check(
    'the same directory is writable with an explicit dir',
    samePath(onlyCloudSaved.path, join(cloudOptedIn, 'explicit-only.pdf')) && typeof onlyCloudSaved.sync === 'string',
    JSON.stringify(onlyCloudSaved),
  )

  const local = createArtifactSink({
    config: { artifactAllowDirs: [localDir], artifactSyncDirs: [cloud, extraCloud] },
    host: sinkHost,
  })
  const localStatus = local.status()
  check(
    'a local directory outside every sync root is unaffected',
    localStatus.allowed.length === 1 && samePath(localStatus.allowed[0], localDir) && localStatus.syncAllowed.length === 0
      && localStatus.rejected.length === 0 && localStatus.defaultDir.source === 'auto'
      && localStatus.defaultDir.ok === true && samePath(localStatus.defaultDir.path, localDir),
    JSON.stringify(localStatus),
  )
  const localSaved = await local.saveBuffer(produced, { filename: 'local-auto.pdf' })
  check(
    'a single local directory is still the implicit default and is not reported as cloud-synced',
    samePath(localSaved.path, join(localDir, 'local-auto.pdf')) && localSaved.sync === undefined,
    JSON.stringify(localSaved),
  )

  const notCreated = join(root, 'not-created-yet')
  const missingDefault = createArtifactSink({ config: { artifactAllowDirs: [notCreated], artifactDefaultDir: notCreated }, host: sinkHost })
  const missingStatus = missingDefault.status()
  check(
    'status says so when the default directory does not exist yet',
    missingStatus.defaultDir.ok === false && missingStatus.defaultDir.source === 'config' && missingStatus.defaultDir.reason.includes('不存在'),
    JSON.stringify(missingStatus.defaultDir),
  )
  const missingError = await fail(missingDefault.saveBuffer(produced, {}))
  check(
    'sink still refuses to write into a default directory that does not exist',
    missingError !== null && missingError.includes('不存在') && missingError.includes('目录'),
    String(missingError).slice(0, 240),
  )

  const secondLocal = join(root, 'second-local')
  await mkdir(secondLocal)
  const twoLocals = createArtifactSink({ config: { artifactAllowDirs: [localDir, secondLocal] }, host: sinkHost })
  const twoLocalsStatus = twoLocals.status()
  check(
    'without a default, two local directories still require an explicit dir',
    twoLocalsStatus.defaultDir.ok === false && twoLocalsStatus.defaultDir.path === ''
      && twoLocalsStatus.defaultDir.reason.includes('请指定 dir'),
    JSON.stringify(twoLocalsStatus.defaultDir),
  )
  const twoLocalsError = await fail(twoLocals.saveBuffer(produced, {}))
  check(
    'sink keeps the original error for that case',
    twoLocalsError === '请指定 dir，或配置唯一的 artifactDefaultDir',
    String(twoLocalsError),
  )

  const sensitive = createArtifactSink({
    config: { artifactAllowDirs: [localDir], artifactAllowedSyncDirs: [localDir], artifactSyncDirs: [root] },
    host: sinkHost,
    sensitiveRoots: [{ path: localDir, reason: '测试敏感根' }],
  })
  const sensitiveStatus = sensitive.status()
  check(
    'a sensitive-root rejection is never overridden by a cloud opt-in',
    sensitiveStatus.allowed.length === 0 && sensitiveStatus.rejected.length === 1
      && sensitiveStatus.rejected[0].reason === '测试敏感根' && sensitiveStatus.rejected[0].sync === undefined,
    JSON.stringify(sensitiveStatus),
  )

  const ancestor = createArtifactSink({
    config: { artifactAllowDirs: [cloud], artifactAllowedSyncDirs: [cloudOptedIn], artifactSyncDirs: [cloud] },
    host: sinkHost,
  })
  const ancestorStatus = ancestor.status()
  check(
    'an opt-in for a subfolder does not legitimise its sync root as a whole',
    ancestorStatus.allowed.length === 0 && ancestorStatus.rejected.length === 1 && ancestorStatus.rejected[0].sync === true,
    JSON.stringify(ancestorStatus),
  )
  const deeper = createArtifactSink({
    config: { artifactAllowDirs: [join(cloudOptedIn, 'deeper')], artifactAllowedSyncDirs: [cloudOptedIn], artifactSyncDirs: [cloud] },
    host: sinkHost,
  })
  const deeperStatus = deeper.status()
  check(
    'an opt-in covers the directory and everything below it',
    deeperStatus.allowed.length === 1 && deeperStatus.syncAllowed.length === 1 && deeperStatus.rejected.length === 0,
    JSON.stringify(deeperStatus),
  )

  const cased = createArtifactSink({
    config: { artifactAllowDirs: [cloudSilent], artifactSyncDirs: [cloud.toUpperCase()] },
    host: sinkHost,
  })
  check(
    'a sync root spelled in another case still matches on Windows',
    process.platform !== 'win32' || (cased.status().rejected.length === 1 && cased.status().rejected[0].sync === true),
    JSON.stringify(cased.status()),
  )

  let writes = 0
  const spied = createArtifactSink({
    config: { artifactAllowDirs: [root], artifactSyncDirs: [cloud] },
    host: sinkHost,
    fsOps: {
      writeFile: async () => { writes += 1 },
      rename: async () => { writes += 1 },
    },
  })
  const spiedError = await fail(spied.saveBuffer(produced, { dir: cloudUnknown }))
  check(
    'a rejected cloud write never reaches the filesystem',
    spiedError !== null && spiedError.includes('云同步目录') && writes === 0,
    JSON.stringify({ spiedError, writes }),
  )

  // ── 管理面：设置页读到的 policy.artifact ──────────────────────────────────
  const state = await callApi('state')
  const artifactPolicy = state.body.value.policy.artifact
  check(
    'state exposes the explicit-only cloud directories and the effective default',
    JSON.stringify(artifactPolicy.syncAllowed) === JSON.stringify(policy.syncAllowed)
      && artifactPolicy.effectiveDefaultDir?.ok === true && samePath(artifactPolicy.effectiveDefaultDir.path, localDir)
      && artifactPolicy.defaultDir === localDir,
    JSON.stringify(artifactPolicy),
  )
  check(
    'the state payload keeps the fields the settings page already read',
    artifactPolicy.allowDirs.length === 3 && artifactPolicy.rejected.length === 2 && artifactPolicy.autoSave === false,
    JSON.stringify(artifactPolicy),
  )
} finally {
  server.close()
  if (savedOneDrive === undefined) delete process.env.OneDrive
  else process.env.OneDrive = savedOneDrive
  await rm(home, { recursive: true, force: true })
  await rm(root, { recursive: true, force: true })
  if (detectHome !== null) await rm(detectHome, { recursive: true, force: true })
}

console.log(failures === 0 ? 'ALL PASS' : `${failures} FAILURE(S)`)
process.exit(failures === 0 ? 0 : 1)
