/**
 * Transport registry.
 *
 * A transport is one self-contained channel through which a stored credential can be
 * used. index.js keeps the security core (storage, redaction, use limits, approval,
 * guard, management API) and hands each transport a narrow `host` object; the transport
 * owns its protocol policy and its model-facing tool definition.
 *
 * Adding a channel should be: create one module under this directory, export a factory
 * `(host) => transport`, and add that factory to the list passed to
 * `createTransportRegistry` in index.js. The registry itself and index.js do not need
 * protocol-specific branches.
 *
 * Transport shape:
 *   {
 *     id: 'http',
 *     label: 'HTTP(S) proxy',
 *     policyFields: ['hosts', 'methods'],       // immutable credential fields it reads
 *     actions: [{ id, summary }],               // for vault_transports introspection
 *     tools: [toolDefinition],                  // model-facing tools registered as-is
 *     artifact?: {
 *       sources: [{ id, summary }],
 *       read({ item, source, maxBytes, signal, exec }) -> { data: Buffer, filename?, contentType? }
 *     }
 *   }
 *
 * `host` is provided by index.js and is documented in index.js; it never exposes the
 * raw vault object, only item lookups, redaction, use accounting and the artifact sink.
 */

export function createTransportRegistry(host, factories) {
  const transports = new Map()
  for (const factory of factories) {
    const transport = factory(host)
    if (transport === null || typeof transport !== 'object') throw new Error('transport factory 必须返回对象')
    if (typeof transport.id !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(transport.id)) {
      throw new Error(`transport id 不合法：${String(transport.id)}`)
    }
    if (transports.has(transport.id)) throw new Error(`transport id 重复：${transport.id}`)
    transports.set(transport.id, transport)
  }

  const artifactTransports = () => [...transports.values()].filter((transport) => transport.artifact)

  return {
    all() {
      return [...transports.values()]
    },
    get(id) {
      return transports.get(String(id ?? ''))
    },
    tools() {
      return [...transports.values()].flatMap((transport) => (Array.isArray(transport.tools) ? transport.tools : []))
    },
    describe() {
      return [...transports.values()].map((transport) => ({
        id: transport.id,
        label: transport.label,
        policyFields: Array.isArray(transport.policyFields) ? [...transport.policyFields] : [],
        actions: Array.isArray(transport.actions) ? transport.actions.map((action) => ({ ...action })) : [],
        artifactSources: transport.artifact && Array.isArray(transport.artifact.sources)
          ? transport.artifact.sources.map((source) => ({ ...source }))
          : [],
      }))
    },
    /** Effective artifact directory policy, for the landing-directory echo of vault_transports. */
    artifactPolicy() {
      const status = host.artifact?.status
      return typeof status === 'function' ? status() : null
    },
    async readArtifact({ item, source, maxBytes, signal, exec }) {
      const transportId = String(source?.transport ?? '')
      const transport = transports.get(transportId)
      if (transport === undefined) {
        throw new Error(`未知 transport：${transportId || '（空）'}；可用：${[...transports.keys()].join(', ')}`)
      }
      if (!transport.artifact || typeof transport.artifact.read !== 'function') {
        throw new Error(`transport ${transportId} 不支持落盘取数`)
      }
      return await transport.artifact.read({ item, source, maxBytes, signal, exec })
    },
  }
}

/** Model-facing introspection: which channels exist, what they can do, and where an artifact lands. */
export function createTransportsTool(registry) {
  return {
    name: 'vault_transports',
    description: 'List the transport channels this vault supports, the immutable credential policy fields each one uses, the actions / artifact sources each one exposes, and the effective artifact directories: the default directory used when dir is omitted, the writable ones (a cloud-synced directory only with an explicit dir) and the rejected ones with their reasons. No credential value is read.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: {
      schema: {
        type: 'object',
        properties: {
          transports: {
            type: 'array',
            items: {
              type: 'object',
              properties: {
                id: { type: 'string' },
                label: { type: 'string' },
                policyFields: { type: 'array', items: { type: 'string' } },
                actions: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: { id: { type: 'string' }, summary: { type: 'string' } },
                    required: ['id'],
                    additionalProperties: false,
                  },
                },
                artifactSources: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: { id: { type: 'string' }, summary: { type: 'string' } },
                    required: ['id'],
                    additionalProperties: false,
                  },
                },
              },
              required: ['id', 'label'],
              additionalProperties: false,
            },
          },
          artifacts: {
            type: 'object',
            properties: {
              defaultDir: {
                type: 'object',
                properties: {
                  path: { type: 'string' },
                  source: { type: 'string', enum: ['config', 'auto', 'none'] },
                  ok: { type: 'boolean' },
                  reason: { type: 'string' },
                },
                required: ['path', 'source', 'ok', 'reason'],
                additionalProperties: false,
              },
              allowed: { type: 'array', items: { type: 'string' } },
              syncAllowed: { type: 'array', items: { type: 'string' } },
              rejected: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    path: { type: 'string' },
                    reason: { type: 'string' },
                    ancestorsOnly: { type: 'boolean' },
                    sync: { type: 'boolean' },
                  },
                  required: ['path', 'reason', 'ancestorsOnly'],
                  additionalProperties: false,
                },
              },
            },
            required: ['defaultDir', 'allowed', 'syncAllowed', 'rejected'],
            additionalProperties: false,
          },
          note: { type: 'string' },
        },
        required: ['transports'],
        additionalProperties: false,
      },
      render: (_args, value) => {
        const lines = ['可用通道（只读内省，不读取凭证值）：']
        for (const transport of Array.isArray(value?.transports) ? value.transports : []) {
          lines.push(`- ${transport.id} [${transport.label}] policy=${transport.policyFields.join('|') || '—'}`)
          for (const action of transport.actions ?? []) lines.push(`  action: ${action.id}${action.summary ? ` — ${action.summary}` : ''}`)
          for (const source of transport.artifactSources ?? []) lines.push(`  artifact: ${source.id}${source.summary ? ` — ${source.summary}` : ''}`)
        }
        const artifacts = value?.artifacts
        if (artifacts !== null && typeof artifacts === 'object') {
          const allowed = Array.isArray(artifacts.allowed) ? artifacts.allowed : []
          const syncAllowed = Array.isArray(artifacts.syncAllowed) ? artifacts.syncAllowed : []
          const fallback = artifacts.defaultDir
          lines.push('', '落盘目录（vault_save）：')
          lines.push(fallback?.ok === true
            ? `  默认目录（省略 dir 时）：${fallback.path}${fallback.source === 'auto' ? '（唯一可用目录，自动选用）' : ''}`
            : `  默认目录：未生效${fallback?.reason ? ` —— ${fallback.reason}` : ''}`)
          if (allowed.length === 0) lines.push('  可写：无（vault_save 会拒绝落盘）')
          for (const dir of allowed) {
            lines.push(`  可写：${dir}${syncAllowed.includes(dir) ? '（云同步目录，仅限显式 dir）' : ''}`)
          }
          for (const item of Array.isArray(artifacts.rejected) ? artifacts.rejected : []) {
            lines.push(`  已拒绝：${item.path}（${item.reason}）`)
          }
        }
        if (value?.note) lines.push('', value.note)
        return [{ type: 'text', text: lines.join('\n') }]
      },
    },
    async execute() {
      const policy = typeof registry.artifactPolicy === 'function' ? registry.artifactPolicy() : null
      const artifacts = policy === null ? null : {
        defaultDir: policy.defaultDir,
        allowed: policy.allowed,
        syncAllowed: policy.syncAllowed,
        rejected: policy.rejected.map((item) => ({
          path: item.path,
          reason: item.reason,
          ancestorsOnly: item.ancestorsOnly === true,
          ...(item.sync === true ? { sync: true } : {}),
        })),
      }
      return {
        transports: registry.describe(),
        ...(artifacts === null ? {} : { artifacts }),
        note: 'Use vault_save({ id, source, dir?, filename?, maxBytes?, overwrite? }) with source.transport set to one of the artifact-capable ids. Omitting dir writes into the default directory shown above; a cloud-synced directory always needs an explicit dir.',
      }
    },
  }
}
