import {appRank, overlaps} from './appRules.mjs'

// Compare a prefix as a bit string. Avoid JS integer rounding for IPv6.
function ipBits(addr) {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(addr))
    return addr.split('.').map(x=>Number(x).toString(2).padStart(8,'0')).join('')
  if (!addr.includes(':')) return ''
  try {
    const parts = new URL('http://['+addr+']/').hostname.slice(1,-1).split('::')
    const head=parts[0]?parts[0].split(':'):[]
    const tail=parts[1]?parts[1].split(':'):[]
    return [...head,...Array(8-head.length-tail.length).fill('0'),...tail]
      .map(x=>parseInt(x,16).toString(2).padStart(16,'0')).join('')
  } catch { return '' }
}
export function parseRule(rule, index) {
  const host = rule.match.toLowerCase()
  const [addr, bits] = host.split('/')
  const number = ipBits(addr)
  const ip = !!number
  const prefix = ip ? Number(bits ?? number.length) : null
  const mask = host.startsWith('*.')
  const suffix = mask ? host.slice(2) : host
  const specificity = prefix !== null && prefix < number.length ? prefix : mask ? suffix.split('.').length : 256
  const tier = host ? specificity + (rule.app ? 257 : 0) : -1
  const priority = tier * 10 + 2 * appRank(rule) + Number(!!rule.port)
  return {
    ...rule,
    index,
    host,
    ip,
    prefix,
    number,
    mask,
    suffix,
    priority: priority*2 + Number(!!rule.protocol),
    type: !host ? 'Любой адрес' : bits ? 'Подсети' : ip ? 'IP-адреса' : mask ? 'Маски' : 'Домены',
    links: [],
  }
}
function contains(a, b) {
  if (!a.host) return true
  if (a.ip !== b.ip) return false
  if (a.ip)
    return (
      a.prefix <= b.prefix &&
      a.number.length===b.number.length && a.number.slice(0,a.prefix)===b.number.slice(0,a.prefix)
    )
  return a.host === b.host || (a.mask && b.suffix.endsWith('.' + a.suffix))
}
const privateRanges = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']
  .map((match) => parseRule({ match }))

// Only label destinations wholly inside a private range. DNS is checked at connection time.
export function privateDestination(match) {
  const rule = parseRule({ match: match.trim() })
  return rule.ip && privateRanges.some((range) => contains(range, rule))
}

export function describe(rules) {
  const result = rules.map(parseRule)
  for (const a of result) {
    const family = result.filter(
      (b) =>
        b.ip === a.ip && (b.ip ? contains(b, a) : b.suffix === a.suffix || a.suffix.endsWith('.' + b.suffix)),
    )
    const parent = family.sort((x, y) => (x.ip ? x.prefix - y.prefix : x.suffix.length - y.suffix.length))[0]
    a.family = !a.host ? 'Любой адрес' : a.ip ? parent.host : parent.suffix
    for (const b of result) {
      if (a === b || a.disabled || b.disabled || (a.device && b.device && a.device !== b.device)) continue
      if (a.protocol && b.protocol && a.protocol!==b.protocol) continue
      if (!overlaps(a,b) || (a.port && b.port && a.port !== b.port)) continue
      if (!contains(a, b) && !contains(b, a)) continue
      const delta = Number(!!a.host) - Number(!!b.host) ||
        Number(!!a.device) - Number(!!b.device) || a.priority - b.priority
      a.links.push({ index: b.index, kind: delta === 0 ? 'conflict' : delta > 0 ? 'parent' : 'child' })
    }
    a.conflict = a.links.some((x) => x.kind === 'conflict')
  }
  return result
}

// Keep the wire format compatible with installed clients. A leading dot is
// the editor spelling of a suffix, never a request to include the apex.
export function displayMatch(value) {
  return value.replace(/^\*\./, '.')
}

export function isDomain(value) {
  const host = value.trim()
  return host.length <= 253 && host.includes('.') && !ipBits(host) &&
    host.split('.').every(label => /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
}

function pairKey(rule) {
  return JSON.stringify([rule.device || '', rule.app || '', rule.appMatch || null, rule.port || 0, rule.protocol || '',
    rule.ruleGroup || '', rule.localInterface || '', rule.directStep?.position, rule.directStep?.interface, rule.via, rule.fallbackGroups || [], !!rule.disabled, displayMatch(rule.match).replace(/^\./, '').toLowerCase()])
}

// Preserve both source positions and log labels, even for non-adjacent pairs.
export function ruleRows(rules) {
  const masks = new Map()
  const pairs = new Map()
  rules.forEach((r, i) => {
    if (!r.match.startsWith('*.')) return
    const key = pairKey(r)
    if (!masks.has(key)) masks.set(key, [])
    masks.get(key).push(i)
  })
  rules.forEach((r, i) => {
    if (!isDomain(r.match)) return
    const j = masks.get(pairKey(r))?.shift()
    if (j !== undefined) {
      pairs.set(i, [i, j])
      pairs.set(j, [i, j])
    }
  })
  const rows = []
  rules.forEach((_, i) => {
    const sources = pairs.get(i) || [i]
    if (i !== Math.min(...sources)) return
    const r = rules[sources[0]]
    rows.push({ ...r, match: displayMatch(r.match), includeSubdomains: sources.length === 2, sources })
  })
  return rows
}

// Resolve overlaps before folding. A paired row has exact priority at its
// apex and suffix priority below it, including for more specific exceptions.
export function describeRows(rules) {
  const raw = describe(rules)
  const rows = ruleRows(rules)
  const owner = []
  rows.forEach((row, index) => row.sources.forEach(i => { owner[i] = index }))
  return rows.map((row, index) => {
    const links = new Map()
    for (const i of row.sources) {
      for (const link of raw[i].links) {
        const other = owner[link.index]
        if (other !== index && links.get(other) !== 'conflict') links.set(other, link.kind)
      }
    }
    const { family, type } = raw[row.sources[0]]
    return { ...row, index, family, type, conflict: row.sources.some(i => raw[i].conflict),
      links: Array.from(links, ([index, kind]) => ({ index, kind })) }
  })
}

export function saveRule(rules, sources, form) {
  const { includeSubdomains, anyAddress, appKind, private: legacyPrivate, ...fields } = form
  const host = anyAddress ? '' : displayMatch(fields.match.trim().toLowerCase())
  const match = host.startsWith('.') ? '*' + host : host
  if (fields.localInterface) {
    fields.via = ''
    delete fields.fallbackGroups
    delete fields.directStep
  }
  const updated = [{ ...fields, match, port: Number(fields.port || 0), app: fields.app?.trim() }]
  if (includeSubdomains && isDomain(host)) {
    updated.push({ ...updated[0], match: '*.' + host, name: rules[sources[1]]?.name ?? fields.name })
  }
  if (!sources.length) return [...rules, ...updated]
  return rules.flatMap((rule, i) => {
    const pos = sources.indexOf(i)
    if (pos < 0) return [rule]
    return sources.length === 1 ? updated : updated.slice(pos, pos + 1)
  })
}

function withApplication(r, destination) {
  return r.app ? r.app + ' → ' + destination : destination
}

// The editable grid has separate port, protocol and subdomain indicators.
export function ruleDestination(r) {
  return withApplication(r, displayMatch(r.match) || 'Любой адрес')
}

export function ruleTitle(r) {
  const host = r.match.includes(':') && r.port ? '[' + r.match + ']' : displayMatch(r.match)
  return withApplication(r, (host || 'Любой адрес') + (r.port ? ':' + r.port : '') +
    (r.includeSubdomains ? ' + поддомены' : '') + (r.protocol ? ' · ' + r.protocol.toUpperCase() : ''))
}
