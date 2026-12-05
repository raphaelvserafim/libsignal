#!/usr/bin/env node
/**
 * Release do @raphaelvserafim/libsignal: sobe a versão e publica no npm.
 *
 *   npm run release              próxima patch e publica
 *   npm run release minor        próxima minor e publica
 *   npm run release major        próxima major e publica
 *   npm run release 1.4.0        versão exata e publica
 *   npm run release -- --no-publish [patch|minor|major|x.y.z]   só sobe a versão
 *
 * 2FA: o `npm publish` e o `npm dist-tag` rodam interativos. O npm mostra
 * "Authenticate your account at: <link> / Press ENTER to open in the browser" — aperte
 * ENTER, confirme no navegador e o script segue sozinho. (Quem usa app autenticador pode
 * passar `-- --otp=123456` no lugar.)
 *
 * Passos:
 *  1. confere o login (`npm whoami`) antes de mexer em qualquer arquivo;
 *  2. a versão nova fica acima da local E da maior já publicada;
 *  3. escreve package.json + package-lock.json e roda `npm publish --access=public`
 *     (o `prepublishOnly` faz clean + build + testes);
 *  4. número "previously staged" (409: tentativa anterior que queimou o número sem
 *     publicar) → sobe a patch e tenta de novo, até MAX_TENTATIVAS;
 *  5. qualquer outra falha devolve package.json e lock como estavam.
 *
 * Depois de publicar, espera o registro mostrar a versão (o npm processa em segundo plano,
 * leva alguns minutos) e confere que a dist-tag `latest` aponta para ela.
 *
 * Não commita nem cria tag.
 *
 * NÃO declare um script chamado "publish" no package.json: o npm o executa no fim de todo
 * `npm publish`, e um `"publish": "npm publish …"` sobe a mesma versão duas vezes — a
 * segunda leva 409 e o release inteiro falha (05/12/2026: no whatsapp-binary, 1.0.3–1.0.7 subiram assim).
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SEMVER = /^(\d+)\.(\d+)\.(\d+)$/
const PKG_VERSION = /^(\s*"version"\s*:\s*")(\d+\.\d+\.\d+)(")/m
const MAX_TENTATIVAS = 5

/** Próxima versão a partir da atual. `arg` é patch (padrão), minor, major ou um x.y.z. */
export function nextVersion(current, arg = 'patch') {
  const parsed = SEMVER.exec(current)
  if (!parsed) throw new Error(`versão atual inválida: "${current}" (esperado x.y.z)`)
  const [major, minor, patch] = parsed.slice(1).map(Number)

  if (SEMVER.test(arg)) return arg
  if (arg === 'patch') return `${major}.${minor}.${patch + 1}`
  if (arg === 'minor') return `${major}.${minor + 1}.0`
  if (arg === 'major') return `${major + 1}.0.0`
  throw new Error(`argumento inválido: "${arg}" (use patch, minor, major ou uma versão x.y.z)`)
}

/** Compara x.y.z: negativo se a < b, zero se iguais, positivo se a > b. */
export function compareVersions(a, b) {
  const pa = a.split('.').map(Number)
  const pb = b.split('.').map(Number)
  for (let i = 0; i < 3; i++) if (pa[i] !== pb[i]) return pa[i] - pb[i]
  return 0
}

/**
 * Versão a publicar: o bump parte da maior entre a local e as já publicadas, para não
 * repetir número que existe no registro. Versão exata pedida não é alterada, mas não pode
 * já estar publicada.
 */
export function pickVersion(local, published, arg = 'patch') {
  if (SEMVER.test(arg)) {
    if (published.includes(arg)) throw new Error(`a versão ${arg} já está publicada`)
    return arg
  }
  const base = [local, ...published.filter((v) => SEMVER.test(v))].sort(compareVersions).at(-1)
  return nextVersion(base, arg)
}

/** O registro recusou porque o número foi queimado por uma publicação que não concluiu. */
export function isBurnedVersion(output) {
  return /E409|previously staged|cannot publish over (the )?previously published/i.test(output)
}

/** Versão atual do `package.json`. */
export function readVersion(root) {
  const text = readFileSync(join(root, 'package.json'), 'utf8')
  const found = PKG_VERSION.exec(text)
  if (!found) throw new Error('não encontrei a linha "version" no package.json')
  return found[2]
}

/** Conteúdo atual de package.json e lock, para desfazer o bump se a publicação falhar. */
export function snapshot(root) {
  const files = {}
  for (const file of ['package.json', 'package-lock.json']) {
    const path = join(root, file)
    if (existsSync(path)) files[path] = readFileSync(path, 'utf8')
  }
  return files
}

export function restore(files) {
  for (const [path, text] of Object.entries(files)) writeFileSync(path, text)
}

/**
 * Escreve `version` no package.json (por regex, sem reformatar) e no lock. Valida tudo
 * antes de escrever qualquer arquivo: formato inesperado aborta sem deixar metade bumpada.
 */
export function writeVersion(root, version) {
  if (!SEMVER.test(version)) throw new Error(`versão inválida: "${version}" (esperado x.y.z)`)

  const pkgPath = join(root, 'package.json')
  const pkgText = readFileSync(pkgPath, 'utf8')
  if (!PKG_VERSION.test(pkgText)) throw new Error('não encontrei a linha "version" no package.json')

  const lockPath = join(root, 'package-lock.json')
  let lock
  if (existsSync(lockPath)) {
    lock = JSON.parse(readFileSync(lockPath, 'utf8'))
    if (!lock.packages?.['']) throw new Error('package-lock.json sem o pacote raiz (packages[""])')
  }

  writeFileSync(pkgPath, pkgText.replace(PKG_VERSION, `$1${version}$3`))
  const files = ['package.json']
  if (lock) {
    lock.version = version
    lock.packages[''].version = version
    writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`)
    files.push('package-lock.json')
  }
  return files
}

/**
 * Roda o npm INTERATIVO: stdin e stdout são o terminal (o prompt de autenticação no
 * navegador precisa disso — capturado, o link só aparecia no fim e a publicação ficava
 * "staged"), e o stderr é repassado ao vivo E guardado para ler o código do erro.
 */
function npmInteractive(root, args) {
  return new Promise((resolve) => {
    const child = spawn('npm', args, { cwd: root, stdio: ['inherit', 'inherit', 'pipe'] })
    let err = ''
    child.stderr.on('data', (chunk) => {
      process.stderr.write(chunk)
      err += chunk
    })
    child.on('close', (code) => resolve({ status: code ?? 1, stdout: '', out: err }))
    child.on('error', (e) => resolve({ status: 1, stdout: '', out: String(e) }))
  })
}

/** Roda o npm capturando a saída (consultas: whoami, view). */
function npm(root, args, { quiet = false } = {}) {
  const r = spawnSync('npm', args, { cwd: root, encoding: 'utf8', stdio: ['inherit', 'pipe', 'pipe'] })
  if (!quiet) {
    if (r.stdout) process.stdout.write(r.stdout)
    if (r.stderr) process.stderr.write(r.stderr)
  }
  // `stdout` à parte: o JSON do `npm view` sai só nele. O stderr carrega ruído de fora do
  // npm — o auto-attach do VS Code escreve "Debugger attached." em todo processo node.
  return { status: r.status ?? 1, stdout: r.stdout ?? '', out: `${r.stdout ?? ''}\n${r.stderr ?? ''}` }
}

/**
 * JSON da saída do npm. Vazio vira `fallback`; texto antes/depois do JSON (aviso, linha de
 * debugger) é descartado pegando do primeiro `[`/`{` ao último `]`/`}`.
 */
export function parseJsonOutput(text, fallback) {
  const t = (text ?? '').trim()
  if (!t) return fallback
  try {
    return JSON.parse(t)
  } catch {
    const start = t.search(/[[{]/)
    const end = Math.max(t.lastIndexOf(']'), t.lastIndexOf('}'))
    if (start === -1 || end < start) throw new Error(`saída do npm não é JSON: ${t.slice(0, 200)}`)
    return JSON.parse(t.slice(start, end + 1))
  }
}

function publishedVersions(root, name) {
  const r = npm(root, ['view', name, 'versions', '--json'], { quiet: true })
  if (r.status !== 0) {
    // Pacote ainda não publicado: o registro responde 404.
    if (/E404/.test(r.out)) return []
    throw new Error(`não consegui ler as versões publicadas de ${name}:\n${r.out.trim()}`)
  }
  const parsed = parseJsonOutput(r.stdout, [])
  return Array.isArray(parsed) ? parsed : [parsed]
}

/** `--otp=123456` (ou `--otp 123456`) da linha de comando; undefined sem ele. */
export function parseOtp(argv) {
  const i = argv.findIndex((a) => a === '--otp' || a.startsWith('--otp='))
  if (i === -1) return undefined
  const otp = argv[i].includes('=') ? argv[i].split('=')[1] : argv[i + 1]
  if (!/^\d{6,8}$/.test(otp ?? '')) throw new Error(`--otp inválido: "${otp ?? ''}" (esperado o código numérico do 2FA)`)
  return otp
}

/** Argumento de versão (patch/minor/major/x.y.z), ignorando flags e o valor de `--otp 123456`. */
export function parseVersionArg(argv) {
  return argv.find((a, i) => !a.startsWith('--') && argv[i - 1] !== '--otp')
}

/** Script "publish" no package.json roda de novo o `npm publish` (ver o cabeçalho). */
export function hasPublishLifecycle(pkg) {
  return typeof pkg?.scripts?.publish === 'string'
}

/** Espera `ms` milissegundos. */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

/** Quanto esperar o registro mostrar a versão nova ("being processed and may take a few minutes"). */
const ESPERA_REGISTRO_MS = Number(process.env.RELEASE_WAIT_MS) || 5 * 60_000
const INTERVALO_REGISTRO_MS = 15_000

/**
 * Confere no registro que `version` saiu e que a `latest` aponta para ela.
 *
 * O npm processa a publicação de forma assíncrona: o `+ pacote@x` volta na hora, mas a
 * versão leva minutos para aparecer no `npm view`. Conferir na hora dava falso "staged"
 * (05/12/2026, 1.0.8), então aqui consulta de tempos em tempos até ESPERA_REGISTRO_MS.
 */
async function confirmPublished(root, name, version, otp) {
  const limite = Date.now() + ESPERA_REGISTRO_MS
  let visivel = publishedVersions(root, name).includes(version)
  if (!visivel) console.log(`\naguardando o registro processar ${version} (até ${ESPERA_REGISTRO_MS / 60_000} min)…`)
  while (!visivel && Date.now() < limite) {
    await sleep(INTERVALO_REGISTRO_MS)
    visivel = publishedVersions(root, name).includes(version)
  }
  if (!visivel) {
    console.warn(
      `\n${name}@${version} foi aceita mas ainda não aparece no registro. Confira daqui a pouco com ` +
        `\`npm view ${name} dist-tags\`; se a latest não for ${version}, rode \`npm dist-tag add ${name}@${version} latest\`.`,
    )
    return
  }

  const tags = npm(root, ['view', name, 'dist-tags', '--json'], { quiet: true })
  const latest = tags.status === 0 ? parseJsonOutput(tags.stdout, {}).latest : undefined
  if (latest === version) {
    console.log(`no registro: ${name}@${version} (latest)`)
    return
  }
  console.log(`latest estava em ${latest}; movendo para ${version}`)
  const r = await npmInteractive(root, ['dist-tag', 'add', `${name}@${version}`, 'latest', ...(otp ? [`--otp=${otp}`] : [])])
  if (r.status !== 0) {
    console.warn(`não consegui mover a latest: rode \`npm dist-tag add ${name}@${version} latest\`.`)
  }
}

async function main(argv) {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..')
  const noPublish = argv.includes('--no-publish')
  if (hasPublishLifecycle(JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')))) {
    throw new Error(
      'o package.json declara o script "publish": o npm o roda no fim do `npm publish` e a mesma ' +
        'versão sobe duas vezes (409). Remova esse script e repita.',
    )
  }
  const arg = parseVersionArg(argv)
  const otp = parseOtp(argv)
  const name = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).name
  const local = readVersion(root)

  if (noPublish) {
    const version = nextVersion(local, arg)
    writeVersion(root, version)
    console.log(`${local} → ${version} (sem publicar)`)
    return
  }

  const who = npm(root, ['whoami'], { quiet: true })
  if (who.status !== 0) throw new Error('npm sem login (whoami falhou). Rode `npm login` e repita.')
  console.log(`npm: ${who.stdout.trim()}`)

  const published = publishedVersions(root, name)
  const original = snapshot(root)
  let version = pickVersion(local, published, arg)

  for (let tentativa = 1; tentativa <= MAX_TENTATIVAS; tentativa++) {
    writeVersion(root, version)
    console.log(`\n${name}: ${local} → ${version} (tentativa ${tentativa}/${MAX_TENTATIVAS})`)

    console.log('(se aparecer o link de autenticação: ENTER, confirme no navegador e volte aqui)\n')
    const r = await npmInteractive(root, ['publish', '--access=public', ...(otp ? [`--otp=${otp}`] : [])])
    if (r.status === 0) {
      console.log(`\npublicado ${name}@${version}`)
      await confirmPublished(root, name, version, otp)
      return
    }
    if (/EOTP/.test(r.out)) {
      restore(original)
      throw new Error('o npm pediu o 2FA e não houve confirmação: rode de novo e confirme no navegador.')
    }
    if (!isBurnedVersion(r.out) || SEMVER.test(arg ?? '')) {
      restore(original)
      throw new Error(`publicação falhou; package.json e lock voltaram para ${local}.`)
    }
    console.warn(`\n${version} está queimada no registro (staged); tentando a próxima patch.`)
    version = nextVersion(version, 'patch')
  }

  restore(original)
  throw new Error(`${MAX_TENTATIVAS} números seguidos recusados; package.json e lock voltaram para ${local}.`)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch((error) => {
    console.error(`\nrelease: ${error.message}`)
    process.exitCode = 1
  })
}
