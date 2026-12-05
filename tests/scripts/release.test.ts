import { describe, it, expect, beforeEach } from 'vitest'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
// @ts-expect-error — script .mjs sem tipos
import {
  nextVersion,
  pickVersion,
  isBurnedVersion,
  hasPublishLifecycle,
  parseOtp,
  parseJsonOutput,
  parseVersionArg,
  readVersion,
  writeVersion,
  snapshot,
  restore,
} from '../../scripts/release.mjs'

describe('nextVersion', () => {
  it('patch, minor, major e versão exata', () => {
    expect(nextVersion('1.0.1')).toBe('1.0.2')
    expect(nextVersion('1.0.1', 'minor')).toBe('1.1.0')
    expect(nextVersion('1.0.1', 'major')).toBe('2.0.0')
    expect(nextVersion('1.0.1', '3.2.1')).toBe('3.2.1')
  })

  it('recusa argumento e versão atual inválidos', () => {
    expect(() => nextVersion('1.0.1', 'beta')).toThrow(/argumento inválido/)
    expect(() => nextVersion('1.0')).toThrow(/versão atual inválida/)
  })
})

describe('writeVersion', () => {
  let root: string
  const pkg = '{\n  "name": "x",\n  "version": "1.0.1",\n  "dependencies": { "y": "1.0.0" }\n}\n'
  const lock = { name: 'x', version: '1.0.1', lockfileVersion: 3, packages: { '': { name: 'x', version: '1.0.1' } } }

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'release-'))
    writeFileSync(join(root, 'package.json'), pkg)
    writeFileSync(join(root, 'package-lock.json'), `${JSON.stringify(lock, null, 2)}\n`)
  })

  it('sobe package.json e as duas versões do lock, sem mexer em dependência', () => {
    expect(writeVersion(root, '1.0.2')).toEqual(['package.json', 'package-lock.json'])
    expect(readVersion(root)).toBe('1.0.2')
    expect(readFileSync(join(root, 'package.json'), 'utf8')).toContain('"y": "1.0.0"')
    const out = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'))
    expect(out.version).toBe('1.0.2')
    expect(out.packages[''].version).toBe('1.0.2')
  })

  it('versão inválida não escreve nada', () => {
    expect(() => writeVersion(root, 'x')).toThrow(/versão inválida/)
    expect(readVersion(root)).toBe('1.0.1')
  })
})

describe('pickVersion', () => {
  it('parte da maior entre a local e as publicadas', () => {
    expect(pickVersion('1.0.2', ['1.0.0'])).toBe('1.0.3')
    expect(pickVersion('1.0.0', ['1.0.0', '1.0.5'])).toBe('1.0.6')
    expect(pickVersion('1.0.2', ['1.0.0'], 'minor')).toBe('1.1.0')
  })

  it('versão exata não pode já estar publicada', () => {
    expect(pickVersion('1.0.2', ['1.0.0'], '1.2.0')).toBe('1.2.0')
    expect(() => pickVersion('1.0.2', ['1.0.0'], '1.0.0')).toThrow(/já está publicada/)
  })
})

describe('isBurnedVersion', () => {
  it('reconhece o 409 de número queimado (05/12/2026, 1.0.2)', () => {
    expect(
      isBurnedVersion('npm error code E409\nnpm error 409 Conflict - Cannot publish over previously staged version "1.0.2".'),
    ).toBe(true)
  })

  it('login e outras falhas não contam', () => {
    expect(isBurnedVersion('npm error code E401 Unauthorized')).toBe(false)
    expect(isBurnedVersion('npm error code E404 Not Found')).toBe(false)
  })
})

describe('snapshot/restore', () => {
  it('desfaz o bump', () => {
    const root = mkdtempSync(join(tmpdir(), 'release-'))
    writeFileSync(join(root, 'package.json'), '{\n  "version": "1.0.1"\n}\n')
    const antes = snapshot(root)
    writeVersion(root, '9.9.9')
    restore(antes)
    expect(readVersion(root)).toBe('1.0.1')
  })
})

describe('hasPublishLifecycle', () => {
  it('acusa o script "publish" que reexecuta o npm publish', () => {
    expect(hasPublishLifecycle({ scripts: { publish: 'npm publish --access public' } })).toBe(true)
    expect(hasPublishLifecycle({ scripts: { release: 'node scripts/release.mjs' } })).toBe(false)
  })

  it('o package.json deste repo não tem esse script', async () => {
    const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'))
    expect(hasPublishLifecycle(pkg)).toBe(false)
  })
})

describe('argumentos', () => {
  it('--otp nas duas formas, sem confundir com a versão', () => {
    expect(parseOtp(['--otp=123456'])).toBe('123456')
    expect(parseOtp(['minor', '--otp', '654321'])).toBe('654321')
    expect(parseOtp(['patch'])).toBeUndefined()
    expect(parseVersionArg(['--otp', '654321', 'minor'])).toBe('minor')
    expect(parseVersionArg(['--otp=123456'])).toBeUndefined()
  })

  it('código que não é numérico é recusado', () => {
    expect(() => parseOtp(['--otp=abc'])).toThrow(/--otp inválido/)
    expect(() => parseOtp(['--otp'])).toThrow(/--otp inválido/)
  })
})

describe('parseJsonOutput', () => {
  it('ignora a linha do debugger do VS Code em volta do JSON (05/12/2026)', () => {
    const out = 'Debugger attached.\n[\n  "1.0.0",\n  "1.0.2"\n]\nWaiting for the debugger to disconnect...\n'
    expect(parseJsonOutput(out, [])).toEqual(['1.0.0', '1.0.2'])
  })

  it('JSON limpo, vazio e lixo', () => {
    expect(parseJsonOutput('{"latest":"1.0.2"}', {})).toEqual({ latest: '1.0.2' })
    expect(parseJsonOutput('  ', [])).toEqual([])
    expect(() => parseJsonOutput('sem json', [])).toThrow(/não é JSON/)
  })
})
