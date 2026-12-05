import { describe, it, expect, vi } from 'vitest'
import { SessionRecord } from '../../src/protocol/session-record.js'

// O fork imprimia `console.warn('Session already closed', session)` — a sessão inteira, com
// root/chain keys, ia para o log de erro de produção. Fechar/abrir de novo é fluxo normal.
describe('SessionRecord — fechar/abrir sessão não escreve no console', () => {
  it('fechar uma sessão já fechada é silencioso e não muda nada', () => {
    const spies = (['log', 'info', 'warn', 'error'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => {}))
    const record = new SessionRecord()
    const session = { indexInfo: { closed: 123 } } as never
    record.closeSession(session)
    record.openSession(session)
    record.openSession(session)
    for (const s of spies) expect(s).not.toHaveBeenCalled()
    spies.forEach((s) => s.mockRestore())
  })
})
