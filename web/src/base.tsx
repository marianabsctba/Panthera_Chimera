import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { t } from './i18n'

let csrf = ''
export const porCsrf = (v: string) => { csrf = v }
export class Falha extends Error { constructor(m: string, public codigo: number) { super(m) } }

export async function api<T = any>(rota: string, metodo = 'GET', corpo?: unknown): Promise<T> {
  const form = corpo instanceof FormData
  const r = await fetch('/api' + rota, { method: metodo, headers: { 'x-csrf': csrf, ...(corpo && !form ? { 'content-type': 'application/json' } : {}) }, body: corpo ? (form ? corpo : JSON.stringify(corpo)) : undefined })
  const d = await r.json().catch(() => null)
  if (!r.ok) {
    if (r.status === 401 && rota !== '/entrar' && rota !== '/eu') dispatchEvent(new Event('sessao'))
    throw new Falha(typeof d?.detail === 'string' ? d.detail : Array.isArray(d?.detail) ? d.detail.map((x: any) => `${x.loc?.at(-1)}: ${x.msg}`).join('. ') : `Erro ${r.status}`, r.status)
  }
  return d
}

/** Busca dados e, se pedido, atualiza de tempos em tempos enquanto a aba está visível. */
export function useDados<T = any>(rota: string | null, cada = 0) {
  const [dados, por] = useState<T | null>(null)
  const [erro, porErro] = useState('')
  const vez = useRef(0)
  const recarregar = useCallback(async () => {
    if (!rota) return
    const n = ++vez.current
    try { const d = await api<T>(rota); if (n === vez.current) { por(d); porErro('') } } catch (e) { if (n === vez.current) porErro((e as Error).message) }
  }, [rota])
  useEffect(() => {
    por(null); porErro(''); recarregar()
    const i = cada ? setInterval(() => { if (!document.hidden) recarregar() }, cada) : 0
    return () => { vez.current++; clearInterval(i) }
  }, [recarregar, cada])
  return { dados, erro, recarregar }
}

/** Executa uma ação, mostra o resultado e evita clique duplo. */
export function useAcao() {
  const [aviso, por] = useState<{ texto: string; ruim: boolean } | null>(null)
  const [ocupado, porOcupado] = useState(false)
  const fazer = async (f: () => Promise<unknown>, ok = '') => {
    if (ocupado) return false
    porOcupado(true); por(null)
    try { await f(); if (ok) por({ texto: ok, ruim: false }); return true } catch (e) { por({ texto: (e as Error).message, ruim: true }); return false } finally { porOcupado(false) }
  }
  return { fazer, ocupado, aviso: aviso && <p role={aviso.ruim ? 'alert' : 'status'} className={aviso.ruim ? 'aviso ruim' : 'aviso'}>{aviso.texto}</p> }
}

export const Painel = ({ titulo, lado, children }: { titulo?: string; lado?: ReactNode; children: ReactNode }) => (
  <section className="painel">{(titulo || lado) && <header><h2>{titulo}</h2><div className="lado">{lado}</div></header>}{children}</section>
)

export interface Campo { nome: string; rotulo: string; tipo?: string; opcoes?: [string, string][]; valor?: string | number | boolean; opcional?: boolean; largo?: boolean }

export function Formulario({ campos, botao, enviar, limpar = true }: { campos: Campo[]; botao: string; enviar: (v: Record<string, any>, f: FormData) => Promise<unknown>; limpar?: boolean }) {
  const { fazer, ocupado, aviso } = useAcao()
  const ref = useRef<HTMLFormElement>(null)
  const mandar = async (e: FormEvent) => {
    e.preventDefault()
    const f = new FormData(ref.current!)
    const v: Record<string, any> = {}
    for (const c of campos) {
      const x = f.get(c.nome)
      v[c.nome] = c.tipo === 'checkbox' ? x !== null : c.tipo === 'number' ? (x === '' ? undefined : Number(x)) : c.tipo === 'datetime-local' ? (x ? new Date(String(x)).toISOString() : '') : x
    }
    if (await fazer(() => enviar(v, f)) && limpar) ref.current?.reset()
  }
  return (
    <form ref={ref} onSubmit={mandar} className="form">
      {campos.map(c => (
        <label key={c.nome} className={(c.tipo === 'checkbox' ? 'marca ' : '') + (c.largo || c.tipo === 'textarea' ? 'largo' : '')}>
          <span>{t(c.rotulo)}</span>
          {c.opcoes ? <select name={c.nome} defaultValue={c.valor as string}>{c.opcoes.map(([v, r]) => <option key={v} value={v}>{t(r)}</option>)}</select>
            : c.tipo === 'textarea' ? <textarea name={c.nome} rows={3} required={!c.opcional} defaultValue={c.valor as string} />
              : c.tipo === 'checkbox' ? <input type="checkbox" name={c.nome} defaultChecked={!!c.valor} />
                : <input name={c.nome} type={c.tipo ?? 'text'} step={c.tipo === 'number' ? 'any' : undefined} required={!c.opcional} defaultValue={c.valor as string} autoComplete={c.tipo === 'password' ? 'current-password' : 'off'} />}
        </label>
      ))}
      <button className="forte" disabled={ocupado}>{t(botao)}</button>
      {aviso}
    </form>
  )
}

export function Tabela<T extends Record<string, any>>({ linhas, colunas, aoClicar, erro }: { linhas: T[] | null; colunas: [string, (x: T) => ReactNode, string?][]; aoClicar?: (x: T) => void; erro?: string }) {
  if (erro) return <p role="alert" className="aviso ruim">{erro}</p>
  if (!linhas) return <p className="vazio">{t('Carregando...')}</p>
  if (!linhas.length) return <p className="vazio">{t('Nenhum registro.')}</p>
  return (
    <div className="rolagem"><table><thead><tr>{colunas.map(([c]) => <th key={c} scope="col">{t(c)}</th>)}</tr></thead>
      <tbody>{linhas.map((x, i) => (
        <tr key={x.id ?? i}>{colunas.map(([c, f, cl], j) => <td key={c} className={cl}>{j === 0 && aoClicar ? <button className="link" onClick={() => aoClicar(x)}>{f(x)}</button> : f(x)}</td>)}</tr>
      ))}</tbody></table></div>
  )
}

export const SEV: Record<string, string> = { critica: 'crítica', alta: 'alta', media: 'média', baixa: 'baixa', info: 'info' }
export const EST: Record<string, string> = { hipotese: 'hipótese', suspeita: 'suspeita', validado: 'validado', falso_positivo: 'falso positivo', corrigido: 'corrigido' }
export const Sev = ({ v }: { v: string }) => <span className={'sev ' + v}>{t(SEV[v] ?? v)}</span>
export const Est = ({ v }: { v: string }) => <span className={'est ' + v}>{t(EST[v] ?? v)}</span>

export function Gaveta({ titulo, fechar, children }: { titulo: string; fechar: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => { ref.current?.showModal() }, [])
  return <dialog ref={ref} className="gaveta" onClose={fechar} aria-label={titulo}><header><h2>{titulo}</h2><button onClick={() => ref.current?.close()}>{t('Fechar')}</button></header>{children}</dialog>
}
export const pos = (rota: string, corpo?: unknown) => api(rota, 'POST', corpo ?? {})
