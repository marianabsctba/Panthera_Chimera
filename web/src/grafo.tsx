import { useEffect, useMemo, useRef, useState } from 'react'
import { Painel, useDados } from './base'
import { num, t } from './i18n'

interface No { id: string; tipo: string; nome: string; chave: string; props: Record<string, any> }
interface Aresta { id: string; de: string; para: string; relacao: string; origem: string; confianca: number; criado: string }
const COR: Record<string, string> = { ip: '#e8e8ec', dominio: '#e8e8ec', servico: '#a9a9b4', aplicacao: '#8f8fd8', api: '#8f8fd8', dependencia: '#74747f', vulnerabilidade: '#ff33ae', configuracao: '#ad0d6f', hipotese: '#ffadde', evidencia: '#55555e', remediacao: '#7fd6ae', identidade: '#d8b26a' }
const L = 1000, A = 620

/** Disposição por forças, calculada uma vez. Mesmo grafo, mesma figura. */
function dispor(nos: No[], arestas: Aresta[]) {
  const p = new Map(nos.map((n, i) => { const a = i * 2.39996, r = 16 * Math.sqrt(i + 1); return [n.id, { x: L / 2 + r * Math.cos(a), y: A / 2 + r * Math.sin(a), dx: 0, dy: 0 }] }))
  const v = [...p.values()], k = Math.sqrt((L * A) / Math.max(1, nos.length)) * 0.62
  const voltas = nos.length > 200 ? 90 : 220
  for (let s = 0; s < voltas; s++) {
    for (let i = 0; i < v.length; i++) for (let j = i + 1; j < v.length; j++) {
      const dx = v[i].x - v[j].x || 0.01, dy = v[i].y - v[j].y || 0.01, d2 = dx * dx + dy * dy
      if (d2 > k * k * 9) continue // longe demais: sem repulsão, para grupos soltos não fugirem para os cantos
      const f = (k * k) / d2
      v[i].dx += dx * f; v[i].dy += dy * f; v[j].dx -= dx * f; v[j].dy -= dy * f
    }
    for (const a of arestas) {
      const x = p.get(a.de)!, y = p.get(a.para)!, dx = x.x - y.x, dy = x.y - y.y, f = Math.hypot(dx, dy) / k
      x.dx -= dx * f; x.dy -= dy * f; y.dx += dx * f; y.dy += dy * f
    }
    const q = 28 * (1 - s / voltas) + 0.5
    for (const n of v) {
      n.dx += (L / 2 - n.x) * 0.06; n.dy += (A / 2 - n.y) * 0.1
      const d = Math.hypot(n.dx, n.dy) || 1
      n.x += (n.dx / d) * Math.min(d, q); n.y += (n.dy / d) * Math.min(d, q); n.dx = n.dy = 0
    }
  }
  // As forças não respeitam o quadro: no fim, o desenho é encaixado nele, com folga à direita para os nomes.
  const xs = v.map(n => n.x), ys = v.map(n => n.y), x0 = Math.min(...xs), y0 = Math.min(...ys)
  const e = Math.min((L - 250) / (Math.max(...xs) - x0 || 1), (A - 70) / (Math.max(...ys) - y0 || 1), 2.5)
  const mx = (L - 200 - (Math.max(...xs) - x0) * e) / 2, my = (A - (Math.max(...ys) - y0) * e) / 2
  for (const n of v) { n.x = mx + (n.x - x0) * e; n.y = my + (n.y - y0) * e }
  return p
}

export function TelaGrafo({ pid }: { pid: string }) {
  const [centro, porCentro] = useState('')
  const { dados, erro } = useDados<{ nos: No[]; arestas: Aresta[]; total_nos?: number }>(`/projetos/${pid}/grafo${centro ? '?centro=' + centro : ''}`)
  const [vista, porVista] = useState({ x: 0, y: 0, z: 1 })
  const arrasto = useRef<{ x: number; y: number } | null>(null)
  const svg = useRef<SVGSVGElement>(null)
  const p = useMemo(() => (dados ? dispor(dados.nos, dados.arestas) : null), [dados])
  useEffect(() => porVista({ x: 0, y: 0, z: 1 }), [centro])
  useEffect(() => {
    const el = svg.current
    if (!el) return
    const roda = (e: WheelEvent) => { e.preventDefault(); porVista(v => ({ ...v, z: Math.min(5, Math.max(0.4, v.z * (e.deltaY < 0 ? 1.15 : 0.87))) })) }
    el.addEventListener('wheel', roda, { passive: false })
    return () => el.removeEventListener('wheel', roda)
  }, [p])
  const no = dados?.nos.find(n => n.id === centro)
  const nome = (id: string) => dados?.nos.find(n => n.id === id)?.nome ?? id
  return (
    <Painel titulo={t('Conhecimento')} lado={centro ? <button onClick={() => porCentro('')}>{t('Ver tudo')}</button> : <span className="fraco">{t('Clique em um nó para ver a vizinhança.')}</span>}>
      {erro && <p role="alert" className="aviso ruim">{erro}</p>}
      {dados && !dados.nos.length && <p className="vazio">{t('Nenhum registro.')}</p>}
      {!!dados?.nos.length && p && <>
        <svg ref={svg} className="grafo" viewBox={`0 0 ${L} ${A}`} role="group" aria-label={t('Conhecimento')}
          onPointerDown={e => { arrasto.current = { x: e.clientX, y: e.clientY } }} onPointerUp={() => { arrasto.current = null }} onPointerLeave={() => { arrasto.current = null }}
          onPointerMove={e => { const a = arrasto.current; if (!a) return; const s = L / e.currentTarget.clientWidth, dx = (e.clientX - a.x) * s, dy = (e.clientY - a.y) * s; arrasto.current = { x: e.clientX, y: e.clientY }; porVista(v => ({ ...v, x: v.x + dx, y: v.y + dy })) }}>
          <g transform={`translate(${vista.x + (L / 2) * (1 - vista.z)} ${vista.y + (A / 2) * (1 - vista.z)}) scale(${vista.z})`}>
            {dados.arestas.map(a => { const x = p.get(a.de)!, y = p.get(a.para)!; return <line key={a.id} x1={x.x} y1={x.y} x2={y.x} y2={y.y} stroke="#4a4a55" strokeWidth={0.6 + a.confianca} strokeDasharray={a.confianca < 0.7 ? '4 3' : undefined} /> })}
            {dados.nos.map(n => { const q = p.get(n.id)!; return (
              <g key={n.id} className="no" tabIndex={0} role="button" aria-label={`${t(n.tipo)}: ${n.nome}`} transform={`translate(${q.x} ${q.y})`} onClick={() => porCentro(n.id)} onKeyDown={e => { if (e.key === 'Enter') porCentro(n.id) }}>
                <circle r={n.id === centro ? 11 : 7} fill={COR[n.tipo] ?? '#999'} /><title>{n.nome}</title>
                {(dados.nos.length < 45 || n.id === centro || ['ip', 'dominio'].includes(n.tipo)) && <text x={11} y={4}>{n.nome.length > 34 ? n.nome.slice(0, 32) + '...' : n.nome}</text>}
              </g>) })}
          </g>
        </svg>
        <p className="legenda">{[...new Set(dados.nos.map(n => n.tipo))].map(x => <span key={x}><i style={{ background: COR[x] }} />{t(x)}</span>)}{dados.total_nos != null && dados.total_nos > dados.nos.length && <span>{dados.nos.length} / {dados.total_nos}</span>}</p>
        {no && <div className="detalhe"><h3>{no.nome}</h3><p className="fraco">{t(no.tipo)}</p><h4>{t('Relações')}</h4><ul>{dados.arestas.filter(a => a.de === centro || a.para === centro).map(a => <li key={a.id}>{nome(a.de)} <b>{a.relacao}</b> {nome(a.para)} <span className="fraco">{a.origem}, {t('confiança')} {num(a.confianca, 2)}</span></li>)}</ul></div>}
      </>}
    </Painel>
  )
}
