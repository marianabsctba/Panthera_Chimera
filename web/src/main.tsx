import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { api, Formulario, porCsrf, pos, useAcao, useDados } from './base'
import { TelaGrafo } from './grafo'
import { lingua, t, trocarLingua } from './i18n'
import { Achados, Agentes, Ativos, Avaliacoes, Conta, Eficiencia, Escopo, Evidencias, Linha, Modelos, Pessoas, Projeto, Relatorios, Retestes, Testes, type Eu } from './telas'
import './estilo.css'

const DO_PROJETO: [string, string, (p: { pid: string; eu: Eu }) => any][] = [['achados', 'Achados', Achados], ['ativos', 'Ativos', Ativos], ['grafo', 'Conhecimento', TelaGrafo], ['evidencias', 'Evidências', Evidencias], ['testes', 'Testes e aprovações', Testes], ['agentes', 'Agentes', Agentes],
  ['retestes', 'Retestes', Retestes], ['relatorios', 'Relatórios', Relatorios], ['linha', 'Linha do tempo', Linha], ['escopo', 'Escopo', Escopo], ['projeto', 'Projeto', Projeto]]

const lerRota = () => location.hash.slice(2).split('/').filter(Boolean)

function App() {
  const [eu, porEu] = useState<Eu | null | undefined>(undefined), [rota, porRota] = useState(lerRota), [, redesenhar] = useState(0)
  const carregar = () => api<Eu>('/eu').then(u => { porCsrf(u.csrf); porEu(u) }).catch(() => porEu(null))
  useEffect(() => {
    carregar()
    const r = () => { porRota(lerRota()); scrollTo(0, 0) }, s = () => porEu(null)
    addEventListener('hashchange', r); addEventListener('sessao', s)
    return () => { removeEventListener('hashchange', r); removeEventListener('sessao', s) }
  }, [])
  const mudarLingua = () => { trocarLingua(); document.documentElement.lang = lingua === 'pt' ? 'pt-BR' : 'en'; redesenhar(x => x + 1) }
  const idioma = <button className="idioma" onClick={mudarLingua} aria-label={lingua === 'pt' ? 'Switch to English' : 'Mudar para português'}>{lingua === 'pt' ? 'EN' : 'PT'}</button>
  if (eu === undefined) return null
  if (!eu) return <Entrada pronto={carregar} idioma={idioma} />
  return <Casa key={lingua} eu={eu} rota={rota} idioma={idioma} recarregar={carregar} />
}

function Casa({ eu, rota, idioma, recarregar }: { eu: Eu; rota: string[]; idioma: any; recarregar: () => void }) {
  const parada = useDados<{ ligado: boolean }>('/parada', 5000), pid = rota[0] === 'p' ? rota[1] : '', proj = useDados<any>(pid ? `/projetos/${pid}` : null, 6000), ac = useAcao()
  const aba = rota[2] ?? 'achados', tem = (p: string) => eu.permissoes.includes(p), ir = (r: string) => { location.hash = '/' + r }
  const Tela = DO_PROJETO.find(x => x[0] === aba)?.[2] ?? Achados
  const geral: [string, string][] = [['', 'Avaliações'], ['eficiencia', 'Eficiência'], ...(tem('administrar') ? [['modelos', 'Modelos de IA'], ['pessoas', 'Pessoas']] as [string, string][] : []), ['conta', 'Minha conta']]
  const titulo = pid ? proj.dados?.nome ?? '' : t(geral.find(g => g[0] === (rota[0] ?? ''))?.[1] ?? 'Avaliações')
  const link = (r: string, n: string, ativo: boolean) => <a key={r} href={'#/' + r} aria-current={ativo ? 'page' : undefined}>{t(n)}</a>
  return <><header className="barra"><a className="marca" href="#/"><img src="/pantera.webp" alt="" width="34" height="34" />Panthera Chimera</a><div className="botoes">{idioma}
      {tem('parar') && parada.dados && <button className="perigo" disabled={ac.ocupado} onClick={() => ac.fazer(async () => { await pos('/parada', { ligado: !parada.dados!.ligado }); await parada.recarregar() })}>{t(parada.dados.ligado ? 'Religar' : 'Parar tudo')}</button>}
      <button onClick={() => pos('/sair').finally(recarregar)}>{t('Sair')}</button></div></header>
  <div className="casa"><nav aria-label="Menu">
      <div className="menu">{geral.map(([r, n]) => link(r, n, !pid && (rota[0] ?? '') === r))}</div>
      {pid && <><p className="grupo">{proj.dados?.nome}</p><div className="menu">{DO_PROJETO.map(([r, n]) => link(`p/${pid}/${r}`, n, aba === r))}</div></>}<p className="assinatura">Powered by <b>Mariana BS</b></p></nav>
    <main><header className="topo"><div><h1>{titulo}</h1>{pid && <p className="fraco">{proj.dados?.cliente_nome}</p>}</div><div className="botoes">{pid && tem('parar') && proj.dados && <button className={proj.dados.parado ? 'forte' : ''} disabled={ac.ocupado} onClick={() => ac.fazer(async () => { await pos(`/projetos/${pid}/parar`, { ligado: !proj.dados.parado }); await proj.recarregar() })}>{t(proj.dados.parado ? 'Religar' : 'Parar projeto')}</button>}</div></header>
      {ac.aviso}{parada.dados?.ligado && <p role="alert" className="aviso ruim">{t('Plataforma parada')}</p>}{proj.erro && <p role="alert" className="aviso ruim">{proj.erro}</p>}
      {pid ? <Tela key={pid + aba} pid={pid} eu={eu} /> : rota[0] === 'eficiencia' ? <Eficiencia /> : rota[0] === 'modelos' && tem('administrar') ? <Modelos /> : rota[0] === 'pessoas' && tem('administrar') ? <Pessoas eu={eu} /> : rota[0] === 'conta' ? <Conta eu={eu} recarregar={recarregar} /> : <Avaliacoes eu={eu} abrir={id => ir(`p/${id}/escopo`)} />}
    </main></div></>
}

function Entrada({ pronto, idioma }: { pronto: () => void; idioma: any }) {
  const { dados, recarregar } = useDados<{ primeiro_acesso: boolean }>('/estado')
  if (!dados) return null
  return <div className="entrada"><div className="cartao"><img src="/pantera.webp" alt="" width="128" height="128" /><h1>Panthera Chimera</h1>
    {dados.primeiro_acesso ? <><h2>{t('Primeiro acesso')}</h2><Formulario key="p" botao="Criar administrador" enviar={async v => { await pos('/primeiro-acesso', v); await recarregar() }} campos={[{ nome: 'codigo', rotulo: 'Código mostrado no terminal' }, { nome: 'nome', rotulo: 'Nome' }, { nome: 'login', rotulo: 'Login' }, { nome: 'senha', rotulo: 'Senha', tipo: 'password' }]} /></>
      : <Formulario key="e" botao="Entrar" enviar={async v => { await pos('/entrar', v); pronto() }} campos={[{ nome: 'login', rotulo: 'Login' }, { nome: 'senha', rotulo: 'Senha', tipo: 'password' }, { nome: 'codigo', rotulo: 'Código do MFA, se ativo', opcional: true }]} />}{idioma}</div></div>
}

document.documentElement.lang = lingua === 'pt' ? 'pt-BR' : 'en'
createRoot(document.getElementById('raiz')!).render(<App />)
