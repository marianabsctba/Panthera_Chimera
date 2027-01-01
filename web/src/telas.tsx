import { useState } from 'react'
import { api, Est, EST, Formulario, Gaveta, Painel, pos, Sev, SEV, Tabela, useAcao, useDados, type Campo } from './base'
import { data, num, t } from './i18n'

export interface Eu { id: string; login: string; nome: string; papel: string; mfa: number; csrf: string; permissoes: string[] }
type P = { pid: string; eu: Eu }
const pode = (eu: Eu, p: string) => eu.permissoes.includes(p)
const SITU: [string, string][] = [['rascunho', 'Rascunho'], ['ativo', 'Em andamento'], ['encerrado', 'Encerrado']]
const nomeSitu = (s: string) => t(SITU.find(x => x[0] === s)?.[1] ?? s)

export function Avaliacoes({ eu, abrir }: { eu: Eu; abrir: (id: string) => void }) {
  const ps = useDados<any[]>('/projetos', 8000), cs = useDados<any[]>('/clientes')
  const soma = (f: (p: any) => number) => num(ps.dados?.reduce((a, p) => a + f(p), 0))
  return <>
    <div className="numeros">
      <div><b>{num(ps.dados?.filter(p => p.situacao === 'ativo').length)}</b><span>{t('Em andamento')}</span></div>
      <div><b>{soma(p => p.achados.validado ?? 0)}</b><span>{t('Validados')}</span></div>
      <div><b>{soma(p => (p.achados.suspeita ?? 0) + (p.achados.hipotese ?? 0))}</b><span>{t('Em análise')}</span></div>
      <div><b>{soma(p => p.aprovacoes)}</b><span>{t('Aprovações')}</span></div>
    </div>
    <Painel titulo={t('Projetos')}>
      <Tabela erro={ps.erro} linhas={ps.dados} aoClicar={p => abrir(p.id)} colunas={[['Projeto', p => p.nome], ['Cliente', p => p.cliente_nome], ['Situação', p => p.parado ? <span className="est falso_positivo">{t('Parar projeto')}</span> : p.vigencia ? <span className="fraco">{nomeSitu(p.situacao)}: {p.vigencia}</span> : <span className="est validado">{t('Pronto para testar')}</span>],
        ['Validados', p => num(p.achados.validado ?? 0), 'n'], ['Graves', p => num(p.graves), 'n'], ['Em análise', p => num((p.achados.suspeita ?? 0) + (p.achados.hipotese ?? 0)), 'n'], ['Aprovações', p => num(p.aprovacoes), 'n']]} />
      {ps.dados?.length === 0 && pode(eu, 'escopo') && <p className="fraco">{t('Crie um cliente e um projeto para começar.')}</p>}
    </Painel>
    {pode(eu, 'escopo') && <div className="dupla">
      <Painel titulo={t('Novo cliente')}><Formulario botao="Criar" campos={[{ nome: 'nome', rotulo: 'Nome' }, { nome: 'contato', rotulo: 'Contato', opcional: true }]} enviar={async v => { await pos('/clientes', v); await cs.recarregar() }} /></Painel>
      {!!cs.dados?.length && <Painel titulo={t('Novo projeto')}><Formulario botao="Criar" campos={[{ nome: 'cliente', rotulo: 'Cliente', opcoes: cs.dados.map(c => [c.id, c.nome]) }, { nome: 'nome', rotulo: 'Nome' }]} enviar={async v => { const r = await pos('/projetos', v); abrir(r.id) }} /></Painel>}
    </div>}
  </>
}

export function Projeto({ pid, eu }: P) {
  const { dados: p, recarregar } = useDados<any>(`/projetos/${pid}`), us = useDados<any[]>(pode(eu, 'escopo') ? '/usuarios' : null)
  if (!p) return <p className="vazio">{t('Carregando...')}</p>
  const mudar = async (v: any) => { await api(`/projetos/${pid}`, 'PATCH', v); await recarregar() }
  const ed = pode(eu, 'escopo')
  return <>
    <div className="numeros"><div><b>{num(p.tokens_usados)}</b><span>{t('Tokens usados')} / {num(p.orcamento_tokens)}</span></div><div><b className="menor">{p.vigencia ?? t('Pronto para testar')}</b><span>{t('Situação')}</span></div></div>
    {ed && <div className="dupla">
      <Painel titulo={t('Projeto')}><Formulario key={p.situacao} limpar={false} botao="Salvar" enviar={mudar} campos={[{ nome: 'nome', rotulo: 'Nome', valor: p.nome }, { nome: 'situacao', rotulo: 'Situação', valor: p.situacao, opcoes: SITU }, { nome: 'orcamento_tokens', rotulo: 'Orçamento de tokens', tipo: 'number', valor: p.orcamento_tokens },
        { nome: 'retencao_dias', rotulo: 'Retenção (dias após encerrar)', tipo: 'number', valor: p.retencao_dias }, { nome: 'ia_externa', rotulo: 'Permitir IA externa (com redação dos dados)', tipo: 'checkbox', valor: !!p.ia_externa }]} /></Painel>
      <Painel titulo={t('Regras de engajamento')}><Formulario limpar={false} botao="Salvar" enviar={v => mudar({ roe: v })} campos={[{ nome: 'max_por_segundo', rotulo: 'Conexões por segundo', tipo: 'number', valor: p.roe.max_por_segundo }, { nome: 'max_conexoes', rotulo: 'Total de conexões', tipo: 'number', valor: p.roe.max_conexoes },
        { nome: 'contato_emergencia', rotulo: 'Contato de emergência', valor: p.roe.contato_emergencia, opcional: true }, { nome: 'regras', rotulo: 'Regras', tipo: 'textarea', valor: p.roe.regras, opcional: true }]} /></Painel>
      <Painel titulo={t('Marca do relatório')}><Formulario limpar={false} botao="Salvar" enviar={v => mudar({ marca: v })} campos={[{ nome: 'empresa', rotulo: 'Empresa', valor: p.marca.empresa, opcional: true }, { nome: 'cor', rotulo: 'Cor', tipo: 'color', valor: p.marca.cor }, { nome: 'rodape', rotulo: 'Rodapé', valor: p.marca.rodape, opcional: true, largo: true }]} /></Painel>
      <Painel titulo={t('Participantes')}><Tabela linhas={us.dados} colunas={[['Nome', u => u.nome], ['Papel', u => u.papel], ['', u => { const d = p.membros.some((m: any) => m.id === u.id); return <button onClick={() => pos(`/projetos/${pid}/membros/${u.id}`, { dentro: !d }).then(recarregar)}>{t(d ? 'Tirar' : 'Colocar')}</button> }]]} /></Painel>
    </div>}
  </>
}

export function Escopo({ pid, eu }: P) {
  const { dados: p, recarregar } = useDados<any>(`/projetos/${pid}`), ac = useAcao()
  if (!p) return <p className="vazio">{t('Carregando...')}</p>
  const ed = pode(eu, 'escopo'), b = `/projetos/${pid}`
  const criar = (r: string) => async (v: any) => { await pos(b + r, v); await recarregar() }
  const tirar = (r: string, rotulo = 'Remover') => ed && <button onClick={() => ac.fazer(async () => { await api(b + r, 'DELETE'); await recarregar() })}>{t(rotulo)}</button>
  return <>{ac.aviso}
    <Painel titulo={t('Autorizações')}>
      <Tabela linhas={p.autorizacoes} colunas={[['Contrato ou referência', a => a.referencia], ['Responsável pela autorização', a => a.responsavel], ['Início', a => data(a.inicio)], ['Fim', a => data(a.fim)], ['Situação', a => t(a.revogada ? 'Revogada' : new Date(a.fim) < new Date() ? 'Encerrado' : 'Vigente ou futura')], ['', a => !a.revogada && tirar(`/autorizacoes/${a.id}`, 'Revogar')]]} />
      {ed && <Formulario botao="Registrar" enviar={criar('/autorizacoes')} campos={[{ nome: 'referencia', rotulo: 'Contrato ou referência' }, { nome: 'responsavel', rotulo: 'Responsável pela autorização' }, { nome: 'inicio', rotulo: 'Início', tipo: 'datetime-local' }, { nome: 'fim', rotulo: 'Fim', tipo: 'datetime-local' }]} />}
    </Painel>
    <Painel titulo={t('Destinos')}>
      <Tabela linhas={p.escopo} colunas={[['Valor', e => <code>{e.tipo === 'curinga' ? '*.' : ''}{e.valor}</code>], ['Tipo', e => <span className={'est ' + (e.efeito === 'incluir' ? 'validado' : 'falso_positivo')}>{t(e.efeito === 'incluir' ? 'Incluir' : 'Excluir')}</span>], ['Portas', e => e.portas || t('todas')], ['', e => tirar(`/escopo/${e.id}`)]]} />
      {ed && <Formulario botao="Adicionar" enviar={criar('/escopo')} campos={[{ nome: 'efeito', rotulo: 'Ação', opcoes: [['incluir', 'Incluir'], ['excluir', 'Excluir']] }, { nome: 'tipo', rotulo: 'Tipo', opcoes: [['host', 'Host ou IP'], ['curinga', 'Curinga (*.dominio)'], ['cidr', 'Faixa CIDR']] }, { nome: 'valor', rotulo: 'Valor' }, { nome: 'portas', rotulo: 'Portas (vazio = todas)', opcional: true }]} />}
    </Painel>
    <Painel titulo={t('Janelas de avaliação')}>
      {p.janelas.length ? <Tabela linhas={p.janelas} colunas={[['Início', j => data(j.inicio)], ['Fim', j => data(j.fim)], ['', j => tirar(`/janelas/${j.id}`)]]} /> : <p className="fraco">{t('Sem janela cadastrada, vale todo o período da autorização.')}</p>}
      {ed && <Formulario botao="Adicionar" enviar={criar('/janelas')} campos={[{ nome: 'inicio', rotulo: 'Início', tipo: 'datetime-local' }, { nome: 'fim', rotulo: 'Fim', tipo: 'datetime-local' }]} />}
    </Painel></>
}

export function Ativos({ pid }: P) {
  const { dados, erro } = useDados<any[]>(`/projetos/${pid}/ativos`, 8000), [f, porF] = useState('')
  return <Painel titulo={t('Ativos')} lado={<input aria-label={t('Filtrar')} placeholder={t('Filtrar')} value={f} onChange={e => porF(e.target.value)} />}>
    <Tabela erro={erro} linhas={dados && dados.filter(a => (a.nome + a.tipo + JSON.stringify(a.props)).toLowerCase().includes(f.toLowerCase()))} colunas={[['Ativo', a => <code>{a.chave}</code>], ['Tipo', a => t(a.tipo)], ['Detalhes', a => [a.props.servico, a.props.produto, a.props.versao, a.props.rotas && `${a.props.rotas.length} rotas`].filter(Boolean).join(' ')], ['Fontes', a => a.fontes], ['Visto em', a => data(a.atualizado)]]} /></Painel>
}

export function Achados({ pid, eu }: P) {
  const [est, porEst] = useState(''), [sev, porSev] = useState(''), [aberto, abrir] = useState(''), [novo, porNovo] = useState(false)
  const l = useDados<any[]>(`/projetos/${pid}/achados?estado=${est}&severidade=${sev}`, 6000)
  const sel = (r: string, v: string, p: (x: string) => void, o: Record<string, string>) => <select aria-label={t(r)} value={v} onChange={e => p(e.target.value)}><option value="">{t(r)}: {t('Todos')}</option>{Object.entries(o).map(([k, x]) => <option key={k} value={k}>{t(x)}</option>)}</select>
  return <Painel titulo={t('Achados')} lado={<>{sel('Estado', est, porEst, EST)}{sel('Severidade', sev, porSev, SEV)}{pode(eu, 'validar') && <button onClick={() => porNovo(true)}>{t('Novo achado')}</button>}</>}>
    <Tabela erro={l.erro} linhas={l.dados} aoClicar={a => abrir(a.id)} colunas={[['Achado', a => a.titulo], ['Severidade', a => <Sev v={a.severidade} />], ['Prioridade', a => num(a.prioridade, 1), 'n'], ['Estado', a => <Est v={a.estado} />], ['Ativo', a => <code>{a.ativo}</code>], ['CVE', a => a.cve.slice(0, 1).join() + (a.cve.length > 1 ? ` +${a.cve.length - 1}` : '')], ['Fontes', a => a.fontes.join(', ')]]} />
    {aberto && <Detalhe pid={pid} eu={eu} aid={aberto} fechar={() => { abrir(''); l.recarregar() }} />}
    {novo && <Gaveta titulo={t('Novo achado')} fechar={() => porNovo(false)}><Formulario botao="Criar" enviar={async v => { await pos(`/projetos/${pid}/achados`, { ...v, cwe: v.cwe ? v.cwe.split(/[ ,]+/) : [], cve: v.cve ? v.cve.split(/[ ,]+/) : [] }); porNovo(false); await l.recarregar() }}
      campos={[{ nome: 'titulo', rotulo: 'Título', largo: true }, { nome: 'alvo', rotulo: 'Ativo' }, { nome: 'porta', rotulo: 'Porta', tipo: 'number', opcional: true }, { nome: 'severidade', rotulo: 'Severidade', opcoes: Object.entries(SEV), valor: 'media' }, { nome: 'estado', rotulo: 'Estado', opcoes: [['suspeita', 'suspeita'], ['hipotese', 'hipótese']] }, { nome: 'cwe', rotulo: 'CWE', opcional: true }, { nome: 'cve', rotulo: 'CVE', opcional: true }, { nome: 'descricao', rotulo: 'Descrição', tipo: 'textarea' }, { nome: 'remediacao', rotulo: 'Correção', tipo: 'textarea', opcional: true }]} /></Gaveta>}
  </Painel>
}

const PROXIMOS: Record<string, string[]> = { hipotese: ['suspeita', 'validado', 'falso_positivo'], suspeita: ['validado', 'falso_positivo', 'hipotese'], validado: ['corrigido', 'falso_positivo', 'suspeita'], falso_positivo: ['suspeita'], corrigido: ['suspeita'] }

function Detalhe({ pid, aid, eu, fechar }: P & { aid: string; fechar: () => void }) {
  const { dados: a, recarregar } = useDados<any>(`/projetos/${pid}/achados/${aid}`, 4000), evs = useDados<any[]>(`/projetos/${pid}/evidencias`), ops = useDados<any>('/opcoes'), aps = useDados<any[]>(`/projetos/${pid}/aprovacoes`, 4000), ac = useAcao()
  if (!a) return null
  const o = a.origem_nativa, intr = o && ops.dados?.acoes[o.acao]
  const igual = (x: any) => x.acao === o.acao && Object.keys(o.parametros).every(k => x.parametros[k] === o.parametros[k])
  const aprovada = intr && aps.dados?.find(x => x.situacao === 'aprovada' && igual(x))
  return <Gaveta titulo={a.titulo} fechar={fechar}>
    <p><Sev v={a.severidade} /> <Est v={a.estado} /> <code>{a.ativo}</code> <span className="fraco">{[...a.cve, ...a.cwe].join(' ')} {a.cvss != null && `CVSS ${a.cvss}`}</span></p>
    <p>{a.descricao}</p>
    {a.remediacao && <><h3>{t('Correção')}</h3><p>{a.remediacao}</p></>}
    {!!a.critica.length && <><h3>{t('Ressalvas da revisão')}</h3><ul>{a.critica.map((c: string, i: number) => <li key={i}>{c}</li>)}</ul></>}
    {a.validado_por && <p className="fraco">{t('Validado por')} {a.validado_por}: {a.justificativa}</p>}
    <h3>{t('Evidências')}</h3>{a.evidencias.map((e: any) => <div key={e.id} className="ev"><p>{e.nome} <span className="fraco">{e.origem}, {data(e.criado)}</span></p><code className="hash">{e.sha256}</code>{e.trecho && <pre>{e.trecho}</pre>}</div>)}
    {pode(eu, 'validar') && <><h3>{t('Mudar estado')}</h3><Formulario key={a.estado} botao="Salvar" enviar={async v => { await pos(`/projetos/${pid}/achados/${aid}/estado`, v); await recarregar() }} campos={[{ nome: 'estado', rotulo: 'Estado', opcoes: PROXIMOS[a.estado].map(x => [x, EST[x]]) }, { nome: 'justificativa', rotulo: 'Justificativa', tipo: 'textarea' }]} /></>}
    {pode(eu, 'executar') && <><h3>{t('Retestes')}</h3>{ac.aviso}
      {o && (!intr || aprovada) && <button className="forte" disabled={ac.ocupado} onClick={() => ac.fazer(async () => { await pos(`/projetos/${pid}/achados/${aid}/reteste`, { aprovacao: aprovada?.id }); await aps.recarregar() }, t('Verificação concluída.'))}>{t('Repetir a verificação')}</button>}
      {intr && !aprovada && <button disabled={ac.ocupado} onClick={() => ac.fazer(() => pos(`/projetos/${pid}/aprovacoes`, { acao: o.acao, parametros: o.parametros, justificativa: 'Reteste: ' + a.titulo }), t('Pedido enviado.'))}>{t('Pedir aprovação do reteste')}</button>}
      {!!evs.dados?.length && <Formulario botao="Retestar com esta evidência" enviar={v => pos(`/projetos/${pid}/achados/${aid}/reteste`, v)} campos={[{ nome: 'evidencia', rotulo: 'Evidência nova', opcoes: evs.dados.filter(e => e.tipo.startsWith('ferramenta') || e.tipo === 'verificacao').map(e => [e.id, `${data(e.criado)} ${e.nome}`]) }]} />}</>}
    {!!a.retestes.length && <><h3>{t('Histórico de retestes')}</h3><ul>{a.retestes.map((r: any) => <li key={r.id}>{data(r.criado)} <b>{t(r.resultado)}</b> {r.detalhe}</li>)}</ul></>}
  </Gaveta>
}

export function Evidencias({ pid, eu }: P) {
  const l = useDados<any[]>(`/projetos/${pid}/evidencias`, 8000), ops = useDados<any>('/opcoes'), [ab, abrir] = useState(''), ac = useAcao(), e = useDados<any>(ab ? `/projetos/${pid}/evidencias/${ab}` : null)
  return <>
    {pode(eu, 'importar') && ops.dados && <div className="dupla">
      <Painel titulo={t('Importar resultado')}><Formulario botao="Importar" enviar={async (_, f) => { await api(`/projetos/${pid}/importar`, 'POST', f); await l.recarregar() }} campos={[{ nome: 'ferramenta', rotulo: 'Ferramenta', opcoes: ops.dados.ferramentas.map((x: string) => [x, x]) }, { nome: 'arquivo', rotulo: 'Arquivo', tipo: 'file' }]} /></Painel>
      <Painel titulo={t('Anexar evidência')}><Formulario botao="Anexar" enviar={async (_, f) => { await api(`/projetos/${pid}/anexar`, 'POST', f); await l.recarregar() }} campos={[{ nome: 'arquivo', rotulo: 'Arquivo', tipo: 'file' }]} /></Painel></div>}
    <Painel titulo={t('Evidências')} lado={<button disabled={ac.ocupado} onClick={() => ac.fazer(async () => { const r = await pos(`/projetos/${pid}/evidencias/verificar`); if (r.violadas.length) throw new Error(t('Há evidência alterada:') + ' ' + r.violadas.join(', ')) }, t('Tudo íntegro.'))}>{t('Conferir integridade')}</button>}>{ac.aviso}
      <Tabela erro={l.erro} linhas={l.dados} aoClicar={x => abrir(x.id)} colunas={[['Nome', x => x.nome], ['Origem', x => x.origem], ['Versão', x => x.versao, 'n'], ['Tamanho', x => num(x.tamanho / 1024, 1) + ' KB', 'n'], ['SHA-256', x => <code title={x.sha256}>{x.sha256.slice(0, 16)}</code>], ['Data', x => data(x.criado)]]} /></Painel>
    {ab && (e.dados || e.erro) && <Gaveta titulo={e.dados?.nome ?? t('Evidências')} fechar={() => abrir('')}>{e.erro && <p role="alert" className="aviso ruim">{e.erro}</p>}{e.dados && <><p className="fraco">{e.dados.origem}, {data(e.dados.criado)}, {e.dados.usuario}. {t('Íntegra')}.</p><code className="hash">{e.dados.sha256}</code>
      <p><a className="botao" href={`/api/projetos/${pid}/evidencias/${ab}/arquivo`}>{t('Baixar')}</a></p>{!!e.dados.achados.length && <><h3>{t('Achados')}</h3><ul>{e.dados.achados.map((a: any) => <li key={a.id}><Sev v={a.severidade} /> {a.titulo}</li>)}</ul></>}<pre>{e.dados.texto}</pre></>}</Gaveta>}
  </>
}

const ACOES: Record<string, [string, Campo[]]> = {
  'http.observar': ['Observar cabeçalhos e TLS', [{ nome: 'url', rotulo: 'URL', largo: true }]],
  'http.reflexo': ['Testar reflexo em parâmetro', [{ nome: 'url', rotulo: 'URL', largo: true }, { nome: 'parametro', rotulo: 'Parâmetro' }]],
  'rede.portas': ['Mapear portas', [{ nome: 'host', rotulo: 'Host ou IP' }, { nome: 'portas', rotulo: 'Portas' }]],
  'proxy.sessao': ['Sessão do proxy de saída', [{ nome: 'ferramenta', rotulo: 'Ferramenta' }, { nome: 'minutos', rotulo: 'Minutos', tipo: 'number', valor: 30 }]],
}

export function Testes({ pid, eu }: P) {
  const ops = useDados<any>('/opcoes'), aps = useDados<any[]>(`/projetos/${pid}/aprovacoes`, 4000), dec = useDados<any[]>(`/projetos/${pid}/decisoes`, 6000), [acao, por] = useState('http.observar'), ac = useAcao(), [token, porToken] = useState<any>(null)
  const intr = ops.dados?.acoes[acao], b = `/projetos/${pid}`
  const rodar = async (x: any, aprovacao?: string) => { const r = await pos(`${b}/executar`, { acao: x.acao, parametros: x.parametros, aprovacao }); if (r.token) porToken(r); await aps.recarregar(); await dec.recarregar() }
  return <>
    {pode(eu, 'executar') && <Painel titulo={t('Nova verificação')} lado={<select aria-label={t('Ação')} value={acao} onChange={e => por(e.target.value)}>{Object.entries(ACOES).map(([k, [r]]) => <option key={k} value={k}>{t(r)}</option>)}</select>}>
      {intr && <p className="fraco">{t('Este teste é intrusivo e só roda depois que uma pessoa aprovar.')}</p>}
      <Formulario key={acao + intr} limpar={false} botao={intr ? 'Pedir aprovação' : 'Executar'} campos={[...ACOES[acao][1], ...(intr ? [{ nome: 'justificativa', rotulo: 'Por que este teste é necessário?', tipo: 'textarea' }] : [])]}
        enviar={async v => { const { justificativa, ...parametros } = v; if (intr) { await pos(`${b}/aprovacoes`, { acao, parametros, justificativa }); await aps.recarregar() } else await rodar({ acao, parametros }) }} /></Painel>}
    {token && <Painel><p>{t('Guarde agora. O token não aparece de novo.')}</p><pre>http://{token.usuario}:{token.token}@127.0.0.1:8601</pre></Painel>}
    <Painel titulo={t('Fila de aprovações')}>{ac.aviso}<Tabela erro={aps.erro} linhas={aps.dados} colunas={[['Ação', a => t(ACOES[a.acao]?.[0] ?? a.acao)], ['Detalhes', a => <code>{Object.values(a.parametros).join(' ')}</code>], ['Justificativa', a => a.justificativa], ['Pedido por', a => a.pedido_por], ['Situação', a => <span className={'est ' + ({ aprovada: 'validado', negada: 'falso_positivo' } as any)[a.situacao]}>{t(a.situacao)}</span>],
      ['', a => <span className="botoes">{a.situacao === 'pendente' && pode(eu, 'aprovar') && [true, false].map(s => <button key={String(s)} disabled={ac.ocupado} className={s ? 'forte' : ''} onClick={() => ac.fazer(async () => { await pos(`${b}/aprovacoes/${a.id}`, { aprovar: s }); await aps.recarregar() })}>{t(s ? 'Aprovar' : 'Negar')}</button>)}
        {a.situacao === 'aprovada' && pode(eu, 'executar') && <button className="forte" disabled={ac.ocupado} onClick={() => ac.fazer(() => rodar(a, a.id), t('Verificação concluída.'))}>{t('Executar')}</button>}</span>]]} /></Painel>
    <Painel titulo={t('Decisões do Scope Guardian')}><Tabela linhas={dec.dados} colunas={[['Data', d => data(d.criado)], ['Ação', d => d.acao], ['Destino', d => <code>{d.destino}</code>], ['Resultado', d => <span className={'est ' + (d.permitido ? 'validado' : 'falso_positivo')}>{t(d.permitido ? 'Liberado' : 'Bloqueado')}</span>], ['Motivo', d => d.motivo], ['Pessoa', d => d.ator]]} /></Painel>
  </>
}

export function Agentes({ pid, eu }: P) {
  const ts = useDados<any[]>(`/projetos/${pid}/tarefas`, 3000), ag = useDados<any[]>('/agentes'), achados = useDados<any[]>(`/projetos/${pid}/achados`), campanhas = useDados<any[]>(`/projetos/${pid}/campanhas`, 5000), missoes = useDados<any[]>(`/projetos/${pid}/missoes`, 3000), ac = useAcao()
  const ultima = (n: string) => ts.dados?.find(x => x.agente === n && x.situacao === 'feita')?.saida
  const plano = ultima('planner'), am = ultima('threat'), nome = (id: string) => achados.dados?.find(a => a.id === id)?.titulo ?? id.slice(0, 8)
  const iniciar = async (campanha?: string) => { await pos(`/projetos/${pid}/autonomo`, { campanha }); await ts.recarregar() }
  return <>
    <Painel titulo={t('Missões por objetivo')}>
      <p className="fraco">{t('Descreva o objetivo. O agente escolhe entre verificações conhecidas, guarda evidências e encerra quando não encontra novos passos.')}</p>
      {pode(eu, 'executar') && <Formulario botao="Iniciar missão" enviar={async v => { await pos(`/projetos/${pid}/missoes`, { objetivo: v.objetivo, limite: v.limite, campanha: v.campanha || null }); await missoes.recarregar(); await ts.recarregar() }} campos={[{ nome: 'objetivo', rotulo: 'Objetivo', tipo: 'textarea', largo: true }, { nome: 'limite', rotulo: 'Máximo de ações', tipo: 'number', valor: 50 }, { nome: 'campanha', rotulo: 'Campanha', opcoes: [['', 'Somente observação'] as [string, string], ...(campanhas.dados ?? []).filter(c => c.situacao === 'ativa' && c.expira * 1000 > Date.now()).map(c => [c.id, `${c.acoes.join(', ')} (${c.usadas}/${c.limite})`] as [string, string])] }]} />}
      {ac.aviso}<Tabela erro={missoes.erro} linhas={missoes.dados} colunas={[['Objetivo', m => m.objetivo], ['Progresso', m => `${m.usadas} / ${m.limite}`], ['Situação', m => t(m.estado)], ['Início', m => data(m.criado)], ['', m => m.estado === 'ativa' && pode(eu, 'executar') && <button disabled={ac.ocupado} onClick={() => ac.fazer(async () => { await pos(`/projetos/${pid}/missoes/${m.id}/parar`); await missoes.recarregar() })}>{t('Parar')}</button>]]} />
    </Painel>
    <Painel titulo={t('Execução autônoma')}>
      {ac.aviso}<p className="fraco">{t('Observa hosts e serviços web no escopo. Uma campanha permite descoberta de portas e testes de reflexo sem aprovar cada ação.')}</p>
      {pode(eu, 'executar') && <button className="forte" disabled={ac.ocupado} onClick={() => ac.fazer(() => iniciar(), t('Execução iniciada.'))}>{t('Iniciar observação')}</button>}
      {pode(eu, 'aprovar') && <Formulario botao="Criar campanha" enviar={async v => { await pos(`/projetos/${pid}/campanhas`, { acoes: ['rede.portas', ...(v.reflexo ? ['http.reflexo'] : []), ...(v.nuclei ? ['tool.nuclei', 'proxy.sessao'] : [])], minutos: v.minutos, limite: v.limite }); await campanhas.recarregar() }} campos={[{ nome: 'minutos', rotulo: 'Duração em minutos', tipo: 'number', valor: 60 }, { nome: 'limite', rotulo: 'Máximo de ações', tipo: 'number', valor: 50 }, { nome: 'reflexo', rotulo: 'Permitir teste de reflexo', tipo: 'checkbox', valor: true }, { nome: 'nuclei', rotulo: 'Permitir Nuclei em container isolado', tipo: 'checkbox' }]} />}
      <Tabela erro={campanhas.erro} linhas={campanhas.dados} colunas={[['Ações', c => c.acoes.join(', ')], ['Uso', c => `${c.usadas} / ${c.limite}`], ['Situação', c => t(c.situacao)], ['Criada por', c => c.criada_por], ['', c => <span className="botoes">{c.situacao === 'ativa' && c.expira * 1000 > Date.now() && pode(eu, 'executar') && <button disabled={ac.ocupado} onClick={() => ac.fazer(() => iniciar(c.id), t('Campanha iniciada.'))}>{t('Iniciar')}</button>}{c.situacao === 'ativa' && pode(eu, 'aprovar') && <button disabled={ac.ocupado} onClick={() => ac.fazer(async () => { await pos(`/projetos/${pid}/campanhas/${c.id}/revogar`); await campanhas.recarregar() })}>{t('Revogar')}</button>}</span>]]} />
    </Painel>
    <Painel titulo={t('Próximos testes')} lado={pode(eu, 'executar') && <button className="forte" disabled={ac.ocupado} onClick={() => ac.fazer(async () => { await pos(`/projetos/${pid}/planejar`); await ts.recarregar() })}>{t('Planejar próximos testes')}</button>}>{ac.aviso}
      {plano ? <><p>{t('Cobertura')}: {plano.cobertura.cobertos} / {plano.cobertura.servicos}</p><Tabela linhas={plano.passos} colunas={[['Ativo', x => <code>{x.ativo}</code>], ['O que falta', x => x.falta], ['Ferramenta', x => x.ferramenta], ['Intrusivo', x => t(x.intrusivo ? 'sim' : 'não')]]} />{plano.hipoteses.map((h: any, i: number) => <p key={i}><Est v="hipotese" /> <code>{h.ativo}</code> {h.hipotese}</p>)}</> : <p className="vazio">{t('Nenhum registro.')}</p>}</Painel>
    {am && (!!am.narrativas.length || !!am.caminhos.length) && <Painel titulo={t('Caminhos potenciais')}>
      {am.narrativas.map((c: any, i: number) => <div key={i} className="ev"><h3>{c.titulo}</h3><p>{c.descricao}</p><p className="fraco">{t('Precisa validar')}: {c.condicao}</p><ul>{c.achados.map((x: string) => <li key={x}>{nome(x)}</li>)}</ul></div>)}
      <h3>{t('Ativos com riscos combinados')}</h3><Tabela linhas={am.caminhos} colunas={[['Ativo', c => <code>{c.ativo}</code>], ['Achados', c => c.achados.length, 'n'], ['Prioridade', c => num(c.risco, 1), 'n']]} /></Painel>}
    <Painel titulo={t('Execuções')}><Tabela erro={ts.erro} linhas={ts.dados} colunas={[['Agente', x => t(x.agente)], ['Situação', x => <span className={'est ' + ({ feita: 'validado', falhou: 'falso_positivo' } as any)[x.situacao]}>{t(x.situacao)}</span>], ['Duração', x => x.duracao == null ? '-' : num(x.duracao, 2) + ' s', 'n'], ['Resultado', x => x.saida && <span className="fraco">{Object.entries(x.saida).filter(([, v]) => typeof v !== 'object').map(([k, v]) => `${k.replaceAll('_', ' ')}: ${typeof v === 'boolean' ? t(v ? 'sim' : 'não') : v}`).join(', ')}</span>], ['Erro', x => x.erro], ['Data', x => data(x.criado)]]} /></Painel>
    <Painel titulo={t('Agentes')}><Tabela linhas={ag.dados} colunas={[['Agente', x => t(x.nome)], ['Descrição', x => x.descricao], ['Regras', x => x.permissoes.join(', ')], ['Orçamento de tokens', x => x.orcamento ? num(x.orcamento) : '0', 'n']]} /></Painel>
  </>
}

export const Linha = ({ pid }: P) => { const l = useDados<any[]>(`/projetos/${pid}/historico`, 6000); return <Painel titulo={t('Linha do tempo')}><Tabela erro={l.erro} linhas={l.dados} colunas={[['Data', x => data(x.criado)], ['Evento', x => x.evento], ['Pessoa', x => x.ator], ['Detalhes', x => <code>{Object.values(x.detalhe).map(v => typeof v === 'object' ? JSON.stringify(v) : String(v)).join(' ').slice(0, 160)}</code>]]} /></Painel> }

export const Retestes = ({ pid }: P) => { const l = useDados<any[]>(`/projetos/${pid}/retestes`, 6000); return <Painel titulo={t('Retestes')}><Tabela erro={l.erro} linhas={l.dados} colunas={[['Achado', x => x.titulo], ['Ativo', x => <code>{x.ativo}</code>], ['Resultado', x => <span className={'est ' + ({ nao_reproduzido: 'validado', persiste: 'falso_positivo' } as any)[x.resultado]}>{t(x.resultado)}</span>], ['Detalhes', x => x.detalhe], ['Estado', x => <Est v={x.estado} />], ['Data', x => data(x.criado)]]} /></Painel> }

export function Relatorios({ pid, eu }: P) {
  const l = useDados<any[]>(`/projetos/${pid}/relatorios`, 3000)
  return <>{pode(eu, 'relatar') && <Painel titulo={t('Gerar relatório')} lado={<a className="botao" href={`/api/projetos/${pid}/sarif`}>{t('Exportar SARIF')}</a>}><Formulario limpar={false} botao="Gerar" enviar={v => pos(`/projetos/${pid}/relatorios`, v)} campos={[{ nome: 'tipo', rotulo: 'Tipo', opcoes: [['tecnico', 'Técnico'], ['executivo', 'Executivo']] }, { nome: 'idioma', rotulo: 'Idioma', opcoes: [['pt', 'Português'], ['en', 'English']] }, { nome: 'resumo_ia', rotulo: 'Resumo com IA', tipo: 'checkbox' }]} /></Painel>}
    <Painel titulo={t('Relatórios')}><Tabela erro={l.erro} linhas={l.dados} colunas={[['Tipo', r => t(r.tipo === 'tecnico' ? 'Técnico' : 'Executivo')], ['Idioma', r => r.idioma], ['SHA-256', r => <code title={r.sha256}>{r.sha256.slice(0, 16)}</code>], ['Data', r => data(r.criado)], ['', r => <a className="botao" href={`/api/projetos/${pid}/evidencias/${r.evidencia}/arquivo`}>{t('Baixar')}</a>]]} /></Painel></>
}

export function Eficiencia() {
  const ps = useDados<any[]>('/projetos'), [p, por] = useState(''), e = useDados<any>('/eficiencia' + (p ? '?projeto=' + p : ''), 5000), r = useDados<any>('/recursos', 3000), d = e.dados
  const cols = (r0: string, f: (x: any) => any): any => [[r0, f], ['Chamadas', (x: any) => num(x.chamadas), 'n'], ['Entrada', (x: any) => num(x.entrada), 'n'], ['Saída', (x: any) => num(x.saida), 'n'], ['Latência média', (x: any) => num(x.latencia, 2) + ' s', 'n'], ['Custo', (x: any) => 'US$ ' + num(x.custo, 4), 'n']]
  const lr = (x: any) => t(x.local ? 'Local' : 'Remoto')
  const max = Math.max(1, ...(d?.por_agente ?? []).map((a: any) => a.entrada + a.saida))
  return <>
    <div className="filtro"><select aria-label={t('Projeto')} value={p} onChange={x => por(x.target.value)}><option value="">{t('Projetos')}: {t('Todos')}</option>{ps.dados?.map(x => <option key={x.id} value={x.id}>{x.nome}</option>)}</select></div>
    {d && <div className="numeros"><div><b>{num(d.por_modelo.reduce((a: number, m: any) => a + m.entrada + m.saida, 0))}</b><span>{t('Tokens')}</span></div><div><b>US$ {num(d.custo, 4)}</b><span>{t('Custo estimado')}</span></div><div><b>{d.custo_por_validado == null ? t('Sem dados') : 'US$ ' + num(d.custo_por_validado, 4)}</b><span>{t('Custo por validado')}</span></div>
      <div><b>{d.cache_acerto == null ? t('Sem dados') : num(d.cache_acerto * 100, 1) + '%'}</b><span>{t('Acerto do cache')}</span></div><div><b>{num(d.cache_exato + d.cache_semantico)}</b><span>{t('Chamadas evitadas pelo cache')} ({num(d.tokens_evitados_cache)} tokens)</span></div><div><b>{num(d.deterministicas)}</b><span>{t('Etapas sem IA')}</span></div></div>}
    {d && !d.por_agente.length && <p className="vazio">{t('Ainda não houve chamadas de IA.')}</p>}
    {!!d?.por_agente.length && <><Painel titulo={t('Por agente')}><div className="barras">{d.por_agente.map((a: any) => <div key={a.nome}><span>{t(a.nome)}</span><i style={{ width: `${((a.entrada + a.saida) / max) * 100}%` }} /><b>{num(a.entrada + a.saida)}</b></div>)}</div><Tabela linhas={d.por_agente} colunas={cols('Agente', x => t(x.nome))} /></Painel>
      <Painel titulo={t('Por modelo')}><Tabela linhas={d.por_modelo} colunas={cols('Modelo', x => `${x.nome} (${lr(x)})`)} /></Painel><div className="dupla"><Painel titulo={t('Local e remoto')}><Tabela linhas={d.local_remoto} colunas={cols('Tipo', lr)} /></Painel><Painel titulo={t('Por projeto')}><Tabela linhas={d.por_projeto} colunas={cols('Projeto', x => x.nome)} /></Painel></div></>}
    {r.dados && <Painel titulo={t('Recursos desta máquina')}><div className="numeros"><div><b>{num(r.dados.cpu)}%</b><span>CPU</span></div><div><b>{num(r.dados.ram_usada_mb / 1024, 1)} / {num(r.dados.ram_total_mb / 1024, 1)} GB</b><span>{t('Memória')}</span></div>{r.dados.gpu && <div><b>{num(r.dados.gpu.vram_usada_mb / 1024, 1)} / {num(r.dados.gpu.vram_total_mb / 1024, 1)} GB</b><span>VRAM, {r.dados.gpu.nome}</span></div>}</div></Painel>}
  </>
}

export function Modelos() {
  const { dados: d, recarregar } = useDados<any>('/provedores'), ac = useAcao()
  if (!d) return <p className="vazio">{t('Carregando...')}</p>
  const tirar = (r: string) => <button onClick={() => ac.fazer(async () => { await api(r, 'DELETE'); await recarregar() })}>{t('Remover')}</button>, prov = (id: string) => d.provedores.find((p: any) => p.id === id)?.nome, lista = d.provedores.map((p: any) => [p.id, p.nome])
  return <>{ac.aviso}
    <Painel titulo={t('Modelos de IA')}><Tabela<any> linhas={d.modelos} colunas={[['Modelo', m => m.modelo], ['Provedor', m => prov(m.provedor)], ['Nível', m => m.nivel, 'n'], ['Contexto (tokens)', m => num(m.contexto), 'n'], ['', m => tirar(`/modelos/${m.id}`)]]} />
      {!!lista.length && <Formulario botao="Adicionar" enviar={async v => { await pos('/modelos', { ...v, nivel: Number(v.nivel) }); await recarregar() }} campos={[{ nome: 'provedor', rotulo: 'Provedor', opcoes: lista }, { nome: 'modelo', rotulo: 'Modelo' }, { nome: 'nivel', rotulo: 'Nível', opcoes: [['1', '1 - triagem'], ['2', '2 - análise'], ['3', '3 - raciocínio']] }, { nome: 'contexto', rotulo: 'Contexto (tokens)', tipo: 'number', valor: 8192 }, { nome: 'preco_entrada', rotulo: 'Preço de entrada por milhão', tipo: 'number', valor: 0 }, { nome: 'preco_saida', rotulo: 'Preço de saída por milhão', tipo: 'number', valor: 0 }]} />}</Painel>
    <Painel titulo={t('Novo provedor')}><Tabela<any> linhas={d.provedores} colunas={[['Nome', p => p.nome], ['Tipo', p => p.tipo], ['Endereço', p => <code>{p.url}</code>], ['Local e remoto', p => t(p.local ? 'Local' : 'Remoto')], ['', p => tirar(`/provedores/${p.id}`)]]} />
      <Formulario botao="Adicionar" enviar={async v => { await pos('/provedores', v); await recarregar() }} campos={[{ nome: 'nome', rotulo: 'Nome', valor: 'Ollama' }, { nome: 'tipo', rotulo: 'Tipo', opcoes: [['ollama', 'Ollama'], ['openai', 'OpenAI / vLLM / LM Studio'], ['anthropic', 'Anthropic']] }, { nome: 'url', rotulo: 'Endereço', valor: 'http://127.0.0.1:11434' }, { nome: 'segredo', rotulo: 'Chave de API', tipo: 'password', opcional: true }, { nome: 'local', rotulo: 'Roda na rede interna', tipo: 'checkbox', valor: true }]} /></Painel>
    <div className="dupla"><Painel titulo={t('Embedding local')}><p className="fraco">{d.embedding.modelo ?? t('Sem dados')}</p>{!!lista.length && <Formulario limpar={false} botao="Salvar" enviar={async v => { await pos('/ajustes', v); await recarregar() }} campos={[{ nome: 'embedding_provedor', rotulo: 'Provedor', opcoes: lista }, { nome: 'embedding_modelo', rotulo: 'Modelo', valor: d.embedding.modelo ?? 'nomic-embed-text', opcional: true }]} />}</Painel>
      <Painel titulo={t('Base de CVE')}><p className="fraco">{t('JSON da NVD 2.0 ou catálogo KEV')}</p><Formulario botao="Importar" enviar={(_, f) => api('/base-cve', 'POST', f)} campos={[{ nome: 'arquivo', rotulo: 'Arquivo', tipo: 'file' }]} /></Painel></div>
  </>
}

export function Pessoas({ eu }: { eu: Eu }) {
  const l = useDados<any[]>('/usuarios'), c = useDados<any>('/provedores'), ac = useAcao()
  return <><Painel titulo={t('Pessoas')} lado={<button onClick={() => ac.fazer(async () => { const r = await api('/auditoria/verificar'); if (!r.integra) throw new Error(t('A corrente foi quebrada no registro') + ' ' + r.quebra) }, t('Tudo íntegro.'))}>{t('Conferir auditoria')}</button>}>{ac.aviso}
    <Tabela erro={l.erro} linhas={l.dados} colunas={[['Nome', u => u.nome], ['Login', u => u.login], ['Papel', u => u.papel], ['MFA', u => t(u.mfa ? 'sim' : 'não')], ['Conta ativa', u => t(u.ativo ? 'sim' : 'não')], ['', u => u.id !== eu.id && <button onClick={() => ac.fazer(async () => { await pos(`/usuarios/${u.id}/ativo`, { ativo: !u.ativo }); await l.recarregar() })}>{t(u.ativo ? 'Desativar' : 'Ativar')}</button>]]} />
    <Formulario botao="Criar" enviar={async v => { await pos('/usuarios', v); await l.recarregar() }} campos={[{ nome: 'nome', rotulo: 'Nome' }, { nome: 'login', rotulo: 'Login' }, { nome: 'senha', rotulo: 'Senha', tipo: 'password' }, { nome: 'papel', rotulo: 'Papel', opcoes: ['pentester', 'lider', 'leitor', 'admin'].map(x => [x, x]) }]} /></Painel>
    {c.dados && <Painel><Formulario limpar={false} botao="Salvar" enviar={v => pos('/ajustes', v)} campos={[{ nome: 'exigir_mfa', rotulo: 'Exigir MFA de todos', tipo: 'checkbox', valor: c.dados.exigir_mfa }]} /></Painel>}</>
}

export function Conta({ eu, recarregar }: { eu: Eu; recarregar: () => void }) {
  const [s, por] = useState<any>(null), ac = useAcao()
  return <Painel titulo={t('Verificação em duas etapas')}>{ac.aviso}{eu.mfa ? <p>{t('O MFA está ativo.')}</p> : !s ? <button className="forte" onClick={() => ac.fazer(async () => por(await pos('/mfa/iniciar')))}>{t('Ativar MFA')}</button>
    : <><p>{t('Cadastre esta chave no aplicativo autenticador:')}</p><pre>{s.segredo.match(/.{1,4}/g).join(' ')}</pre><Formulario botao="Confirmar" enviar={async v => { await pos('/mfa/confirmar', v); recarregar() }} campos={[{ nome: 'codigo', rotulo: 'Código' }]} /></>}</Painel>
}
