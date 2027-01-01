# Arquitetura e segurança

```mermaid
flowchart LR
  P[Pessoa] --> A[Interface e API]
  A --> F[Fila no banco]
  F --> G[10 agentes]
  G --> K[Grafo e achados]
  G --> T[Token Governor] --> M[Modelo local ou externo]
  A --> V[Cofre cifrado]
  A --> S[Scope Guardian]
  C[Container de ferramenta] --> X[Proxy de saída] --> S
  X --> D[Alvo autorizado]
```

| Parte | Arquivo | Papel |
|---|---|---|
| Scope Guardian | `guardian.py` | autoriza cada conexão e fixa o IP resolvido |
| Proxy de saída | `proxy.py` | única saída dos containers de ferramenta |
| Token Governor | `governor.py` | cache, orçamento, escolha de modelo e redação |
| Agentes | `agentes.py` | contratos com permissão, orçamento e critério de conclusão |
| Cofre | `evidencias.py` | AES-GCM, SHA-256, versões e retenção |
| Grafo | `grafo.py` | ligações com origem, data e confiança |
| Adaptadores | `adaptadores/` | leitura das ferramentas |

## Ordem do Token Governor

Compacta e limpa o contexto, procura no cache exato, depois no cache por semelhança, escolhe o menor modelo que atende, reserva orçamento e só então chama. A resposta é validada por esquema. Sem modelo ou sem orçamento, o agente segue pelas regras.

O cache por semelhança só responde se números, severidades e negações forem idênticos. Ele não cruza projetos.

## Ameaças tratadas

| Ameaça | Defesa |
|---|---|
| Conexão fora do escopo | negada por padrão, na API e no proxy |
| Troca de DNS e acesso a metadados de nuvem | IP fixado na decisão e faixas internas barradas, salvo autorização expressa |
| Aprovação reaproveitada | presa ao resumo dos parâmetros, uso único, uma hora |
| Instrução escondida na saída de uma ferramenta | conteúdo vai em área de dados, e a IA não tem ação que mude escopo ou estado |
| Referência inventada pela IA | descartada se o achado, a rota ou o ativo não existir |
| Achado dado como certo sem pessoa | o próprio banco recusa |
| Vazamento entre clientes | toda consulta é por projeto, com teste em todas as rotas |
| Evidência ou histórico alterado | SHA-256, cifra autenticada e auditoria encadeada |
| Ferramenta falando com a máquina hospedeira | rede com gateway isolado, testada |
| Roubo de sessão e força bruta | cookie HttpOnly e SameSite, CSRF, MFA, limite de tentativas |
