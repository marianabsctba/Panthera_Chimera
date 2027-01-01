# Limitações

- **Não explora.** As três verificações próprias observam cabeçalhos e TLS, testam reflexo de parâmetro e mapeiam portas. Prova de exploração é feita pelo pentester e anexada como evidência.
- **Autonomia limitada ao catálogo.** O ciclo cobre observação HTTP e descoberta de rotas; uma campanha aprovada acrescenta portas, reflexo e Nuclei HTTP no container isolado. Ele não executa comandos livres nem provas de exploração genéricas.
- **Descoberta web limitada.** Missões leem links do mesmo host em páginas HTML e guardam só os nomes dos parâmetros de consulta. Não enviam formulários, seguem redirecionamentos ou executam JavaScript.
- **Nuclei automático exige instalação local.** O executor usa Docker Compose no computador hospedeiro, proxy em execução e modelos já presentes em `entrada/modelos`. A instalação da plataforma dentro do container não tem acesso ao Docker do hospedeiro. As demais ferramentas externas continuam sendo rodadas pelo terminal e importadas.
- **Nmap não usa proxy HTTP.** Por isso não roda na rede isolada. Rodado por fora, o escopo só é conferido na importação.
- **O proxy vê o destino, não o conteúdo HTTPS.** Ele decide por host, IP e porta. Método e caminho dentro do TLS não são filtrados.
- **Sem TLS próprio.** A interface abre só nesta máquina. Para acesso pela rede, coloque um proxy reverso com TLS na frente e ligue `CHIMERA_HTTPS`.
- **Uma máquina.** O banco é SQLite e a fila fica nele. Serve para uma pessoa ou equipe pequena, não para vários servidores.
- **Banco não cifrado por inteiro.** Evidências, cache de IA e segredos são cifrados. Títulos, ativos e descrições ficam em texto claro: use disco cifrado.
- **Redação de dados é por padrões.** Ela reduz o que sai para um modelo externo, mas não garante. Com cliente sensível, use só modelo local.
- **IA erra.** As sugestões aparecem marcadas e não mudam estado, severidade nem escopo.
- **Provedores externos não foram testados com contas reais.** O formato OpenAI e o Anthropic foram testados só com respostas simuladas. Ollama foi testado de verdade.
- **Sem OpenTelemetry.** Há métricas no formato do Prometheus e auditoria, mas não rastreamento distribuído.
- **WSL:** nos testes, o Ubuntu do WSL desligou sozinho quando não havia terminal aberto, e os containers pararam junto. Mantenha um terminal aberto.

