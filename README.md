<p align="center"><img src="web/public/pantera.webp" width="160" alt=""></p>

# Panthera Chimera

Plataforma própria de apoio a pentest autorizado. As ferramentas encontram, as regras organizam, a IA local analisa o que sobra, e uma pessoa decide.

- **Escopo que não depende da IA.** Sem autorização vigente e destino incluído, nada sai. A regra vale no programa e na rede.
- **Teste intrusivo só com aprovação.** Cada aprovação vale para uma ação exata, uma vez, por uma hora.
- **Poucos tokens.** Leitura, correlação e prioridade são feitas por código. A IA recebe só o que precisa de interpretação. Veja os [números medidos](docs/benchmark.md).
- **Prova guardada.** Evidência cifrada, com SHA-256, data em UTC e auditoria encadeada. Só uma pessoa marca um achado como validado.
- **Tudo no seu computador.** Funciona com Ollama ou sem IA nenhuma. Nenhum serviço externo é obrigatório.

## Rodar

Windows, com Python 3.12 e Node 24:

```
python -m venv .venv
.venv\Scripts\pip install -r requirements.lock
cd web && npm ci && npm run build && cd ..
.venv\Scripts\python -m chimera
```

Abra http://127.0.0.1:8600 e use o código que aparece no terminal para criar o administrador.

Com containers (Docker 28 ou mais novo): `docker compose up -d --build`. O código está em `docker compose logs app`.

## Ver funcionando sem alvo real

`.venv\Scripts\python testes\demonstracao.py` sobe um laboratório vulnerável só nesta máquina e um projeto pronto. Instale antes o `requirements-dev.txt`. Login e senha estão no início do arquivo, e os dados ficam em uma pasta temporária.

## Observação autônoma

Depois de registrar autorização e escopo, abra **Agentes → Execução autônoma**. A observação HTTP começa sem aprovação por ação. Uma pessoa com papel de aprovação pode criar uma campanha com duração, ações permitidas e limite de execuções; depois disso, o agente descobre portas e testa reflexo sem pedir aprovação a cada passo. Cada conexão passa pelo Scope Guardian. As respostas entram no cofre e alimentam o grafo; uma evidência nova dispara outra rodada. A fila evita repetir ações e o ciclo para quando não há novos passos.

Pela API, crie a campanha em `POST /api/projetos/{id}/campanhas` com `{"acoes":["rede.portas","http.reflexo"],"minutos":60,"limite":50}`. Inicie em `POST /api/projetos/{id}/autonomo` com `{"campanha":"ID"}`. Consulte `/api/projetos/{id}/tarefas` e revogue a campanha a qualquer momento.

Em **Agentes → Missões por objetivo**, descreva o que quer investigar e defina o máximo de ações. A missão persiste no banco, observa serviços, descobre links do mesmo host e replaneja a partir das evidências. Com campanha ativa, também pode mapear portas e testar parâmetros conhecidos. A IA, quando configurada, ordena somente candidatos já produzidos e validados pelo código; sem IA, a ordem é determinística. A missão termina no limite ou quando não há novas tarefas. Pela API, use `POST /api/projetos/{id}/missoes` com `{"objetivo":"Examinar a superfície web autorizada","limite":50,"campanha":"ID"}` e consulte `GET /api/projetos/{id}/missoes`.

Para incluir **Nuclei** numa missão, rode a plataforma diretamente no computador, instale Docker Compose, execute `docker compose build app` uma vez e coloque os modelos HTTP em `entrada/modelos`. Ao criar a campanha, marque **Permitir Nuclei em container isolado**. O executor inicia o proxy com acesso ao mesmo banco da instalação local e dispara até dez alvos web conhecidos por rodada, com taxa e tempo limitados, sem OAST nem modelos não HTTP. A saída JSONL entra automaticamente no cofre e no grafo. Se encontrar um achado e houver orçamento, o agente repete o exame, guarda uma segunda versão da evidência e registra no reteste se ele reapareceu. A validação final continua humana. Se Docker ou os modelos não estiverem disponíveis, a tarefa mostra o erro e a missão prossegue com as verificações nativas.

## Documentação

- [Manual: configuração e uso](docs/manual.md)
- [Limitações](docs/limitacoes.md)
- [Arquitetura e segurança](docs/arquitetura.md)
- [Benchmark](docs/benchmark.md)
- [Decisões de arquitetura](docs/adr)

Use somente em sistemas com autorização formal do dono.

