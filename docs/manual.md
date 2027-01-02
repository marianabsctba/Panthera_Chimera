# Manual

## Uma avaliação, do começo ao fim

1. **Avaliações:** crie o cliente e o projeto.
2. **Escopo:** registre a autorização, com período e responsável. Inclua os destinos e exclua o que não pode ser tocado. A exclusão sempre vence. Se houver horário combinado, cadastre a janela.
3. **Projeto:** ajuste as regras de engajamento, o orçamento de tokens e a retenção. Mude a situação para "Em andamento".
4. **Evidências:** importe a saída das ferramentas. O que estiver fora do escopo é contado e descartado.
5. **Testes e aprovações:** rode as verificações próprias. As intrusivas entram na fila e esperam aprovação.
6. **Achados:** leia a evidência e as ressalvas. Marque como validado ou falso positivo, com justificativa.
7. **Retestes:** depois da correção, repita a verificação ou envie uma evidência nova. Um achado só passa a corrigido depois de um reteste que não o reproduz.
8. **Relatórios:** gere o técnico e o executivo, em português ou inglês, com a marca da sua empresa. O SARIF serve para outras ferramentas.

## Papéis

| Papel | Pode |
|---|---|
| admin | tudo, incluindo pessoas, modelos e religar a plataforma |
| lider | escopo, aprovações, validação e parada |
| pentester | importar, executar, validar e relatar nos projetos em que participa |
| leitor | ver os projetos em que participa |

O papel não abre projeto de outra equipe: é preciso ser participante.

## Modelos de IA

Em **Modelos de IA**, cadastre o provedor e pelo menos um modelo. O nível diz para que ele serve: 1 triagem, 2 análise, 3 raciocínio. O programa usa o menor nível que atende e sobe se a resposta vier inválida.

Para Ollama, baixe antes: `ollama pull qwen2.5:3b`. Para o cache por semelhança, baixe também `nomic-embed-text` e indique em "Embedding local".

Modelo externo só é usado no projeto que permitir, e os dados passam por redação antes de sair.

Com o Chimera em container e o Ollama na máquina, o endereço é `http://host.docker.internal:11434`. O Ollama precisa aceitar conexões dessa rede.

## Ferramentas externas

Na instalação local, uma missão pode disparar Nuclei automaticamente: instale Docker Compose, execute `docker compose build app`, coloque os modelos em `entrada/modelos`, crie uma campanha com Nuclei permitido e inicie a missão em **Agentes**. O executor inicia o proxy no Docker usando a mesma pasta de dados da instalação local. Não rode o `app` do Docker ao mesmo tempo que o aplicativo local. O Nuclei roda só modelos HTTP, com concorrência 1, até três requisições por segundo e prazo de 120 segundos. O proxy confere cada destino. A campanha precisa estar ativa; revogá-la invalida também o token do proxy. A saída JSONL entra como evidência cifrada. Um achado de Nuclei dispara uma segunda execução, se o orçamento permitir, e um reteste registra se foi reproduzido. A validação final continua humana. Se executar a plataforma dentro de um container, use a forma manual abaixo.

Aceitas na importação: Nmap (XML), Nuclei (JSONL), ZAP (JSON), Semgrep (JSON), Trivy (JSON), Gitleaks (JSON), testssl (JSON), TShark (JSON), OpenAPI (JSON). A base de CVE aceita o JSON da NVD 2.0 e o catálogo KEV da CISA.

Para rodar uma ferramenta com saída controlada:

1. Em **Testes e aprovações**, peça "Sessão do proxy de saída", aprove e execute. Copie o token.
2. Rode a ferramenta na rede isolada:

```
set CHIMERA_TOKEN=token-copiado
set FERRAMENTA=projectdiscovery/nuclei:v3.4.10
docker compose run --rm ferramenta -u https://alvo -t /entrada/modelos -p http://chimera:%CHIMERA_TOKEN%@proxy:8601 -jsonl -duc -ni -no-stdin > nuclei.jsonl
```

A rede isolada não tem internet, então os modelos do Nuclei não são baixados por ela. Baixe antes o `nuclei-templates` do projeto oficial em `entrada/modelos`. Essa pasta entra no container só para leitura.

Esse container não tem outro caminho para fora. Uma ferramenta rodada direto no seu computador, fora dele, não passa por esse controle.

## Parada

"Parar projeto" e "Parar tudo" cortam novas conexões, derrubam túneis abertos no proxy e cancelam aprovações. Só o admin religa a plataforma inteira.

## Variáveis

| Variável | Padrão | Uso |
|---|---|---|
| `CHIMERA_DADOS` | `dados` | pasta do banco e do cofre |
| `CHIMERA_CHAVE_MESTRA` | | chave de 32 bytes em base64 |
| `CHIMERA_ARQUIVO_CHAVE` | `dados/mestra.key` | arquivo da chave, se a variável acima estiver vazia |
| `CHIMERA_HOST`, `CHIMERA_PORTA` | `127.0.0.1`, `8600` | endereço da interface |
| `CHIMERA_HOSTS` | `localhost,127.0.0.1` | nomes aceitos no navegador |
| `CHIMERA_HTTPS` | `0` | use `1` atrás de um proxy com TLS, para o cookie seguro |
| `CHIMERA_PROXY_HOST`, `CHIMERA_PROXY_PORTA` | `127.0.0.1`, `8601` | endereço do proxy de saída |
| `CHIMERA_TOKEN_METRICAS` | | libera `/metrics`, no formato do Prometheus, com este token |

## Cópia de segurança

Pare o programa e copie a pasta de dados. Guarde a `mestra.key` em outro lugar: sem ela o cofre não abre, e quem tiver as duas coisas lê tudo.

## Testes

```
.venv\Scripts\pip install -r requirements.lock -r requirements-dev.txt
.venv\Scripts\python -m pytest -n 4
```

O isolamento de rede é testado em Linux ou WSL, com a imagem construída: `python3 testes/testar_containers.py`.
