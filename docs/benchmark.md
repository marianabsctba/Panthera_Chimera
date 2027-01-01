# Benchmark

Compara duas formas de fazer a mesma tarefa, com o mesmo modelo e os mesmos dados: das saídas brutas de ferramenta, chegar à lista de achados únicos dentro do escopo, com a severidade certa.

- **Híbrida:** o fluxo do Chimera. Código lê, filtra e junta. A IA faz ameaças, revisão e correções.
- **Só LLM:** o modelo recebe a saída bruta em blocos e cuida de tudo.

Cada rodada tem cerca de 39 KB e 16 achados no gabarito. Medido em 01/01/2027, em um notebook com RTX 4050 de 6 GB, com Ollama.

| Modelo | Forma | Certos | Falsos positivos | Perdidos | Tokens (3 rodadas) | Segundos por rodada |
|---|---|---|---|---|---|---|
| qwen2.5:3b | híbrida | 48 de 48 | 0 | 0 | 6.645 | 4,9 a 7,6 |
| qwen2.5:3b | só LLM | 44 de 48 | 24 | 4 | 39.502 | 19,1 a 21,0 |
| qwen2.5:7b | híbrida | 48 de 48 | 0 | 0 | 8.580 | 61,4 a 110,9 |
| qwen2.5:7b | só LLM | 47 de 48 | 14 | 1 | 39.205 | 75,5 a 137,4 |

A híbrida usou 83% menos tokens com o 3B e 78% menos com o 7B. Ao repetir a avaliação igual, gastou zero tokens nas seis rodadas.

## O que estes números não dizem

- Os dados são gerados pelo próprio script, com repetição e itens fora do escopo. Não são de um cliente real.
- A tarefa favorece leitura por código, porque a saída tem estrutura. Em texto livre a diferença seria menor.
- As duas formas não entregam a mesma coisa: os tokens da híbrida já incluem ameaças, revisão e correções, que a outra não faz.
- A qualidade do texto escrito pela IA não foi medida.
- O 7B não cabe inteiro nessa placa e roda em parte na CPU. Os tempos dele variam muito.
- São três sementes por modelo. Não há comparação com outro produto.

## O que é coberto por teste, e não por medida

Retomada depois de queda, cache que não cruza projetos, orçamento sob concorrência e parada no meio de uma conexão estão em `testes/`.

## Repetir

Com o Ollama aberto: `.venv\Scripts\python benchmarks\comparar.py qwen2.5:3b 1,2,3`. O resultado completo fica em `benchmarks/resultado-*.json`.

Em placa pequena, descarregue o modelo anterior com `ollama stop` antes de trocar. Com os dois na memória, o Ollama responde erro 500.
