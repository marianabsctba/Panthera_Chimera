# 3. Regras primeiro, IA depois

**Decisão.** Leitura, escopo, repetição, severidade e prioridade são código. A IA só recebe o que precisa de interpretação, e o resultado é sugestão.

**Motivo.** É mais barato, repetível e auditável. Veja o [benchmark](../benchmark.md).

**Detalhe.** Cada achado vai para a IA com um código curto e fixo, como `A12`. Identificadores longos eram copiados errado pelo modelo pequeno, e a resposta paga era descartada. A posição na lista também não serve: o cache por semelhança ligaria a resposta ao achado errado.
