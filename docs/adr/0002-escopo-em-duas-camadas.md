# 2. Escopo aplicado no programa e na rede

**Decisão.** Toda conexão própria passa pelo Scope Guardian. Ferramentas externas rodam em uma rede sem rota, e a única saída é um proxy que consulta o mesmo Guardian.

**Motivo.** Procurar hosts no texto de um comando falha com redirecionamento, arquivo de alvos ou DNS trocado. Na rede, o destino real é conferido.

**Consequência.** A rede `internal` do Docker sozinha não basta: o teste mostrou que o container alcançava a máquina hospedeira pelo gateway. Por isso o modo de gateway isolado, que exige Docker 28.
