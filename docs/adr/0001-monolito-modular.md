# 1. Um programa Python com SQLite, e não seis serviços

**Situação.** A ideia inicial era Go, Python, PostgreSQL com pgvector, Redis, MinIO e Compose.

**Decisão.** Um programa Python modular, SQLite em modo WAL e pasta cifrada para evidências. O único processo separado é o proxy de saída.

**Motivo.** O uso é de uma pessoa ou equipe pequena, e nenhum serviço externo deve ser obrigatório. A fila no banco sobrevive a uma queda sem Redis. O cofre não ganha nada com MinIO em uma máquina só. Uma segunda linguagem dobraria o que precisa de manutenção e revisão.

**Custo.** Não há vários servidores em paralelo. Se for preciso, o caminho é PostgreSQL no lugar de `db.py` e pgvector no cache e no grafo.
