"""Configuração por variáveis de ambiente. Nada aqui exige serviço externo."""
import base64
import os
import secrets
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Config:
    dados: Path
    chave_mestra: bytes
    cookie_seguro: bool = False
    limite_upload: int = 32 * 1024 * 1024

    @property
    def banco(self) -> Path:
        return self.dados / "chimera.db"

    @property
    def cofre(self) -> Path:
        return self.dados / "evidencias"


def carregar(dados: str | None = None) -> Config:
    pasta = Path(dados or os.environ.get("CHIMERA_DADOS", "dados")).resolve()
    pasta.mkdir(parents=True, exist_ok=True)
    texto = os.environ.get("CHIMERA_CHAVE_MESTRA", "")
    if not texto:
        arquivo = Path(os.environ.get("CHIMERA_ARQUIVO_CHAVE", pasta / "mestra.key"))
        if not arquivo.exists():
            # Trocar a chave com dados já gravados tornaria o cofre ilegível: melhor parar.
            if (pasta / "chimera.db").exists():
                raise RuntimeError(f"Chave mestra não encontrada em {arquivo}, mas já existe um banco cifrado.")
            fd = os.open(arquivo, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(base64.b64encode(secrets.token_bytes(32)).decode())
        texto = arquivo.read_text().strip()
    chave = base64.b64decode(texto, validate=True)
    if len(chave) != 32:
        raise RuntimeError("A chave mestra precisa ter 32 bytes em base64.")
    return Config(
        dados=pasta,
        chave_mestra=chave,
        cookie_seguro=os.environ.get("CHIMERA_HTTPS", "0") == "1",
    )
