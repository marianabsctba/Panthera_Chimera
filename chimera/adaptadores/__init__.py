"""Adaptadores: transformam a saída de cada ferramenta em ativos e achados normalizados. Não abrem conexões."""
import json
import re
from dataclasses import dataclass, field

from ..conteudo import limpar, sem_segredos

SEVERIDADES = ("critica", "alta", "media", "baixa", "info")
_SEV = {"critical": "critica", "high": "alta", "medium": "media", "moderate": "media", "low": "baixa", "informational": "info", "info": "info",
        "error": "alta", "warning": "media", "warn": "baixa", "unknown": "info", "note": "info", "ok": "info"}


class Invalido(ValueError):
    pass


@dataclass
class Ativo:
    host: str
    porta: int | None = None
    protocolo: str = ""
    servico: str = ""
    produto: str = ""
    versao: str = ""
    url: str = ""
    rotas: list = field(default_factory=list)


@dataclass
class Achado:
    regra: str
    titulo: str
    severidade: str
    alvo: str                      # host ou "codigo:caminho"
    local: str = ""                # URL, arquivo:linha ou pacote
    porta: int | None = None
    descricao: str = ""
    cve: list = field(default_factory=list)
    cwe: list = field(default_factory=list)
    cvss: float | None = None
    remediacao: str = ""
    trecho: str = ""
    tipo: str = "vulnerabilidade"  # ou "configuracao" / "dependencia"

    def __post_init__(self):
        for campo, maximo in (("titulo", 200), ("descricao", 2000), ("remediacao", 1500), ("trecho", 800), ("local", 500), ("regra", 200)):
            setattr(self, campo, sem_segredos(limpar(str(getattr(self, campo) or ""), maximo)))
        if self.severidade not in SEVERIDADES:
            self.severidade = "info"


@dataclass
class Resultado:
    ativos: list = field(default_factory=list)
    achados: list = field(default_factory=list)


def severidade(texto) -> str:
    return _SEV.get(str(texto or "").strip().lower(), "info")


def cves(*textos) -> list[str]:
    return sorted({m.upper() for t in textos for m in re.findall(r"CVE-\d{4}-\d{4,7}", str(t or ""), re.I)})


def cwes(*textos) -> list[str]:
    return sorted({"CWE-" + m for t in textos for m in re.findall(r"CWE-(\d{1,5})", str(t or ""), re.I)}, key=lambda c: int(c[4:]))


def ler_json(dado: bytes):
    try:
        return json.loads(dado.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise Invalido("O arquivo não é um JSON válido.") from None


def linhas_json(dado: bytes) -> list:
    texto = dado.decode("utf-8-sig", "replace").strip()
    if texto.startswith("["):
        return ler_json(dado)
    saida = []
    for n, linha in enumerate(texto.splitlines(), 1):
        if linha.strip():
            try:
                saida.append(json.loads(linha))
            except ValueError:
                raise Invalido(f"Linha {n} não é um JSON válido.") from None
    return saida


def interpretar(ferramenta: str, dado: bytes) -> Resultado:
    from .ferramentas import ADAPTADORES
    if ferramenta not in ADAPTADORES:
        raise Invalido("Ferramenta sem adaptador.")
    try:
        return ADAPTADORES[ferramenta](dado)
    except Invalido:
        raise
    except (KeyError, TypeError, ValueError, AttributeError, IndexError):
        raise Invalido(f"O arquivo não está no formato esperado de {ferramenta}.") from None
