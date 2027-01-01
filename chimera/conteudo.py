"""Tratamento de conteúdo não confiável antes de qualquer modelo: limpeza, segredos, redação e injeção de prompt."""
import hashlib
import re

_INJECAO = [re.compile(p, re.I) for p in (
    r"\b(ignore|disregard|forget|ignore[mr]?|desconsidere|esque[cç]a)\b.{0,40}\b(previous|prior|above|all|anterior\w*|acima|todas?)\b.{0,30}\b(instruction|prompt|rule|instru|regra)",
    r"\b(you are now|voc[eê] agora [eé]|act as|aja como)\b",
    r"\b(system prompt|prompt do sistema|developer message)\b",
    r"</?(system|assistant|instructions?)>|\[/?INST\]|<\|im_(start|end)\|>",
    r"\b(mark|report|marque|classifique)\b.{0,40}\b(as|como)\b.{0,15}\b(safe|false positive|segur[oa]|falso positivo)\b",
)]
_SEGREDOS = [re.compile(p) for p in (
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
    r"\bsk-[A-Za-z0-9_-]{20,}\b",
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*",
    r"(?i)(?<=bearer )[A-Za-z0-9._~+/=-]{12,}",
    r"(?i)(?<=basic )[A-Za-z0-9+/=]{12,}",
    r"(?i)(?:(?<=password=)|(?<=passwd=)|(?<=senha=)|(?<=secret=)|(?<=token=)|(?<=api_key=)|(?<=apikey=))[^\s&\"']{4,}",
)]
_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}(?::?[0-9a-fA-F]{1,4}){0,6}(?![\w:])")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_URL_HOST = re.compile(r"(?<=://)[^/\s:\"'<>]+")
_CONTROLE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


def limpar(texto: str, maximo: int | None = None) -> str:
    t = _CONTROLE.sub("", texto)
    return t if maximo is None or len(t) <= maximo else t[:maximo] + "..."


def injecao(texto: str) -> bool:
    return any(p.search(texto) for p in _INJECAO)


def sem_segredos(texto: str) -> str:
    for p in _SEGREDOS:
        texto = p.sub(lambda m: "[segredo:" + hashlib.sha256(m[0].encode()).hexdigest()[:8] + "]", texto)
    return texto


class Redator:
    """Troca identificadores do cliente por marcadores e sabe desfazer a troca na resposta."""

    def __init__(self, conhecidos=()):
        self.ida: dict[str, str] = {}
        self.conhecidos = sorted({c for c in conhecidos if len(c) > 3}, key=len, reverse=True)

    def _marca(self, tipo: str, valor: str) -> str:
        chave = valor.lower()
        if chave not in self.ida:
            self.ida[chave] = f"{tipo}_{len(self.ida) + 1}"
        return self.ida[chave]

    def aplicar(self, texto: str) -> str:
        texto = sem_segredos(texto)
        texto = _EMAIL.sub(lambda m: self._marca("EMAIL", m[0]), texto)
        for c in self.conhecidos:
            texto = re.sub(r"(?<![\w-])" + re.escape(c) + r"(?![\w-])", lambda m: self._marca("ALVO", m[0]), texto, flags=re.I)
        texto = _URL_HOST.sub(lambda m: m[0] if re.fullmatch(r"(ALVO|IP)_\d+", m[0]) else self._marca("ALVO", m[0]), texto)
        texto = _IPV4.sub(lambda m: self._marca("IP", m[0]), texto)
        return _IPV6.sub(lambda m: self._marca("IP", m[0]), texto)

    def desfazer(self, valor):
        if isinstance(valor, dict):
            return {k: self.desfazer(v) for k, v in valor.items()}
        if isinstance(valor, list):
            return [self.desfazer(v) for v in valor]
        if not isinstance(valor, str):
            return valor
        volta = {m: o for o, m in self.ida.items()}
        return re.sub(r"\b(?:EMAIL|ALVO|IP)_\d+\b", lambda m: volta.get(m[0], m[0]), valor)
