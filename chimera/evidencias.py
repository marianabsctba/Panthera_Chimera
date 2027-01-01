"""Evidence Vault: arquivos cifrados por projeto, com hash, versão e retenção."""
import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidTag

from .config import Config
from .db import Banco, agora, js, novo_id
from .seguranca import Auditoria, cifrar, decifrar


class Violada(Exception):
    pass


class Cofre:
    def __init__(self, banco: Banco, cfg: Config, auditoria: Auditoria):
        self.banco, self.cfg, self.auditoria = banco, cfg, auditoria
        cfg.cofre.mkdir(parents=True, exist_ok=True)

    def nova_chave(self, projeto: str) -> bytes:
        return cifrar(self.cfg.chave_mestra, secrets.token_bytes(32), "projeto:" + projeto)

    def chave(self, projeto: str) -> bytes:
        v = self.banco.valor("SELECT chave FROM projetos WHERE id=?", projeto)
        if v is None:
            raise KeyError("Projeto inexistente.")
        return decifrar(self.cfg.chave_mestra, v, "projeto:" + projeto)

    def _arquivo(self, eid: str):
        return self.cfg.cofre / eid[:2] / eid

    def guardar(self, projeto: str, dado: bytes, nome: str, origem: str, tipo: str, usuario: str, meta=None, serie: str | None = None) -> dict:
        """Conteúdo repetido devolve a evidência que já existe, a não ser que seja uma nova versão pedida."""
        sha = hashlib.sha256(dado).hexdigest()
        if serie is None:
            igual = self.banco.um("SELECT * FROM evidencias WHERE projeto=? AND sha256=? AND tipo=? AND expurgada IS NULL ORDER BY criado LIMIT 1", projeto, sha, tipo)
            if igual:
                return {**igual, "repetida": True}
        elif not self.banco.valor("SELECT 1 FROM evidencias WHERE projeto=? AND serie=?", projeto, serie):
            raise KeyError("Série de evidência inexistente neste projeto.")
        eid = novo_id()
        arquivo = self._arquivo(eid)
        arquivo.parent.mkdir(exist_ok=True)
        temporario = arquivo.with_suffix(".tmp")
        temporario.write_bytes(cifrar(self.chave(projeto), dado, f"{projeto}:{eid}:{sha}"))
        os.replace(temporario, arquivo)
        try:
            with self.banco.tx():
                versao = (self.banco.valor("SELECT max(versao) FROM evidencias WHERE serie=?", serie) or 0) + 1 if serie else 1
                self.banco.inserir("evidencias", id=eid, projeto=projeto, serie=serie or eid, versao=versao, nome=nome[:200], origem=origem[:200],
                                   tipo=tipo, sha256=sha, tamanho=len(dado), meta=js(meta or {}), usuario=usuario, criado=agora())
                self.auditoria.registrar(usuario, "evidencia.guardada", {"id": eid, "sha256": sha, "origem": origem[:200]}, projeto)
        except BaseException:
            arquivo.unlink(missing_ok=True)
            raise
        return {**self.banco.um("SELECT * FROM evidencias WHERE id=?", eid), "repetida": False}

    def ler(self, projeto: str, eid: str) -> tuple[dict, bytes]:
        e = self.banco.um("SELECT * FROM evidencias WHERE id=? AND projeto=?", eid, projeto)
        if not e:
            raise KeyError("Evidência inexistente neste projeto.")
        if e["expurgada"]:
            raise Violada("Conteúdo expurgado pela política de retenção.")
        try:
            dado = decifrar(self.chave(projeto), self._arquivo(eid).read_bytes(), f"{projeto}:{eid}:{e['sha256']}")
        except (InvalidTag, OSError):
            raise Violada("A evidência foi alterada ou está ausente.") from None
        if hashlib.sha256(dado).hexdigest() != e["sha256"]:
            raise Violada("O hash da evidência não confere.")
        return e, dado

    def integra(self, projeto: str, eid: str) -> bool:
        try:
            self.ler(projeto, eid)
            return True
        except (Violada, KeyError):
            return False

    def verificar(self, projeto: str) -> dict:
        ids = [e["id"] for e in self.banco.todos("SELECT id FROM evidencias WHERE projeto=? AND expurgada IS NULL", projeto)]
        ruins = [i for i in ids if not self.integra(projeto, i)]
        return {"total": len(ids), "violadas": ruins}

    def expurgar(self, ator="retencao") -> int:
        """Apaga só o conteúdo vencido. Hash e metadados ficam, para a trilha continuar explicável."""
        total = 0
        for p in self.banco.todos("SELECT id,retencao_dias FROM projetos WHERE situacao='encerrado'"):
            corte = (datetime.now(timezone.utc) - timedelta(days=p["retencao_dias"])).isoformat()
            for e in self.banco.todos("SELECT id FROM evidencias WHERE projeto=? AND expurgada IS NULL AND criado<?", p["id"], corte):
                with self.banco.tx():
                    self.banco.exec("UPDATE evidencias SET expurgada=? WHERE id=?", agora(), e["id"])
                    self.auditoria.registrar(ator, "evidencia.expurgada", {"id": e["id"]}, p["id"])
                self._arquivo(e["id"]).unlink(missing_ok=True)
                total += 1
        return total


def publico(e: dict) -> dict:
    return {**e, "meta": json.loads(e["meta"])}
