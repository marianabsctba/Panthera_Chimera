"""Executa Nuclei com argumentos fixos na rede isolada do Docker Compose."""
import os
import subprocess
import tempfile
from pathlib import Path


class NucleiRunner:
    def __init__(self, executar=subprocess.run, raiz: Path | None = None, dados: Path | None = None):
        self.executar = executar
        self.raiz = raiz or Path(__file__).resolve().parent.parent
        self.dados = dados

    def rodar(self, url: str, token: str) -> bytes:
        compose = self.raiz / "compose.yml"
        entrada = Path(os.environ.get("CHIMERA_ENTRADA", str(self.raiz / "entrada"))).resolve()
        if not compose.is_file() or not (entrada / "modelos").is_dir():
            raise RuntimeError("Docker Compose e a pasta entrada/modelos são necessários para executar Nuclei.")
        if self.dados is None:
            raise RuntimeError("Informe a pasta de dados da plataforma para iniciar o proxy isolado.")
        imagem = os.environ.get("CHIMERA_NUCLEI_IMAGE", "projectdiscovery/nuclei:v3.4.10")
        if not imagem.startswith(("projectdiscovery/nuclei:", "projectdiscovery/nuclei@")):
            raise ValueError("A imagem do Nuclei precisa ser da distribuição ProjectDiscovery.")
        ambiente = {**os.environ, "FERRAMENTA": imagem, "CHIMERA_ENTRADA": str(entrada), "CHIMERA_TOKEN": token,
                    "CHIMERA_DADOS_BIND": str(self.dados.resolve())}
        iniciar_proxy = ["docker", "compose", "-f", str(compose), "up", "-d", "--no-deps", "proxy"]
        comando = ["docker", "compose", "-f", str(compose), "run", "--rm", "-T", "--no-deps", "--entrypoint", "nuclei", "ferramenta",
                   "-u", url, "-t", "/entrada/modelos", "-jsonl", "-silent", "-ni", "-duc", "-pt", "http",
                   "-rl", "3", "-c", "1", "-timeout", "5", "-no-stdin"]
        try:
            with tempfile.TemporaryFile() as saida, tempfile.TemporaryFile() as erro:
                proxy = self.executar(iniciar_proxy, cwd=self.raiz, env=ambiente, stdin=subprocess.DEVNULL,
                                      stdout=saida, stderr=erro, timeout=40, check=False)
                if proxy.returncode:
                    erro.seek(0)
                    msg = erro.read(500).decode("utf-8", "replace").replace(token, "[redigido]")
                    raise RuntimeError("Proxy isolado não iniciou: " + msg.splitlines()[0][:300] if msg.strip() else "Proxy isolado não iniciou.")
                saida.seek(0)
                saida.truncate()
                erro.seek(0)
                erro.truncate()
                resultado = self.executar(comando, cwd=self.raiz, env=ambiente, stdin=subprocess.DEVNULL,
                                           stdout=saida, stderr=erro, timeout=120, check=False)
                erro.seek(0)
                msg = erro.read(2000).decode("utf-8", "replace").replace(token, "[redigido]")
                if resultado.returncode:
                    raise RuntimeError("Nuclei falhou: " + msg.splitlines()[0][:300] if msg.strip() else "Nuclei falhou sem detalhes.")
                saida.seek(0, os.SEEK_END)
                if saida.tell() > 4 * 1024 * 1024:
                    raise RuntimeError("Saída do Nuclei passou de 4 MiB.")
                saida.seek(0)
                return saida.read()
        except FileNotFoundError:
            raise RuntimeError("Docker Compose não está instalado nesta máquina.") from None
        except subprocess.TimeoutExpired:
            raise RuntimeError("Nuclei passou do limite de 120 segundos.") from None
