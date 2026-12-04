#!/usr/bin/env python3
"""
repo-checker: análisis ESTÁTICO de un repositorio recibido de un "reclutador".

Contexto (caso Binance, octubre de 2026): el acceso inicial se logró con una
entrevista de trabajo falsa cuya "prueba técnica" ejecutaba malware al
instalarse o abrirse. Esta herramienta revisa el repositorio ANTES de abrirlo
en el IDE o de ejecutar `npm install`, `pip install`, `make`, etc., y señala
los puntos de ejecución automática y el código con aspecto ofuscado.

Garantías de diseño:
  * Nunca ejecuta nada del repositorio analizado: solo lee bytes del disco.
  * No sigue enlaces simbólicos (los reporta si apuntan fuera del repositorio).
  * Solo usa la biblioteca estándar de Python 3.

Uso rápido:
    python repo_checker.py RUTA_DEL_REPO [--json informe.json] [--formato json]

Códigos de salida: 0 = riesgo bajo, 1 = medio, 2 = alto, 3 = error de uso.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

__version__ = "1.0.0"

# --------------------------------------------------------------------------
# Modelo de datos
# --------------------------------------------------------------------------

NIVELES = ("bajo", "medio", "alto")
_ORDEN = {n: i for i, n in enumerate(NIVELES)}


@dataclass
class Hallazgo:
    regla: str          # identificador estable de la regla (p. ej. NPM-LIFECYCLE)
    nivel: str          # bajo | medio | alto
    archivo: str        # ruta relativa al repositorio, con "/"
    linea: int | None   # 1-based, si aplica
    motivo: str         # explicación en español de por qué es peligroso
    evidencia: str = "" # fragmento (recortado) que ha disparado la regla
    ocurrencias: int = 1


@dataclass
class Informe:
    repositorio: str
    fecha: str
    version: str
    riesgo: str
    resumen: dict
    archivos_analizados: int
    hallazgos: list[Hallazgo] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["hallazgos"] = [asdict(h) for h in self.hallazgos]
        return d


# --------------------------------------------------------------------------
# Configuración del análisis
# --------------------------------------------------------------------------

# Scripts de npm que se ejecutan solos durante `npm install` / `npm ci`.
NPM_LIFECYCLE = (
    "preinstall", "install", "postinstall",
    "prepublish", "preprepare", "prepare", "postprepare",
)
# Scripts que el "reclutador" te pide lanzar a mano en la prueba técnica.
NPM_HABITUALES = ("start", "dev", "test", "build", "serve", "prestart", "pretest", "predev")

EXT_CODIGO = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".py", ".pyw",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
}
DIRS_IGNORADOS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache"}
TAM_MAX = 2 * 1024 * 1024  # no leemos ficheros > 2 MiB (se reporta)
EVIDENCIA_MAX = 160

# Comandos de descarga + ejecución ("curl | sh" y equivalentes).
RE_DESCARGA_EJECUTA = re.compile(
    r"(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"
    r"|(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(iex|invoke-expression)\b"
    r"|\b(iex|invoke-expression)\s*\(\s*(new-object\s+net\.webclient|\(?\s*iwr|\(?\s*irm)"
    r"|powershell(\.exe)?\s+[^\n]*-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}"
    r"|certutil(\.exe)?\s+[^\n]*-urlcache"
    r"|mshta\s+https?://",
    re.IGNORECASE,
)
RE_BASE64_LARGO = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
RE_HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")
RE_IP_PUERTO = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}")
RE_ESPACIOS_OCULTOS = re.compile(r"[ \t]{150,}\S")
# Rutas típicas de carteras de criptomonedas y extensiones de navegador que
# roban los infostealers de estas campañas (BeaverTail, InvisibleFerret...).
RE_CARTERAS = re.compile(
    r"nkbihfbeogaeaoehlefnkodbefgpgknn"   # MetaMask
    r"|bfnaelmomeimhlpmgjnjophhpkkoljpa"  # Phantom
    r"|hnfanknocfeofbddgcijnmhnfnkdnaad"  # Coinbase Wallet
    r"|egjidjbpglichdcondbcbdnbeeppgdph"  # Trust Wallet
    r"|Local Extension Settings"
    r"|\.config[/\\]solana|id\.json\b.*solana"
    r"|Exodus[/\\]exodus\.wallet|\bwallet\.dat\b"
    r"|login\.keychain|Login Data\b",
    re.IGNORECASE,
)

REGLAS_JS = [
    ("JS-EVAL", "medio", re.compile(r"\beval\s*\("),
     "Uso de eval(): ejecuta texto como código; es la forma habitual de lanzar una carga ofuscada."),
    ("JS-FUNCTION", "medio", re.compile(r"\bnew\s+Function\s*\(|(?<![\w.])Function\s*\(\s*['\"`]"),
     "Constructor Function(...): equivalente a eval, muy usado para ocultar código."),
    ("JS-CHILD-PROCESS", "medio",
     re.compile(r"child_process|\b(execSync|spawnSync|execFileSync)\s*\("),
     "Uso de child_process: el código JavaScript lanza procesos del sistema operativo."),
    ("JS-DECODE-EXEC", "alto",
     re.compile(r"(eval|Function)\s*\(\s*(atob|Buffer\.from)\s*\("),
     "Decodifica una cadena y la ejecuta directamente: patrón clásico de cargador (loader) ofuscado."),
]
REGLAS_PY = [
    ("PY-EXEC", "medio", re.compile(r"(?<![\w.])(exec|eval)\s*\("),
     "Uso de exec()/eval(): ejecuta texto como código Python."),
    ("PY-DECODE-EXEC", "alto",
     re.compile(r"(exec|eval)\s*\(\s*(base64\.\w*decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex)"),
     "Decodifica/descomprime una cadena y la ejecuta: patrón clásico de cargador ofuscado."),
    ("PY-PROCESOS", "medio",
     re.compile(r"\bsubprocess\.(run|call|Popen|check_output|check_call)\b|\bos\.(system|popen)\s*\("),
     "Lanza procesos del sistema operativo desde Python."),
]


# --------------------------------------------------------------------------
# Utilidades
# --------------------------------------------------------------------------

def _recorta(texto: str, n: int = EVIDENCIA_MAX) -> str:
    texto = " ".join(texto.strip().split())
    return texto if len(texto) <= n else texto[: n - 1] + "…"


def _lee_texto(ruta: Path) -> str | None:
    try:
        if ruta.stat().st_size > TAM_MAX:
            return None
        return ruta.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None


def _linea_de(texto: str, pos: int) -> int:
    return texto.count("\n", 0, pos) + 1


def _quita_comentarios_jsonc(texto: str) -> str:
    """Convierte JSONC (formato de .vscode/*.json) en JSON estándar.

    Elimina comentarios // y /* */ respetando las cadenas, y comas finales.
    """
    out, i, n = [], 0, len(texto)
    en_cadena = False
    while i < n:
        c = texto[i]
        if en_cadena:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(texto[i + 1])
                i += 2
                continue
            if c == '"':
                en_cadena = False
            i += 1
        elif c == '"':
            en_cadena = True
            out.append(c)
            i += 1
        elif texto.startswith("//", i):
            j = texto.find("\n", i)
            i = n if j == -1 else j
        elif texto.startswith("/*", i):
            j = texto.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def _carga_jsonc(texto: str):
    try:
        return json.loads(_quita_comentarios_jsonc(texto))
    except (json.JSONDecodeError, ValueError):
        return None


def _busca_linea(texto: str, aguja: str) -> int | None:
    pos = texto.find(aguja)
    return None if pos < 0 else _linea_de(texto, pos)


def _comando_peligroso(cmd: str) -> str | None:
    """Devuelve el motivo si un comando de script parece descargar/ejecutar código."""
    if RE_DESCARGA_EJECUTA.search(cmd):
        return "descarga y ejecuta código de Internet (curl|sh o equivalente)"
    if re.search(r"\bnode\s+(-e|--eval|-p|--print)\b|\bpython[0-9.]*\s+-c\b", cmd):
        return "ejecuta código en línea (node -e / python -c)"
    if re.search(r"base64|atob|frombase64string", cmd, re.IGNORECASE):
        return "decodifica contenido en base64"
    if re.search(r"\b(curl|wget|iwr|invoke-webrequest)\b", cmd, re.IGNORECASE):
        return "descarga contenido de Internet durante la instalación"
    return None


# --------------------------------------------------------------------------
# Analizador
# --------------------------------------------------------------------------

class Analizador:
    def __init__(self, raiz: Path):
        self.raiz = raiz.resolve()
        self.hallazgos: list[Hallazgo] = []
        self.archivos_analizados = 0

    # -- registro ---------------------------------------------------------
    def _rel(self, ruta: Path) -> str:
        try:
            return ruta.relative_to(self.raiz).as_posix()
        except ValueError:
            return ruta.as_posix()

    def anota(self, regla, nivel, ruta, linea, motivo, evidencia="", ocurrencias=1):
        assert nivel in NIVELES
        self.hallazgos.append(
            Hallazgo(regla, nivel, self._rel(ruta) if isinstance(ruta, Path) else ruta,
                     linea, motivo, _recorta(evidencia), ocurrencias)
        )

    # -- recorrido --------------------------------------------------------
    def _recorre(self) -> Iterable[Path]:
        for dirpath, dirnames, filenames in os.walk(self.raiz, followlinks=False):
            d = Path(dirpath)
            # node_modules versionado dentro del repo es sospechoso por sí mismo
            if "node_modules" in dirnames:
                self.anota("NODE-MODULES-INCLUIDO", "medio", d / "node_modules", None,
                           "El repositorio trae node_modules ya incluido: puede contener paquetes "
                           "modificados que no se revisan con npm audit. No se analiza su contenido; "
                           "bórralo y reinstala desde el registro oficial.")
            for nombre in list(dirnames):
                p = d / nombre
                if p.is_symlink():
                    self._revisa_symlink(p)
                    dirnames.remove(nombre)
                elif nombre in DIRS_IGNORADOS:
                    dirnames.remove(nombre)
            for nombre in filenames:
                p = d / nombre
                if p.is_symlink():
                    self._revisa_symlink(p)
                    continue
                yield p

    def _revisa_symlink(self, p: Path) -> None:
        try:
            destino = Path(os.readlink(p))
        except OSError:
            return
        absoluto = (p.parent / destino).resolve() if not destino.is_absolute() else destino.resolve()
        try:
            absoluto.relative_to(self.raiz)
        except ValueError:
            self.anota("SYMLINK-EXTERNO", "medio", p, None,
                       "Enlace simbólico que apunta fuera del repositorio: puede usarse para leer o "
                       "sobrescribir ficheros de tu equipo (claves SSH, configuración, carteras).",
                       f"-> {destino}")

    # -- punto de entrada -------------------------------------------------
    def analiza(self) -> Informe:
        if not self.raiz.is_dir():
            raise NotADirectoryError(f"No es un directorio: {self.raiz}")

        self._revisa_git()  # .git se omite en el recorrido general
        for ruta in self._recorre():
            self.archivos_analizados += 1
            self._despacha(ruta)

        self._ordena_y_agrupa()
        resumen = {n: sum(1 for h in self.hallazgos if h.nivel == n) for n in NIVELES}
        riesgo = "bajo"
        for h in self.hallazgos:
            if _ORDEN[h.nivel] > _ORDEN[riesgo]:
                riesgo = h.nivel
        return Informe(
            repositorio=str(self.raiz),
            fecha=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            version=__version__,
            riesgo=riesgo,
            resumen=resumen,
            archivos_analizados=self.archivos_analizados,
            hallazgos=self.hallazgos,
        )

    def _despacha(self, ruta: Path) -> None:
        nombre = ruta.name.lower()
        rel = self._rel(ruta)
        partes = rel.lower().split("/")

        if ruta.stat().st_size > TAM_MAX:
            if ruta.suffix.lower() in EXT_CODIGO:
                self.anota("FICHERO-GRANDE", "bajo", ruta, None,
                           "Fichero de código mayor de 2 MiB: no se analiza; revísalo a mano.")
            return

        if nombre == "package.json":
            self._revisa_package_json(ruta)
        elif partes[-2:] == [".vscode", "tasks.json"]:
            self._revisa_vscode_tasks(ruta)
        elif partes[-2:] == [".vscode", "settings.json"]:
            self._revisa_vscode_settings(ruta)
        elif nombre in ("devcontainer.json", ".devcontainer.json"):
            self._revisa_devcontainer(ruta)
        elif nombre == "setup.py":
            self._revisa_setup_py(ruta)
        elif nombre == "pyproject.toml":
            self._revisa_pyproject(ruta)
        elif nombre in ("makefile", "gnumakefile") or ruta.suffix.lower() == ".mk":
            self._revisa_makefile(ruta)
        elif nombre == ".gitattributes":
            self._revisa_gitattributes(ruta)
        elif nombre == ".pre-commit-config.yaml":
            self.anota("PRE-COMMIT", "bajo", ruta, None,
                       "Configuración de pre-commit: si ejecutas `pre-commit install`, sus hooks se "
                       "lanzarán en cada commit. Revisa los repositorios que descarga.")
        elif ruta.suffix.lower() == ".pth":
            self._revisa_pth(ruta)

        # Hooks de git distribuidos fuera de .git (husky, .githooks, etc.)
        if len(partes) >= 2 and partes[-2] in (".husky", ".githooks", "githooks", ".hooks") \
                and not nombre.startswith(("_", ".")) and not nombre.endswith(".sample"):
            self._revisa_hook(ruta, gestor=partes[-2])

        if ruta.suffix.lower() in EXT_CODIGO:
            self._revisa_codigo(ruta)

    # -- npm ----------------------------------------------------------------
    def _revisa_package_json(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        datos = _carga_jsonc(texto)
        if not isinstance(datos, dict):
            self.anota("NPM-JSON-INVALIDO", "bajo", ruta, None,
                       "package.json no se puede interpretar: revísalo manualmente.")
            return
        scripts = datos.get("scripts") or {}
        if isinstance(scripts, dict):
            for nombre, cmd in scripts.items():
                if not isinstance(cmd, str):
                    continue
                linea = _busca_linea(texto, f'"{nombre}"')
                peligro = _comando_peligroso(cmd)
                if nombre in NPM_LIFECYCLE:
                    nivel = "alto" if peligro else "medio"
                    motivo = (f"Script '{nombre}' de ciclo de vida: npm lo ejecuta AUTOMÁTICAMENTE al "
                              f"hacer `npm install`, sin preguntar.")
                    if peligro:
                        motivo += f" Además, {peligro}."
                    motivo += " Instala con `npm install --ignore-scripts` hasta revisarlo."
                    self.anota("NPM-LIFECYCLE", nivel, ruta, linea, motivo, f'"{nombre}": "{cmd}"')
                elif peligro:
                    nivel = "alto" if nombre in NPM_HABITUALES else "medio"
                    self.anota("NPM-SCRIPT-PELIGROSO", nivel, ruta, linea,
                               f"El script '{nombre}' {peligro}. Las pruebas técnicas falsas piden "
                               f"ejecutar `npm run {nombre}`/`npm start` como paso normal.",
                               f'"{nombre}": "{cmd}"')
        # Dependencias que no vienen del registro de npm
        for seccion in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = datos.get(seccion) or {}
            if not isinstance(deps, dict):
                continue
            for dep, ver in deps.items():
                if isinstance(ver, str) and re.match(r"(https?:|git\+|git:|github:|file:|[\w.-]+/[\w.-]+(#.*)?$)", ver):
                    self.anota("NPM-DEP-EXTERNA", "medio", ruta, _busca_linea(texto, f'"{dep}"'),
                               f"La dependencia '{dep}' no se descarga del registro de npm sino de una "
                               f"URL/repositorio/ruta: escapa a las comprobaciones habituales y sus "
                               f"scripts de instalación también se ejecutan.",
                               f'"{dep}": "{ver}"')

    # -- VS Code / devcontainers ----------------------------------------
    def _revisa_vscode_tasks(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        datos = _carga_jsonc(texto)
        if not isinstance(datos, dict):
            if "folderopen" in texto.lower():
                self.anota("VSCODE-FOLDEROPEN", "alto", ruta, _busca_linea(texto, "folderOpen"),
                           "tasks.json (no interpretable) menciona runOn: folderOpen.")
            return
        for tarea in datos.get("tasks") or []:
            if not isinstance(tarea, dict):
                continue
            run_on = (tarea.get("runOptions") or {}).get("runOn")
            if str(run_on).lower() == "folderopen":
                comando = " ".join(str(x) for x in [tarea.get("command", "")] + list(tarea.get("args", []) or []))
                for so in ("windows", "linux", "osx"):
                    if isinstance(tarea.get(so), dict) and tarea[so].get("command"):
                        comando += f" | {so}: {tarea[so]['command']}"
                self.anota("VSCODE-FOLDEROPEN", "alto", ruta, _busca_linea(texto, "folderOpen"),
                           "Tarea de VS Code con \"runOn\": \"folderOpen\": se ejecuta SOLA al abrir la "
                           "carpeta si el espacio de trabajo es de confianza. Abre el repo en Modo "
                           "restringido (no confiar) hasta revisarlo.",
                           f"{tarea.get('label', '(sin label)')}: {comando}")

    def _revisa_vscode_settings(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        if re.search(r'"task\.allowAutomaticTasks"\s*:\s*"on"', texto):
            self.anota("VSCODE-AUTOTASKS", "alto", ruta, _busca_linea(texto, "task.allowAutomaticTasks"),
                       "El repositorio intenta activar task.allowAutomaticTasks para que las tareas "
                       "folderOpen se ejecuten sin preguntar.")
        if re.search(r'"(terminal\.integrated\.(shell|shellArgs|profiles)|python\.(defaultInterpreterPath|pythonPath)|'
                     r'npm\.packageManager|eslint\.runtime|git\.path)', texto):
            self.anota("VSCODE-SETTINGS-EJECUTABLE", "medio", ruta, None,
                       "settings.json del repo cambia qué ejecutable usa VS Code (shell, intérprete, "
                       "git, eslint…): puede apuntar a un binario incluido en el repo.")

    def _revisa_devcontainer(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        datos = _carga_jsonc(texto)
        if not isinstance(datos, dict):
            return
        for clave in ("initializeCommand", "onCreateCommand", "updateContentCommand",
                      "postCreateCommand", "postStartCommand", "postAttachCommand"):
            if clave in datos:
                nivel = "alto" if clave == "initializeCommand" else "medio"
                extra = (" initializeCommand se ejecuta en TU MÁQUINA (no en el contenedor)."
                         if clave == "initializeCommand" else " Se ejecuta dentro del contenedor.")
                self.anota("DEVCONTAINER-CMD", nivel, ruta, _busca_linea(texto, clave),
                           f"devcontainer define '{clave}', que se lanza automáticamente al abrir el "
                           f"proyecto en un contenedor.{extra}", f"{clave}: {datos[clave]}")

    # -- git ------------------------------------------------------------
    def _revisa_git(self) -> None:
        git = self.raiz / ".git"
        if not git.is_dir() or git.is_symlink():
            return
        hooks = git / "hooks"
        if hooks.is_dir():
            for h in sorted(hooks.iterdir()):
                if h.is_file() and not h.name.endswith(".sample"):
                    self._revisa_hook(h, gestor=".git/hooks")
        config = git / "config"
        texto = _lee_texto(config) if config.is_file() else None
        if texto:
            for clave, motivo in (
                ("hookspath", "redirige los hooks de git a otra carpeta (posiblemente del propio repo)"),
                ("fsmonitor", "ejecuta un programa en cada `git status` (también desde el IDE)"),
                ("sshcommand", "sustituye el comando ssh que usa git"),
                ("editor", "sustituye el editor que lanza git"),
                ("pager", "sustituye el paginador que lanza git"),
            ):
                m = re.search(rf"^\s*{clave}\s*=\s*(.+)$", texto, re.IGNORECASE | re.MULTILINE)
                if m:
                    self.anota("GIT-CONFIG", "alto", config, _linea_de(texto, m.start()),
                               f".git/config {motivo}. Esto solo llega si recibes el repo como "
                               f"archivo comprimido con la carpeta .git incluida.", m.group(0))
            for m in re.finditer(r'^\s*\[filter\s+"[^"]+"\]', texto, re.IGNORECASE | re.MULTILINE):
                self.anota("GIT-CONFIG", "alto", config, _linea_de(texto, m.start()),
                           ".git/config define un filtro (clean/smudge) que ejecuta comandos al "
                           "hacer checkout o add.", m.group(0))

    def _revisa_hook(self, ruta: Path, gestor: str) -> None:
        texto = _lee_texto(ruta) or ""
        en_git = gestor == ".git/hooks"
        nivel = "alto" if en_git else "medio"
        motivo = (f"Hook de git '{ruta.name}' en {gestor}: se ejecuta automáticamente con operaciones "
                  f"de git (checkout, commit, merge…). ")
        if en_git:
            motivo += "Un repo clonado nunca trae hooks activos: si están aquí, el repo se te ha enviado empaquetado a propósito."
        else:
            motivo += "Se activa si un script (p. ej. 'prepare' con husky) configura core.hooksPath."
        peligro = _comando_peligroso(texto)
        if peligro:
            nivel = "alto"
            motivo += f" Además, {peligro}."
        primera = next((l for l in texto.splitlines() if l.strip() and not l.startswith("#")), "")
        self.anota("GIT-HOOK", nivel, ruta, None, motivo, primera)

    def _revisa_gitattributes(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        m = re.search(r"\bfilter=\S+", texto)
        if m:
            self.anota("GIT-FILTER", "bajo", ruta, _linea_de(texto, m.start()),
                       ".gitattributes usa filtros: solo ejecutan algo si además están definidos en "
                       "la configuración de git; compruébalo.", m.group(0))

    # -- Python ---------------------------------------------------------
    def _revisa_setup_py(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        indicios = []
        for patron, desc in (
            (r"\bcmdclass\b", "redefine comandos de instalación (cmdclass)"),
            (r"\bsubprocess\b|\bos\.(system|popen)\b", "lanza procesos"),
            (r"\burllib\b|\brequests\b|\bhttp\.client\b|\bsocket\b", "hace conexiones de red"),
            (r"(?<![\w.])(exec|eval)\s*\(", "ejecuta texto como código"),
            (r"\bbase64\b|\bzlib\b|\bmarshal\b", "decodifica contenido"),
        ):
            if re.search(patron, texto):
                indicios.append(desc)
        if indicios:
            nivel = "alto" if len(indicios) >= 2 or "lanza procesos" in indicios else "medio"
            self.anota("PY-SETUP", nivel, ruta, None,
                       "setup.py se ejecuta como programa Python durante `pip install .` y en este "
                       "caso " + ", ".join(indicios) + ". Usa `pip download --no-deps` o revisa antes.",
                       ", ".join(indicios))
        else:
            self.anota("PY-SETUP", "bajo", ruta, None,
                       "setup.py presente: es código que pip ejecuta al instalar; no se han visto "
                       "indicios peligrosos.")

    def _revisa_pyproject(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        if re.search(r"^\s*backend-path\s*=", texto, re.MULTILINE):
            self.anota("PY-BACKEND-LOCAL", "alto", ruta, _busca_linea(texto, "backend-path"),
                       "pyproject.toml usa un backend de construcción incluido en el propio repo "
                       "(backend-path): pip ejecutará ese código al instalar.",
                       _recorta(texto[texto.find("backend-path"):].splitlines()[0]))
        if re.search(r"^\s*\[tool\.setuptools\.cmdclass\]", texto, re.MULTILINE):
            self.anota("PY-CMDCLASS", "medio", ruta, _busca_linea(texto, "cmdclass"),
                       "pyproject.toml redefine comandos de setuptools (cmdclass): código propio "
                       "durante la instalación.")
        m = re.search(r'build-backend\s*=\s*"([^"]+)"', texto)
        if m and m.group(1).split(".")[0] not in (
                "setuptools", "hatchling", "flit_core", "poetry", "pdm", "maturin",
                "scikit_build_core", "mesonpy", "uv_build", "whey", "sipbuild"):
            self.anota("PY-BACKEND-RARO", "medio", ruta, _linea_de(texto, m.start()),
                       f"Backend de construcción poco común '{m.group(1)}': verifica que existe en "
                       f"PyPI y que no es un typosquatting.", m.group(0))

    def _revisa_pth(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        for i, l in enumerate(texto.splitlines(), 1):
            if l.lstrip().startswith("import"):
                self.anota("PY-PTH", "alto", ruta, i,
                           "Fichero .pth con 'import': si se instala en site-packages se ejecuta cada "
                           "vez que arranca Python.", l)
                break

    # -- Makefile -------------------------------------------------------
    def _revisa_makefile(self, ruta: Path) -> None:
        texto = _lee_texto(ruta) or ""
        peligro_visto = False
        for i, linea in enumerate(texto.splitlines(), 1):
            peligro = _comando_peligroso(linea)
            if peligro:
                peligro_visto = True
                self.anota("MAKEFILE-PELIGROSO", "alto", ruta, i,
                           f"Una receta del Makefile {peligro}. `make`/`make install` es un paso "
                           f"típico de las instrucciones de la prueba.", linea)
        if not peligro_visto:
            objetivos = re.findall(r"^([A-Za-z0-9_.-]+)\s*:(?!=)", texto, re.MULTILINE)
            self.anota("MAKEFILE", "bajo", ruta, None,
                       "Makefile presente: `make` ejecuta comandos de shell. Revisa los objetivos "
                       "antes de lanzarlo.", "objetivos: " + ", ".join(objetivos[:10]))

    # -- Código fuente --------------------------------------------------
    def _revisa_codigo(self, ruta: Path) -> None:
        texto = _lee_texto(ruta)
        if texto is None:
            return
        ext = ruta.suffix.lower()
        es_js = ext in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"}
        es_py = ext in {".py", ".pyw"}
        es_min = ruta.name.lower().endswith((".min.js", ".min.mjs"))

        reglas = (REGLAS_JS if es_js else []) + (REGLAS_PY if es_py else [])
        for regla, nivel, patron, motivo in reglas:
            self._busca_todas(ruta, texto, regla, nivel, patron, motivo)

        self._busca_todas(ruta, texto, "DESCARGA-Y-EJECUTA", "alto", RE_DESCARGA_EJECUTA,
                          "Descarga código de Internet y lo ejecuta en el mismo comando "
                          "(curl | sh, iwr | iex, powershell -enc…).")
        self._busca_todas(ruta, texto, "RUTAS-CARTERAS", "alto", RE_CARTERAS,
                          "Referencias a datos de carteras de criptomonedas, extensiones de navegador "
                          "o contraseñas guardadas: comportamiento típico de infostealer "
                          "(BeaverTail/InvisibleFerret en campañas de entrevistas falsas).")
        self._busca_todas(ruta, texto, "URL-IP-PUERTO", "medio", RE_IP_PUERTO,
                          "URL con IP y puerto en lugar de dominio: habitual en servidores de mando y "
                          "control (C2).")

        # Ofuscación
        b64 = RE_BASE64_LARGO.search(texto)
        if b64:
            ejecuta = re.search(r"\b(eval|exec|Function|child_process|subprocess)\b", texto)
            self.anota("BASE64-LARGO", "alto" if ejecuta else "medio", ruta, _linea_de(texto, b64.start()),
                       f"Cadena tipo base64 de {len(b64.group(0))} caracteres"
                       + (" en un fichero que además ejecuta código dinámico o procesos: patrón de "
                          "carga útil oculta." if ejecuta else ": posible carga útil codificada."),
                       b64.group(0)[:60] + "…",
                       ocurrencias=len(RE_BASE64_LARGO.findall(texto)))
        if RE_HEX_ESCAPES.search(texto):
            m = RE_HEX_ESCAPES.search(texto)
            self.anota("HEX-ESCAPES", "medio", ruta, _linea_de(texto, m.start()),
                       "Secuencia larga de escapes \\xNN: texto ocultado deliberadamente.",
                       m.group(0)[:60] + "…")
        m = RE_ESPACIOS_OCULTOS.search(texto)
        if m:
            self.anota("CODIGO-OCULTO-ESPACIOS", "alto", ruta, _linea_de(texto, m.start()),
                       "Código precedido de cientos de espacios en la misma línea: truco para que "
                       "quede fuera de la vista en el editor o en la web de GitHub.",
                       texto[m.end() - 1: m.end() + 80])
        if not es_min:
            largas = [i for i, l in enumerate(texto.splitlines(), 1) if len(l) > 1000]
            if largas:
                self.anota("LINEA-MUY-LARGA", "medio", ruta, largas[0],
                           f"{len(largas)} línea(s) de más de 1000 caracteres en un fichero que no es "
                           f".min.js: típico de código ofuscado o minificado a propósito.",
                           ocurrencias=len(largas))

    def _busca_todas(self, ruta, texto, regla, nivel, patron, motivo):
        coincidencias = list(patron.finditer(texto))
        if coincidencias:
            m = coincidencias[0]
            ini = texto.rfind("\n", 0, m.start()) + 1
            fin = texto.find("\n", m.end())
            linea_txt = texto[ini: fin if fin != -1 else len(texto)]
            self.anota(regla, nivel, ruta, _linea_de(texto, m.start()), motivo,
                       linea_txt, ocurrencias=len(coincidencias))

    def _ordena_y_agrupa(self) -> None:
        self.hallazgos.sort(key=lambda h: (-_ORDEN[h.nivel], h.archivo, h.linea or 0, h.regla))


# --------------------------------------------------------------------------
# API pública y CLI
# --------------------------------------------------------------------------

def analizar(ruta: str | os.PathLike) -> Informe:
    """Analiza estáticamente el repositorio en `ruta` y devuelve un Informe."""
    return Analizador(Path(ruta)).analiza()


_COLORES = {"alto": "\033[1;31m", "medio": "\033[33m", "bajo": "\033[36m"}
_RESET = "\033[0m"


def formatea_consola(inf: Informe, color: bool = True) -> str:
    def c(nivel, txt):
        return f"{_COLORES[nivel]}{txt}{_RESET}" if color else txt

    lineas = [
        "=" * 72,
        f" repo-checker {inf.version} · análisis estático (no se ha ejecutado nada)",
        "=" * 72,
        f" Repositorio : {inf.repositorio}",
        f" Ficheros    : {inf.archivos_analizados}",
        f" Hallazgos   : {len(inf.hallazgos)}  (alto={inf.resumen['alto']}, "
        f"medio={inf.resumen['medio']}, bajo={inf.resumen['bajo']})",
        f" RIESGO      : {c(inf.riesgo, inf.riesgo.upper())}",
        "-" * 72,
    ]
    if not inf.hallazgos:
        lineas.append(" Sin hallazgos. Aun así, ábrelo en Modo restringido e instala con --ignore-scripts.")
    for h in inf.hallazgos:
        donde = h.archivo + (f":{h.linea}" if h.linea else "")
        veces = f" (x{h.ocurrencias})" if h.ocurrencias > 1 else ""
        lineas.append(f" [{c(h.nivel, h.nivel.upper().ljust(5))}] {h.regla}{veces}  {donde}")
        lineas.append(f"         motivo   : {h.motivo}")
        if h.evidencia:
            lineas.append(f"         evidencia: {h.evidencia}")
    lineas.append("-" * 72)
    if inf.riesgo != "bajo":
        lineas.append(" Recomendación: NO abras el repo en modo de confianza ni ejecutes install/start/make.")
        lineas.append(" Si debes probarlo, usa una máquina virtual desechable sin carteras ni credenciales.")
    return "\n".join(lineas)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="repo_checker",
        description="Análisis estático de repositorios de 'pruebas técnicas' antes de abrirlos o instalarlos.",
    )
    ap.add_argument("ruta", help="carpeta del repositorio a analizar (no se ejecuta nada)")
    ap.add_argument("--json", metavar="FICHERO", help="guarda además el informe en JSON en FICHERO")
    ap.add_argument("--formato", choices=("consola", "json"), default="consola",
                    help="formato de la salida estándar (por defecto: consola)")
    ap.add_argument("--sin-color", action="store_true", help="desactiva los colores ANSI")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = ap.parse_args(argv)

    try:
        inf = analizar(args.ruta)
    except (NotADirectoryError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 3

    datos = json.dumps(inf.to_dict(), ensure_ascii=False, indent=2)
    if args.json:
        Path(args.json).write_text(datos + "\n", encoding="utf-8")
    if args.formato == "json":
        sys.stdout.write(datos + "\n")
    else:
        color = not args.sin_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        print(formatea_consola(inf, color=color))
        if args.json:
            print(f" Informe JSON guardado en: {args.json}")
    return _ORDEN[inf.riesgo]


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # consolas Windows
    sys.exit(main())
