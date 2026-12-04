#!/usr/bin/env python3
"""
delegation-monitor: detecta delegaciones EIP-7702 en tus propias cuentas EOA.

Contexto (caso Binance, octubre de 2026): los fondos de una hot wallet se
robaron abusando de EIP-7702, que permite que una cuenta EOA "delegue" su
código en un contrato. Desde ese momento, cualquier llamada a la EOA ejecuta
el código del contrato con la identidad y el saldo de la cuenta.

Una EOA normal no tiene código (eth_getCode devuelve "0x"). Con EIP-7702 el
código pasa a ser un "designador de delegación" de 23 bytes:

        0xef0100 || <dirección de 20 bytes del contrato delegado>

Este script consulta eth_getCode para cada dirección vigilada y avisa si
aparece ese designador y a qué contrato apunta.

Es de SOLO LECTURA: no usa ni pide claves privadas y no envía transacciones.

Uso:
    python monitor.py --rpc http://127.0.0.1:8545 0xDIR1 0xDIR2
    python monitor.py --direcciones mis_direcciones.txt --vigilar 5
    python monitor.py --direcciones mis_direcciones.txt --permitidos 0xCONTRATO_AUDITADO --json

Códigos de salida: 0 = sin delegaciones no autorizadas, 2 = alerta, 3 = error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable

PREFIJO_DELEGACION = bytes.fromhex("ef0100")
LONGITUD_DESIGNADOR = 23  # 3 bytes de prefijo + 20 de dirección
DIRECCION_CERO = "0x" + "00" * 20
RPC_POR_DEFECTO = os.environ.get("RPC_URL", "http://127.0.0.1:8545")
MAX_BLOQUES_POR_SONDEO = 200


# --------------------------------------------------------------------------
# Lógica pura (sin red): fácil de probar
# --------------------------------------------------------------------------

def _a_bytes(codigo) -> bytes:
    if isinstance(codigo, (bytes, bytearray)):
        return bytes(codigo)
    s = str(codigo)
    return bytes.fromhex(s[2:] if s.startswith(("0x", "0X")) else s)


def extrae_delegacion(codigo) -> str | None:
    """Si `codigo` es un designador EIP-7702 válido devuelve la dirección
    delegada (en minúsculas, con 0x); si no, None."""
    b = _a_bytes(codigo)
    if len(b) == LONGITUD_DESIGNADOR and b.startswith(PREFIJO_DELEGACION):
        return "0x" + b[3:].hex()
    return None


def clasifica_codigo(codigo) -> str:
    """'eoa' (sin código), 'eoa_delegada' (designador 7702) o 'contrato'."""
    b = _a_bytes(codigo)
    if not b:
        return "eoa"
    if extrae_delegacion(b):
        return "eoa_delegada"
    return "contrato"


@dataclass
class Estado:
    direccion: str
    etiqueta: str
    tipo: str                         # eoa | eoa_delegada | contrato | error
    nivel: str                        # ok | info | alerta
    mensaje: str
    delegado: str | None = None
    delegado_tiene_codigo: bool | None = None
    delegado_bytes: int | None = None
    permitido: bool | None = None
    codigo: str = "0x"
    bloque: int | None = None

    def clave(self) -> tuple:
        """Lo que define un 'cambio' en modo vigilancia."""
        return (self.tipo, self.delegado)


def evalua(direccion: str, etiqueta: str, codigo, codigo_delegado=None,
           permitidos: Iterable[str] = (), bloque: int | None = None) -> Estado:
    """Construye el Estado de una dirección a partir de su código (y del código
    del contrato delegado, si lo hay). No hace llamadas de red."""
    b = _a_bytes(codigo)
    tipo = clasifica_codigo(b)
    codigo_hex = "0x" + b.hex()
    if tipo == "eoa":
        return Estado(direccion, etiqueta, tipo, "ok",
                      "EOA sin código: sin delegación EIP-7702.", codigo=codigo_hex, bloque=bloque)
    if tipo == "contrato":
        return Estado(direccion, etiqueta, tipo, "info",
                      f"Es un contrato ({len(b)} bytes), no una EOA: no aplica EIP-7702. "
                      f"¿Está bien en la lista?", codigo=codigo_hex, bloque=bloque)

    delegado = extrae_delegacion(b)
    permitidos_norm = {p.lower() for p in permitidos}
    permitido = delegado in permitidos_norm
    cod_del = _a_bytes(codigo_delegado) if codigo_delegado is not None else None
    tiene_codigo = bool(cod_del) if cod_del is not None else None

    if delegado == DIRECCION_CERO:
        # Según EIP-7702 delegar en 0x0 BORRA el código; un nodo no debería
        # devolver nunca este designador, pero lo tratamos por si acaso.
        return Estado(direccion, etiqueta, tipo, "info",
                      "Designador hacia la dirección cero (delegación revocada).",
                      delegado, False, 0, None, codigo_hex, bloque)
    if permitido:
        nivel, msg = "info", f"Delegada en {delegado}, que está en tu lista de contratos permitidos."
    else:
        nivel = "alerta"
        msg = (f"¡ALERTA! La EOA tiene código de delegación EIP-7702 hacia {delegado}. "
               f"Cualquiera que llame a esta cuenta ejecuta ese contrato con su saldo y permisos.")
        if tiene_codigo is False:
            msg += " Además, el contrato delegado no tiene código (destino vacío o aún no desplegado)."
    return Estado(direccion, etiqueta, tipo, nivel, msg, delegado, tiene_codigo,
                  len(cod_del) if cod_del is not None else None, permitido, codigo_hex, bloque)


def lee_lista_direcciones(texto: str) -> list[tuple[str, str]]:
    """Formato: una dirección por línea, etiqueta opcional detrás; '#' comenta."""
    res = []
    for n, linea in enumerate(texto.splitlines(), 1):
        linea = linea.split("#", 1)[0].strip()
        if not linea:
            continue
        partes = linea.split(None, 1)
        dir_ = partes[0]
        if not (dir_.startswith("0x") and len(dir_) == 42):
            raise ValueError(f"línea {n}: '{dir_}' no parece una dirección Ethereum")
        int(dir_[2:], 16)
        res.append((dir_, partes[1].strip() if len(partes) > 1 else ""))
    return res


# --------------------------------------------------------------------------
# Parte con red (web3.py)
# --------------------------------------------------------------------------

def conecta(rpc: str):
    from web3 import Web3  # import diferido: la lógica pura no necesita web3
    w3 = Web3(Web3.HTTPProvider(rpc, request_kwargs={"timeout": 10}))
    if not w3.is_connected():
        raise ConnectionError(f"No se puede conectar al RPC {rpc}")
    return w3


def consulta(w3, direcciones: list[tuple[str, str]], permitidos: Iterable[str] = (),
             bloque: int | None = None) -> list[Estado]:
    """Estado de cada dirección en `bloque` (por defecto, el último)."""
    from web3 import Web3
    if bloque is None:
        bloque = w3.eth.block_number
    estados = []
    for dir_, etiqueta in direcciones:
        try:
            cs = Web3.to_checksum_address(dir_)
            codigo = w3.eth.get_code(cs, block_identifier=bloque)
            delegado = extrae_delegacion(codigo)
            cod_del = (w3.eth.get_code(Web3.to_checksum_address(delegado), block_identifier=bloque)
                       if delegado and delegado != DIRECCION_CERO else None)
            estados.append(evalua(cs, etiqueta, codigo, cod_del, permitidos, bloque))
        except Exception as e:  # noqa: BLE001 - se informa por dirección y se sigue
            estados.append(Estado(dir_, etiqueta, "error", "alerta", f"Error consultando: {e}"))
    return estados


# --------------------------------------------------------------------------
# Presentación
# --------------------------------------------------------------------------

_ICONO = {"ok": "OK    ", "info": "INFO  ", "alerta": "ALERTA"}
_COLOR = {"ok": "\033[32m", "info": "\033[36m", "alerta": "\033[1;31m"}


def formatea(estados: list[Estado], color: bool = False) -> str:
    lineas = []
    for e in estados:
        icono = _ICONO[e.nivel]
        if color:
            icono = f"{_COLOR[e.nivel]}{icono}\033[0m"
        nombre = f"{e.direccion}" + (f" ({e.etiqueta})" if e.etiqueta else "")
        lineas.append(f"[{icono}] {nombre}")
        lineas.append(f"          tipo={e.tipo}  código={e.codigo if len(e.codigo) <= 50 else e.codigo[:47] + '...'}")
        if e.delegado:
            extra = ""
            if e.delegado_tiene_codigo is not None:
                extra = (f"  (contrato con {e.delegado_bytes} bytes de código)" if e.delegado_tiene_codigo
                         else "  (¡sin código!)")
            lineas.append(f"          delegado en -> {e.delegado}{extra}")
        lineas.append(f"          {e.mensaje}")
    return "\n".join(lineas)


def _hora() -> str:
    return datetime.now().strftime("%H:%M:%S")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="monitor",
        description="Alerta si alguna de tus EOA tiene código de delegación EIP-7702 (0xef0100…). Solo lectura.",
    )
    ap.add_argument("direcciones", nargs="*", help="direcciones a vigilar")
    ap.add_argument("--direcciones", dest="fichero", metavar="FICHERO",
                    help="fichero con una dirección por línea (etiqueta opcional, # comentarios)")
    ap.add_argument("--rpc", default=RPC_POR_DEFECTO,
                    help=f"URL JSON-RPC (por defecto $RPC_URL o {RPC_POR_DEFECTO})")
    ap.add_argument("--permitidos", default="",
                    help="contratos de delegación autorizados, separados por comas (no generan alerta)")
    ap.add_argument("--vigilar", type=float, metavar="SEGUNDOS",
                    help="repite la consulta cada N segundos e informa de los cambios (Ctrl+C para salir)")
    ap.add_argument("--json", action="store_true", help="salida en JSON")
    ap.add_argument("--sin-color", action="store_true")
    args = ap.parse_args(argv)

    try:
        lista = [(d, "") for d in args.direcciones]
        for d, _ in lista:
            lee_lista_direcciones(d)  # valida formato
        if args.fichero:
            lista += lee_lista_direcciones(Path(args.fichero).read_text(encoding="utf-8"))
        if not lista:
            ap.error("indica al menos una dirección o --direcciones FICHERO")
        permitidos = [p.strip() for p in args.permitidos.split(",") if p.strip()]
        w3 = conecta(args.rpc)
    except (ValueError, OSError, ConnectionError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 3

    color = not args.sin_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    estados = consulta(w3, lista, permitidos)

    if args.json and not args.vigilar:
        print(json.dumps({"rpc": args.rpc, "chain_id": w3.eth.chain_id,
                          "estados": [asdict(e) for e in estados]}, ensure_ascii=False, indent=2))
        return 2 if any(e.nivel == "alerta" for e in estados) else 0

    print(f"delegation-monitor · RPC {args.rpc} · chain_id {w3.eth.chain_id} · bloque {estados[0].bloque if estados else '?'}")
    print(formatea(estados, color))
    if not args.vigilar:
        return 2 if any(e.nivel == "alerta" for e in estados) else 0

    print(f"\n[{_hora()}] Vigilando {len(lista)} dirección(es) bloque a bloque, sondeo cada "
          f"{args.vigilar:g} s… (Ctrl+C para salir)")
    previo = {e.direccion.lower(): e.clave() for e in estados}
    ultimo = estados[0].bloque if estados and estados[0].bloque is not None else w3.eth.block_number
    try:
        while True:
            time.sleep(args.vigilar)
            try:
                actual = w3.eth.block_number
                if actual < ultimo:  # el nodo se ha reiniciado (p. ej. anvil)
                    print(f"[{_hora()}] La cadena ha retrocedido al bloque {actual}: se reinicia el seguimiento.")
                    ultimo = actual - 1
                desde = ultimo + 1
                if actual - desde >= MAX_BLOQUES_POR_SONDEO:
                    print(f"[{_hora()}] Aviso: {actual - desde + 1} bloques pendientes; solo se revisan "
                          f"los últimos {MAX_BLOQUES_POR_SONDEO}.")
                    desde = actual - MAX_BLOQUES_POR_SONDEO + 1
                # Revisar CADA bloque: una delegación puede ponerse y quitarse en
                # pocos bloques (delegar → vaciar → revocar) y no verse en el último.
                for b in range(desde, actual + 1):
                    for e in consulta(w3, lista, permitidos, bloque=b):
                        k = e.direccion.lower()
                        if previo.get(k) != e.clave():
                            print(f"\n[{_hora()}] CAMBIO en el bloque {b}:")
                            print(formatea([e], color))
                            if args.json:
                                print(json.dumps(asdict(e), ensure_ascii=False))
                            previo[k] = e.clave()
                    ultimo = b
            except Exception as e:  # noqa: BLE001 - nodo caído, estado histórico no disponible…
                print(f"[{_hora()}] error de RPC: {e}")
                continue
    except KeyboardInterrupt:
        print(f"\n[{_hora()}] Vigilancia detenida.")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    sys.exit(main())
