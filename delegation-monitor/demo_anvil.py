#!/usr/bin/env python3
"""
Demo LOCAL de delegation-monitor con Anvil (Foundry).

Pasos:
  1. Arranca una cadena local con Anvil (o usa una ya arrancada con --rpc).
  2. Despliega Counter, un contrato INOCUO (solo incrementa un número).
  3. El monitor revisa la "hot wallet" de prueba: EOA limpia.
  4. La hot wallet firma una autorización EIP-7702 hacia Counter y otra cuenta
     la incluye en una transacción de tipo 4 (set-code).
  5. El monitor detecta el designador 0xef0100… y a qué contrato apunta.
  6. Se revoca delegando a la dirección cero y el monitor vuelve a "OK".

Medidas de seguridad:
  * Solo usa las claves PÚBLICAS de prueba que Anvil genera siempre a partir
    del mnemónico "test test … junk". No acepta claves por parámetro.
  * Se niega a ejecutarse si el chain_id no es 31337 o si el RPC no es local.
  * El contrato delegado no tiene funciones payable ni transfiere nada.

Uso:
    python demo_anvil.py                 # arranca su propio anvil y lo cierra al final
    python demo_anvil.py --pausa         # espera ENTER entre pasos (para grabar vídeo)
    python demo_anvil.py --rpc http://127.0.0.1:8545   # usa un anvil ya arrancado
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI))

import monitor  # noqa: E402

CHAIN_ID_ANVIL = 31337
# Claves de prueba deterministas de Anvil/Hardhat (públicas, documentadas en
# la salida de `anvil`). NO son ni deben ser nunca claves reales.
CLAVE_PATROCINADOR = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"  # cuenta #0
CLAVE_HOT_WALLET = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"    # cuenta #1
HOSTS_LOCALES = {"127.0.0.1", "localhost", "::1"}
# keccak256("increment()")[:4]: Counter no tiene receive/fallback, así que llamar
# a la EOA delegada con calldata vacía revertiría.
SELECTOR_INCREMENT = "0xd09de08a"


# --------------------------------------------------------------------------
# Anvil
# --------------------------------------------------------------------------

def busca_anvil() -> str | None:
    encontrado = shutil.which("anvil")
    if encontrado:
        return encontrado
    for nombre in ("anvil.exe", "anvil"):
        p = Path.home() / ".foundry" / "bin" / nombre
        if p.is_file():
            return str(p)
    return None


def puerto_libre(preferido: int = 8545) -> int:
    for puerto in (preferido, 0):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", puerto))
                return s.getsockname()[1]
            except OSError:
                continue
    raise RuntimeError("no hay puertos libres")


def arranca_anvil(puerto: int) -> subprocess.Popen:
    binario = busca_anvil()
    if not binario:
        raise FileNotFoundError(
            "No se encuentra 'anvil'. Instala Foundry (https://getfoundry.sh) o pasa --rpc.")
    proc = subprocess.Popen(
        [binario, "--port", str(puerto), "--chain-id", str(CHAIN_ID_ANVIL), "--silent"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    limite = time.time() + 20
    while time.time() < limite:
        if proc.poll() is not None:
            raise RuntimeError(f"anvil terminó al arrancar (código {proc.returncode})")
        try:
            with socket.create_connection(("127.0.0.1", puerto), timeout=0.5):
                return proc
        except OSError:
            time.sleep(0.2)
    proc.terminate()
    raise TimeoutError("anvil no respondió en 20 s")


def comprueba_entorno_local(w3, rpc: str) -> None:
    host = urlparse(rpc).hostname
    if host not in HOSTS_LOCALES:
        raise SystemExit(f"Seguridad: la demo solo funciona contra un nodo local (RPC actual: {host}).")
    cid = w3.eth.chain_id
    if cid != CHAIN_ID_ANVIL:
        raise SystemExit(f"Seguridad: chain_id {cid} != {CHAIN_ID_ANVIL} (Anvil). Abortando.")


# --------------------------------------------------------------------------
# Transacciones de la demo
# --------------------------------------------------------------------------

def _comisiones(w3) -> dict:
    base = w3.eth.get_block("latest")["baseFeePerGas"]
    propina = w3.to_wei(1, "gwei")
    return {"maxFeePerGas": base * 2 + propina, "maxPriorityFeePerGas": propina}


def _envia(w3, cuenta, tx: dict):
    tx = {"chainId": w3.eth.chain_id, "nonce": w3.eth.get_transaction_count(cuenta.address),
          "value": 0, **_comisiones(w3), **tx}
    firmada = cuenta.sign_transaction(tx)
    h = w3.eth.send_raw_transaction(firmada.raw_transaction)
    rec = w3.eth.wait_for_transaction_receipt(h, timeout=30)
    if rec["status"] != 1:
        raise RuntimeError(f"La transacción {h.hex()} ha fallado")
    return rec


def despliega_counter(w3, patrocinador) -> str:
    art = json.loads((AQUI / "contracts" / "Counter.json").read_text(encoding="utf-8"))
    rec = _envia(w3, patrocinador, {"data": art["bytecode"], "gas": 500_000})
    return rec["contractAddress"]


def aplica_delegacion(w3, patrocinador, hot_wallet, destino: str, datos: str = "0x"):
    """La hot wallet FIRMA una autorización EIP-7702 hacia `destino`; el
    patrocinador la incluye en una transacción de tipo 4 dirigida a la propia
    hot wallet (con `datos` como calldata)."""
    autorizacion = hot_wallet.sign_authorization({
        "chainId": w3.eth.chain_id,
        "address": destino,
        "nonce": w3.eth.get_transaction_count(hot_wallet.address),
    })
    return _envia(w3, patrocinador, {
        "to": hot_wallet.address,
        "data": datos,
        "gas": 200_000,
        "accessList": [],
        "authorizationList": [autorizacion],
    })


# --------------------------------------------------------------------------
# Guion de la demo
# --------------------------------------------------------------------------

class Narrador:
    def __init__(self, pausa: bool, color: bool):
        self.pausa, self.color, self.n = pausa, color, 0

    def paso(self, titulo: str) -> None:
        self.n += 1
        if self.pausa and self.n > 1:
            input("\n   (pulsa ENTER para continuar)")
        barra = "═" * 72
        t = f"\033[1m{titulo}\033[0m" if self.color else titulo
        print(f"\n{barra}\n PASO {self.n}. {t}\n{barra}")

    def __call__(self, *lineas: str) -> None:
        for l in lineas:
            print(f"   {l}")


def ejecuta_demo(w3, rpc: str, pausa: bool = False, color: bool = False) -> dict:
    """Ejecuta el guion completo. Devuelve un resumen (lo usan los tests)."""
    from eth_account import Account
    from web3 import Web3

    comprueba_entorno_local(w3, rpc)
    di = Narrador(pausa, color)
    patrocinador = Account.from_key(CLAVE_PATROCINADOR)
    hot = Account.from_key(CLAVE_HOT_WALLET)
    vigiladas = [(hot.address, "hot-wallet (víctima)"), (patrocinador.address, "patrocinador")]
    resumen: dict = {}

    def revisa(etiqueta: str):
        estados = monitor.consulta(w3, vigiladas)
        print(monitor.formatea(estados, color))
        resumen[etiqueta] = [(e.tipo, e.nivel, e.delegado) for e in estados]
        return estados

    di.paso("Cadena local y cuentas de prueba")
    di(f"RPC: {rpc} · chain_id {w3.eth.chain_id} (Anvil) · bloque {w3.eth.block_number}",
       f"Hot wallet (cuenta #1 de Anvil): {hot.address}",
       f"Patrocinador (cuenta #0, paga el gas): {patrocinador.address}",
       f"Saldo hot wallet: {Web3.from_wei(w3.eth.get_balance(hot.address), 'ether')} ETH")
    saldo_inicial = w3.eth.get_balance(hot.address)

    di.paso("Despliegue del contrato inocuo Counter")
    counter = despliega_counter(w3, patrocinador)
    resumen["counter"] = counter
    di(f"Counter desplegado en {counter}",
       "Solo tiene increment() y number(): no recibe ni envía ETH ni tokens.")

    di.paso("El monitor revisa las cuentas ANTES de la delegación")
    revisa("antes")

    di.paso("Delegación EIP-7702 de la hot wallet hacia Counter")
    di("1) La hot wallet firma una autorización (chainId, dirección del contrato, nonce).",
       "2) El patrocinador la mete en una transacción de tipo 4 (set-code) dirigida a la hot wallet",
       "   con calldata increment(): el código de Counter se ejecuta EN la hot wallet.",
       "   (En el robo real, el contrato delegado tenía funciones para mover fondos; aquí, no.)")
    rec = aplica_delegacion(w3, patrocinador, hot, counter, SELECTOR_INCREMENT)
    codigo = w3.eth.get_code(hot.address)
    resumen["codigo_delegado"] = "0x" + bytes(codigo).hex()
    di(f"Transacción tipo {int(rec['type'])} minada en el bloque {rec['blockNumber']}",
       f"eth_getCode(hot wallet) = 0x{bytes(codigo).hex()}",
       "                          └ef0100┘└──────── dirección de Counter ────────┘")
    slot0 = int.from_bytes(w3.eth.get_storage_at(hot.address, 0), "big")
    slot0_counter = int.from_bytes(w3.eth.get_storage_at(counter, 0), "big")
    resumen["slot0_hot"] = slot0
    di(f"number en el almacenamiento de la HOT WALLET = {slot0}; en el propio contrato Counter = {slot0_counter}",
       "=> el código delegado actúa con la identidad y el almacenamiento de la EOA.")

    di.paso("El monitor revisa las cuentas DESPUÉS de la delegación")
    revisa("despues")

    di.paso("Revocación: delegar en la dirección cero")
    aplica_delegacion(w3, patrocinador, hot, monitor.DIRECCION_CERO)
    di(f"eth_getCode(hot wallet) = 0x{bytes(w3.eth.get_code(hot.address)).hex()}  (vacío otra vez)",
       "Nota: el almacenamiento escrito mientras estaba delegada NO se borra "
       f"(slot 0 = {int.from_bytes(w3.eth.get_storage_at(hot.address, 0), 'big')}).")
    revisa("revocada")

    saldo_final = w3.eth.get_balance(hot.address)
    resumen["saldo_sin_cambios"] = saldo_inicial == saldo_final
    di.paso("Resumen")
    di(f"Saldo de la hot wallet: antes {Web3.from_wei(saldo_inicial, 'ether')} ETH · "
       f"después {Web3.from_wei(saldo_final, 'ether')} ETH (el gas lo pagó el patrocinador).",
       "El monitor pasó de OK → ALERTA (con el contrato delegado) → OK.",
       "En producción: vigila tus hot wallets con monitor.py --vigilar y alerta ante cualquier 0xef0100.")
    return resumen


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Demo local de detección de delegaciones EIP-7702 con Anvil.")
    ap.add_argument("--rpc", help="usar un anvil ya arrancado (debe ser local y chain_id 31337)")
    ap.add_argument("--puerto", type=int, default=8545, help="puerto para el anvil que arranca la demo")
    ap.add_argument("--pausa", action="store_true", help="esperar ENTER entre pasos (para grabar vídeo)")
    ap.add_argument("--sin-color", action="store_true")
    args = ap.parse_args(argv)
    color = not args.sin_color and sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

    proc = None
    try:
        if args.rpc:
            rpc = args.rpc
        else:
            puerto = puerto_libre(args.puerto)
            print(f"Arrancando anvil en 127.0.0.1:{puerto} …")
            proc = arranca_anvil(puerto)
            rpc = f"http://127.0.0.1:{puerto}"
        w3 = monitor.conecta(rpc)
        ejecuta_demo(w3, rpc, pausa=args.pausa, color=color)
        return 0
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            print("\nanvil detenido.")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
    sys.exit(main())
