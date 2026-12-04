"""Tests de delegation-monitor.

* Unitarios: lógica pura de detección del designador EIP-7702 (sin red).
* Integración (marcador `anvil`): arrancan un Anvil local en un puerto libre,
  ejecutan la demo y el CLI. Se omiten si Anvil no está instalado.
"""

import json
import sys
from pathlib import Path

import pytest

AQUI = Path(__file__).resolve().parent
sys.path.insert(0, str(AQUI.parent))

import demo_anvil  # noqa: E402
import monitor  # noqa: E402

COUNTER = "5fbdb2315678afecb367f032d93f642f64180aa3"
DESIGNADOR = "0xef0100" + COUNTER


# --------------------------------------------------------------------------
# Unitarios
# --------------------------------------------------------------------------

@pytest.mark.parametrize("codigo,esperado", [
    (DESIGNADOR, "0x" + COUNTER),
    (bytes.fromhex(DESIGNADOR[2:]), "0x" + COUNTER),
    ("0x", None),
    (b"", None),
    ("0xef0100" + COUNTER + "00", None),       # 24 bytes: no es un designador
    ("0xef0100" + COUNTER[:-2], None),         # 22 bytes
    ("0xef0000" + COUNTER, None),              # prefijo distinto
    ("0x6080604052" + "00" * 18, None),        # contrato normal de 23 bytes
])
def test_extrae_delegacion(codigo, esperado):
    assert monitor.extrae_delegacion(codigo) == esperado


def test_clasifica_codigo():
    assert monitor.clasifica_codigo("0x") == "eoa"
    assert monitor.clasifica_codigo(DESIGNADOR) == "eoa_delegada"
    assert monitor.clasifica_codigo("0x6080604052") == "contrato"


def test_evalua_eoa_limpia():
    e = monitor.evalua("0xabc", "hw", "0x")
    assert (e.tipo, e.nivel, e.delegado) == ("eoa", "ok", None)


def test_evalua_delegacion_genera_alerta():
    e = monitor.evalua("0xabc", "hw", DESIGNADOR, codigo_delegado="0x6080")
    assert e.tipo == "eoa_delegada" and e.nivel == "alerta"
    assert e.delegado == "0x" + COUNTER
    assert e.delegado_tiene_codigo is True and e.delegado_bytes == 2


def test_evalua_delegacion_a_destino_sin_codigo():
    e = monitor.evalua("0xabc", "", DESIGNADOR, codigo_delegado="0x")
    assert e.nivel == "alerta" and e.delegado_tiene_codigo is False
    assert "no tiene código" in e.mensaje


def test_evalua_delegacion_permitida_no_alerta():
    e = monitor.evalua("0xabc", "", DESIGNADOR, "0x60", permitidos=["0x" + COUNTER.upper()])
    assert e.nivel == "info" and e.permitido is True


def test_evalua_contrato_normal():
    e = monitor.evalua("0xabc", "", "0x6080604052")
    assert e.tipo == "contrato" and e.nivel == "info"


def test_lee_lista_direcciones():
    texto = """
    # comentario
    0x70997970C51812dc3A010C7d01b50e0d17dc79C8   hot wallet 1
    0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 # sin etiqueta
    """
    assert monitor.lee_lista_direcciones(texto) == [
        ("0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "hot wallet 1"),
        ("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", ""),
    ]


@pytest.mark.parametrize("mala", ["0x1234", "70997970C51812dc3A010C7d01b50e0d17dc79C8aa", "0x" + "zz" * 20])
def test_lee_lista_direcciones_rechaza_formato(mala):
    with pytest.raises(ValueError):
        monitor.lee_lista_direcciones(mala)


def test_formatea_incluye_destino():
    e = monitor.evalua("0xabc", "hw", DESIGNADOR, "0x6080")
    salida = monitor.formatea([e])
    assert "ALERTA" in salida and "delegado en -> 0x" + COUNTER in salida


def test_selector_increment():
    from web3 import Web3
    assert "0x" + Web3.keccak(text="increment()")[:4].hex().removeprefix("0x") == demo_anvil.SELECTOR_INCREMENT


def test_demo_rechaza_rpc_no_local():
    class W3Falso:
        class eth:
            chain_id = 31337
    with pytest.raises(SystemExit, match="nodo local"):
        demo_anvil.comprueba_entorno_local(W3Falso, "https://mainnet.example.invalid")


def test_demo_rechaza_chain_id_distinto():
    class W3Falso:
        class eth:
            chain_id = 1
    with pytest.raises(SystemExit, match="chain_id"):
        demo_anvil.comprueba_entorno_local(W3Falso, "http://127.0.0.1:8545")


def test_cli_rpc_inaccesible_devuelve_3(capsys):
    puerto = demo_anvil.puerto_libre(0)
    assert monitor.main(["--rpc", f"http://127.0.0.1:{puerto}",
                         "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"]) == 3


# --------------------------------------------------------------------------
# Integración con Anvil
# --------------------------------------------------------------------------

requiere_anvil = pytest.mark.skipif(demo_anvil.busca_anvil() is None,
                                    reason="anvil (Foundry) no está instalado")


@pytest.fixture
def anvil():
    puerto = demo_anvil.puerto_libre(0)
    proc = demo_anvil.arranca_anvil(puerto)
    rpc = f"http://127.0.0.1:{puerto}"
    try:
        yield rpc, monitor.conecta(rpc)
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@pytest.mark.anvil
@requiere_anvil
def test_demo_completa(anvil):
    rpc, w3 = anvil
    r = demo_anvil.ejecuta_demo(w3, rpc)
    counter = r["counter"].lower()
    assert r["antes"][0] == ("eoa", "ok", None)
    assert r["despues"][0] == ("eoa_delegada", "alerta", counter)
    assert r["despues"][1] == ("eoa", "ok", None)          # el patrocinador no se toca
    assert r["revocada"][0] == ("eoa", "ok", None)
    assert r["codigo_delegado"] == "0xef0100" + counter[2:]
    assert r["slot0_hot"] == 1                              # increment() corrió en la EOA
    assert r["saldo_sin_cambios"] is True


@pytest.mark.anvil
@requiere_anvil
def test_cli_codigos_de_salida_y_permitidos(anvil, capsys):
    from eth_account import Account
    rpc, w3 = anvil
    pat = Account.from_key(demo_anvil.CLAVE_PATROCINADOR)
    hot = Account.from_key(demo_anvil.CLAVE_HOT_WALLET)
    counter = demo_anvil.despliega_counter(w3, pat)

    assert monitor.main(["--rpc", rpc, hot.address]) == 0
    demo_anvil.aplica_delegacion(w3, pat, hot, counter, demo_anvil.SELECTOR_INCREMENT)
    capsys.readouterr()

    assert monitor.main(["--rpc", rpc, hot.address, "--json"]) == 2
    datos = json.loads(capsys.readouterr().out)
    assert datos["chain_id"] == 31337
    assert datos["estados"][0]["delegado"] == counter.lower()

    assert monitor.main(["--rpc", rpc, hot.address, "--permitidos", counter]) == 0
