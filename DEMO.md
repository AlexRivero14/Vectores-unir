# Guion para grabar el vídeo de la demo (≈ 5 minutos)

Objetivo del vídeo: mostrar las dos fases del vector de ataque del robo a Binance y cómo las detectan
las herramientas: **(1)** el repositorio de la "prueba técnica" con ejecución automática y
**(2)** la delegación EIP-7702 sobre una hot wallet, detectada en directo por el monitor.

Todo ocurre en local: repos de ejemplo inofensivos (solo `echo`) y una cadena Anvil desechable.

---

## 0. Preparación (antes de grabar)

1. Instalación hecha según el [README](README.md#instalación) y entorno virtual activado:
   ```powershell
   cd C:\ruta\a\Vectores-unir
   .venv\Scripts\Activate.ps1          # Linux/macOS: source .venv/bin/activate
   python -m pytest -q                 # debe terminar en "52 passed"
   anvil --version                     # si no está en el PATH: $env:Path += ";$env:USERPROFILE\.foundry\bin"
   ```
2. Terminal con fuente grande (≥ 16 pt), tema oscuro y ancho ≥ 140 columnas (los mensajes son largos).
3. Prepara **tres terminales** visibles a la vez (Windows Terminal: `Alt+Shift+D` divide el panel),
   todas en la carpeta raíz del repositorio y con el entorno virtual activado:
   * **T1** – arriba izquierda: Anvil.
   * **T2** – arriba derecha: monitor en vigilancia.
   * **T3** – abajo (la más grande): comandos de la demo.
4. Comprueba que el puerto 8545 está libre (cierra cualquier `anvil` anterior).
5. Herramienta de grabación: OBS Studio o la Grabadora de pantalla de Windows (`Win+Alt+R` con la
   barra de juegos) / `Cmd+Shift+5` en macOS. Graba la ventana del terminal a 1080p.

---

## 1. Introducción (≈ 30 s) – solo voz, terminal T3 vacía

> "Este es el anexo práctico de nuestro trabajo sobre el robo a Binance de octubre de 2026,
> atribuido a TraderTraitor. El ataque tuvo dos fases: acceso inicial mediante una prueba técnica
> falsa que ejecutaba malware al instalarla, y robo de fondos abusando de EIP-7702 sobre una hot
> wallet. Vamos a ver una herramienta defensiva para cada fase."

---

## 2. Fase 1 – repo-checker (≈ 1 min 45 s)

**T3:**

```powershell
python repo-checker\repo_checker.py repo-checker\tests\fixtures\repo_limpio
```
> "Primero, una prueba técnica legítima: riesgo bajo, ningún punto de ejecución automática."

```powershell
python repo-checker\repo_checker.py repo-checker\tests\fixtures\repo_npm_postinstall
```
> "Ahora una que imita las de la campaña: un DEX en Node. Con solo hacer `npm install` se
> ejecutarían `preinstall`, `postinstall` y `prepare`. Además detecta el *loader* con base64,
> código escondido tras 250 espacios —fuera de la vista en el editor— y una URL con IP y puerto
> típica de un servidor de mando y control. Es todo inofensivo: solo hace `echo`."

*(Haz scroll despacio sobre los hallazgos ALTO.)*

```powershell
python repo-checker\repo_checker.py repo-checker\tests\fixtures\repo_python_vscode --json informe.json
```
> "La tercera es un proyecto Python. Lo más peligroso es la tarea de VS Code con `folderOpen`:
> basta con **abrir la carpeta** y confiar en ella para que se ejecute. También `initializeCommand`
> del devcontainer, que corre en el equipo anfitrión, y un `setup.py` que lanza procesos al instalar."

```powershell
Get-Content informe.json -TotalCount 25        # Linux/macOS: head -25 informe.json
echo "codigo de salida: $LASTEXITCODE"         # Linux/macOS: echo $?   (tras volver a ejecutar)
```
> "El informe JSON y el código de salida (2 = alto) permiten integrarlo en un flujo automático."

*(Opcional, 15 s: abre `repo-checker\tests\fixtures\repo_python_vscode` en VS Code y muestra el
diálogo "¿Confías en los autores?" → elige **No, no confío** → Modo restringido.)*

---

## 3. Fase 2 – delegation-monitor con Anvil (≈ 2 min 30 s)

**T1** – cadena local:

```powershell
anvil
```
> "Arrancamos una cadena Ethereum local con Anvil. Usaremos sus cuentas de prueba públicas; la demo
> se niega a funcionar si el RPC no es local o el chain id no es 31337."

**T2** – monitor vigilando bloque a bloque:

```powershell
python delegation-monitor\monitor.py --direcciones delegation-monitor\direcciones.ejemplo.txt --vigilar 1
```
> "En la otra terminal, el monitor vigila nuestra hot wallet y otra cuenta. Es de solo lectura:
> consulta `eth_getCode`. Ahora mismo las dos son EOA sin código: OK."

**T3** – la demo, paso a paso (pulsa ENTER para avanzar):

```powershell
python delegation-monitor\demo_anvil.py --rpc http://127.0.0.1:8545 --pausa
```

| Paso en pantalla | Qué decir |
|---|---|
| 1. Cadena local y cuentas | "La hot wallet tiene 10 000 ETH de prueba; otra cuenta pagará el gas." |
| 2. Despliegue de Counter | "Desplegamos un contrato **inocuo**: solo incrementa un número. En el ataque real era un contrato capaz de mover los fondos." |
| 3. Monitor ANTES | "El monitor confirma que la hot wallet no tiene código." |
| 4. Delegación EIP-7702 | "La hot wallet firma una autorización y otra cuenta la envía en una transacción de tipo 4. Ahora `eth_getCode` devuelve `0xef0100` seguido de la dirección del contrato. Y fíjate: el contador se ha guardado en el almacenamiento **de la hot wallet**, no del contrato: el código delegado actúa como si fuera la cuenta." |
| *(mira T2)* | "En la terminal de vigilancia ha saltado la **ALERTA** en el bloque 2, indicando a qué contrato apunta." |
| 5. Monitor DESPUÉS | "La misma alerta desde la demo." |
| 6. Revocación | "Revocamos delegando en la dirección cero: el código vuelve a estar vacío y el monitor vuelve a OK (en T2, cambio en el bloque 3). Ojo: el almacenamiento escrito no se borra." |
| 7. Resumen | "El saldo no ha cambiado: el contrato de la demo no mueve fondos." |

---

## 4. Cierre (≈ 30 s)

> "Limitaciones: repo-checker es heurístico y no sustituye a una máquina virtual aislada; y el
> monitor detecta pero no previene: si la delegación y el vaciado van en el mismo bloque, la alerta
> llega después. La prevención está en la custodia: HSM o MPC con políticas que rechacen firmar
> autorizaciones EIP-7702, y nunca claves de hot wallet en equipos de empleados."

Para terminar: `Ctrl+C` en T2 y en T1. Borra `informe.json` si no lo quieres conservar.

---

## Variante rápida (una sola terminal, sin pausas, ≈ 10 s)

```powershell
python delegation-monitor\demo_anvil.py
```
Arranca su propio Anvil en un puerto libre, ejecuta los 7 pasos y lo detiene al terminar.

## Problemas frecuentes

| Síntoma | Solución |
|---|---|
| `No se encuentra 'anvil'` | Añade `%USERPROFILE%\.foundry\bin` al `PATH` o instala Foundry. |
| `No se puede conectar al RPC` en T2/T3 | T1 (anvil) no está arrancado o usa otro puerto. |
| Quieres repetir una toma | Puedes relanzar la demo sobre el mismo anvil (despliega un Counter nuevo y el monitor muestra el cambio en los bloques siguientes). Para que los números de bloque coincidan con el guion (2 y 3), reinicia anvil en T1 y el monitor en T2. |
| Caracteres raros (`Ã³`) en Windows | Usa Windows Terminal, o ejecuta `chcp 65001` antes. |
| Sin colores | Los colores se desactivan si la salida no es un terminal o con `--sin-color` / `NO_COLOR`. |
