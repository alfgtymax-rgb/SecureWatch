# -*- coding: utf-8 -*-
"""
SecureWatch - Semana 11 - Prueba P18: persistencia tras reiniciar uvicorn.

Comprueba con un proceso REAL de uvicorn (no con el cliente ASGI de las
pruebas unitarias) que los hallazgos, su estado, el riesgo, los metadatos
KEV y el historial se conservan al detener y volver a arrancar el servidor.

Uso recomendado (F5 en Spyder, sin abrir ninguna otra consola):
  Si no hay ningún servidor escuchando en el puerto 8000, el script entra
  en MODO AUTOMÁTICO:
    1. Copia server.py a la subcarpeta p18_laboratorio (los datos reales
       del proyecto no se tocan).
    2. Arranca un proceso real de uvicorn con el mismo Python de Spyder.
    3. Crea el hallazgo y registra su estado.
    4. Detiene uvicorn de forma ordenada con el mismo mecanismo que usa su
       manejador de Ctrl+C (server.should_exit, activado mediante el archivo
       parar.flag) y comprueba que el proceso ha terminado.
    5. Arranca un proceso uvicorn NUEVO sobre la misma carpeta y compara.
  La salida de cada proceso queda en p18_laboratorio/uvicorn_1.log y
  uvicorn_2.log (PID, "Shutting down", "Finished server process").

Modo manual (si ya hay un uvicorn arrancado en el puerto 8000):
  El script registra el estado y espera a que pulses Ctrl+C en la consola
  de uvicorn y lo vuelvas a arrancar. Modo en dos pasos:
  python prueba_p18_reinicio.py antes      -> guarda p18_antes.json
  (reiniciar uvicorn)
  python prueba_p18_reinicio.py despues    -> compara con p18_antes.json

Los datos son sintéticos (equipo PC-P18-REINICIO, CVE-2024-18018). El
catálogo KEV sintético solo se importa si el servidor no tiene ninguno.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

URL = os.environ.get("SECUREWATCH_URL", "http://127.0.0.1:8000").rstrip("/")
EQUIPO = "PC-P18-REINICIO"
CVE = "CVE-2024-18018"
ARCHIVO_ANTES = Path(__file__).with_name("p18_antes.json")
ESPERA_MAXIMA = 300  # segundos para detectar la caída y otros tantos para la vuelta
PUERTO_AUTO = 8018   # puerto del modo automático (no interfiere con el 8000)
CARPETA_LAB = Path(__file__).resolve().with_name("p18_laboratorio")

# Lanzador que se copia a la carpeta de laboratorio. Arranca uvicorn y vigila el
# archivo parar.flag: al aparecer, activa server.should_exit, que es exactamente lo
# que hace el manejador de Ctrl+C de uvicorn. Así la parada es ordenada también en
# Windows, donde Spyder no puede enviar Ctrl+C a un proceso sin consola.
LANZADOR = """# Archivo generado por prueba_p18_reinicio.py. No se ejecuta con F5: necesita el puerto.
# Uso: python lanzador_uvicorn.py <puerto>   (en Spyder: %runfile lanzador_uvicorn.py --args "8018")
import pathlib, sys, threading, time
import uvicorn

USO = ("Uso: python lanzador_uvicorn.py <puerto>  (por ejemplo, 8018). "
       "En Spyder: %runfile lanzador_uvicorn.py --args \\"8018\\". "
       "Normalmente lo arranca prueba_p18_reinicio.py; no hace falta ejecutarlo a mano.")
if len(sys.argv) != 2 or not sys.argv[1].isdigit() or not 1 <= int(sys.argv[1]) <= 65535:
    print(USO, file=sys.stderr, flush=True)
    raise SystemExit(2)

bandera = pathlib.Path("parar.flag")
servidor = uvicorn.Server(uvicorn.Config("server:app", host="127.0.0.1", port=int(sys.argv[1])))


def vigilar():
    while not servidor.should_exit:
        if bandera.exists():
            bandera.unlink()
            print("INFO:     Parada solicitada (equivalente a Ctrl+C)", flush=True)
            servidor.should_exit = True
        time.sleep(0.2)


threading.Thread(target=vigilar, daemon=True).start()
servidor.run()
"""


def ahora():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def peticion(metodo, ruta, cuerpo=None, params=None):
    url = URL + ruta + ("?" + urllib.parse.urlencode(params) if params else "")
    datos = None if cuerpo is None else json.dumps(cuerpo).encode("utf-8")
    req = urllib.request.Request(url, data=datos, method=metodo,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def exigir(metodo, ruta, esperado, cuerpo=None, params=None):
    codigo, respuesta = peticion(metodo, ruta, cuerpo, params)
    if codigo != esperado:
        raise SystemExit(f"[ERROR] {metodo} {ruta} -> {codigo} (esperado {esperado}): {respuesta}")
    return respuesta


def servidor_activo():
    try:
        peticion("GET", "/api/kev")
        return True
    except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
        return False


def instantanea():
    """Estado observable del hallazgo de prueba a través de la API."""
    items = exigir("GET", "/api/hallazgos", 200, params={"equipo": EQUIPO, "cve": CVE})["items"]
    if len(items) != 1:
        raise SystemExit(f"[ERROR] Se esperaba 1 hallazgo de {EQUIPO}/{CVE} y hay {len(items)}.")
    h = items[0]
    riesgo = h["datos"]["riesgo"]
    kev = exigir("GET", "/api/kev", 200)
    historial = exigir("GET", f"/api/hallazgos/{h['id']}/historial", 200, params={"limite": 1000})
    return {
        "momento": datetime.now().astimezone().isoformat(timespec="seconds"),
        "id": h["id"], "estado": h["estado"],
        "primera_deteccion": h["primera_deteccion"], "ultima_deteccion": h["ultima_deteccion"],
        "puntuacion": riesgo["puntuacion"], "prioridad": riesgo["prioridad"], "kev": riesgo["kev"],
        "kev_catalogo": {k: kev.get(k) for k in ("cargado", "version", "publicado_en", "importado_en", "sha256", "count")},
        "eventos": [[e["id"], e["tipo"], e["actor"], e["fecha"]] for e in historial],
        "total_hallazgos": exigir("GET", "/api/hallazgos", 200, params={"limite": 1})["total"],
    }


def fase_antes():
    if not servidor_activo():
        raise SystemExit(f"[ERROR] No hay servidor en {URL}. Arranca antes: python -m uvicorn server:app --port 8000")
    print(f"[1] Servidor activo en {URL}. Preparando datos de prueba...")
    informe = {"equipo": EQUIPO, "generado_en": ahora(), "resultados": [{
        "programa": "Programa P18", "version_instalada": "1.0",
        "cpe_identificado": "cpe:2.3:a:prueba:programa_p18:1.0:*:*:*:*:*:*:*", "confianza_cpe": "ALTA",
        "vulnerabilidades": [{"cve_id": CVE, "estado_version": "AFECTADO",
                              "cvss": {"score": 8.0, "severidad": "HIGH"}}]}]}
    exigir("POST", "/api/vulnerabilidades", 201, informe)
    exigir("PUT", f"/api/contexto/{EQUIPO}", 200, {"criticidad": 5, "exposicion": "INTERNET",
                                                    "actor": "prueba-p18", "motivo": "Contexto de la prueba P18"})
    if not exigir("GET", "/api/kev", 200)["cargado"]:
        exigir("POST", "/api/kev", 200, {
            "title": "CISA KEV (sintético P18)", "catalogVersion": "p18-sintetico",
            "dateReleased": ahora(), "count": 1, "vulnerabilities": [{
                "cveID": CVE, "vendorProject": "Prueba", "product": "Programa P18",
                "vulnerabilityName": "Vulnerabilidad sintética P18", "dateAdded": "2026-11-30",
                "shortDescription": "Entrada sintética para la prueba de reinicio.",
                "requiredAction": "Ninguna (prueba).", "dueDate": "2026-12-31"}]})
        print("    Catálogo KEV sintético importado (no había ninguno cargado).")
    else:
        print("    Ya había un catálogo KEV cargado: se conserva y se registra tal cual.")
    hid = exigir("GET", "/api/hallazgos", 200, params={"equipo": EQUIPO, "cve": CVE})["items"][0]
    if hid["estado"] == "OPEN":
        exigir("PATCH", f"/api/hallazgos/{hid['id']}/estado", 200,
               {"estado": "IN_PROGRESS", "actor": "prueba-p18", "motivo": "Estado no inicial para comprobar persistencia"})
    antes = instantanea()
    ARCHIVO_ANTES.write_text(json.dumps(antes, ensure_ascii=False, indent=2), encoding="utf-8")
    mostrar("ANTES del reinicio", antes)
    print(f"    Guardado en {ARCHIVO_ANTES.name}")
    return antes


def esperar(condicion, texto):
    limite = time.monotonic() + ESPERA_MAXIMA
    while time.monotonic() < limite:
        if condicion():
            return True
        time.sleep(1)
    raise SystemExit(f"[ERROR] Tiempo agotado esperando: {texto}. Puedes continuar con: python {Path(__file__).name} despues")


def fase_despues(antes=None):
    if antes is None:
        if not ARCHIVO_ANTES.exists():
            raise SystemExit("[ERROR] No existe p18_antes.json: ejecuta primero la fase 'antes'.")
        antes = json.loads(ARCHIVO_ANTES.read_text(encoding="utf-8"))
    if not servidor_activo():
        raise SystemExit(f"[ERROR] No hay servidor en {URL}.")
    despues = instantanea()
    mostrar("DESPUÉS del reinicio", despues)
    claves = ["id", "estado", "primera_deteccion", "ultima_deteccion",
              "puntuacion", "prioridad", "kev", "kev_catalogo"]
    fallos = [c for c in claves if antes[c] != despues[c]]
    n = len(antes["eventos"])
    if despues["eventos"][:n] != antes["eventos"]:
        fallos.append("historial (eventos anteriores modificados o perdidos)")
    nuevos = despues["eventos"][n:]
    if any(e[1] != "RIESGO" for e in nuevos):
        fallos.append("historial (eventos nuevos inesperados)")
    if despues["total_hallazgos"] < antes["total_hallazgos"]:
        fallos.append("total de hallazgos (ha disminuido)")
    print("\n" + "=" * 64)
    for c in claves:
        print(f"  {c:18} {'OK' if c not in fallos else 'DISTINTO'}")
    print(f"  {'historial':18} {n} eventos antes, {len(despues['eventos'])} después")
    if nuevos and not any(e[1] != "RIESGO" for e in nuevos):
        print("  (eventos RIESGO nuevos: recálculo por vigencia KEV, no pérdida de datos)")
    print("=" * 64)
    if fallos:
        print("P18 FALLIDA. Diferencias en:", ", ".join(fallos))
        return False
    print("P18 SUPERADA: los datos se conservan tras reiniciar uvicorn.")
    return True


def mostrar(titulo, d):
    print(f"\n--- {titulo} ({d['momento']}) ---")
    print(f"  hallazgo {d['id'][:16]}...  estado={d['estado']}  riesgo={d['puntuacion']} {d['prioridad']}  kev={d['kev']}")
    print(f"  primera={d['primera_deteccion']}  ultima={d['ultima_deteccion']}")
    print(f"  catálogo KEV={d['kev_catalogo'].get('version')}  eventos={len(d['eventos'])}  hallazgos totales={d['total_hallazgos']}")


def arrancar_uvicorn(numero):
    """Lanza un proceso uvicorn real en la carpeta de laboratorio."""
    log = open(CARPETA_LAB / f"uvicorn_{numero}.log", "w", encoding="utf-8")
    proceso = subprocess.Popen(
        [sys.executable, "-u", "lanzador_uvicorn.py", str(PUERTO_AUTO)],
        cwd=CARPETA_LAB, stdout=log, stderr=subprocess.STDOUT)
    limite = time.monotonic() + 60
    while time.monotonic() < limite:
        if proceso.poll() is not None:
            log.close()
            texto = (CARPETA_LAB / f"uvicorn_{numero}.log").read_text(encoding="utf-8", errors="replace")
            raise SystemExit(f"[ERROR] uvicorn terminó al arrancar (código {proceso.returncode}):\n{texto}")
        if servidor_activo():
            print(f"    uvicorn #{numero} arrancado: PID {proceso.pid}, {URL}")
            return proceso, log
        time.sleep(0.5)
    proceso.kill()
    raise SystemExit("[ERROR] uvicorn no respondió en 60 segundos.")


def detener_uvicorn(proceso, log, numero):
    """Parada ordenada equivalente a Ctrl+C; solo fuerza si no responde."""
    (CARPETA_LAB / "parar.flag").write_text("parar", encoding="utf-8")
    try:
        codigo = proceso.wait(timeout=20)
        forma = "parada ordenada"
    except subprocess.TimeoutExpired:
        # Último recurso: cierre forzado (se indica en el resultado).
        proceso.kill()
        codigo = proceso.wait()
        forma = "parada FORZADA (no respondió a la señal)"
    log.close()
    print(f"    uvicorn #{numero} detenido ({forma}), PID {proceso.pid}, código {codigo}")
    return forma


def modo_automatico():
    global URL
    if importlib.util.find_spec("uvicorn") is None:
        raise SystemExit("[ERROR] uvicorn no está instalado en este Python. En la consola de Spyder: %pip install uvicorn")
    origen = Path(__file__).resolve().with_name("server.py")
    if not origen.exists():
        raise SystemExit("[ERROR] Guarda este script en la misma carpeta que server.py.")
    URL = f"http://127.0.0.1:{PUERTO_AUTO}"
    if servidor_activo():
        raise SystemExit(f"[ERROR] El puerto {PUERTO_AUTO} ya está ocupado. Cierra el proceso que lo usa.")
    if CARPETA_LAB.exists():
        shutil.rmtree(CARPETA_LAB)  # cada ejecución empieza con una base de laboratorio vacía
    CARPETA_LAB.mkdir()
    shutil.copy2(origen, CARPETA_LAB / "server.py")
    (CARPETA_LAB / "lanzador_uvicorn.py").write_text(LANZADOR, encoding="utf-8")
    print(f"MODO AUTOMÁTICO. Carpeta de laboratorio: {CARPETA_LAB}")
    print(f"Python: {sys.executable}")

    proceso, log = arrancar_uvicorn(1)
    try:
        antes = fase_antes()
    finally:
        forma1 = detener_uvicorn(proceso, log, 1)
    if servidor_activo():
        raise SystemExit("[ERROR] El servidor sigue respondiendo tras detenerlo.")
    print(f"[2] Servidor detenido ({datetime.now().astimezone():%H:%M:%S}); ya no responde. Arrancando de nuevo...")
    proceso2, log2 = arrancar_uvicorn(2)
    try:
        if proceso2.pid == proceso.pid:
            raise SystemExit("[ERROR] El PID no ha cambiado: no hubo reinicio real.")
        print(f"[3] Proceso nuevo (PID {proceso.pid} -> {proceso2.pid}).")
        resultado = fase_despues(antes)
    finally:
        detener_uvicorn(proceso2, log2, 2)
    print(f"\nPrimera parada: {forma1}. Registros de uvicorn en {CARPETA_LAB.name}/uvicorn_1.log y uvicorn_2.log")
    print(f"Base de datos de laboratorio: {CARPETA_LAB / 'securewatch.db'}")
    print("\n--- Ciclo de vida de los procesos uvicorn (extracto de los registros) ---")
    for n in (1, 2):
        for linea in (CARPETA_LAB / f"uvicorn_{n}.log").read_text(encoding="utf-8", errors="replace").splitlines():
            if "server process" in linea or "Shutting down" in linea or "Parada solicitada" in linea:
                print(f"  #{n} {linea.strip()}")
    return resultado


def main(argv):
    modo = argv[1] if len(argv) > 1 else "completo"
    if modo == "antes":
        fase_antes()
        print("\nAhora reinicia uvicorn (Ctrl+C y mismo comando) y ejecuta: python prueba_p18_reinicio.py despues")
    elif modo == "despues":
        fase_despues()
    elif not servidor_activo():
        modo_automatico()
    else:
        print("MODO MANUAL: hay un servidor en", URL)
        antes = fase_antes()
        print("\n>>> Pulsa Ctrl+C en la consola de uvicorn y vuelve a arrancarlo en la misma carpeta.")
        esperar(lambda: not servidor_activo(), "que el servidor se detenga")
        print(f"[2] Servidor detenido ({datetime.now().astimezone():%H:%M:%S}). Esperando a que vuelva...")
        esperar(servidor_activo, "que el servidor vuelva a arrancar")
        print(f"[3] Servidor arrancado de nuevo ({datetime.now().astimezone():%H:%M:%S}).")
        fase_despues(antes)


if __name__ == "__main__":
    main(sys.argv if len(sys.argv) > 1 and sys.argv[1] in ("antes", "despues") else sys.argv[:1])
