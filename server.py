#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SecureWatch - Semana 11: servidor central con gestión centralizada,
priorización y seguimiento de vulnerabilidades.

Funciones heredadas (se mantienen sin cambios):
- Semana 8: recepción y almacenamiento de informes completos en registros.json.
- Semana 9/10: POST /api/heartbeat (upsert por UUID en inventario.json) y
  GET /api/inventario (ONLINE si la última comunicación fue hace menos de
  90 s, OFFLINE en caso contrario).

Semana 11 - ampliación del mismo servidor (no es una aplicación independiente):
- Vulnerabilidades, detecciones e historial en securewatch.db (SQLite).
- Se conservan las tres rutas de informes de la Semana 10.
- /api/hallazgos: filtros, prioridad, estados e historial.
- /api/contexto/{equipo}: criticidad y exposición gestionadas en el servidor.
- /api/kev: importación transaccional del JSON oficial de CISA.
- /api/migracion: importación explícita del JSON heredado, sin borrarlo.
Los informes completos y heartbeat conservan su persistencia anterior.
Uso académico en red de confianza: esta versión no añade autenticación.

Validación (30/11/2026, Windows 11, Spyder, Python 3.12.11):
- test_semana11.py: Ran 30 tests in 4.018s - OK (incluye P19 y P20).
- prueba_p18_reinicio.py: persistencia tras reinicio real de uvicorn superada.
Pendiente: catálogo KEV oficial de CISA y pruebas con agentes reales por red.
Detalle en el informe técnico de la Semana 11 (apartado 10).

Ejecución:
    python -m uvicorn server:app --host 0.0.0.0 --port 8000

Documentación interactiva de la API:
    http://127.0.0.1:8000/docs
"""

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Body, FastAPI, HTTPException

CARPETA_PROGRAMA = Path(__file__).resolve().parent
ARCHIVO_REGISTROS = CARPETA_PROGRAMA / "registros.json"
ARCHIVO_INVENTARIO = CARPETA_PROGRAMA / "inventario.json"
ARCHIVO_VULNERABILIDADES = CARPETA_PROGRAMA / "vulnerabilidades.json"

UMBRAL_OFFLINE_SEGUNDOS = 90

BLOQUEO = threading.Lock()
BLOQUEO_INVENTARIO = threading.Lock()
BLOQUEO_VULNERABILIDADES = threading.Lock()

app = FastAPI(
    title="SecureWatch - Servidor central",
    description=(
        "Recepción y consulta de los informes de seguridad enviados por los "
        "equipos de la red. Incluye inventario centralizado y control de "
        "disponibilidad mediante señales HEARTBEAT (Semana 9) e identificación "
        "de software vulnerable con la API NVD 2.0 (Semana 10). "
        "Semana 11: gestión centralizada de vulnerabilidades en SQLite "
        "(hallazgos, detecciones e historial), priorización con el modelo "
        "interno SW11-1 (CVSS, criticidad, exposición y CISA KEV), ciclo de "
        "vida con estados auditados, filtros REST y migración del JSON heredado. "
        "Uso académico en red de confianza: sin autenticación. "
        "This product uses the NVD API but is not endorsed or certified by the NVD."
    ),
    version="4.0",
)


def leer_registros() -> List[Dict[str, Any]]:
    if not ARCHIVO_REGISTROS.exists():
        return []
    texto = ARCHIVO_REGISTROS.read_text(encoding="utf-8")
    if not texto.strip():
        print(f"Aviso: {ARCHIVO_REGISTROS.name} está vacío; "
              "se trata como una lista sin registros.")
        return []
    try:
        datos = json.loads(texto)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"{ARCHIVO_REGISTROS.name} no contiene JSON válido ({error})."
        ) from error
    if not isinstance(datos, list):
        raise ValueError(
            f"{ARCHIVO_REGISTROS.name} debería contener una lista JSON "
            f"y contiene {type(datos).__name__}."
        )
    return datos


def guardar_registros(registros: List[Dict[str, Any]]) -> None:
    temporal = ARCHIVO_REGISTROS.with_suffix(".json.tmp")
    with open(temporal, "w", encoding="utf-8") as archivo:
        json.dump(registros, archivo, ensure_ascii=False, indent=4)
        archivo.write("\n")
    os.replace(temporal, ARCHIVO_REGISTROS)


def leer_inventario() -> Dict[str, Any]:
    if not ARCHIVO_INVENTARIO.exists():
        return {}
    texto = ARCHIVO_INVENTARIO.read_text(encoding="utf-8")
    if not texto.strip():
        return {}
    try:
        datos = json.loads(texto)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"{ARCHIVO_INVENTARIO.name} no contiene JSON válido ({error})."
        ) from error
    if not isinstance(datos, dict):
        raise ValueError(
            f"{ARCHIVO_INVENTARIO.name} debería contener un objeto JSON "
            f"y contiene {type(datos).__name__}."
        )
    return datos


def guardar_inventario(inventario: Dict[str, Any]) -> None:
    temporal = ARCHIVO_INVENTARIO.with_suffix(".json.tmp")
    with open(temporal, "w", encoding="utf-8") as archivo:
        json.dump(inventario, archivo, ensure_ascii=False, indent=4)
        archivo.write("\n")
    os.replace(temporal, ARCHIVO_INVENTARIO)


import hashlib
import math
import re
import sqlite3
from contextlib import contextmanager
from fastapi import Query

ARCHIVO_BD = CARPETA_PROGRAMA / "securewatch.db"
ESTADOS = {"OPEN", "IN_PROGRESS", "RESOLVED", "ACCEPTED_RISK"}
TRANSICIONES = {
    "OPEN": {"IN_PROGRESS", "ACCEPTED_RISK"},
    "IN_PROGRESS": {"OPEN", "RESOLVED", "ACCEPTED_RISK"},
    "RESOLVED": {"OPEN"},
    "ACCEPTED_RISK": {"OPEN", "IN_PROGRESS"},
}
PATRON_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
ESQUEMA = """
CREATE TABLE IF NOT EXISTS sw_equipos (
 nombre TEXT PRIMARY KEY, criticidad INTEGER NOT NULL DEFAULT 3
 CHECK(criticidad BETWEEN 1 AND 5), exposicion TEXT NOT NULL DEFAULT 'UNKNOWN'
 CHECK(exposicion IN ('ISOLATED','INTERNAL','INTERNET','UNKNOWN')),
 contexto_configurado INTEGER NOT NULL DEFAULT 0, ultima_generacion TEXT);
CREATE TABLE IF NOT EXISTS sw_productos (
 identidad TEXT PRIMARY KEY, nombre TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sw_cves (cve_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS sw_informes (
 secuencia INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
 equipo TEXT NOT NULL REFERENCES sw_equipos(nombre),
 generado_en TEXT NOT NULL, recibido_en TEXT NOT NULL, contenido TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sw_hallazgos (
 id TEXT PRIMARY KEY, equipo TEXT NOT NULL REFERENCES sw_equipos(nombre),
 producto TEXT NOT NULL REFERENCES sw_productos(identidad),
 cve_id TEXT NOT NULL REFERENCES sw_cves(cve_id),
 estado TEXT NOT NULL CHECK(estado IN ('OPEN','IN_PROGRESS','RESOLVED','ACCEPTED_RISK')),
 primera_deteccion TEXT NOT NULL, ultima_deteccion TEXT NOT NULL,
 datos TEXT NOT NULL, UNIQUE(equipo,producto,cve_id));
CREATE TABLE IF NOT EXISTS sw_detecciones (
 informe TEXT NOT NULL REFERENCES sw_informes(id),
 hallazgo TEXT NOT NULL REFERENCES sw_hallazgos(id), datos TEXT NOT NULL,
 PRIMARY KEY(informe,hallazgo));
CREATE TABLE IF NOT EXISTS sw_historial (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 hallazgo TEXT NOT NULL REFERENCES sw_hallazgos(id), fecha TEXT NOT NULL,
 tipo TEXT NOT NULL, actor TEXT NOT NULL, motivo TEXT NOT NULL,
 anterior TEXT, nuevo TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sw_kev (cve_id TEXT PRIMARY KEY, datos TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sw_meta (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sw_idx_cve ON sw_hallazgos(cve_id);
CREATE INDEX IF NOT EXISTS sw_idx_equipo_estado ON sw_hallazgos(equipo,estado);
CREATE INDEX IF NOT EXISTS sw_idx_historial ON sw_historial(hallazgo,id);
"""


def json_canonico(dato):
    return json.dumps(dato, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False)


def huella(dato):
    return hashlib.sha256(json_canonico(dato).encode("utf-8")).hexdigest()


def ahora_utc():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def fecha_utc(valor):
    if not isinstance(valor, str):
        raise HTTPException(422, "generado_en debe ser una fecha ISO con zona horaria.")
    try:
        fecha = datetime.fromisoformat(valor.replace("Z", "+00:00"))
        if fecha.tzinfo is None:
            raise ValueError("Falta zona horaria")
        return fecha.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except ValueError as error:
        raise HTTPException(422, "Fecha ISO inválida o sin zona horaria.") from error


@contextmanager
def conexion_bd():
    con = sqlite3.connect(str(ARCHIVO_BD), timeout=30)
    con.row_factory = sqlite3.Row
    try:
        con.execute("PRAGMA foreign_keys=ON")
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA busy_timeout=30000")
        con.executescript(ESQUEMA)
        con.execute("BEGIN IMMEDIATE")
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def auditar(con, hid, tipo, anterior, nuevo, actor, motivo):
    con.execute("INSERT INTO sw_historial(hallazgo,fecha,tipo,actor,motivo,anterior,nuevo) "
                "VALUES(?,?,?,?,?,?,?)",
                (hid, ahora_utc(), tipo, actor, motivo,
                 None if anterior is None else json_canonico(anterior), json_canonico(nuevo)))


def texto_obligatorio(valor, nombre):
    if not isinstance(valor, str) or not valor.strip():
        raise HTTPException(422, f"{nombre} debe ser un texto no vacío.")
    return valor.strip()


def validar_informe(informe):
    nombre = texto_obligatorio(informe.get("equipo"), "equipo").casefold()
    if nombre == "desconocido":
        raise HTTPException(422, "No se admite equipo desconocido.")
    fecha = fecha_utc(informe.get("generado_en"))
    resultados = informe.get("resultados")
    if not isinstance(resultados, list):
        raise HTTPException(422, "resultados debe ser una lista.")
    for programa in resultados:
        if not isinstance(programa, dict):
            raise HTTPException(422, "Cada resultado debe ser un objeto.")
        texto_obligatorio(programa.get("programa"), "programa")
        texto_obligatorio(programa.get("version_instalada"), "version_instalada")
        cpe = programa.get("cpe_identificado")
        if cpe is not None and not isinstance(cpe, str):
            raise HTTPException(422, "cpe_identificado debe ser texto o null.")
        vulns = programa.get("vulnerabilidades", [])
        if not isinstance(vulns, list):
            raise HTTPException(422, "vulnerabilidades debe ser una lista.")
        for vuln in vulns:
            if not isinstance(vuln, dict) or not PATRON_CVE.fullmatch(str(vuln.get("cve_id", ""))):
                raise HTTPException(422, "cve_id inválido.")
            if vuln.get("estado_version") not in {"AFECTADO", "NO_AFECTADO", "INDETERMINADO"}:
                raise HTTPException(422, "estado_version inválido.")
            cvss = vuln.get("cvss")
            if cvss is not None and not isinstance(cvss, dict):
                raise HTTPException(422, "cvss debe ser un objeto o null.")
            score = (cvss or {}).get("score")
            if score is not None and (type(score) not in (float, int)
                    or not math.isfinite(score) or not 0 <= score <= 10):
                raise HTTPException(422, "CVSS debe ser finito y estar entre 0 y 10.")
    try:
        json_canonico(informe)
    except (TypeError, ValueError) as error:
        raise HTTPException(422, "Informe no serializable o con números no finitos.") from error
    return nombre, fecha


def calcular_riesgo(con, fila):
    datos = json.loads(fila["datos"])
    contexto = con.execute("SELECT * FROM sw_equipos WHERE nombre=?", (fila["equipo"],)).fetchone()
    meta = con.execute("SELECT valor FROM sw_meta WHERE clave='kev' ").fetchone()
    info = json.loads(meta[0]) if meta else None
    vigente = bool(info and (datetime.now(timezone.utc) -
                    datetime.fromisoformat(info["importado_en"])).total_seconds() <= 86400)
    listado = con.execute("SELECT 1 FROM sw_kev WHERE cve_id=?", (fila["cve_id"],)).fetchone() is not None
    kev = True if listado else (False if vigente else None)
    score = (datos["vulnerabilidad"].get("cvss") or {}).get("score")
    exposicion = contexto["exposicion"]
    factor_e = {"ISOLATED": 0, "INTERNAL": 0.5, "INTERNET": 1, "UNKNOWN": 1}[exposicion]
    valor = round(5 * (score if score is not None else 10)
                  + 5 * (contexto["criticidad"] - 1) + 15 * factor_e
                  + (15 if kev is not False else 0), 2)
    prioridad = "CRITICAL" if valor >= 80 else "HIGH" if valor >= 60 else "MEDIUM" if valor >= 40 else "LOW"
    if kev is True:
        prioridad = "CRITICAL" if exposicion == "INTERNET" else (
            "CRITICAL" if prioridad == "CRITICAL" else "HIGH")
    if datos["vulnerabilidad"]["estado_version"] == "INDETERMINADO":
        prioridad = "REVIEW"
    advertencias = []
    if score is None:
        advertencias.append("Sin CVSS: valor 10 imputado solo para el cálculo interno.")
    if not contexto["contexto_configurado"]:
        advertencias.append("Criticidad 3 por defecto; contexto pendiente de configurar.")
    if exposicion == "UNKNOWN":
        advertencias.append("Exposición desconocida: factor conservador 1.")
    if not vigente:
        advertencias.append("Catálogo KEV no cargado o importación de más de 24 horas.")
    return {"puntuacion": valor, "prioridad": prioridad, "kev": kev,
            "kev_vigente": vigente, "kev_catalogo": info,
            "criticidad": contexto["criticidad"], "exposicion": exposicion,
            "cvss_original": datos["vulnerabilidad"].get("cvss"),
            "modelo": "SW11-1", "advertencias": advertencias}


def recalcular(con, motivo):
    for fila in con.execute("SELECT * FROM sw_hallazgos").fetchall():
        datos = json.loads(fila["datos"])
        anterior = datos.get("riesgo")
        nuevo = calcular_riesgo(con, fila)
        if anterior != nuevo:
            datos["riesgo"] = nuevo
            con.execute("UPDATE sw_hallazgos SET datos=? WHERE id=?", (json_canonico(datos), fila["id"]))
            auditar(con, fila["id"], "RIESGO", anterior, nuevo, "sistema", motivo)


def ingerir_informe(con, informe):
    equipo, generado = validar_informe(informe)
    contenido = dict(informe)
    contenido.pop("recibido_en", None)
    contenido["equipo"] = equipo
    contenido["generado_en"] = generado
    iid = huella(contenido)
    if con.execute("SELECT 1 FROM sw_informes WHERE id=?", (iid,)).fetchone():
        return {"equipo": equipo, "informe_id": iid, "reenvio": True, "nuevos": 0, "detecciones": 0}
    previo = con.execute("SELECT ultima_generacion FROM sw_equipos WHERE nombre=?", (equipo,)).fetchone()
    if previo and previo[0] and generado < previo[0]:
        raise HTTPException(409, "Análisis anterior al último recibido: no se sobrescribe el estado actual.")
    con.execute("INSERT OR IGNORE INTO sw_equipos(nombre) VALUES(?)", (equipo,))
    con.execute("UPDATE sw_equipos SET ultima_generacion=? WHERE nombre=?", (generado, equipo))
    con.execute("INSERT INTO sw_informes(id,equipo,generado_en,recibido_en,contenido) VALUES(?,?,?,?,?)",
                (iid, equipo, generado, ahora_utc(), json_canonico(contenido)))
    vistos = set()
    nuevos = 0
    for programa in contenido["resultados"]:
        identidad = (programa.get("cpe_identificado") or
                     "nombre:" + programa["programa"].strip().casefold()).strip().casefold()
        con.execute("INSERT OR IGNORE INTO sw_productos(identidad,nombre) VALUES(?,?)",
                    (identidad, programa["programa"]))
        for vuln in programa.get("vulnerabilidades", []):
            if vuln["estado_version"] == "NO_AFECTADO":
                continue
            cve = vuln["cve_id"]
            hid = huella([equipo, identidad, cve])
            if hid in vistos:
                continue
            vistos.add(hid)
            con.execute("INSERT OR IGNORE INTO sw_cves(cve_id) VALUES(?)", (cve,))
            anterior = con.execute("SELECT * FROM sw_hallazgos WHERE id=?", (hid,)).fetchone()
            datos = {"programa": programa["programa"], "version_instalada": programa["version_instalada"],
                     "confianza_cpe": programa.get("confianza_cpe"), "vulnerabilidad": vuln}
            if anterior is None:
                nuevos += 1
                con.execute(
                    "INSERT INTO sw_hallazgos"
                    "(id, equipo, producto, cve_id, estado, primera_deteccion, ultima_deteccion, datos)"
                    " VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                    (hid, equipo, identidad, cve, "OPEN", generado, generado, json_canonico(datos))
                )
                auditar(con, hid, "ALTA", None, datos, "agente", "Primera detección.")
            else:
                antes = json.loads(anterior["datos"])
                sin_riesgo = {k: v for k, v in antes.items() if k != "riesgo"}
                if "riesgo" in antes:
                    datos["riesgo"] = antes["riesgo"]
                con.execute("UPDATE sw_hallazgos SET ultima_deteccion=?,datos=? WHERE id=?",
                            (generado, json_canonico(datos), hid))
                if sin_riesgo != {k: v for k, v in datos.items() if k != "riesgo"}:
                    auditar(con, hid, "DATOS", sin_riesgo, datos, "agente", "Nueva observación.")
                if (anterior["estado"] == "RESOLVED" and vuln["estado_version"] == "AFECTADO"
                        and generado > anterior["ultima_deteccion"]):
                    con.execute("UPDATE sw_hallazgos SET estado='OPEN' WHERE id=?", (hid,))
                    auditar(con, hid, "ESTADO", "RESOLVED", "OPEN", "sistema", "Reaparición confirmada.")
            con.execute("INSERT INTO sw_detecciones(informe,hallazgo,datos) VALUES(?,?,?)",
                        (iid, hid, json_canonico(datos)))
    recalcular(con, "Recepción de análisis.")
    return {"equipo": equipo, "informe_id": iid, "reenvio": False,
            "nuevos": nuevos, "detecciones": len(vistos)}


def calcular_estado(ultima_comunicacion_iso: Optional[str]) -> Dict[str, Any]:
    if ultima_comunicacion_iso is None:
        return {"estado": "OFFLINE", "segundos_sin_contacto": None}
    try:
        ultima = datetime.fromisoformat(ultima_comunicacion_iso)
    except (ValueError, TypeError):
        return {"estado": "OFFLINE", "segundos_sin_contacto": None}
    ahora = datetime.now(tz=timezone.utc).astimezone(ultima.tzinfo or timezone.utc)
    segundos = (ahora - ultima).total_seconds()
    estado = "ONLINE" if segundos < UMBRAL_OFFLINE_SEGUNDOS else "OFFLINE"
    return {"estado": estado, "segundos_sin_contacto": int(segundos)}


@app.post("/api/equipos", status_code=201)
def recibir_informe(informe: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    equipo = informe.get("equipo")
    if not isinstance(equipo, str) or not equipo.strip():
        raise HTTPException(
            status_code=422,
            detail="El informe debe incluir el campo 'equipo' con el nombre del equipo.",
        )
    registro = {
        "equipo": equipo.strip(),
        "recibido_en": datetime.now().astimezone().isoformat(timespec="seconds"),
        "informe": informe,
    }
    with BLOQUEO:
        try:
            registros = leer_registros()
        except ValueError as error:
            raise HTTPException(
                status_code=500,
                detail=(
                    f"No se ha guardado el informe: {error} "
                    "Revisa el archivo antes de continuar."
                ),
            ) from error
        registros.append(registro)
        try:
            guardar_registros(registros)
        except OSError as error:
            raise HTTPException(
                status_code=500,
                detail=f"No se ha podido escribir {ARCHIVO_REGISTROS.name}: {error}",
            ) from error
    print(
        f"Informe recibido de {registro['equipo']} "
        f"({registro['recibido_en']}). "
        f"Registros almacenados: {len(registros)}."
    )
    return {
        "mensaje": "Informe recibido y guardado.",
        "equipo": registro["equipo"],
        "recibido_en": registro["recibido_en"],
        "total_registros": len(registros),
    }


@app.get("/api/equipos")
def listar_informes() -> List[Dict[str, Any]]:
    try:
        return leer_registros()
    except ValueError as error:
        raise HTTPException(
            status_code=500,
            detail=f"No se han podido leer los registros: {error}",
        ) from error


@app.post("/api/heartbeat", status_code=200)
def recibir_heartbeat(datos: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    uuid_equipo = datos.get("uuid")
    if not isinstance(uuid_equipo, str) or not uuid_equipo.strip():
        raise HTTPException(
            status_code=422,
            detail="La señal HEARTBEAT debe incluir el campo 'uuid'.",
        )
    uuid_equipo = uuid_equipo.strip()
    ahora = datetime.now().astimezone().isoformat(timespec="seconds")
    registro = {
        "uuid": uuid_equipo,
        "nombre": str(datos.get("nombre", "desconocido")).strip(),
        "ip": str(datos.get("ip", "desconocida")).strip(),
        "sistema_operativo": str(datos.get("sistema_operativo", "desconocido")).strip(),
        "security_score": datos.get("security_score", 0),
        "nivel_riesgo": str(datos.get("nivel_riesgo", "DESCONOCIDO")).strip(),
        "ultima_comunicacion": ahora,
    }
    with BLOQUEO_INVENTARIO:
        try:
            inventario = leer_inventario()
        except ValueError as error:
            raise HTTPException(
                status_code=500,
                detail=f"No se ha podido leer el inventario: {error}",
            ) from error
        es_nuevo = uuid_equipo not in inventario
        inventario[uuid_equipo] = registro
        try:
            guardar_inventario(inventario)
        except OSError as error:
            raise HTTPException(
                status_code=500,
                detail=(
                    f"No se ha podido escribir {ARCHIVO_INVENTARIO.name}: {error}"
                ),
            ) from error
    accion = "registrado" if es_nuevo else "actualizado"
    print(
        f"[HEARTBEAT] {accion.upper()}: {registro['nombre']} "
        f"| UUID …{uuid_equipo[-8:]} "
        f"| Score {registro['security_score']} "
        f"| Riesgo {registro['nivel_riesgo']} "
        f"| {ahora}"
    )
    return {
        "mensaje": f"Equipo {accion} en el inventario.",
        "uuid": uuid_equipo,
        "nombre": registro["nombre"],
        "ultima_comunicacion": ahora,
    }


@app.get("/api/inventario")
def listar_inventario() -> List[Dict[str, Any]]:
    try:
        inventario = leer_inventario()
    except ValueError as error:
        raise HTTPException(
            status_code=500,
            detail=f"No se ha podido leer el inventario: {error}",
        ) from error
    resultado = []
    for _uuid, equipo in inventario.items():
        equipo_con_estado = dict(equipo)
        estado_info = calcular_estado(equipo.get("ultima_comunicacion"))
        equipo_con_estado.update(estado_info)
        resultado.append(equipo_con_estado)
    return resultado


@app.post("/api/vulnerabilidades", status_code=201)
def recibir_vulnerabilidades(informe: Dict[str, Any] = Body(...)) -> Dict[str, Any]:
    with conexion_bd() as con:
        resultado = ingerir_informe(con, informe)
        resultado["total_equipos"] = con.execute("SELECT COUNT(*) FROM sw_equipos").fetchone()[0]
        resultado["resumen"] = informe.get("resumen", {})
        resultado["mensaje"] = "Informe consolidado en SQLite."
        return resultado


@app.get("/api/vulnerabilidades")
def listar_vulnerabilidades() -> List[Dict[str, Any]]:
    with conexion_bd() as con:
        filas = con.execute("SELECT contenido,recibido_en FROM sw_informes WHERE secuencia IN "
                            "(SELECT MAX(secuencia) FROM sw_informes GROUP BY equipo)").fetchall()
        return [dict(json.loads(f[0]), recibido_en=f[1]) for f in filas]


@app.get("/api/vulnerabilidades/{equipo}")
def obtener_vulnerabilidades_equipo(equipo: str) -> Dict[str, Any]:
    with conexion_bd() as con:
        fila = con.execute("SELECT contenido,recibido_en FROM sw_informes WHERE equipo=? "
                           "ORDER BY secuencia DESC LIMIT 1", (equipo.strip().casefold(),)).fetchone()
        if fila is None:
            raise HTTPException(404, "No hay informe para ese equipo.")
        return dict(json.loads(fila[0]), recibido_en=fila[1])


@app.get("/api/hallazgos")
def listar_hallazgos(equipo: Optional[str] = None, cve: Optional[str] = None,
                     estado: Optional[str] = None, prioridad: Optional[str] = None,
                     gravedad: Optional[str] = None, pendientes: bool = False,
                     limite: int = Query(100, ge=1, le=1000),
                     offset: int = Query(0, ge=0)):
    if estado is not None and estado not in ESTADOS:
        raise HTTPException(422, "Estado no válido.")
    if prioridad is not None and prioridad not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "REVIEW"}:
        raise HTTPException(422, "Prioridad no válida.")
    with conexion_bd() as con:
        recalcular(con, "Actualización de vigencia KEV al consultar.")
        condiciones, parametros = [], []
        for columna, valor in (("equipo", equipo.strip().casefold() if equipo else None),
                               ("cve_id", cve), ("estado", estado)):
            if valor is not None:
                condiciones.append(columna + "=?")
                parametros.append(valor)
        if pendientes:
            condiciones.append("estado IN ('OPEN','IN_PROGRESS')")
        sql = "SELECT * FROM sw_hallazgos" + (" WHERE " + " AND ".join(condiciones) if condiciones else "")
        salida = []
        for fila in con.execute(sql, parametros):
            datos = json.loads(fila["datos"])
            if prioridad and datos["riesgo"]["prioridad"] != prioridad:
                continue
            severidad = (datos["vulnerabilidad"].get("cvss") or {}).get("severidad")
            if gravedad and severidad != gravedad:
                continue
            salida.append(dict(fila, datos=datos))
        orden = {"CRITICAL": 0, "HIGH": 1, "REVIEW": 2, "MEDIUM": 3, "LOW": 4}
        salida.sort(key=lambda f: (orden[f["datos"]["riesgo"]["prioridad"]],
                                   -f["datos"]["riesgo"]["puntuacion"], f["id"]))
        return {"total": len(salida), "offset": offset, "limite": limite,
                "items": salida[offset:offset + limite]}


@app.patch("/api/hallazgos/{hallazgo_id}/estado")
def cambiar_estado(hallazgo_id: str, cambio: Dict[str, Any] = Body(...)):
    destino = cambio.get("estado")
    if not isinstance(destino, str) or destino not in ESTADOS:
        raise HTTPException(422, "Estado no permitido.")
    actor = texto_obligatorio(cambio.get("actor"), "actor")
    motivo = texto_obligatorio(cambio.get("motivo"), "motivo")
    evidencia = cambio.get("evidencia", "")
    if destino == "RESOLVED":
        evidencia = texto_obligatorio(evidencia, "evidencia de corrección")
    with conexion_bd() as con:
        fila = con.execute("SELECT * FROM sw_hallazgos WHERE id=?", (hallazgo_id,)).fetchone()
        if fila is None:
            raise HTTPException(404, "Hallazgo inexistente.")
        if destino not in TRANSICIONES[fila["estado"]]:
            raise HTTPException(409, "Transición no permitida.")
        con.execute("UPDATE sw_hallazgos SET estado=? WHERE id=?", (destino, hallazgo_id))
        auditar(con, hallazgo_id, "ESTADO", fila["estado"],
                {"estado": destino, "evidencia": evidencia}, actor, motivo)
        return {"id": hallazgo_id, "estado": destino}


@app.get("/api/hallazgos/{hallazgo_id}/historial")
def historial_hallazgo(hallazgo_id: str, limite: int = Query(100, ge=1, le=1000),
                       offset: int = Query(0, ge=0)):
    with conexion_bd() as con:
        if not con.execute("SELECT 1 FROM sw_hallazgos WHERE id=?", (hallazgo_id,)).fetchone():
            raise HTTPException(404, "Hallazgo inexistente.")
        return [dict(f) for f in con.execute("SELECT * FROM sw_historial WHERE hallazgo=? "
                "ORDER BY id LIMIT ? OFFSET ?", (hallazgo_id, limite, offset))]


@app.put("/api/contexto/{equipo}")
def configurar_contexto(equipo: str, datos: Dict[str, Any] = Body(...)):
    criticidad, exposicion = datos.get("criticidad"), datos.get("exposicion")
    if type(criticidad) is not int or not 1 <= criticidad <= 5:
        raise HTTPException(422, "criticidad debe ser entero entre 1 y 5.")
    if not isinstance(exposicion, str) or exposicion not in {"ISOLATED", "INTERNAL", "INTERNET", "UNKNOWN"}:
        raise HTTPException(422, "exposicion no válida.")
    actor = texto_obligatorio(datos.get("actor"), "actor")
    motivo = texto_obligatorio(datos.get("motivo"), "motivo")
    nombre = equipo.strip().casefold()
    with conexion_bd() as con:
        anterior = con.execute("SELECT * FROM sw_equipos WHERE nombre=?", (nombre,)).fetchone()
        if anterior is None:
            raise HTTPException(404, "Primero registre un informe del equipo.")
        con.execute("UPDATE sw_equipos SET criticidad=?,exposicion=?,contexto_configurado=1 WHERE nombre=?",
                    (criticidad, exposicion, nombre))
        for fila in con.execute("SELECT id FROM sw_hallazgos WHERE equipo=?", (nombre,)).fetchall():
            auditar(con, fila[0], "CONTEXTO", dict(anterior), datos, actor, motivo)
        recalcular(con, "Cambio de contexto del equipo.")
        return {"equipo": nombre, "criticidad": criticidad, "exposicion": exposicion}


@app.post("/api/kev")
def importar_kev(catalogo: Dict[str, Any] = Body(...)):
    entradas = catalogo.get("vulnerabilities")
    version = texto_obligatorio(catalogo.get("catalogVersion"), "catalogVersion")
    fecha = fecha_utc(catalogo.get("dateReleased"))
    if not isinstance(entradas, list) or not entradas or type(catalogo.get("count")) is not int:
        raise HTTPException(422, "Catálogo KEV vacío o incompleto.")
    ids = []
    for entrada in entradas:
        if not isinstance(entrada, dict) or not PATRON_CVE.fullmatch(str(entrada.get("cveID", ""))):
            raise HTTPException(422, "Entrada KEV con cveID inválido.")
        for campo in ("vendorProject", "product", "vulnerabilityName", "dateAdded",
                      "shortDescription", "requiredAction", "dueDate"):
            texto_obligatorio(entrada.get(campo), campo)
        ids.append(entrada["cveID"])
    if len(entradas) != catalogo["count"] or len(set(ids)) != len(ids):
        raise HTTPException(422, "count inconsistente o CVE duplicados en KEV.")
    with conexion_bd() as con:
        previo = con.execute("SELECT valor FROM sw_meta WHERE clave='kev'").fetchone()
        if previo and fecha < json.loads(previo[0])["publicado_en"]:
            raise HTTPException(409, "No se sustituye KEV por un catálogo anterior.")
        con.execute("DELETE FROM sw_kev")
        con.executemany("INSERT INTO sw_kev VALUES(?,?)",
                        [(v["cveID"], json_canonico(v)) for v in entradas])
        meta = {"version": version, "publicado_en": fecha, "importado_en": ahora_utc(),
                "sha256": huella(catalogo), "count": len(ids),
                "fuente": "Importación manual del JSON CISA KEV; verificar procedencia."}
        con.execute("INSERT OR REPLACE INTO sw_meta VALUES('kev',?)", (json_canonico(meta),))
        recalcular(con, "Importación de catálogo KEV.")
        return meta


@app.get("/api/kev")
def consultar_kev():
    with conexion_bd() as con:
        fila = con.execute("SELECT valor FROM sw_meta WHERE clave='kev'").fetchone()
        if not fila:
            return {"cargado": False, "vigente": False}
        meta = json.loads(fila[0])
        vigente = (datetime.now(timezone.utc) - datetime.fromisoformat(meta["importado_en"])).total_seconds() <= 86400
        return dict(meta, cargado=True, vigente=vigente)


@app.post("/api/migracion")
def migrar_json_heredado():
    if not ARCHIVO_VULNERABILIDADES.exists():
        raise HTTPException(404, "No existe vulnerabilidades.json junto al servidor.")
    try:
        datos = json.loads(ARCHIVO_VULNERABILIDADES.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as error:
        raise HTTPException(422, "No se ha podido leer el JSON heredado.") from error
    if not isinstance(datos, dict):
        raise HTTPException(422, "El JSON debe ser un informe o un diccionario de informes.")
    informes = [datos] if "equipo" in datos and "resultados" in datos else list(datos.values())
    if any(not isinstance(i, dict) for i in informes):
        raise HTTPException(422, "Formato heredado no válido.")
    for informe in informes:
        validar_informe(informe)
    informes.sort(key=lambda i: fecha_utc(i["generado_en"]))
    with conexion_bd() as con:
        resultados = [ingerir_informe(con, i) for i in informes]
        return {"informes": resultados, "origen_conservado": True}
