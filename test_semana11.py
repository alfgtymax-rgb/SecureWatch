#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SecureWatch - Semana 11: batería de pruebas automatizadas del servidor.

Solo usa la biblioteca estándar (unittest) y FastAPI, que ya necesita
server.py. NO requiere pytest, httpx ni httpx2: las peticiones se envían a la
aplicación con un cliente ASGI mínimo definido en este archivo, sin arrancar
uvicorn ni abrir puertos.

Cada prueba trabaja en una carpeta temporal propia: NO modifica securewatch.db,
registros.json, inventario.json ni vulnerabilidades.json del proyecto.

Ejecución (desde la carpeta del proyecto, junto a server.py):
    - Spyder: abrir este archivo y pulsar F5 (Ejecutar).
    - Consola: python test_semana11.py
"""

import asyncio
import importlib
import json
import shutil
import sqlite3
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlencode

CARPETA = Path(__file__).resolve().parent
JSON_REAL = CARPETA / "vulnerabilidades.json"
if str(CARPETA) not in sys.path:
    sys.path.insert(0, str(CARPETA))

CVE_A = "CVE-2024-11111"
CVE_B = "CVE-2024-22222"
CVE_C = "CVE-2024-33333"


# ----
# Cliente ASGI mínimo (sustituye a fastapi.testclient.TestClient)
# ----

class Respuesta:
    def __init__(self, status_code, cuerpo):
        self.status_code = status_code
        self.text = cuerpo.decode("utf-8")

    def json(self):
        return json.loads(self.text)


class ClienteASGI:
    """Envía peticiones HTTP simuladas directamente a la aplicación FastAPI."""

    def __init__(self, app):
        self.app = app

    async def _llamar(self, metodo, ruta, consulta, cuerpo):
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
            "method": metodo, "scheme": "http", "path": ruta, "raw_path": ruta.encode(),
            "query_string": consulta.encode(), "root_path": "",
            "headers": [(b"host", b"testserver"), (b"content-type", b"application/json"),
                        (b"content-length", str(len(cuerpo)).encode())],
            "client": ("127.0.0.1", 50000), "server": ("testserver", 80),
        }
        enviado = False
        estado = {"codigo": 500}
        partes = []

        async def receive():
            nonlocal enviado
            if not enviado:
                enviado = True
                return {"type": "http.request", "body": cuerpo, "more_body": False}
            await asyncio.sleep(3600)  # Nunca se desconecta durante la petición.

        async def send(mensaje):
            if mensaje["type"] == "http.response.start":
                estado["codigo"] = mensaje["status"]
            elif mensaje["type"] == "http.response.body":
                partes.append(mensaje.get("body", b""))

        await self.app(scope, receive, send)
        return Respuesta(estado["codigo"], b"".join(partes))

    def _peticion(self, metodo, ruta, params=None, json_cuerpo=None):
        params = {k: (str(v).lower() if isinstance(v, bool) else v)
                  for k, v in (params or {}).items()}
        cuerpo = b"" if json_cuerpo is None else json.dumps(json_cuerpo).encode("utf-8")
        # Hilo propio con su bucle asyncio: funciona también dentro de la
        # consola IPython de Spyder, que ya tiene un bucle en ejecución.
        with ThreadPoolExecutor(max_workers=1) as hilo:
            return hilo.submit(asyncio.run,
                               self._llamar(metodo, ruta, urlencode(params), cuerpo)).result()

    def get(self, ruta, params=None):
        return self._peticion("GET", ruta, params)

    def post(self, ruta, json=None):
        return self._peticion("POST", ruta, json_cuerpo=json)

    def put(self, ruta, json=None):
        return self._peticion("PUT", ruta, json_cuerpo=json)

    def patch(self, ruta, json=None):
        return self._peticion("PATCH", ruta, json_cuerpo=json)


# ----
# Utilidades de datos
# ----

def cargar_servidor(carpeta: Path):
    """Importa server.py redirigiendo toda la persistencia a `carpeta`."""
    import server
    server = importlib.reload(server)
    server.ARCHIVO_BD = carpeta / "securewatch.db"
    server.ARCHIVO_REGISTROS = carpeta / "registros.json"
    server.ARCHIVO_INVENTARIO = carpeta / "inventario.json"
    server.ARCHIVO_VULNERABILIDADES = carpeta / "vulnerabilidades.json"
    return server


def vuln(cve, score=7.5, severidad="HIGH", estado="AFECTADO"):
    return {"cve_id": cve, "estado_version": estado,
            "cvss": None if score is None else {"score": score, "severidad": severidad}}


def informe(fecha, vulns, equipo="PC-PRUEBA", programa="Programa X",
            cpe="cpe:2.3:a:prueba:programa_x:*:*:*:*:*:*:*:*"):
    return {"equipo": equipo, "generado_en": fecha,
            "resultados": [{"programa": programa, "version_instalada": "1.0",
                            "cpe_identificado": cpe, "confianza_cpe": "ALTA",
                            "vulnerabilidades": vulns}]}


def catalogo_kev(cves, fecha="2026-11-29T12:00:00Z", version="2026.11.29"):
    entradas = [{"cveID": c, "vendorProject": "Prueba", "product": "Programa X",
                 "vulnerabilityName": "Vulnerabilidad de prueba", "dateAdded": "2026-11-01",
                 "shortDescription": "Entrada sintética para pruebas.",
                 "requiredAction": "Aplicar actualizaciones.", "dueDate": "2026-12-01"}
                for c in cves]
    return {"title": "CISA KEV (sintético)", "catalogVersion": version,
            "dateReleased": fecha, "count": len(entradas), "vulnerabilities": entradas}


class BaseServidor(unittest.TestCase):
    """Crea un servidor aislado en una carpeta temporal para cada prueba."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.carpeta = Path(self._tmp.name)
        self.cliente = ClienteASGI(cargar_servidor(self.carpeta).app)

    def tearDown(self):
        self._tmp.cleanup()

    def enviar(self, cuerpo, esperado=201):
        r = self.cliente.post("/api/vulnerabilidades", json=cuerpo)
        self.assertEqual(r.status_code, esperado, r.text)
        return r.json()

    def hallazgos(self, cliente=None, **filtros):
        r = (cliente or self.cliente).get("/api/hallazgos", params=filtros)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def por_cve(self, cve, cliente=None):
        items = self.hallazgos(cliente, cve=cve)["items"]
        self.assertEqual(len(items), 1, f"Se esperaba 1 hallazgo para {cve}")
        return items[0]

    def historial(self, hid, cliente=None):
        r = (cliente or self.cliente).get(f"/api/hallazgos/{hid}/historial")
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def cambiar_estado(self, hid, **cambio):
        return self.cliente.patch(f"/api/hallazgos/{hid}/estado", json=cambio)


# ----
# 1. Detección y consolidación
# ----

class TestDeteccion(BaseServidor):

    def test_deteccion_crea_hallazgos_abiertos(self):
        r = self.enviar(informe("2026-11-20T10:00:00+01:00", [vuln(CVE_A), vuln(CVE_B)]))
        self.assertEqual(r["nuevos"], 2)
        self.assertFalse(r["reenvio"])
        datos = self.hallazgos()
        self.assertEqual(datos["total"], 2)
        self.assertEqual({h["estado"] for h in datos["items"]}, {"OPEN"})
        h = self.por_cve(CVE_A)
        self.assertEqual(h["equipo"], "pc-prueba")                          # nombre normalizado
        self.assertEqual(h["datos"]["riesgo"]["cvss_original"]["score"], 7.5)  # CVSS intacto
        self.assertEqual(self.historial(h["id"])[0]["tipo"], "ALTA")

    def test_no_afectado_no_genera_hallazgo(self):
        self.enviar(informe("2026-11-20T10:00:00Z",
                            [vuln(CVE_A), vuln(CVE_B, estado="NO_AFECTADO")]))
        self.assertEqual(self.hallazgos()["total"], 1)
        self.assertEqual(self.hallazgos(cve=CVE_B)["total"], 0)

    def test_reenvio_identico_no_duplica(self):
        cuerpo = informe("2026-11-20T10:00:00Z", [vuln(CVE_A)])
        self.enviar(cuerpo)
        self.assertTrue(self.enviar(cuerpo)["reenvio"])
        self.assertEqual(self.hallazgos()["total"], 1)

    def test_reidentificacion_misma_vulnerabilidad(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        antes = self.por_cve(CVE_A)
        r = self.enviar(informe("2026-11-21T10:00:00Z", [vuln(CVE_A)]))
        self.assertEqual((r["nuevos"], r["detecciones"]), (0, 1))
        despues = self.por_cve(CVE_A)
        self.assertEqual(despues["id"], antes["id"])
        self.assertEqual(despues["primera_deteccion"], antes["primera_deteccion"])
        self.assertGreater(despues["ultima_deteccion"], antes["ultima_deteccion"])

    def test_mismo_cve_en_dos_equipos(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)], equipo="PC-1"))
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)], equipo="PC-2"))
        self.assertEqual(self.hallazgos(cve=CVE_A)["total"], 2)

    def test_informe_anterior_rechazado(self):
        self.enviar(informe("2026-11-21T10:00:00Z", [vuln(CVE_A)]))
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_B)]), esperado=409)
        self.assertEqual(self.hallazgos()["total"], 1)   # la transacción no dejó restos

    def test_ausencia_no_cierra_hallazgo(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        self.enviar(informe("2026-11-21T10:00:00Z", []))
        self.assertEqual(self.por_cve(CVE_A)["estado"], "OPEN")

    def test_vulnerabilidad_repetida_en_mismo_informe(self):
        # P05: la misma CVE aparece dos veces en un programa y otra vez en un
        # segundo programa con el mismo CPE -> un hallazgo y una sola detección.
        cuerpo = informe("2026-11-20T10:00:00Z", [vuln(CVE_A), vuln(CVE_A), vuln(CVE_B)])
        cuerpo["resultados"].append(dict(cuerpo["resultados"][0], vulnerabilidades=[vuln(CVE_A)]))
        r = self.enviar(cuerpo)
        self.assertEqual((r["nuevos"], r["detecciones"]), (2, 2))
        self.assertEqual(self.hallazgos(cve=CVE_A)["total"], 1)
        hid = self.por_cve(CVE_A)["id"]
        self.assertEqual([e["tipo"] for e in self.historial(hid)].count("ALTA"), 1)
        con = sqlite3.connect(self.carpeta / "securewatch.db")
        try:   # cierre explícito: en Windows un archivo abierto impide borrar la carpeta temporal
            filas = con.execute("SELECT informe, COUNT(*) FROM sw_detecciones WHERE hallazgo=? "
                                "GROUP BY informe", (hid,)).fetchall()
        finally:
            con.close()
        self.assertEqual(len(filas), 1)        # un solo informe
        self.assertEqual(filas[0][1], 1)       # una sola detección en ese informe


# ----
# 2. Validación de entradas
# ----

class TestValidacion(BaseServidor):

    def test_informes_invalidos_rechazados(self):
        casos = {
            "CVSS fuera de rango": informe("2026-11-20T10:00:00Z", [vuln(CVE_A, score=11)]),
            "fecha sin zona horaria": informe("2026-11-20T10:00:00", [vuln(CVE_A)]),
            "CVE mal formado": informe("2026-11-20T10:00:00Z", [vuln("CVE-XX-1")]),
            "equipo desconocido": informe("2026-11-20T10:00:00Z", [vuln(CVE_A)], equipo="desconocido"),
            "estado_version inválido": informe("2026-11-20T10:00:00Z", [vuln(CVE_A, estado="QUIZA")]),
            "resultados no lista": {"equipo": "PC", "generado_en": "2026-11-20T10:00:00Z",
                                    "resultados": "no-lista"},
        }
        for nombre, cuerpo in casos.items():
            with self.subTest(caso=nombre):
                self.enviar(cuerpo, esperado=422)
        self.assertEqual(self.hallazgos()["total"], 0)


# ----
# 3. Modelo de riesgo, contexto y KEV
# ----

class TestRiesgo(BaseServidor):

    def test_sin_cvss_imputa_10_y_avisa(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, score=None)]))
        riesgo = self.por_cve(CVE_A)["datos"]["riesgo"]
        self.assertIsNone(riesgo["cvss_original"])
        self.assertTrue(any("Sin CVSS" in a for a in riesgo["advertencias"]))

    def test_indeterminado_queda_en_review(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, estado="INDETERMINADO")]))
        self.assertEqual(self.por_cve(CVE_A)["datos"]["riesgo"]["prioridad"], "REVIEW")

    def test_cambio_contexto_recalcula_y_audita(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, 5.0, "MEDIUM")]))
        antes = self.por_cve(CVE_A)["datos"]["riesgo"]
        r = self.cliente.put("/api/contexto/PC-PRUEBA", json={
            "criticidad": 1, "exposicion": "ISOLATED", "actor": "admin", "motivo": "Equipo aislado"})
        self.assertEqual(r.status_code, 200, r.text)
        h = self.por_cve(CVE_A)
        despues = h["datos"]["riesgo"]
        self.assertEqual((despues["criticidad"], despues["exposicion"]), (1, "ISOLATED"))
        self.assertLess(despues["puntuacion"], antes["puntuacion"])
        tipos = [e["tipo"] for e in self.historial(h["id"])]
        self.assertIn("CONTEXTO", tipos)
        self.assertIn("RIESGO", tipos)

    def test_p07_valor_exacto_90_critical(self):
        # 5*8 + 5*(5-1) + 15*1 (INTERNET) + 15 (en KEV) = 90 -> CRITICAL
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, 8.0, "HIGH")]))
        r = self.cliente.put("/api/contexto/PC-PRUEBA", json={
            "criticidad": 5, "exposicion": "INTERNET", "actor": "admin", "motivo": "Servidor expuesto"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.cliente.post("/api/kev", json=catalogo_kev([CVE_A])).status_code, 200)
        h = self.por_cve(CVE_A)
        riesgo = h["datos"]["riesgo"]
        self.assertIs(riesgo["kev"], True)
        self.assertEqual(riesgo["puntuacion"], 90)
        self.assertEqual(riesgo["prioridad"], "CRITICAL")
        self.assertEqual(riesgo["cvss_original"]["score"], 8.0)   # CVSS sin alterar
        tipos = [e["tipo"] for e in self.historial(h["id"])]
        self.assertIn("CONTEXTO", tipos)
        self.assertIn("RIESGO", tipos)

    def test_p08_valor_exacto_47_5_medium(self):
        # 5*6 + 5*(3-1) + 15*0,5 (INTERNAL) + 0 (fuera de KEV vigente) = 47,5 -> MEDIUM
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, 6.0, "MEDIUM")]))
        r = self.cliente.put("/api/contexto/PC-PRUEBA", json={
            "criticidad": 3, "exposicion": "INTERNAL", "actor": "admin", "motivo": "Equipo de oficina"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.cliente.post("/api/kev", json=catalogo_kev([CVE_B])).status_code, 200)
        riesgo = self.por_cve(CVE_A)["datos"]["riesgo"]
        self.assertIs(riesgo["kev"], False)
        self.assertTrue(riesgo["kev_vigente"])
        self.assertEqual(riesgo["puntuacion"], 47.5)
        self.assertEqual(riesgo["prioridad"], "MEDIUM")

    def test_p19_redondeo_cvss_con_decimales(self):
        # Valores esperados calculados a mano con Decimal (aritmética decimal exacta),
        # no con la fórmula del servidor. KEV vigente sin estas CVE -> suma 0.
        casos = [  # (equipo, cvss, criticidad, exposición, puntuación, prioridad)
            ("pc-d1", 7.3, 3, "INTERNAL", "54.0", "MEDIUM"),  # 36,5 + 10 + 7,5
            ("pc-d2", 9.9, 4, "INTERNET", "79.5", "HIGH"),    # justo por debajo de 80
            ("pc-d3", 6.1, 2, "INTERNAL", "43.0", "MEDIUM"),
            ("pc-d4", 3.7, 5, "ISOLATED", "38.5", "LOW"),     # justo por debajo de 40
            ("pc-d5", 7.9, 5, "INTERNET", "74.5", "HIGH"),
            ("pc-d6", 2.3, 1, "ISOLATED", "11.5", "LOW"),
            ("pc-d7", 0.1, 1, "INTERNAL", "8.0", "LOW"),
        ]
        for equipo, score, crit, expo, _, _ in casos:
            self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, score, "MEDIUM")], equipo=equipo))
            r = self.cliente.put(f"/api/contexto/{equipo}", json={
                "criticidad": crit, "exposicion": expo, "actor": "admin", "motivo": "P19"})
            self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(self.cliente.post("/api/kev", json=catalogo_kev([CVE_C])).status_code, 200)

        for equipo, score, crit, expo, puntuacion, prioridad in casos:
            with self.subTest(equipo=equipo, cvss=score):
                riesgo = self.hallazgos(equipo=equipo)["items"][0]["datos"]["riesgo"]
                self.assertIs(riesgo["kev"], False)
                self.assertEqual(riesgo["cvss_original"]["score"], score)   # CVSS sin alterar
                self.assertEqual(Decimal(str(riesgo["puntuacion"])), Decimal(puntuacion))
                self.assertEqual(riesgo["prioridad"], prioridad)

    def test_p19_cvss_con_mas_de_un_decimal(self):
        # El agente podría enviar más decimales (7.25, 7.333): la puntuación se guarda con
        # 2 decimales como máximo y se desvía menos de 0,005 del valor decimal exacto.
        for i, score in enumerate((7.25, 7.333, 4.999, 9.95)):
            equipo = f"pc-r{i}"
            with self.subTest(cvss=score):
                self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, score, "HIGH")], equipo=equipo))
                r = self.cliente.put(f"/api/contexto/{equipo}", json={
                    "criticidad": 3, "exposicion": "INTERNAL", "actor": "admin", "motivo": "P19"})
                self.assertEqual(r.status_code, 200, r.text)
                riesgo = self.hallazgos(equipo=equipo)["items"][0]["datos"]["riesgo"]
                p = Decimal(str(riesgo["puntuacion"]))
                exacto = 5 * Decimal(str(score)) + 10 + Decimal("7.5") + 15   # KEV sin cargar -> +15
                self.assertLessEqual(-p.as_tuple().exponent, 2)
                self.assertLessEqual(abs(p - exacto), Decimal("0.005"))
                self.assertEqual(riesgo["cvss_original"]["score"], score)

    def test_contexto_invalido(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        for cuerpo in ({"criticidad": 6, "exposicion": "INTERNAL", "actor": "a", "motivo": "m"},
                       {"criticidad": 3, "exposicion": "DMZ", "actor": "a", "motivo": "m"},
                       {"criticidad": 3, "exposicion": "INTERNAL", "actor": "", "motivo": "m"}):
            with self.subTest(cuerpo=cuerpo):
                self.assertEqual(self.cliente.put("/api/contexto/PC-PRUEBA", json=cuerpo).status_code, 422)

    def test_contexto_equipo_inexistente(self):
        r = self.cliente.put("/api/contexto/NO-EXISTE", json={
            "criticidad": 3, "exposicion": "INTERNAL", "actor": "a", "motivo": "m"})
        self.assertEqual(r.status_code, 404)

    def test_importacion_kev_eleva_prioridad(self):
        self.enviar(informe("2026-11-20T10:00:00Z",
                            [vuln(CVE_A, 4.0, "MEDIUM"), vuln(CVE_B, 4.0, "MEDIUM")]))
        self.cliente.put("/api/contexto/PC-PRUEBA", json={
            "criticidad": 2, "exposicion": "INTERNAL", "actor": "admin", "motivo": "Inicial"})
        self.assertEqual(self.cliente.get("/api/kev").json(), {"cargado": False, "vigente": False})
        self.assertIsNone(self.por_cve(CVE_A)["datos"]["riesgo"]["kev"])  # desconocido sin catálogo

        r = self.cliente.post("/api/kev", json=catalogo_kev([CVE_A]))
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["count"], 1)
        estado = self.cliente.get("/api/kev").json()
        self.assertTrue(estado["cargado"] and estado["vigente"])

        en_kev = self.por_cve(CVE_A)["datos"]["riesgo"]
        fuera = self.por_cve(CVE_B)["datos"]["riesgo"]
        self.assertIs(en_kev["kev"], True)
        self.assertIs(fuera["kev"], False)
        self.assertIn(en_kev["prioridad"], {"HIGH", "CRITICAL"})
        self.assertGreater(en_kev["puntuacion"], fuera["puntuacion"])

    def test_kev_anterior_rechazado(self):
        self.assertEqual(self.cliente.post("/api/kev", json=catalogo_kev([CVE_A])).status_code, 200)
        r = self.cliente.post("/api/kev", json=catalogo_kev(
            [CVE_B], fecha="2026-01-01T00:00:00Z", version="viejo"))
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.cliente.get("/api/kev").json()["version"], "2026.11.29")

    def test_kev_inconsistente_rechazado(self):
        roto = catalogo_kev([CVE_A, CVE_B])
        roto["count"] = 5
        self.assertEqual(self.cliente.post("/api/kev", json=roto).status_code, 422)
        self.assertEqual(self.cliente.post("/api/kev", json=catalogo_kev([CVE_A, CVE_A])).status_code, 422)
        self.assertFalse(self.cliente.get("/api/kev").json()["cargado"])


# ----
# 4. Estados y auditoría
# ----

class TestEstados(BaseServidor):

    def test_ciclo_de_estados_y_reapertura(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        hid = self.por_cve(CVE_A)["id"]

        # OPEN -> RESOLVED directamente no está permitido.
        self.assertEqual(self.cambiar_estado(hid, estado="RESOLVED", actor="a", motivo="m",
                                             evidencia="x").status_code, 409)
        self.assertEqual(self.cambiar_estado(hid, estado="IN_PROGRESS", actor="tecnico",
                                             motivo="Planificada actualización").status_code, 200)
        # RESOLVED exige evidencia.
        self.assertEqual(self.cambiar_estado(hid, estado="RESOLVED", actor="tecnico",
                                             motivo="Actualizado").status_code, 422)
        self.assertEqual(self.cambiar_estado(hid, estado="RESOLVED", actor="tecnico", motivo="Actualizado",
                                             evidencia="Versión 2.0 instalada").status_code, 200)
        self.assertEqual(self.por_cve(CVE_A)["estado"], "RESOLVED")

        # Un análisis posterior que vuelve a detectarla la reabre automáticamente.
        self.enviar(informe("2026-11-22T10:00:00Z", [vuln(CVE_A)]))
        self.assertEqual(self.por_cve(CVE_A)["estado"], "OPEN")

        eventos = self.historial(hid)
        estados = [e for e in eventos if e["tipo"] == "ESTADO"]
        self.assertEqual(len(estados), 3)
        self.assertEqual(estados[-1]["actor"], "sistema")
        self.assertIn("Reaparición", estados[-1]["motivo"])
        self.assertTrue(all(e["fecha"] and e["actor"] and e["motivo"] for e in eventos))

    def test_estado_invalido_y_hallazgo_inexistente(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        hid = self.por_cve(CVE_A)["id"]
        self.assertEqual(self.cambiar_estado(hid, estado="CERRADO", actor="a", motivo="m").status_code, 422)
        self.assertEqual(self.cambiar_estado("inexistente", estado="IN_PROGRESS",
                                             actor="a", motivo="m").status_code, 404)
        self.assertEqual(self.cliente.get("/api/hallazgos/inexistente/historial").status_code, 404)


# ----
# 5. Consultas y filtros
# ----

class TestConsultas(BaseServidor):

    def test_filtros_y_paginacion(self):
        self.enviar(informe("2026-11-20T10:00:00Z",
                            [vuln(CVE_A, 9.8, "CRITICAL"), vuln(CVE_B, 5.0, "MEDIUM"),
                             vuln(CVE_C, 2.0, "LOW")]))
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A, 9.8, "CRITICAL")], equipo="OTRO-PC"))
        hid = self.por_cve(CVE_C)["id"]
        self.cambiar_estado(hid, estado="ACCEPTED_RISK", actor="a", motivo="Riesgo asumido")

        self.assertEqual(self.hallazgos()["total"], 4)
        self.assertEqual(self.hallazgos(equipo="OTRO-PC")["total"], 1)
        self.assertEqual(self.hallazgos(cve=CVE_A)["total"], 2)
        self.assertEqual(self.hallazgos(estado="ACCEPTED_RISK")["total"], 1)
        self.assertEqual(self.hallazgos(pendientes=True)["total"], 3)
        self.assertEqual(self.hallazgos(gravedad="CRITICAL")["total"], 2)

        todos = self.hallazgos()["items"]
        orden = {"CRITICAL": 0, "HIGH": 1, "REVIEW": 2, "MEDIUM": 3, "LOW": 4}
        claves = [(orden[h["datos"]["riesgo"]["prioridad"]], -h["datos"]["riesgo"]["puntuacion"])
                  for h in todos]
        self.assertEqual(claves, sorted(claves))   # ordenado por prioridad y puntuación
        p = todos[0]["datos"]["riesgo"]["prioridad"]
        self.assertTrue(all(h["datos"]["riesgo"]["prioridad"] == p
                            for h in self.hallazgos(prioridad=p)["items"]))

        pagina = self.hallazgos(limite=2, offset=1)
        self.assertEqual(pagina["total"], 4)
        self.assertEqual([h["id"] for h in pagina["items"]], [h["id"] for h in todos[1:3]])

        for params in ({"estado": "XX"}, {"prioridad": "XX"}, {"limite": 0}):
            with self.subTest(params=params):
                self.assertEqual(self.cliente.get("/api/hallazgos", params=params).status_code, 422)

    def test_rutas_compatibles_semana10(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        self.enviar(informe("2026-11-21T10:00:00Z", [vuln(CVE_B)]))
        lista = self.cliente.get("/api/vulnerabilidades").json()
        self.assertEqual(len(lista), 1)
        self.assertTrue(lista[0]["generado_en"].startswith("2026-11-21"))
        self.assertEqual(self.cliente.get("/api/vulnerabilidades/PC-PRUEBA").status_code, 200)
        self.assertEqual(self.cliente.get("/api/vulnerabilidades/NO-EXISTE").status_code, 404)


# ----
# 6. Persistencia, migración y compatibilidad con Semanas 8-9
# ----

class TestPersistencia(BaseServidor):

    def test_persistencia_tras_reinicio(self):
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        hid = self.por_cve(CVE_A)["id"]
        self.cambiar_estado(hid, estado="IN_PROGRESS", actor="a", motivo="m")
        self.cliente.post("/api/kev", json=catalogo_kev([CVE_A]))

        # "Reinicio": se recarga server.py y se crea un cliente nuevo sobre la misma BD.
        cliente2 = ClienteASGI(cargar_servidor(self.carpeta).app)
        h = self.por_cve(CVE_A, cliente2)
        self.assertEqual((h["id"], h["estado"]), (hid, "IN_PROGRESS"))
        self.assertIs(h["datos"]["riesgo"]["kev"], True)
        self.assertTrue(cliente2.get("/api/kev").json()["cargado"])
        self.assertGreaterEqual(len(self.historial(hid, cliente2)), 3)

    @unittest.skipUnless(JSON_REAL.exists(), "Falta vulnerabilidades.json de la Semana 10")
    def test_migracion_json_real_semana10(self):
        self.assertEqual(self.cliente.post("/api/migracion").status_code, 404)   # aún no hay JSON
        destino = self.carpeta / "vulnerabilidades.json"
        shutil.copy(JSON_REAL, destino)
        original = destino.read_bytes()

        r = self.cliente.post("/api/migracion")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["origen_conservado"])
        self.assertEqual(destino.read_bytes(), original)   # no se borra ni modifica

        datos = json.loads(original.decode("utf-8-sig"))
        esperados = {(p.get("cpe_identificado") or "nombre:" + p["programa"].strip().casefold()).casefold()
                     + "|" + v["cve_id"]
                     for p in datos["resultados"] for v in p.get("vulnerabilidades", [])
                     if v["estado_version"] != "NO_AFECTADO"}
        total = self.hallazgos(limite=1000)["total"]
        self.assertEqual(total, len(esperados))

        # Migrar dos veces es idempotente.
        self.assertTrue(self.cliente.post("/api/migracion").json()["informes"][0]["reenvio"])
        self.assertEqual(self.hallazgos(limite=1000)["total"], total)

    def test_heartbeat_e_inventario_siguen_funcionando(self):
        r = self.cliente.post("/api/heartbeat", json={"uuid": "abc-123", "nombre": "PC-PRUEBA",
                                                      "security_score": 80, "nivel_riesgo": "BAJO"})
        self.assertEqual(r.status_code, 200, r.text)
        inv = self.cliente.get("/api/inventario").json()
        self.assertEqual(len(inv), 1)
        self.assertEqual(inv[0]["estado"], "ONLINE")
        self.assertTrue((self.carpeta / "inventario.json").exists())
        self.assertEqual(self.cliente.post("/api/equipos", json={"equipo": "PC-PRUEBA"}).status_code, 201)
        self.assertEqual(len(self.cliente.get("/api/equipos").json()), 1)


# ----
# 7. Integridad física y referencial de la base de datos
# ----

class TestIntegridad(BaseServidor):

    def comprobar_bd(self):
        """PRAGMA integrity_check y foreign_key_check sobre una conexión independiente."""
        con = sqlite3.connect(self.carpeta / "securewatch.db")
        try:   # cierre explícito: en Windows un archivo abierto impide borrar la carpeta temporal
            integridad = con.execute("PRAGMA integrity_check").fetchall()
            claves = con.execute("PRAGMA foreign_key_check").fetchall()
            huerfanas = con.execute(
                "SELECT COUNT(*) FROM sw_historial WHERE hallazgo NOT IN (SELECT id FROM sw_hallazgos)"
            ).fetchone()[0]
        finally:
            con.close()
        self.assertEqual(integridad, [("ok",)])
        self.assertEqual(claves, [])        # ninguna fila viola una clave ajena
        self.assertEqual(huerfanas, 0)

    def test_p20_integrity_check_tras_operaciones_y_reinicio(self):
        # Se ejercitan todas las rutas que escriben en la BD, incluidas las que fallan.
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A), vuln(CVE_B, 9.1, "CRITICAL")]))
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)], equipo="PC-2"))
        self.enviar(informe("2026-11-19T10:00:00Z", [vuln(CVE_C)]), esperado=409)   # rechazado
        self.enviar(informe("2026-11-21T10:00:00Z", [vuln(CVE_A, score=11)]), esperado=422)
        hid = self.por_cve(CVE_B)["id"]
        respuestas = [
            self.cambiar_estado(hid, estado="IN_PROGRESS", actor="tecnico", motivo="Planificado"),
            self.cambiar_estado(hid, estado="RESOLVED", actor="tecnico", motivo="Parche",
                                evidencia="Versión corregida instalada"),
            self.cliente.put("/api/contexto/PC-PRUEBA", json={
                "criticidad": 4, "exposicion": "INTERNET", "actor": "admin", "motivo": "Expuesto"}),
            self.cliente.post("/api/kev", json=catalogo_kev([CVE_A])),
        ]
        self.assertEqual([r.status_code for r in respuestas], [200] * 4)
        self.enviar(informe("2026-11-22T10:00:00Z", [vuln(CVE_B, 9.1, "CRITICAL")]))  # reapertura
        self.assertEqual(self.por_cve(CVE_B)["estado"], "OPEN")
        self.comprobar_bd()

        # Tras un "reinicio" (recarga de server.py) la BD sigue íntegra y con los mismos datos.
        total = self.hallazgos()["total"]
        cliente2 = ClienteASGI(cargar_servidor(self.carpeta).app)
        self.assertEqual(self.hallazgos(cliente2)["total"], total)
        self.enviar(informe("2026-11-23T10:00:00Z", [vuln(CVE_C)], equipo="PC-3"))
        self.comprobar_bd()

    def test_p20_la_comprobacion_detecta_un_huerfano(self):
        # Control de la propia prueba: si se cuela una fila huérfana (escrita sin claves
        # ajenas activas, como haría una herramienta externa), comprobar_bd() debe fallar.
        self.enviar(informe("2026-11-20T10:00:00Z", [vuln(CVE_A)]))
        self.comprobar_bd()
        con = sqlite3.connect(self.carpeta / "securewatch.db")
        try:
            con.execute("PRAGMA foreign_keys=OFF")
            con.execute("INSERT INTO sw_historial(hallazgo,fecha,tipo,actor,motivo,nuevo) "
                        "VALUES('no-existe','2026-11-20','ESTADO','x','x','{}')")
            con.commit()
        finally:
            con.close()
        with self.assertRaises(AssertionError):
            self.comprobar_bd()


if __name__ == "__main__":
    # exit=False evita el SystemExit al ejecutar con F5 en la consola de Spyder.
    unittest.main(argv=[sys.argv[0]], exit=False, verbosity=2)
