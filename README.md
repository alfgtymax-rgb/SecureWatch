# SecureWatch

Agente y servidor de monitorización de seguridad — CFGS DAM (Universae).

- `main.py`: agente (análisis, informe y HEARTBEAT).
- `server.py`: servidor central FastAPI.

Semana 10: identificación de software vulnerable con NVD 2.0 (ver `README_semana10.md`).

## Semana 11: prueba P18 (reinicio real de uvicorn)

`prueba_p18_reinicio.py` comprueba que los hallazgos se conservan al detener y volver a arrancar un proceso real de uvicorn. Solo usa la biblioteca estándar (y necesita uvicorn instalado en el mismo Python).

**Modo automático (recomendado):** con el servidor parado, abre el script en Spyder (en la carpeta de `server.py`) y pulsa F5. El script copia `server.py` a `p18_laboratorio/` (no toca los datos reales), arranca uvicorn en el puerto 8018, crea un hallazgo, lo detiene de forma ordenada (mismo mecanismo que Ctrl+C en uvicorn, `server.should_exit`, también en Windows), arranca un proceso nuevo y compara. Termina con `P18 SUPERADA` y un extracto de los registros de uvicorn (PID de cada proceso).

**Modo manual:** si ya hay un uvicorn en el puerto 8000, el script espera a que pulses Ctrl+C en su consola y lo vuelvas a arrancar. También admite `python prueba_p18_reinicio.py antes` y `... despues`.
