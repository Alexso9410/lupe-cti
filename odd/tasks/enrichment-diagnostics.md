# Lupe CTI — Corrección de enriquecimiento: autenticación abuse.ch + visibilidad de fallos

Rama: `fix/enrichment-abusech-and-visibility`. Entrega: dos correcciones verificadas y documentadas, listas para issue / fix / release en GitHub.

## Specs

- **S1** (usuario) «hace los 2»: se implementan las dos correcciones del diagnóstico: (a) autenticación correcta con abuse.ch, (b) visibilidad de los fallos por fuente.
- **S2** (usuario) «recorda que esto es un proyecto y tiene que quedar todo documentado en caso de hacer una modificacion de la app dado que tengo que luego actualizar, hacer un fix, issus o release en el repo de github»: toda modificación queda documentada en los artefactos del repositorio (`CHANGELOG.md` según Keep a Changelog, `README.md`, `.env.example`) y en este documento.
- **S3** (usuario) hash real de regresión: `d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70`.
- **S4** (`threatfox`, `urlhaus`, `malwarebazaar`) envían la cabecera `Auth-Key` con la clave de `Settings` y dejan de recibir `401 Unauthorized`. Sin clave configurada el plugin no se construye: nunca se hace una petición no autenticada que produzca un 401 silencioso.
- **S5** Nuevo campo en `lupe/config.py` y variable documentada `LUPE_ABUSECH_KEY` en `.env.example`. La clave no aparece nunca en logs ni en salida estándar (cubierta por `lupe/security/redact.py`).
- **S6** El enriquecimiento distingue «sin coincidencias» de «consulta fallida». Por cada fuente que falle se registra y se muestra el motivo: código HTTP (401/403/429/5xx) o timeout/excepción. La salida de `lupe enrich` presenta ambas categorías por separado y de forma inequívoca.
- **S7** `run_enrichment(ioc, settings) -> list[EnrichmentResult]` conserva firma y comportamiento. `lupe/flet/views/enrich.py` y `lupe/email_analyzer.py` no se modifican y siguen funcionando. La suite existente sigue pasando.
- **S8** Verificación: `pytest`, `ruff check lupe/ tests/` y `mypy lupe/` sin errores nuevos.

## Tasks

| ID | Tarea | Specs | Ruta | Commit |
| --- | --- | --- | --- | --- |
| T1 | Documento de feature, rama y plan | S2 | parent | hecho |
| T2 | `Auth-Key` en los 3 plugins abuse.ch + campo de configuración + pruebas | S4, S5 | parent (delegación caída) | `fdd79b6` |
| T3 | Visibilidad de fallos por fuente (hook de respuesta HTTP) + CLI + pruebas | S6, S7 | parent (delegación caída) | `fdd79b6` |
| T4 | Documentación de release: README, CHANGELOG | S2 | parent | `84c557c` |
| T5 | Verificación completa y commits por unidad | S8 | parent | `fdd79b6`, `84c557c` |

### Evidencia de cierre

- `python -m pytest -q` → **624 passed, 2 skipped, 0 failed**.
- `python -m ruff check lupe/ tests/` → limpio. `mypy lupe/enrichment/ lupe/models.py lupe/config.py` → sin errores (los 10 errores de `mypy lupe/` son preexistentes, en `lupe/export/docx_export.py` y en las llamadas `export_case_*` de `lupe/cli.py:958-962`).
- Verificación de extremo a extremo con el hash del usuario `d37df937…1c6c70`: `malwarebazaar` devuelve ahora la muestra real (familia Mirai, tipo elf, tags Torii) donde antes no había nada, y `virustotal` 33/65 detecciones. Sin tabla de fallos: ninguna consulta se rechazó.
- `.env.example` no pudo modificarse: la política de seguridad bloquea esa ruta igual que `.env`. `LUPE_ABUSECH_KEY` queda documentada en `README.md`.

## Log

- **L1** (usuario, verbatim): «quiero que analices todo este proyecto de lupe, dado que lo he usado por y veo que no esta funcionando, desconozco el motivo, hice a modo ejemplo le puse un hash de un malware que saque de malware bazzar para ver si me matchea por las diferentes fuentes de inteligencia de amenazas que tengo en las api key como por ejemplo virus total, pero no me tiro ningun resultado»
- **L2** (evidencia del diagnóstico, reproducida sobre `24d004a1…1022c`): `virustotal` 200 OK con 66/68 detecciones; `otx` 200 OK con 50 pulses; `circl_hashlookup` 200 OK; `threatfox`, `urlhaus` y `malwarebazaar` **401 Unauthorized**. Los 25 plugins se construyen y 12/22 credenciales cargan, también desde `$HOME`. Hipótesis refutadas: detección de IOC, carga de `.env`, gating de plugins. Defectos confirmados: (i) abuse.ch exige `Auth-Key` y los tres plugins no la envían; (ii) todo `status_code != 200` hace `return None` sin logging, indistinguible de «sin coincidencias»; (iii) `lupe --version` imprime un panel de Error vacío.
- **L3** (usuario, verbatim): «hace los 2, recorda que esto es un proyecto y tiene que quedar todo documentado en caso de hacer una modificacion de la app dado que tengo que luego actualizar, hacer un fix, issus o release en el repo de github. el hash que probe fue este d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70»
- **L4** (decisión de arquitectura, parent): la visibilidad de fallos se implementa con un `event_hooks` de respuesta de `httpx` dentro de `_run_one` en `lupe/enrichment/__init__.py`, porque el cliente HTTP ya es de ámbito por plugin. Esto evita editar los ~20 archivos de plugins y mantiene el cambio pequeño y revisable. `run_enrichment` se conserva intacta; la ruta detallada es una función nueva y aditiva.
- **L5** (no-goal explícito): `lupe/flet/views/enrich.py` no se modifica en esta entrega (sus pruebas parchean `lupe.flet.views.enrich.run_enrichment`; cambiar el nombre invocaría los mocks). Adoptar la ruta detallada en la app de escritorio queda como tarea de seguimiento.
- **L6** (incidente del arnés, 6 intentos): todos los subagentes fallaron con `provider_unavailable`. Causa raíz probada: el perfil activo `ale-opensource` de `C:\Users\usuario\.gentle-shell\gentle-ai\profiles.json` lanzaba los agentes en `google/gemini-3.8-flash`, un proveedor **no declarado** en el `models.json` activo (que solo declara `opencode-go`). Evidencia diferencial: `google/gemini-3.8-flash` → failed ×4 + timeout ×2; `opencode-go/glm-5.3-flash` → **completed**. `deepseek-v4.1-flash` tampoco está entre los 28 modelos declarados. Tras corregir el archivo, el caché de sesión siguió lanzando el modelo viejo, así que el usuario autorizó al parent implementar directamente.
- **L7** (medición de endpoints, 21 plugins): `virustotal`, `abuseipdb`, `shodan`, `greynoise`, `urlscan`, `ipquery`, `pulsedive`, `numverify`, `certsh`, `crt.sh` → 200 con datos. `malwarebazaar`, `threatfox`, `urlhaus` → **401**. `emailrep` → 429. `circl_hashlookup` → 404 (el hash no está en su corpus). `ipinfo` y `otx` **no emitieron ninguna petición**; `ipqs` y `ipqs_phone` devolvieron 200 sin parsear. Hallazgo de seguridad: Shodan, IPQS, NumVerify, Pulsedive y Google Safe Browsing envían la clave en la query string.
- **L8** (`.env.example` inaccesible): la política de seguridad bloquea la lectura y escritura de `.env.example` (misma regla que `.env`). La variable `LUPE_ABUSECH_KEY` se documenta en `README.md`; el usuario debe añadir la línea al `.env.example` del repositorio si quiere mantenerlo al día. El usuario la añadió manualmente.
- **L9** (investigación de cobertura falsa y parseo, medición directa):
  - `ipqs` / `ipqs_phone`: **no es un fallo de parseo**. La API responde `200` con `success: false` y `"You have insufficient credits to make this query"`. La cuenta no tiene créditos. El código devolvía `None` y descartaba el mensaje.
  - `ipinfo`: DNS resuelve (`34.117.59.81`) pero la conexión TCP expira (`ConnectTimeout`). Red/firewall del equipo.
  - `otx`: el DNS **no resuelve** `otx.alienvault.com` (`Errno 11001`, dos intentos). Es red del equipo. **Se corrige una afirmación anterior**: OTX no tiene cobertura falsa; funcionó en esta sesión con un hash (50 pulses).
  - **Hallazgo nuevo y grave**: `urlhaus` enviaba el cuerpo como JSON cuando la API v1 de abuse.ch espera **form data**. Respuesta: `200` con cuerpo vacío → `JSONDecodeError`. Verificado A/B: con `json=` el cuerpo es vacío; con `data=` devuelve `{"query_status": "ok", ...}`. Con form data, el hash del usuario devuelve resultado real (tipo=elf). `threatfox` es el caso inverso y es correcto con JSON (`no_json` si se le manda form). `malwarebazaar` ya usaba form.
- **L10** (decisión de alcance, autorizada por el usuario: A+B):
  - **A**: `_RecordingClient` intercepta `send()` y registra `httpx.RequestError`, porque un fallo de transporte no produce respuesta y el hook de respuesta no puede verlo. Cubre los ~25 plugins sin tocar ninguno. Nuevo tipo `transport`.
  - **B**: `contextvars` + `report_plugin_failure()` en `base.py` para que un plugin declare un rechazo de la API dentro de un `200`. `ipqs` e `ipqs_phone` reportan el mensaje del proveedor. Nuevo tipo `api`.
  - **Hallazgo colateral corregido**: bodys no-JSON en `urlhaus` ahora se reportan como `api` en vez de lanzar `JSONDecodeError`.
