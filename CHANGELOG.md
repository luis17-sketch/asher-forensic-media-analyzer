# Changelog

Todos los cambios relevantes de **Asher Forensic Media Analyzer** se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [1.0.0] - 2026-12-15

### Añadido
- Flujo pericial guiado de **6 etapas** en escritorio con CustomTkinter (Windows DPI-aware) y ejecución asíncrona en hilos:
  1. Gestión de casos con persistencia dual SQLite (`asher_cases.db`) + respaldo JSON por expediente.
  2. Carga de evidencia con validación de *Magic Bytes* frente a extensión y preservación de marcas MACB.
  3. Línea base criptográfica inmutable (MD5, SHA-1, SHA-256 en lectura única) y reverificación posterior.
  4. Extracción de metadatos con ExifTool 13.65 (y respaldo Pillow), extracción/comparación de miniatura EXIF, Error Level Analysis (ELA al 90 %), hash perceptual (`pHash`) y detección de datos tras EOF (JPEG, PNG, RIFF, ISO-BMFF).
  5. Motor de reglas de hallazgos (`CRÍTICA`, `ALTA`, `MEDIA`, `INFO`), detección de duplicados exactos y visuales, gráficos Matplotlib y mapa GPS interactivo con Folium.
  6. Generación de informe pericial autocontenido en HTML y PDF (`xhtml2pdf` y respaldo nativo `ReportLab`) con 10 secciones numeradas y manifiesto JSON con hashes SHA-256.
- Modo de verificación sin interfaz `--selftest` y `--selftest --deep` tanto desde código fuente (`python run.py`) como desde el binario congelado (`Asher.exe`).
- Especificación reproducible de empaquetado `Asher.spec` y script `build_exe.ps1` (PyInstaller `onefile`).
- Caso demostrativo reproducible `DEMO-2026-001` con evidencia libre CC BY-SA 4.0 documentada en `evidence_samples/demo/SOURCES.md` y guía completa en `docs/CONFIGURACION_Y_DEMOSTRACION.md`.
- Video tutorial técnico en 1080p publicado en YouTube: <https://youtu.be/rHnKKEi1FK4>.

### Corregido (Auditoría técnica previa a v1.0.0)
- **Fix 1 — Separación entre línea base y verificación:** registrar la línea base mantiene `verified_at = NULL` y estado `SIN VERIFICAR`; únicamente la reverificación explícita produce `ÍNTEGRO` o `ALTERADO`.
- **Fix 2 — Portabilidad del workspace:** `ensure_workspace()` repara automáticamente rutas heredadas de otro equipo o directorio y sincroniza SQLite y JSON.
- **Fix 3 — Coherencia del informe final:** `ReportBuilder` reverifica la integridad antes de emitir HTML/PDF y regenera los hallazgos si detecta algún archivo `ALTERADO`.
- **Fix 4 — Entorno y compilación reproducibles:** reconstrucción limpia con Python 3.14.10 y PyInstaller 6.22.3 verificada con auto-test profundo (`ok: true`, `errors: []`).
