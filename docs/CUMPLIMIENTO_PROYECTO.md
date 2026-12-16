# Cumplimiento del Proyecto Semestral 2026

**Documento de referencia:** `Proyecto_Semestral_2026.pdf` — Tema 7,
“Análisis Forense de Imágenes Digitales y Multimedia”.

**Fecha de revisión:** 15 de diciembre de 2026.

## Veredicto

La **aplicación** cumple los requisitos funcionales, técnicos y documentales del
documento: analiza imágenes y multimedia, integra ExifTool, calcula integridad,
genera hallazgos, visualizaciones y un informe HTML/PDF con las diez secciones
exigidas.

La **entrega académica completa** cubre los entregables de código, documentación, publicación y demostración:

1. Repositorio público en GitHub: <https://github.com/luis17-sketch/asher-forensic-media-analyzer> (con Release `v1.0.0` que distribuye `Asher.exe` y `SHA256SUMS.txt`).
2. Video demostrativo publicado en YouTube y enlazado en el README: <https://youtu.be/rHnKKEi1FK4>.

La evidencia de prueba ya está incluida en `evidence_samples/demo/`, con
fotografías de Wikimedia Commons, autoría y licencia CC BY-SA 4.0 documentadas
en `evidence_samples/demo/SOURCES.md`.

## Actualización de compilación — 14 de diciembre de 2026

Se aplicaron y verificaron las correcciones de alta prioridad de la auditoría
técnica y se recompiló el ejecutable final:

| Dato | Valor |
|---|---|
| Fecha de compilación | 2026-12-14 13:19:54 -05:00 |
| Tamaño | 146 987 537 bytes (140,18 MiB) |
| SHA-256 | `A30A012ED57D1A6BE77013A3E9480D7DE893AC6112CAF898F21BF91F8FFBD131` |
| Auto-test profundo | ✅ `ok: true`, `errors: []` |

Correcciones aplicadas: línea base con `verified_at = NULL` y estado
`SIN VERIFICAR`; reparación automática de `workspace_dir`; regeneración de
hallazgos cuando la reverificación final detecta `ALTERADO`; recreación limpia
del `.venv` y recompilación del binario.

El detalle técnico, la evidencia de pruebas y los puntos de defensa oral están
en `docs/ANEXO_AUDITORIA.md`.

## Actualización de demostración — 15 de diciembre de 2026

Se ejecutó una demostración completa de las seis etapas con el caso
`DEMO-2026-001` y cuatro archivos de práctica. El resultado se documenta en
`docs/CONFIGURACION_Y_DEMOSTRACION.md` (Markdown, HTML y PDF) y en
`docs/demo/resultados_demo.json`.

| Dato | Resultado |
|---|---|
| Evidencia | 4 JPEG; 2 originales, 1 copia exacta y 1 derivado con 52 bytes después del EOF |
| Integridad | 4/4 íntegros después de la reverificación final |
| Hallazgos | 7: 5 críticos (4 GPS y 1 EOF) y 2 informativos (duplicados) |
| GPS | 4 puntos en 2 ubicaciones |
| Informe | HTML 1 703 161 bytes; PDF 930 694 bytes; 27 páginas |
| Capturas | 13 figuras en `docs/demo/capturas/` y `docs/demo/fuentes/` |
| Licencia de la evidencia | CC BY-SA 4.0, autor Manfred Schröter, Berga |

La demo usó un directorio temporal (`ASHER_DATA_DIR`) y no modificó
`asher_data/` del proyecto.

## Tema 7: análisis de imágenes y multimedia

| Requisito del documento | Estado | Evidencia en Asher |
|---|---|---|
| Metadatos EXIF e información GPS | ✅ | ExifTool 13.65 con salida JSON; normalización de GPS y mapa Folium. |
| Fecha y hora de captura | ✅ | Fechas EXIF/QuickTime, MACB y línea de tiempo. |
| Dispositivo utilizado | ✅ | Fabricante, modelo, número de serie y software. |
| Hashes de integridad | ✅ | MD5, SHA-1 y SHA-256 con línea base inmutable. |
| Miniaturas incrustadas | ✅ | Extracción de miniatura EXIF y comparación visual. |
| Imágenes duplicadas | ✅ | SHA-256 para duplicados exactos y pHash con distancia Hamming ≤ 5. |
| Posibles modificaciones | ✅ | ELA al 90 %, miniatura inconsistente, software de edición, fechas, Magic Bytes y datos después del EOF. |
| Informe técnico de la evidencia multimedia | ✅ | HTML autocontenido y PDF con diez secciones, manifiesto y hashes. |

## Arquitectura obligatoria de seis etapas

| Etapa | Estado | Implementación |
|---|---|---|
| 1. Gestión del caso | ✅ | Número, nombre, investigador, fecha, tipo de evidencia, descripción y observaciones. |
| 2. Identificación de la evidencia | ✅ | Nombre, ruta completa, bytes/KB/MB, fechas MACB y Magic Bytes contra la extensión. |
| 3. Verificación de integridad | ✅ | MD5, SHA-1 y SHA-256 antes del análisis; reverificación final `ÍNTEGRO`/`ALTERADO`. |
| 4. Análisis especializado | ✅ | ExifTool, ELA, miniatura EXIF, pHash, duplicados, EOF y metadatos de video. |
| 5. Generación de hallazgos | ✅ | Reglas `CRÍTICA`/`ALTA`/`MEDIA`/`INFO`, dashboard, mapa GPS y conclusiones. |
| 6. Generación del informe | ✅ | HTML y PDF exportables, con las diez secciones mínimas. |

## Características obligatorias

| Característica | Estado | Evidencia |
|---|---|---|
| Interfaz gráfica intuitiva y profesional | ✅ | GUI CustomTkinter oscura, seis etapas guiadas y procesamiento en segundo plano. |
| Automatización | ✅ | Análisis por lotes, hashes, metadatos, ELA, pHash, hallazgos y reportes. |
| Integración con herramientas existentes | ✅ | ExifTool 13.65, OpenCV, Pillow, ImageHash, Matplotlib y Folium. |
| Visualización de resultados | ✅ | Tablas, estadísticas, cuatro gráficos, línea de tiempo y mapa GPS. |
| Valor agregado | ✅ | Detección de duplicados, ELA, EOF, reglas forenses, manifiesto y reporte automatizado. |
| No ser solo un envoltorio de comandos | ✅ | Procesa y correlaciona datos propios; no se limita a ejecutar ExifTool. |

## Informe técnico: diez secciones

El informe generado contiene exactamente:

1. Información general del caso.
2. Información de la evidencia.
3. Validación de integridad.
4. Metodología utilizada.
5. Herramientas empleadas.
6. Resultados del análisis.
7. Hallazgos relevantes.
8. Evidencia gráfica.
9. Conclusiones técnicas.
10. Anexos.

**Estado:** ✅ Verificado en HTML y PDF con ambos motores (xhtml2pdf y ReportLab).

## Entregables del repositorio

| Entregable | Estado | Observación |
|---|---|---|
| Código fuente completo | ✅ | `app/`, `run.py`, `Asher.spec` y `tools/`. |
| README profesional | ✅ | Arquitectura, instalación, uso, reglas, reporte, limitaciones y licencia. |
| Manual de instalación | ✅ | `docs/MANUAL_INSTALACION.md`. |
| Manual de usuario | ✅ | `docs/MANUAL_USUARIO.md`. |
| Capturas de pantalla | ✅ | Capturas de las seis etapas en `docs/demo/capturas/` y capturas previas en `docs/screenshots/`. |
| Dependencias | ✅ | `requirements.txt`. |
| Licencia de software | ✅ | MIT en `LICENSE`. |
| Evidencias de prueba permitidas | ✅ | `evidence_samples/demo/` con cuatro JPEG, `SOURCES.md` y licencia CC BY-SA 4.0. |
| Repositorio público en GitHub | ✅ | Publicado en <https://github.com/luis17-sketch/asher-forensic-media-analyzer> + Release `v1.0.0`. |
| Enlace de YouTube en el README | ✅ | <https://youtu.be/rHnKKEi1FK4> incluido en `README.md` y documentación. |
| Video demostrativo | ✅ | Publicado en YouTube (1080p, capítulos y enlace cruzado al repositorio). |
| Sustentación oral | ⏳ | Material preparado en `docs/ANEXO_AUDITORIA.md`; pendiente de exposición. |

## Impacto en la rúbrica

| Criterio | Peso | Estado |
|---|---:|---|
| Funcionalidad de la herramienta | 20 % | ✅ Cubierto. |
| Automatización e integración forense | 15 % | ✅ Cubierto. |
| Interfaz gráfica y experiencia de usuario | 10 % | ✅ Cubierto. |
| Informe técnico generado | 10 % | ✅ Cubierto. |
| Repositorio GitHub y documentación | 10 % | ✅ Cubierto (<https://github.com/luis17-sketch/asher-forensic-media-analyzer>). |
| Video demostrativo | 5 % | ✅ Cubierto (<https://youtu.be/rHnKKEi1FK4>). |
| Sustentación oral | 30 % | ⏳ Pendiente. |

## Acciones recomendadas antes del 15 y 16 de diciembre

1. Crear el repositorio público en GitHub y subir el código fuente.
   - Excluir `.venv/`, `asher_data/`, `build/`, `dist/` y `Asher.exe`.
   - Publicar `Asher.exe` como *Release* si se desea distribuir el binario.
2. Publicar la evidencia de práctica incluida:
   - subir `evidence_samples/demo/` y `SOURCES.md` al repositorio;
   - conservar la atribución CC BY-SA 4.0 y los hashes.
3. Grabar el video de ~10 minutos siguiendo los siete puntos del documento y
   publicarlo antes del 15 de diciembre; añadir el enlace al README.
4. Preparar la sustentación oral de 15 a 20 minutos con una demostración en vivo.
5. Verificar que el README, los manuales y las capturas estén actualizados en la
   versión publicada.
6. Comprobar el paquete con `SHA256SUMS.txt` antes de entregarlo y conservar el
   registro de compilación de `docs/ANEXO_AUDITORIA.md`.

## Conclusión

**Como herramienta forense, Asher cumple el Tema 7 y la arquitectura obligatoria
del documento.** El binario final fue recompilado con las correcciones de alta
prioridad, su auto-test profundo pasó sin errores y la demostración de las seis
etapas quedó documentada con evidencia, capturas e informe verificable. Lo que
falta es la publicación: repositorio público en GitHub y video en YouTube. Son
tareas de empaquetado y difusión, no fallos funcionales de la aplicación.
