# Asher Forensic Media Analyzer

[![CI](https://github.com/luis17-sketch/asher-forensic-media-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/luis17-sketch/asher-forensic-media-analyzer/actions/workflows/ci.yml)
[![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-00b0d6)](https://github.com/luis17-sketch/asher-forensic-media-analyzer/releases/tag/v1.0.0)
[![Python 3.11–3.14](https://img.shields.io/badge/python-3.11--3.14-3776ab)](requirements.txt)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Video Tutorial](https://img.shields.io/badge/YouTube-Tutorial%20T%C3%A9cnico-red?logo=youtube)](https://youtu.be/rHnKKEi1FK4)

Aplicación de escritorio para **análisis forense de imágenes y archivos multimedia**.
Asher organiza el trabajo pericial en seis etapas secuenciales, calcula y
reverifica la integridad criptográfica de la evidencia, extrae metadatos con
ExifTool, detecta indicios de manipulación, evalúa reglas de hallazgos y emite un
informe HTML/PDF con diez secciones y evidencia gráfica.

- **Video tutorial y demostración en YouTube:** <https://youtu.be/rHnKKEi1FK4> ([ver en youtube.com](https://www.youtube.com/watch?v=rHnKKEi1FK4))
- **Descarga del ejecutable portable (`Asher.exe` + `SHA256SUMS.txt`):** [GitHub Releases · v1.0.0](https://github.com/luis17-sketch/asher-forensic-media-analyzer/releases/tag/v1.0.0)
- **Auditoría, trazabilidad y auto-test:** [`docs/ANEXO_AUDITORIA.md`](docs/ANEXO_AUDITORIA.md) y [`docs/CONFIGURACION_Y_DEMOSTRACION.md`](docs/CONFIGURACION_Y_DEMOSTRACION.md)

> **Aviso:** Asher es una herramienta de apoyo técnico. No sustituye el criterio
> de un perito, no garantiza conclusiones judiciales y debe utilizarse únicamente
> sobre copias de trabajo autorizadas, preservando siempre el original.

![Etapa de gestión del caso](docs/screenshots/stage1_case.png)

| Evidencia | Dashboard | Informe |
|---|---|---|
| ![Etapa 2](docs/screenshots/stage2_evidence.png) | ![Etapa 5](docs/screenshots/stage5_findings.png) | ![Etapa 6](docs/screenshots/stage6_report.png) |

---

## Índice

- [Características](#características)
- [Flujo de trabajo](#flujo-de-trabajo)
- [Arquitectura](#arquitectura)
- [Requisitos](#requisitos)
- [Instalación rápida](#instalación-rápida)
- [ExifTool](#exiftool)
- [Uso de la aplicación](#uso-de-la-aplicación)
- [Reglas de hallazgos](#reglas-de-hallazgos)
- [Informe pericial](#informe-pericial)
- [Datos de ejecución](#datos-de-ejecución)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Limitaciones forenses](#limitaciones-forenses)
- [Solución de problemas](#solución-de-problemas)
- [Demostración en video (YouTube)](#demostración-en-video-youtube)
- [Configuración y demostración](docs/CONFIGURACION_Y_DEMOSTRACION.md)
- [Cumplimiento del Proyecto Semestral](docs/CUMPLIMIENTO_PROYECTO.md)
- [Licencia](#licencia)

---

## Características

- **Interfaz oscura moderna** construida con CustomTkinter, pensada para Windows
  10/11 y escalado de pantalla alto (DPI).
- **Procesamiento en segundo plano** con hilos y cola de eventos: la ventana no
  se congela durante el análisis por lotes.
- **Expediente persistente** en SQLite (`asher_cases.db`) y exportación/importación
  JSON para intercambio y respaldo.
- **Identificación de evidencia** con nombre, ruta completa, tamaño exacto en
  bytes/KB/MB, fechas MACB y validación de *Magic Bytes* contra la extensión.
- **Integridad criptográfica** MD5, SHA-1 y SHA-256 antes del procesamiento, línea
  base inmutable y reverificación final `ÍNTEGRO` / `ALTERADO`.
- **Metadatos ExifTool** con salida JSON (`-j -G1 -a -s`): dispositivo, número de
  serie, software, fechas, orientación, GPS, miniatura incrustada y grupos EXIF,
  XMP, IPTC, MakerNotes y QuickTime.
- **Detección de manipulación** con Error Level Analysis (ELA) al 90 %, comparación
  original / miniatura EXIF / mapa ELA, pHash, duplicados exactos y visuales, y
  datos anexados después del EOF de JPEG, PNG, RIFF y MP4/MOV.
- **Hallazgos automatizados** clasificados en `CRÍTICA`, `ALTA`, `MEDIA` e `INFO`,
  con descripción, detalle técnico y recomendación.
- **Dashboard forense** con gráficos de severidad, dispositivos, cronología y
  estado de integridad; mapa Folium si existen coordenadas GPS; conclusiones
  dinámicas y detección de duplicados.
- **Informe HTML/PDF** con marca, exactamente diez secciones numeradas, tablas,
  gráficos, mapa y evidencia visual. El HTML es autocontenido (imágenes en
  base64); el PDF se genera con xhtml2pdf y tiene respaldo nativo ReportLab.
- **Diseño defensivo**: no modifica la evidencia, escribe con operaciones atómicas,
  registra hashes de los informes y permite cancelar tareas largas.

## Flujo de trabajo

| Etapa | Nombre | Resultado |
|---|---|---|
| 01 | Gestión del caso | Expediente con número, nombre, investigador, fecha editable, tipo de evidencia, descripción y observaciones. |
| 02 | Carga de evidencia | Archivos y carpetas escaneados, tamaño exacto, fechas MACB y firma binaria validada. |
| 03 | Integridad criptográfica | Línea base MD5/SHA-1/SHA-256 y reverificación final. |
| 04 | Metadatos y manipulación | ExifTool, ELA, miniatura EXIF, pHash, duplicados y EOF. |
| 05 | Hallazgos y dashboard | Reglas de severidad, mapa, gráficos, conclusiones y exportación CSV. |
| 06 | Informe pericial | Reverificación final, HTML/PDF y manifiesto con hashes. |

Las etapas se habilitan de forma secuencial: no se puede analizar metadatos sin
evidencia, ni generar un informe sin línea base y análisis técnico.

## Arquitectura

```text
Asher/
├── run.py                      # Lanzador con DPI awareness para Windows
├── requirements.txt            # Dependencias fijadas por rango
├── LICENSE                     # MIT
├── app/
│   ├── main.py                 # Ventana principal y coordinación de las 6 etapas
│   ├── core/
│   │   ├── case_manager.py     # SQLite, JSON, espacios de trabajo y registros
│   │   ├── evidence_loader.py  # Escaneo, MACB, Magic Bytes y tipos
│   │   ├── integrity.py        # Hashes, línea base y verificación
│   │   ├── metadata_engine.py  # Localización de ExifTool y normalización
│   │   ├── tamper_detector.py  # ELA, pHash, miniaturas, EOF y duplicados
│   │   └── findings_engine.py  # Reglas, gráficos, mapa y conclusiones
│   ├── reports/
│   │   ├── report_builder.py   # HTML autocontenido, PDF y manifiesto
│   │   └── templates/
│   │       └── report.html     # Plantilla Jinja2 de diez secciones
│   └── ui/
│       └── components.py       # Tarjetas, tablas, visores y utilidades visuales
├── bin/                        # Ubicación recomendada para exiftool(.exe)
├── docs/                       # Manuales, capturas e instrucciones
├── evidence_samples/           # Carpeta para evidencia de práctica
└── asher_data/                 # Generada en tiempo de ejecución (no versionar)
```

### Capas

1. **Interfaz (`app/main.py`, `app/ui/`)**. Valida el estado de cada etapa, lanza
   tareas en hilos y publica resultados mediante una cola segura para Tk.
2. **Dominio forense (`app/core/`)**. No depende de la GUI; puede probarse desde
   Python y reutilizarse en automatizaciones.
3. **Persistencia (`CaseManager`)**. SQLite como fuente canónica, JSON por caso y
   un espacio de trabajo aislado por expediente.
4. **Presentación (`app/reports/`)**. Jinja2 genera HTML; xhtml2pdf/ReportLab
   generan PDF; se conserva un manifiesto con hashes de los entregables.

### Modelo de datos

SQLite contiene las tablas `cases`, `evidence`, `integrity`, `analyses`,
`findings`, `reports` y `settings`. La línea base de integridad es **insert-only**:
una vez registrada no se sobrescribe. Los análisis técnicos se guardan como JSON
canónico y también se materializan en el espacio de trabajo del caso.

Cada caso crea `asher_data/workspace/<numero>_<id>/` con subcarpetas para ELA,
miniaturas, gráficos, mapas, metadatos, informes, fotogramas de video, recursos
del informe y exportaciones.

## Requisitos

- Windows 10 u 11 (probado en Windows con Python 3.11+; también funciona en
  Python 3.14).
- Python 3.11 o superior.
- ExifTool 12+ (se recomienda 13.x). Sin ExifTool, Asher usa un respaldo Pillow
  limitado y lo advierte en los hallazgos.
- Dependencias de `requirements.txt`: CustomTkinter, Pillow, imagehash,
  opencv-python, NumPy, Matplotlib, Folium, Jinja2, xhtml2pdf y ReportLab.

No se requiere conexión a Internet para analizar. Folium genera mapas HTML
autocontenidos; las teselas del mapa solo se descargan al abrirlo en un navegador.

## Ejecutable portátil (Asher.exe)

El ejecutable único **`Asher.exe`** (generado con PyInstaller `onefile`) se publica en [**GitHub Releases (`v1.0.0`)**](https://github.com/luis17-sketch/asher-forensic-media-analyzer/releases/tag/v1.0.0) junto con su hash SHA-256 (`A30A012ED57D1A6BE77013A3E9480D7DE893AC6112CAF898F21BF91F8FFBD131`), y no requiere instalar Python ni las dependencias. Haga doble clic en
`Asher.exe` o ejecútelo desde PowerShell:

```powershell
.\Asher.exe
```

El paquete incorpora Python 3.14.10, CustomTkinter, Pillow, OpenCV, NumPy,
Matplotlib, Folium, Jinja2, xhtml2pdf, ReportLab y ExifTool 13.65. La primera
ejecución crea `asher_data\` junto al ejecutable (o en
`%LOCALAPPDATA%\Asher\asher_data` si esa carpeta no es escribible).

Verificación sin abrir la interfaz:

```powershell
.\Asher.exe --version
.\Asher.exe --selftest --deep "$env:TEMP\asher_selftest.json"
```

El ejecutable no está firmado digitalmente. Windows SmartScreen puede mostrar
una advertencia la primera vez; compruebe el hash SHA-256 del archivo entregado
y continúe solo si confía en él. Para reconstruirlo desde el código fuente use
`build_exe.ps1` y `Asher.spec`.

## Demostración documentada

La entrega incluye una demostración real de las seis etapas con el caso
`DEMO-2026-001` y evidencia de práctica de Wikimedia Commons:

- [Documento de configuración y demostración](docs/CONFIGURACION_Y_DEMOSTRACION.md)
  ([HTML](docs/CONFIGURACION_Y_DEMOSTRACION.html),
  [PDF](docs/CONFIGURACION_Y_DEMOSTRACION.pdf)).
- [Resultados de la corrida](docs/demo/resultados_demo.json) y
  [capturas](docs/demo/capturas/).
- [Informe HTML/PDF de la demo](docs/demo/reporte/).
- [Evidencia y licencias](evidence_samples/demo/SOURCES.md).

Resultados: 4/4 archivos íntegros, 7 hallazgos (5 críticos y 2 informativos),
4 puntos GPS, 1 duplicado exacto, 1 duplicado visual y un informe de 27 páginas.
La demo usó un directorio temporal y no modificó `asher_data/`.

## Instalación rápida

```powershell
cd C:\ruta\a\Asher
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python run.py
```

Si PowerShell bloquea la activación:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Consulte **`docs/MANUAL_INSTALACION.md`** para instalación paso a paso,
instalación silenciosa, variables de entorno y solución de problemas.

## ExifTool

Asher busca ExifTool en este orden:

1. Ruta manual elegida en la interfaz (se guarda en `asher_data/config.json`).
2. Variable de entorno `ASHER_EXIFTOOL`.
3. Carpeta `bin/` del proyecto (`bin/exiftool.exe` o `bin/exiftool`).
4. Raíz del proyecto.
5. `PATH` del sistema.

Para instalarlo en el proyecto:

```powershell
# Descargue exiftool-XX.XX_64.zip desde exiftool.org y copie el ejecutable
Copy-Item .\exiftool-13.59_64\exiftool.exe .\bin\exiftool.exe
Copy-Item .\exiftool-13.59_64\exiftool_files .\bin\ -Recurse
```

La Etapa 4 muestra la versión y el origen detectados, y permite seleccionar el
ejecutable o volver a buscar sin reiniciar la aplicación.

## Uso de la aplicación

1. **Crear el caso.** Complete número, nombre, investigador y fecha de análisis
   (editable con el botón **Ahora**). El tipo de evidencia propuesto es
   `Imágenes Digitales y Archivos Multimedia`.
2. **Cargar evidencia.** Use **Agregar archivos** o **Escanear carpeta**. Revise
   en la tabla el tamaño exacto, las fechas MACB y si la firma binaria coincide
   con la extensión.
3. **Calcular la línea base.** Pulse **Calcular línea base**. Los hashes MD5,
   SHA-1 y SHA-256 quedan registrados como referencia inmutable.
4. **Analizar metadatos.** Ejecute **Analizar lote completo**. Revise metadatos
   normalizados, salida ExifTool original, comparación visual y detalle técnico.
5. **Generar hallazgos.** Pulse **Generar hallazgos y dashboard**. Revise la tabla,
   el dashboard, las conclusiones, los duplicados y el mapa GPS si existe.
6. **Emitir el informe.** Elija carpeta de salida, evidencia gráfica y motor PDF;
   pulse **Reverificar y generar informe**. Abra el HTML/PDF o el manifiesto desde
   el historial.

Atajos: `Ctrl+O` agregar archivos, `Ctrl+R` o `F5` actualizar, `Ctrl+Q` cerrar.

El recorrido detallado, con interpretación de cada campo, está en
**`docs/MANUAL_USUARIO.md`**.

## Reglas de hallazgos

| Código | Severidad | Condición | Interpretación |
|---|---|---|---|
| `INT-*` | CRÍTICA | Hash actual distinto de la línea base | La evidencia cambió después del registro inicial. |
| `INT-*` | ALTA | Archivo no localizado | La ruta registrada ya no contiene el archivo. |
| `MAG-*` | CRÍTICA | Firma binaria distinta de la extensión | Posible archivo camuflado o renombrado. |
| `EOF-*` | CRÍTICA / ALTA | Bytes después del marcador EOF | Datos anexados; crítica si contienen una firma reconocible. |
| `GPS-*` | CRÍTICA | Coordenadas GPS en metadatos | Ubicación sensible expuesta; se agrega al mapa. |
| `SW-*` | ALTA | Software de edición reconocido | Indicio de procesamiento posterior a la captura. |
| `ELA-*` | ALTA / MEDIA | Puntuación ELA ≥ 60 / ≥ 35 | Regiones recompresadas o editadas (indicio, no prueba). |
| `DATE-*` | MEDIA | Diferencia fecha original/modificación > 60 s | Posible edición, exportación o zona horaria. |
| `EXIF-*` | MEDIA | Imagen sin EXIF de captura | Patrón típico de archivos de redes o mensajería. |
| `THUMB-*` | INFO | Miniatura EXIF recuperada | Evidencia gráfica derivada disponible. |
| `THUMB-DIFF-*` | ALTA / MEDIA | Miniatura inconsistente o moderadamente distinta | Posible recorte, rotación o reemplazo. |
| `META-*` | INFO | Análisis con respaldo Pillow | Cobertura de metadatos incompleta. |
| `DUP-E-*` | INFO | Mismo SHA-256 en varios archivos | Duplicado exacto. |
| `DUP-V-*` | INFO | pHash con distancia Hamming ≤ 5 | Duplicado visual o redimensionado. |

Los umbrales son heurísticos y deben interpretarse junto con el contexto del caso.
ELA, pHash y la comparación de miniaturas generan **indicios**, no conclusiones
definitivas.

## Informe pericial

El informe contiene exactamente diez secciones numeradas:

1. Datos del caso.
2. Evidencia analizada.
3. Integridad criptográfica.
4. Metodología.
5. Herramientas y versiones.
6. Resultados del análisis.
7. Hallazgos.
8. Evidencia visual.
9. Conclusiones dinámicas.
10. Anexos.

Salidas por informe:

- `Informe_Asher_<caso>_<fecha>.html` — autocontenido, con imágenes en base64.
- `Informe_Asher_<caso>_<fecha>.pdf` — xhtml2pdf o ReportLab.
- `Informe_Asher_<caso>_<fecha>_manifest.json` — hashes, rutas, secciones y
  metadatos de generación.

El historial de la Etapa 6 registra cada emisión y permite abrir HTML, PDF,
manifiesto o carpeta.

## Datos de ejecución

Por defecto, todo se guarda en `Asher/asher_data/`:

```text
asher_data/
├── asher_cases.db          # Base SQLite canónica
├── config.json             # Ruta de ExifTool y preferencias
├── cases_json/             # Exportaciones/respaldos JSON por caso
└── workspace/
    └── CASO-2026-001_1/
        ├── ela/            # Mapas ELA
        ├── thumbnails/     # Miniaturas EXIF
        ├── charts/         # Gráficos Matplotlib
        ├── maps/           # Mapas Folium
        ├── metadata/       # JSON de ExifTool y normalizados
        ├── reports/        # Copias internas de informes
        ├── video_frames/   # Fotogramas representativos
        ├── report_assets/  # Recursos visuales del informe
        └── exports/        # CSV de hallazgos e integridad
```

`asher_data/` está excluido por `.gitignore`. Para usar otra ubicación:

```powershell
$env:ASHER_DATA_DIR = "D:\Peritajes\AsherData"
python run.py
```

## Estructura del repositorio

```text
.
├── app/
├── bin/.gitkeep
├── docs/
│   ├── MANUAL_INSTALACION.md
│   ├── MANUAL_USUARIO.md
│   └── screenshots/
├── evidence_samples/README.md
├── LICENSE
├── README.md
├── requirements.txt
└── run.py
```

`docs/demo/` contiene las capturas, el informe y el mapa de la demostración;
`evidence_samples/demo/` contiene los cuatro JPEG y `SOURCES.md`. El documento
principal de la demo está en `docs/CONFIGURACION_Y_DEMOSTRACION.md`.

## Limitaciones forenses

- El análisis se realiza sobre los archivos tal como se cargan; **no** se crea una
  imagen forense del soporte ni se adquiere memoria.
- La coincidencia o discrepancia de hashes demuestra integridad respecto de la
  línea base, no autenticidad absoluta del contenido.
- ELA depende de la recompresión y del tipo de imagen; no es concluyente por sí
  sola.
- El respaldo Pillow no cubre MakerNotes, XMP/IPTC completos ni QuickTime.
- La geolocalización proviene de metadatos declarados por el archivo o el
  dispositivo; debe corroborarse con fuentes independientes.
- Los videos se inspeccionan con OpenCV para pHash/fotogramas y con la firma
  ISO-BMFF/RIFF para EOF; no se decodifica audio.
- Folium requiere conexión al abrir el mapa si se desean teselas en línea; el
  archivo HTML y los marcadores quedan guardados localmente.

## Solución de problemas

| Síntoma | Causa probable | Solución |
|---|---|---|
| `ModuleNotFoundError` | Dependencias no instaladas en el intérprete correcto | Active el venv y ejecute `pip install -r requirements.txt`. |
| ExifTool no detectado | No está en `bin/`, `PATH` ni `ASHER_EXIFTOOL` | Use **Seleccionar exiftool.exe** en la Etapa 4 o copie el binario a `bin/`. |
| PDF sin imágenes | Ruta de salida fuera del espacio del caso | Use la carpeta propuesta o una ruta con permisos; Asher ya autoriza el espacio del caso. |
| La ventana no cabe en pantalla | Escalado DPI alto o resolución pequeña | Actualice a la última versión; la ventana se ajusta al área disponible. |
| Error de SQLite bloqueada | Otra instancia con la misma base | Cierre otras instancias o use `ASHER_DATA_DIR` distinto. |
| Mapa vacío | El caso no tiene GPS | El mapa solo se genera cuando hay coordenadas. |
| Video sin miniatura | Códec no soportado por OpenCV | Use el EXIF/QuickTime disponible; el análisis continúa. |

## Demostración en video (YouTube)

- **Enlace oficial del tutorial técnico:** <https://youtu.be/rHnKKEi1FK4>  
  *(URL completa: <https://www.youtube.com/watch?v=rHnKKEi1FK4>)*
- **Título:** *Asher Forensic Media Analyzer v1.0.0 — Tutorial Técnico, Arquitectura y Pruebas Forenses*
- **Versión demostrada:** `1.0.0` (1080p, 5:40 min, subtítulos en español)

Capítulos del video:

1. `0:00` — Introducción, stack tecnológico y arquitectura de 6 etapas.
2. `0:46` — Compilación con PyInstaller y las 4 correcciones de auditoría.
3. `1:44` — Demostración de las 6 etapas forenses con evidencias reales (`E01–E03`).
4. `3:36` — Prueba controlada con `SecureScan.ps1` (dataset sintético 40/40 PNG).
5. `4:16` — Prueba de esteganografía LSB (`PSNR 84.48 dB` / `SSIM 0.999999`).
6. `5:06` — Límites forenses, trazabilidad y conclusiones.

## Verificación y pruebas automatizadas

Puede comprobar la integridad funcional y las regresiones de auditoría sin abrir la interfaz gráfica:

```powershell
# Auto-test profundo (pipeline completo de 6 etapas + HTML/PDF)
python run.py --selftest --deep "$env:TEMP\asher_selftest.json"

# Suite de pruebas unitarias y de regresión
python -m unittest discover -s tests -v
```

## Licencia

Distribuido bajo licencia **MIT**. Consulte `LICENSE`.

Copyright © 2026 Proyecto Asher.
