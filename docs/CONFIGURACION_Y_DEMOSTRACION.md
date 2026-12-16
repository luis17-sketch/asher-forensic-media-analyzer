<div class="cover">
<div class="cover-kicker">Proyecto Semestral 2026 · Tema 7</div>
<img class="cover-logo" src="../assets/asher_icon.png" alt="Logotipo de Asher" />
<div class="cover-title">Asher Forensic Media Analyzer</div>
<div class="cover-subtitle">Configuración, compilación y demostración guiada</div>
<div class="cover-rule"></div>

<table class="cover-meta">
<tr><td>Documento</td><td>Configuración del entorno, compilación del ejecutable y demostración de las seis etapas</td></tr>
<tr><td>Versión de la aplicación</td><td>1.0.0</td></tr>
<tr><td>Fecha</td><td>15 de diciembre de 2026</td></tr>
<tr><td>Autor</td><td>Equipo de auditoría Asher</td></tr>
<tr><td>Ejecutable</td><td><code>Asher.exe</code> (onefile, sin consola)</td></tr>
<tr><td>Caso de demostración</td><td><code>DEMO-2026-001</code></td></tr>
<tr><td>Evidencia</td><td>Cuatro JPEG de práctica; originales con licencia CC BY-SA 4.0</td></tr>
</table>

<div class="cover-note">
Este documento registra una ejecución real de la aplicación. Las capturas de las
etapas 1 a 6 se tomaron de la interfaz de Asher; el informe, el mapa y las páginas
de origen se capturaron de sus artefactos generados. La evidencia externa es de
Wikimedia Commons y se distribuye con atribución y licencia CC BY-SA 4.0.
</div>
</div>

# 1. Resumen ejecutivo

Este documento explica cómo se reconstruyó el entorno de Asher, cómo se compiló
el ejecutable final y cómo se ejecutó una demostración completa de las seis
etapas con evidencia pública y verificable. También conserva las capturas y los
resultados necesarios para defender la entrega sin depender de una ejecución
futura.

La demostración se hizo con un directorio de datos temporal
(`ASHER_DATA_DIR`) para no contaminar `asher_data/` del proyecto. Se creó el caso
`DEMO-2026-001`, se cargaron cuatro archivos JPEG, se registró la línea base, se
reverificó la integridad, se ejecutó el análisis técnico, se generaron los
hallazgos y se emitió un informe HTML/PDF de 27 páginas.

| Resultado | Valor |
|---|---|
| Entorno | Python 3.14.10, Windows 11, PyInstaller 6.22.3 |
| Ejecutable | `Asher.exe`, 146 987 537 bytes; hash completo en la sección 6.3 |
| Auto-test profundo | `ok: true`, `errors: []` en código fuente y en el ejecutable |
| Caso demostrativo | `DEMO-2026-001`, cuatro archivos, 2 321 149 bytes en total |
| Integridad | Línea base 4/4; reverificación final 4/4 íntegros, 0 alterados |
| Hallazgos | 7: 5 críticos (4 GPS y 1 EOF) y 2 informativos (duplicados) |
| Geolocalización | 4 puntos GPS en 2 ubicaciones |
| Informe | HTML 1 703 161 bytes; PDF 930 694 bytes; 27 páginas; motor xhtml2pdf |
| Evidencia | Originales de Wikimedia Commons, autor Manfred Schröter, Berga, CC BY-SA 4.0 |

Los detalles de autoría, enlaces, licencia y hashes de la evidencia están en
`evidence_samples/demo/SOURCES.md`. El resumen legible por máquina de esta
corrida está en `docs/demo/resultados_demo.json` y el informe completo en
`docs/demo/reporte/`.

# 2. Objetivo y alcance

## 2.1. Qué responde este documento

1. **Configuración:** qué se instaló, con qué versiones y por qué fue necesario
   recrear el entorno virtual.
2. **Compilación:** cómo se generó `Asher.exe`, qué incluye el paquete y cómo se
   comprobó que funciona fuera del entorno de desarrollo.
3. **Demostración:** cómo se preparó la evidencia, cómo se ejecutaron las seis
   etapas y qué se observa en cada captura.
4. **Verificación:** hashes, resultados del auto-test, integridad del caso,
   hallazgos y artefactos del informe.

## 2.2. Alcance

La demostración se ejecutó en Windows 11 (10.0.26200, AMD64) con una pantalla de
1366 x 768. Se usaron tanto el código fuente (`python run.py`) como el
ejecutable congelado (`Asher.exe`). Las capturas de la interfaz se tomaron de una
ejecución real del código fuente con el directorio de datos temporal; el
ejecutable se validó con el auto-test profundo y con una prueba de interfaz
independiente.

No se modificó la lógica de la aplicación para producir las capturas. Tampoco se
usó evidencia real de una persona: las fotografías son de Wikimedia Commons y las
copias de práctica están identificadas como tales.

## 2.3. Fuera de alcance

- No se realizó una imagen forense de disco, memoria o dispositivo móvil.
- No se firmó una cadena de custodia ni se usó un laboratorio acreditado.
- La evidencia de demostración no corresponde a un caso judicial.
- El documento no reemplaza los manuales de instalación y usuario; los
  complementa con una traza reproducible.

## 2.4. Convenciones

- Las rutas son relativas a la raíz del proyecto salvo que se indique lo
  contrario.
- Los hashes son SHA-256 en hexadecimal y se muestran en mayúsculas.
- Las capturas de la interfaz tienen 1300 x 739 píxeles; se conserva el marco de
  la ventana para que se vea que son capturas reales.
- “Íntegro” significa que el archivo no cambió desde la línea base. No significa
  que el archivo sea auténtico, lícito o no manipulado antes de la línea base.
  Esa diferencia se explica en la sección 9.

# 3. Arquitectura y flujo de trabajo

## 3.1. Componentes principales

| Componente | Ubicación | Responsabilidad |
|---|---|---|
| Punto de entrada | `run.py` | Prepara el entorno y abre la aplicación. |
| Interfaz gráfica | `app/main.py` | Ventana CustomTkinter, seis etapas, tareas en segundo plano y tablas. |
| Gestión de casos | `app/core/case_manager.py` | SQLite, JSON del caso, workspace, evidencia, integridad, hallazgos e informes. |
| Carga de evidencia | `app/core/evidence_loader.py` | Tipo real por magic bytes, extensión, tamaño, timestamps y rutas. |
| Integridad | `app/core/integrity.py` | MD5, SHA-1, SHA-256, línea base, comparación y estados. |
| Metadatos | `app/core/metadata_engine.py` | ExifTool, fallback con Pillow, normalización de etiquetas. |
| Detección de manipulación | `app/core/tamper_detector.py` | Miniaturas EXIF, ELA, pHash, duplicados y datos después del EOF. |
| Hallazgos | `app/core/findings_engine.py` | Reglas GPS, integridad, EOF, duplicados, conclusiones y gráficos. |
| Informes | `app/reports/report_builder.py` | HTML con Jinja2, gráficos, mapa Folium, PDF con xhtml2pdf o ReportLab. |
| Plantilla del informe | `app/reports/templates/` | Estructura de las diez secciones exigidas. |
| ExifTool | `bin/exiftool.exe` y `bin/exiftool_files/` | Extracción ampliada de metadatos, incluida la ubicación GPS. |
| Recursos | `assets/` | Icono y logotipo de la aplicación. |
| Compilación | `Asher.spec`, `build_exe.ps1` | PyInstaller onefile, datos, binarios ocultos y pruebas previas. |

## 3.2. Flujo funcional

```text
run.py o Asher.exe
        |
        v
AsherApp (CustomTkinter)
        |
        +--> CaseManager: crea el caso, guarda SQLite y JSON
        |
        +--> EvidenceLoader: identifica los archivos y sus timestamps
        |
        +--> IntegrityService: línea base y reverificación
        |
        +--> MetadataEngine + TamperDetector: ExifTool, ELA, pHash, EOF
        |
        +--> FindingsEngine: reglas y gráficos
        |
        +--> ReportBuilder: HTML, mapa, PDF y manifiesto
```

Las tareas costosas se ejecutan en hilos y reportan progreso a la interfaz. La
GUI conserva el estado del caso en memoria y lo sincroniza con SQLite; el JSON
del caso y el workspace permiten revisar los artefactos sin abrir la base de
datos.

## 3.3. Almacenamiento

| Ruta | Contenido |
|---|---|
| `asher_data/asher_cases.db` | Base SQLite con casos, evidencia, integridad, análisis, hallazgos e informes. |
| `asher_data/cases_json/` | Copia JSON legible de cada caso. |
| `asher_data/workspace/<caso>/` | Miniaturas, ELA, metadatos, gráficos, mapas y archivos del informe. |
| `asher_data/config.json` | Preferencias locales de la aplicación. |

La raíz de datos se puede cambiar con la variable de entorno `ASHER_DATA_DIR`.
Si no se define, Asher prefiere `asher_data/` junto al ejecutable y, si no hay
permiso de escritura, usa `%LOCALAPPDATA%\Asher\asher_data`. En la demostración
se usó un directorio temporal para mantener el proyecto limpio.

## 3.4. Las seis etapas

| Etapa | Nombre en la interfaz | Resultado esperado |
|---|---|---|
| 1 | Gestión del caso | Caso creado con número, nombre, investigador y tipo de evidencia. |
| 2 | Carga de evidencia | Archivos registrados con tipo real, tamaño, ruta y timestamps. |
| 3 | Integridad | Línea base de hashes y reverificación con estados. |
| 4 | Metadatos y manipulación | ExifTool, miniatura, ELA, pHash y datos después del EOF. |
| 5 | Hallazgos y geolocalización | Hallazgos clasificados, dashboard, duplicados, mapa y conclusiones. |
| 6 | Informe | Reverificación final, HTML, PDF, manifiesto y mapa. |

# 4. Configuración del entorno

## 4.1. Equipo y versiones

| Elemento | Valor observado |
|---|---|
| Sistema operativo | Windows 11, versión 10.0.26200 |
| Arquitectura | AMD64 |
| Python | 3.14.10 (MSC v.1944, 64 bits) |
| Entorno | `.venv` local del proyecto |
| PyInstaller | 6.22.3 |
| ExifTool | 13.65, incluido en `bin/` |
| Shell de trabajo | PowerShell |
| Pantalla de la demo | 1366 x 768 |

## 4.2. Recreación del entorno virtual

El entorno anterior apuntaba a una instalación de Python que ya no existía en el
equipo y no podía reconstruirse desde el propio `.venv`. Se recreó desde cero
con Python 3.14.10 para que el intérprete, las dependencias y PyInstaller fueran
coherentes con el ejecutable final.

```powershell
py -3.14 -m venv .venv --clear
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
.\.venv\Scripts\python.exe -m pip check
```

`pip check` terminó con `No broken requirements found.` y la aplicación pudo
importar todas sus dependencias. Si `py` no está disponible, se puede usar la
ruta completa al intérprete de Python 3.14 para crear el entorno.

## 4.3. Versiones efectivas

Las versiones se obtuvieron del auto-test profundo, no de una lista teórica:

| Dependencia | Versión observada |
|---|---|
| CustomTkinter | 6.0.0 |
| Pillow | 13.0.0 |
| NumPy | 2.5.5 |
| OpenCV | 5.1.0 |
| ImageHash | 4.3.2 |
| Matplotlib | 3.11.2 |
| Folium | 1.0.0 |
| Jinja2 | 3.1.6 |
| ReportLab | 5.1.3 |
| xhtml2pdf | 0.2.29 |
| SQLite | 3.50.4 |
| PyInstaller | 6.22.3 |
| ExifTool | 13.65 |

`requirements.txt` mantiene rangos compatibles, mientras que el ejecutable se
compiló con las versiones efectivas de la tabla. Esto importa para la defensa:
una instalación futura puede resolver versiones distintas dentro del rango, y
por eso el auto-test y la tabla de versiones forman parte de la evidencia.

## 4.4. ExifTool

Asher incluye ExifTool en `bin/exiftool.exe` y `bin/exiftool_files/`. Al iniciar,
la aplicación busca el binario en la carpeta `bin` y, si no lo encuentra, en el
`PATH`. La barra de la Etapa 4 muestra el estado y la versión detectada. En la
demostración se observó **ExifTool 13.65**.

Si ExifTool no está disponible, la aplicación conserva un fallback con Pillow
para metadatos básicos, pero las etiquetas GPS y muchos campos EXIF extendidos
pueden faltar. Para un análisis forense se debe usar ExifTool.

## 4.5. Directorio de datos temporal

Para no mezclar la demostración con los datos del proyecto se definió:

```powershell
$env:ASHER_DATA_DIR = "$env:TEMP\asher_demo_run_data"
.\Asher.exe
```

La ejecución de las capturas usó un directorio equivalente y eliminó su contenido
antes de empezar. El `asher_data/` del proyecto no se modificó. Al cerrar la
demostración, el directorio temporal puede eliminarse sin afectar la entrega.

## 4.6. Ejecución

Desde la raíz del proyecto:

```powershell
# Código fuente
.\.venv\Scripts\python.exe run.py

# Ejecutable final
.\Asher.exe
```

El ejecutable no necesita `.venv`: PyInstaller incluye el intérprete, las
dependencias y ExifTool. La primera apertura puede tardar más porque el modo
onefile extrae los recursos a una carpeta temporal `_MEIPASS`.

# 5. Correcciones de la auditoría

Antes de la demostración se corrigieron cuatro defectos de alta prioridad. La
corrección no cambió el flujo de seis etapas ni el formato del informe; sí cambió
el significado de los estados y la coherencia de los artefactos.

| # | Problema | Corrección | Archivo(s) | Verificación |
|---|---|---|---|---|
| 1 | La línea base marcaba la evidencia como verificada. | La línea base deja `verified_at = NULL` y `SIN VERIFICAR`; solo la reverificación produce `ÍNTEGRO` o `ALTERADO`. | `case_manager.py`<br>`integrity.py` | Capturas 03 y 04; 0 verificados y luego 4/4. |
| 2 | Un caso con `workspace_dir` de otra máquina quedaba inutilizable. | `ensure_workspace()` recalcula la ruta y la persiste; la carga del caso usa la ruta reparada. | `case_manager.py`<br>`main.py` | Prueba de carga con ruta obsoleta en el anexo de auditoría. |
| 3 | El informe podía conservar hallazgos de la Etapa 5 aunque la reverificación final detectara un archivo alterado. | El generador de informe reverifica y, si hay `ALTERADO`, regenera los hallazgos antes de renderizar HTML/PDF. | `report_builder.py` | Prueba de regresión; el informe usa la integridad final. |
| 4 | El `.venv` no era reconstruible. | Se recreó con Python 3.14.10, se instalaron dependencias y se recompiló con PyInstaller 6.22.3. | `.venv`<br>`Asher.spec`<br>`build_exe.ps1` | `ok: true` y versiones de la sección 4. |

## 5.1. Línea base y reverificación

La línea base guarda los hashes y la fecha de registro, pero no debe afirmar que
el archivo ya fue verificado. En la base de datos, el registro inicial queda con
`verification_status = 'SIN VERIFICAR'` y `verified_at = NULL`. La interfaz
muestra **0 verificados** inmediatamente después de la línea base.

La reverificación compara los hashes actuales con la línea base y actualiza el
estado. Solo entonces aparecen **ÍNTEGRO** o **ALTERADO**. Esta distinción es
forense: una línea base es una referencia, no una conclusión de autenticidad.
Las capturas 03 y 04 muestran exactamente esa transición.

## 5.2. Reparación del workspace

El caso guarda una ruta de workspace para miniaturas, ELA, gráficos y mapas. Si
el proyecto se mueve de equipo o de carpeta, esa ruta puede dejar de existir.
`ensure_workspace()` detecta la inconsistencia, reconstruye la ruta bajo
`WORKSPACE_ROOT`, la guarda en SQLite y sincroniza el JSON. La carga del caso
usa esa ruta reparada; no es necesario borrar el caso ni volver a cargar la
evidencia.

## 5.3. Coherencia del informe con la integridad final

La Etapa 6 ejecuta una reverificación antes de generar el informe. Si la
reverificación encuentra un archivo `ALTERADO`, el informe no puede seguir
mostrando los hallazgos antiguos de la Etapa 5. El generador detecta esa
condición y vuelve a ejecutar `generate_findings()` con la integridad final antes
de construir las gráficas, el HTML y el PDF. El detalle técnico está en
`app/reports/report_builder.py`, en la rama que comprueba `integrity_altered`.

## 5.4. Entorno y compilación

La recreación del `.venv` eliminó la dependencia de una instalación de Python
externa. El auto-test profundo del código fuente y del ejecutable terminó con
`ok: true` y `errors: []`. El ejecutable se recompiló el 14 de diciembre de 2026
a las 13:19:54 (-05:00), con el hash que se indica en la sección 6.

# 6. Compilación del ejecutable

## 6.1. Comando de compilación

Desde PowerShell, en la raíz del proyecto:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\build_exe.ps1 -Destination .
```

El script valida `.venv`, ejecuta las pruebas, llama a PyInstaller con
`Asher.spec` y copia el resultado a la raíz cuando se indica `-Destination .`.
El modo es **onefile**, sin consola, con icono `assets/asher.ico`.

## 6.2. Contenido del paquete

`Asher.spec` incluye:

- La plantilla HTML de `app/reports/templates/`.
- ExifTool y su carpeta `exiftool_files/`.
- Datos de CustomTkinter, Folium, Matplotlib, ReportLab y xhtml2pdf.
- Módulos ocultos necesarios para las dependencias.
- El icono de la aplicación.

PyInstaller emitió una advertencia no bloqueante por
`scipy.special._cdflib`, un módulo opcional que no usa el flujo de Asher. El
auto-test posterior confirmó que el ejecutable funciona.

## 6.3. Resultado de compilación

| Dato | Valor |
|---|---|
| Archivo | `Asher.exe` |
| Fecha y hora | 2026-12-14 13:19:54 -05:00 |
| Versión | 1.0.0 |
| Python empaquetado | 3.14.10 |
| PyInstaller | 6.22.3 |
| Modo | onefile, sin consola |
| Tamaño | 146 987 537 bytes |
| Equivalente | 140.18 MiB |
| SHA-256 | Ver el párrafo siguiente. |

**SHA-256 del ejecutable:** `A30A012ED57D1A6BE77013A3E9480D7DE893AC6112CAF898F21BF91F8FFBD131`

## 6.4. Auto-test profundo

| Prueba | Código fuente | Ejecutable |
|---|---|---|
| `ok` | `true` | `true` |
| `errors` | `[]` | `[]` |
| `frozen` | `false` | `true` |
| ExifTool | 13.65 | 13.65 |
| Metadatos | ExifTool | ExifTool |
| Integridad | 1 íntegro, 0 alterados | 1 íntegro, 0 alterados |
| Gráficos | severidad, dispositivos, línea de tiempo, integridad | idénticos |
| Mapa GPS | correcto | correcto |
| PDF xhtml2pdf | 235 678 bytes | 235 676 bytes |
| PDF ReportLab | 214 377 bytes | 214 371 bytes |

El auto-test crea un caso temporal, carga una imagen con GPS, calcula la línea
base, analiza, genera hallazgos, gráficos, mapa y ambos motores de PDF, y elimina
el caso al terminar. Los reportes crudos están en
`docs/auditoria/asher_selftest_source_20261214.json` y
`docs/auditoria/asher_selftest_exe_20261214.json`.

## 6.5. Verificación del ejecutable

```powershell
Get-FileHash .\Asher.exe -Algorithm SHA256

.\Asher.exe --selftest --deep "$env:TEMP\asher_selftest_final.json"
Get-Content "$env:TEMP\asher_selftest_final.json" -Raw
```

El primer comando debe devolver el hash de la tabla. El segundo debe terminar con
`"ok": true` y `"errors": []`.

# 7. Preparación de la demostración

## 7.1. Caso

| Campo | Valor |
|---|---|
| Número de caso | `DEMO-2026-001` |
| Nombre | Demostración forense de imágenes con GPS |
| Investigador | Equipo de auditoría Asher |
| Fecha de análisis | 2026-12-15 01:05:00 |
| Tipo de evidencia | Imágenes Digitales y Archivos Multimedia |
| Directorio de datos | Temporal, vía `ASHER_DATA_DIR` |

## 7.2. Evidencia

- **`km_saeule_althornbach_2.jpg`** — original con GPS; 574 093 bytes.
- **`km_saeule_niederhausen_1.jpg`** — original con GPS; 598 818 bytes.
- **`km_saeule_althornbach_2_copia_exacta.jpg`** — copia exacta para duplicado;
  574 093 bytes.
- **`km_saeule_althornbach_2_datos_anexados.jpg`** — copia con 52 bytes después
  del EOF; 574 145 bytes.

Los hashes SHA-256 completos están en el Anexo A y en
`evidence_samples/demo/SOURCES.md`.

Los dos originales son fotografías de la misma autora, tomadas con una cámara
Garmin Oregon 550t y con coordenadas GPS en los EXIF. La copia exacta comparte
SHA-256 con el original. El derivado conserva la imagen visible, pero tiene 52
bytes ASCII añadidos después del marcador EOI; se usa para probar la regla de
datos anexados y está marcado como material de práctica.

### 7.2.1. Autoría y licencia

- Autor: **Manfred Schröter, Berga**.
- Fuente: Wikimedia Commons.
- Licencia: **CC BY-SA 4.0**.
- Atribución: “Manfred Schröter, Berga, CC BY-SA 4.0, vía Wikimedia Commons”.
- [Página del primer archivo](https://commons.wikimedia.org/wiki/File%3AAlthornbach%2C_Bayrische_Kilometers%C3%A4ule_%282%29.jpg)
- [Página del segundo archivo](https://commons.wikimedia.org/wiki/File%3ANiederhausen_%28Winterbach%29%2C_Bayrische_Kilometers%C3%A4ule_%281%29.jpg)

La captura de la página fuente se incluye en la figura 13. El detalle completo de
GPS, cámara, licencia y hashes está en `evidence_samples/demo/SOURCES.md`.

## 7.3. Pasos de reproducción manual

1. Definir un directorio de datos temporal y abrir la aplicación.
2. Crear el caso con los datos de la tabla 7.1.
3. Cargar los cuatro archivos de `evidence_samples/demo/` en la Etapa 2.
4. Registrar la línea base en la Etapa 3 y comprobar que los verificados son 0.
5. Pulsar **Reverificar todo el caso** y comprobar 4/4 íntegros.
6. Ejecutar **Analizar lote completo** en la Etapa 4 y revisar GPS, miniatura y ELA.
7. Generar hallazgos en la Etapa 5; revisar dashboard, duplicados, mapa y conclusiones.
8. En la Etapa 6, elegir la carpeta de salida, activar la evidencia gráfica,
   seleccionar xhtml2pdf y generar el informe.
9. Verificar el HTML, el PDF, el manifiesto y los hashes de la evidencia.

## 7.4. Limpieza

La demostración no escribió en `asher_data/`. El directorio temporal se puede
eliminar al terminar:

```powershell
Remove-Item -Recurse -Force "$env:TEMP\asher_demo_run_data"
```

# 8. Demostración de las seis etapas

## 8.1. Etapa 1: gestión del caso

Se creó el caso `DEMO-2026-001` con el nombre, investigador, fecha y tipo de
evidencia. La tabla de casos muestra el registro recién creado y la barra
superior indica el estado del caso.

![Figura 1. Etapa 1: caso DEMO-2026-001 creado en la interfaz de Asher.](demo/capturas/01_etapa1_caso.png)

**Figura 1.** La Etapa 1 registra los datos del caso. El formulario está completo
y el caso aparece en la tabla de la derecha; todavía no hay evidencia cargada.

## 8.2. Etapa 2: carga de la evidencia

Se cargaron los cuatro JPEG. La interfaz muestra **4 archivos**, **4 imágenes**,
**0 videos** y **0 discrepancias** entre la extensión y el tipo real. El tamaño
total es 2.21 MB y el panel derecho muestra la ruta y los timestamps del archivo
seleccionado.

![Figura 2. Etapa 2: cuatro evidencias cargadas con tipo real y metadatos de archivo.](demo/capturas/02_etapa2_evidencia.png)

**Figura 2.** La Etapa 2 confirma que los cuatro archivos son JPEG válidos y que
la extensión coincide con los magic bytes. La copia exacta y el derivado se
cargan como archivos independientes.

## 8.3. Etapa 3: línea base y reverificación

La primera captura se tomó inmediatamente después de registrar la línea base.
Los contadores muestran **4 con línea base**, **0 verificados**, **0 íntegros** y
**0 alterados**. El aviso indica que falta reverificar.

![Figura 3. Etapa 3: línea base registrada; aún no hay archivos verificados.](demo/capturas/03_etapa3_linea_base.png)

**Figura 3.** La línea base no marca los archivos como verificados. Este es el
efecto visible de la corrección 1: los hashes quedan registrados, pero el estado
sigue siendo `SIN VERIFICAR`.

Después de **Reverificar todo el caso**, los cuatro archivos quedan **ÍNTEGROS**,
sin alteraciones ni archivos faltantes. La fecha de la última reverificación
aparece en la tarjeta superior.

![Figura 4. Etapa 3: reverificación final con 4/4 archivos íntegros.](demo/capturas/04_etapa3_integridad_verificada.png)

**Figura 4.** La reverificación compara MD5, SHA-1 y SHA-256 con la línea base.
Los cuatro archivos coinciden; el estado es `ÍNTEGRO` y la barra cambia a verde.

## 8.4. Etapa 4: metadatos y señales de manipulación

La vista de metadatos se filtró por `gps` para mostrar las etiquetas relevantes
del primer original. Se observan `gps_latitude`, `gps_longitude`,
`gps_altitude`, `gps_maps_url` y la versión de ExifTool. La barra superior ya
refleja 7 hallazgos y riesgo crítico porque la Etapa 5 se había ejecutado antes
de esta captura.

![Figura 5. Etapa 4: metadatos GPS extraídos con ExifTool 13.65.](demo/capturas/05_etapa4_metadatos.png)

**Figura 5.** El filtro `gps` reduce la tabla a las etiquetas de geolocalización.
La aplicación muestra la ruta del ExifTool empaquetado y la hora de extracción.

La pestaña **Comparación visual** muestra la imagen original, el intento de
miniatura EXIF y el mapa ELA. En este archivo no hay miniatura incrustada y el
nivel ELA es bajo; el visor lo indica en la nota inferior.

![Figura 6. Etapa 4: comparación entre original, miniatura EXIF y ELA.](demo/capturas/06_etapa4_comparacion_visual.png)

**Figura 6.** El original se muestra a la izquierda, la miniatura EXIF en el
centro y el ELA en azul a la derecha. La ausencia de miniatura no es un hallazgo
crítico por sí sola; se combina con las demás señales.

## 8.5. Etapa 5: hallazgos, dashboard y duplicados

La Etapa 5 generó **7 hallazgos**: 5 críticos, 0 altos, 4 archivos afectados y 4
puntos GPS. Los hallazgos críticos son cuatro exposiciones de coordenadas y un
conjunto de datos anexados después del EOF. Los dos informativos son el duplicado
exacto y el duplicado visual.

![Figura 7. Etapa 5: dashboard con 7 hallazgos, 5 críticos y 4 puntos GPS.](demo/capturas/07_etapa5_hallazgos.png)

**Figura 7.** La tabla enumera los hallazgos por severidad y código. El dashboard
resume la distribución por severidad y los archivos afectados; el botón
**Abrir mapa GPS** conduce al mapa interactivo.

![Figura 8. Etapa 5: duplicado exacto y duplicado visual detectados.](demo/capturas/08_etapa5_duplicados.png)

**Figura 8.** El duplicado exacto se detecta por SHA-256 idéntico; el visual se
detecta por pHash. La copia exacta comparte el hash del original y el derivado
con datos anexados conserva la imagen visible, pero su hash es distinto.

![Figura 9. Etapa 5: conclusiones técnicas generadas a partir de los hallazgos.](demo/capturas/09_etapa5_conclusiones.png)

**Figura 9.** El panel de conclusiones resume la exposición de GPS y los datos
anexados. Es texto generado por la aplicación, no una interpretación añadida
después de la captura.

## 8.6. Mapa GPS interactivo

El mapa reúne los cuatro puntos en dos ubicaciones. Cada marcador abre un popup
con el nombre del archivo, las coordenadas y la relación con el caso. El mapa se
genera con Folium y se abre como archivo HTML independiente.

![Figura 10. Mapa GPS interactivo con cuatro puntos en dos ubicaciones.](demo/capturas/11_mapa_gps.png)

**Figura 10.** Los cuatro puntos corresponden a los dos originales y a las dos
copias de práctica. El mapa muestra la atribución de OpenStreetMap y los controles
de zoom.

## 8.7. Etapa 6: informe final

La Etapa 6 reverificó la integridad y generó el informe con **xhtml2pdf**. La
pantalla muestra la carpeta de salida, la opción de evidencia gráfica, el motor
seleccionado y el historial con el HTML y el PDF recién creados.

![Figura 11. Etapa 6: informe generado y registrado en el historial.](demo/capturas/10_etapa6_informe.png)

**Figura 11.** El historial muestra el tamaño del HTML (1.62 MB) y del PDF
(908.88 KB). El informe incluye las diez secciones, la integridad final y la
evidencia gráfica.

El HTML generado se abrió en el navegador para comprobar la portada y las
primeras secciones. La portada identifica el caso, la fecha de análisis, el
investigador y el resumen de integridad.

![Figura 12. Portada del informe HTML generado por Asher.](demo/capturas/12_informe_html_portada.png)

**Figura 12.** La portada del informe muestra el riesgo global, los conteos de
evidencia, los hallazgos y la integridad final. El PDF conserva la misma
estructura en 27 páginas.

## 8.8. Fuente de la evidencia

La página de Wikimedia Commons del primer archivo se capturó como respaldo de la
procedencia. La imagen, el título, el enlace de descarga y la licencia se
documentan en `evidence_samples/demo/SOURCES.md`.

![Figura 13. Página de Wikimedia Commons del archivo original.](demo/fuentes/wikimedia_commons_althornbach.png)

**Figura 13.** Captura de la página fuente. La autoría y la licencia se citan en
el texto y en el archivo de fuentes; la captura no sustituye la atribución.

# 9. Resultados y verificación

## 9.1. Resultado del caso

| Métrica | Resultado |
|---|---|
| Evidencias cargadas | 4 |
| Tipos reales | 4 JPEG; 0 discrepancias |
| Línea base | 4/4 |
| Reverificación final | 4/4 íntegros; 0 alterados; 0 faltantes |
| Hallazgos | 7: 5 críticos, 0 altos, 2 informativos |
| Archivos afectados | 4 |
| Puntos GPS | 4 en 2 ubicaciones |
| Duplicados | 1 grupo exacto y 1 grupo visual |
| Informe | HTML 1 703 161 bytes; PDF 930 694 bytes; 27 páginas |
| Motor PDF | xhtml2pdf 0.2.29 |

## 9.2. Hallazgos

| Severidad | Código | Categoría | Descripción |
|---|---|---|---|
| CRÍTICA | GPS-0001 | Geolocalización | Coordenadas GPS expuestas en los metadatos. |
| CRÍTICA | GPS-0002 | Geolocalización | Coordenadas GPS expuestas en los metadatos. |
| CRÍTICA | GPS-0003 | Geolocalización | Coordenadas GPS expuestas en los metadatos. |
| CRÍTICA | GPS-0004 | Geolocalización | Coordenadas GPS expuestas en los metadatos. |
| CRÍTICA | EOF-0004 | Estructura binaria | Datos anexados después del marcador de fin de archivo. |
| INFO | DUP-E-01 | Duplicados | Duplicado exacto detectado en el lote. |
| INFO | DUP-V-01 | Duplicados | Duplicado visual o redimensionado detectado. |

Los cuatro GPS son críticos por la política actual de Asher: la exposición de
coordenadas puede revelar ubicaciones privadas. El EOF se marca crítico porque
puede ocultar información después de la imagen visible. Los duplicados son
informativos porque no implican manipulación por sí solos.

## 9.3. Integridad y anomalía estructural

La copia con datos anexados está **ÍNTEGRA** desde la línea base porque se cargó
y se baselinó después de añadir los 52 bytes. La integridad responde “¿cambió
desde la línea base?”, no “¿el archivo es original?”. El hallazgo `EOF-0004`
responde una pregunta distinta: “¿hay datos después del marcador de fin de
archivo?”. Esta separación es intencional y es uno de los puntos que conviene
explicar en la defensa.

## 9.4. Artefactos del informe

- **HTML:** `Informe_Asher_DEMO-2026-001_20261215-011112.html` — 1 703 161 bytes.
- **PDF:** `Informe_Asher_DEMO-2026-001_20261215-011112.pdf` — 930 694 bytes.
- **Manifiesto:** `Informe_Asher_DEMO-2026-001_20261215-011112_manifest.json` — 1 904 bytes.
- **Mapa:** `mapa_gps_interactivo.html` — 28 896 bytes.

Los archivos están en `docs/demo/reporte/`. Los hashes SHA-256 son:

- **HTML:** `2608954653F35918419F17027E2693072DA369C91C9BCECAE6DFB806891FBECF`
- **PDF:** `5A5F73A1A80BC3A0FBA7C869784E7AAA0DABA897D8D59C0F3734E89918309AC6`
- **Mapa:** consultar `docs/demo/resultados_demo.json`.

El manifiesto contiene los hashes, tamaños, rutas y secciones del informe. El
PDF se verificó con `pypdf`: tiene 27 páginas y conserva el texto de la portada y
las diez secciones.

## 9.5. Verificación rápida

```powershell
# Hashes de la evidencia
Get-ChildItem .\evidence_samples\demo -Filter *.jpg |
    Get-FileHash -Algorithm SHA256 |
    Format-Table -AutoSize

# Hash del ejecutable
Get-FileHash .\Asher.exe -Algorithm SHA256

# Auto-test profundo
.\Asher.exe --selftest --deep "$env:TEMP\asher_selftest_final.json"
```

Los hashes de la evidencia deben coincidir con la sección 7.2. El auto-test debe
devolver `ok: true`. El resumen de la corrida está en
`docs/demo/resultados_demo.json`.

# 10. Reproducibilidad y paquete

## 10.1. Contenido esperado del paquete

| Ruta | Contenido |
|---|---|
| `Asher.exe` | Ejecutable final onefile. |
| `run.py`, `app/`, `assets/`, `bin/` | Código fuente, recursos y ExifTool. |
| `requirements.txt`, `Asher.spec`, `build_exe.ps1` | Reproducción del entorno y compilación. |
| `docs/` | Manuales, anexo de auditoría, este documento y artefactos de la demo. |
| `evidence_samples/demo/` | Cuatro JPEG de práctica y `SOURCES.md`. |
| `SHA256SUMS.txt` | Hashes del ejecutable y del ZIP de entrega. |

No se incluyen `.venv/`, `build/`, `dist/`, `asher_data/`, archivos temporales ni
capturas de prueba ajenas a la documentación.

## 10.2. Reconstrucción resumida

```powershell
py -3.14 -m venv .venv --clear
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
.\.venv\Scripts\python.exe run.py
```

Para compilar:

```powershell
.\build_exe.ps1 -Destination .
```

Para verificar el paquete:

```powershell
Get-FileHash .\Asher.exe -Algorithm SHA256
Get-FileHash .\Asher_Entrega_Final_20261215.zip -Algorithm SHA256
```

El ZIP se genera sin `.venv`, `build`, `dist`, `asher_data` ni datos temporales.
El `SHA256SUMS.txt` de la raíz se actualiza después de crear el ZIP.

## 10.3. Checklist de entrega

| Elemento | Estado |
|---|---|
| Código fuente y ejecutable | Listo. |
| Entorno reproducible documentado | Listo. |
| Auto-test del código y del ejecutable | `ok: true`. |
| Caso demostrativo con evidencia | Listo. |
| Capturas de las seis etapas | Incluidas. |
| Informe HTML/PDF de la demo | Incluido. |
| Fuentes, autoría y licencia | Documentadas. |
| Repositorio público en GitHub | Listo: <https://github.com/luis17-sketch/asher-forensic-media-analyzer> |
| Video demostrativo en YouTube | Listo: <https://youtu.be/rHnKKEi1FK4> |

# 11. Limitaciones y consideraciones forenses

- **Evidencia de práctica:** las fotografías son de Wikimedia Commons; no son
  evidencia de un caso real. La copia con datos anexados es una manipulación
  deliberada y documentada.
- **Nivel de archivo:** Asher analiza archivos y metadatos; no sustituye una
  imagen forense de disco, memoria o dispositivo móvil.
- **Cadena de custodia:** la aplicación registra hashes y rutas, pero no firma
  criptográficamente una cadena de custodia.
- **GPS crítico:** la regla actual clasifica toda exposición GPS como crítica.
  Es una decisión de política, no una estimación automática de riesgo contextual.
- **Detección heurística:** ELA, pHash y EOF son señales que deben interpretarse
  junto con el contexto; no prueban por sí solas una manipulación maliciosa.
- **Informe:** el PDF se genera con xhtml2pdf; ReportLab se conserva como motor
  alternativo y también se probó en el auto-test.

# 12. Conclusiones

La entrega local queda documentada de extremo a extremo: el entorno se puede
recrear con Python 3.14.10, el ejecutable se compiló y validó con un auto-test
profundo, y la demostración cubre las seis etapas con evidencia pública,
capturas reales y un informe HTML/PDF verificable.

Los resultados principales son: 4/4 archivos íntegros, 7 hallazgos (5 críticos y
2 informativos), 4 puntos GPS, un duplicado exacto, un duplicado visual y un
informe de 27 páginas. La evidencia, la autoría y la licencia quedan registradas
en `evidence_samples/demo/SOURCES.md`; los resultados de la corrida, en
`docs/demo/resultados_demo.json`.

El repositorio oficial está publicado en GitHub (<https://github.com/luis17-sketch/asher-forensic-media-analyzer>) junto con su Release `v1.0.0`, y el video tutorial técnico se encuentra publicado en YouTube (<https://youtu.be/rHnKKEi1FK4>). Este documento y sus capturas sirven como respaldo verificable para el video y para la defensa oral.

# Anexo A. Hashes de la evidencia

- **`km_saeule_althornbach_2.jpg`**  
  `100B3831222A0176C20F4CB80285BCD9E6C14B106ED1206C0F00E83B2DDBA48D`
- **`km_saeule_niederhausen_1.jpg`**  
  `FB290A15AE24C721533AF298D8A52D9912B4D7F8E1851EB79A2091033C6C0615`
- **`km_saeule_althornbach_2_copia_exacta.jpg`**  
  `100B3831222A0176C20F4CB80285BCD9E6C14B106ED1206C0F00E83B2DDBA48D`
- **`km_saeule_althornbach_2_datos_anexados.jpg`**  
  `D3313F7C3CB750E2D4BA53FFF9F13A5D12743A3FBD116DB6AE3C2F5B44CC8ECD`

# Anexo B. Inventario de la demostración

- **Resumen de la corrida:** `docs/demo/resultados_demo.json`
- **Capturas de la interfaz:** `docs/demo/capturas/01_etapa1_caso.png` a
  `docs/demo/capturas/12_informe_html.png`
- **Página fuente:** `docs/demo/fuentes/wikimedia_commons_althornbach.png`
- **Informe HTML:** `docs/demo/reporte/Informe_Asher_DEMO-2026-001_20261215-011112.html`
- **Informe PDF:** `docs/demo/reporte/Informe_Asher_DEMO-2026-001_20261215-011112.pdf`
- **Manifiesto:** `docs/demo/reporte/Informe_Asher_DEMO-2026-001_20261215-011112_manifest.json`
- **Mapa GPS:** `docs/demo/reporte/mapa_gps_interactivo.html`
- **Fuentes y licencias:** `evidence_samples/demo/SOURCES.md`

# Anexo C. Lista de comprobación para la defensa

1. Mostrar el hash del ejecutable y explicar que el `.exe` no depende del `.venv`.
2. Mostrar el auto-test con `ok: true` y las versiones efectivas.
3. Abrir la Etapa 3 y señalar la diferencia entre “línea base” y “verificado”.
4. Explicar el caso: cuatro archivos, dos originales, una copia exacta y un derivado con EOF.
5. Abrir la Etapa 4 y filtrar `gps`; mostrar la comparación original/miniatura/ELA.
6. Mostrar los 7 hallazgos y explicar por qué GPS y EOF son críticos.
7. Abrir el mapa y comprobar los cuatro puntos.
8. Abrir el informe HTML/PDF y recorrer las diez secciones.
9. Verificar los hashes de la evidencia y el manifiesto del informe.
10. Cerrar con las limitaciones y los pendientes académicos.

# Anexo D. Atribución de la evidencia externa

Las fotografías originales son:

- **Althornbach, Bayrische Kilometersäule (2)**, Manfred Schröter, Berga,
  Wikimedia Commons, CC BY-SA 4.0.
- **Niederhausen (Winterbach), Bayrische Kilometersäule (1)**, Manfred Schröter,
  Berga, Wikimedia Commons, CC BY-SA 4.0.

Las copias de práctica se distribuyen bajo la misma licencia. El texto completo
de la licencia está en <https://creativecommons.org/licenses/by-sa/4.0/>. La
atribución debe conservarse si la evidencia se reutiliza o se vuelve a publicar.
