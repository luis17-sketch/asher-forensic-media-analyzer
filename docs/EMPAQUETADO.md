# Empaquetado de Asher como ejecutable de Windows

Este documento explica cómo regenerar `Asher.exe` a partir del código fuente.
El ejecutable distribuido es un **único archivo portable** (`onefile`) que ya
incluye Python, las dependencias y **ExifTool 13.65**; no requiere instalar nada
en el equipo de destino.

## Resultado

| Elemento | Valor |
|---|---|
| Archivo | `Asher.exe` |
| Tamaño aproximado | ~140 MB |
| Modo | Un solo archivo, sin consola (`console=False`) |
| Icono | `assets/asher.ico` |
| Versión | `1.0.0.0` |
| SHA-256 del ejecutable | `A30A012ED57D1A6BE77013A3E9480D7DE893AC6112CAF898F21BF91F8FFBD131` |
| Datos en tiempo de ejecución | `asher_data\` junto al `.exe` (o `%LOCALAPPDATA%\Asher\asher_data` si no hay permisos) |
| Registro de errores | `%LOCALAPPDATA%\Asher\asher.log` |

> El registro de la compilación actual (fecha, tamaño, SHA-256 y pruebas) está
> en `docs/ANEXO_AUDITORIA.md`.

## Requisitos para compilar

- Windows 10/11 de 64 bits.
- Python 3.11 o superior (probado con 3.13 y 3.14; el binario actual se compiló
  con 3.14.10).
- Las dependencias de `requirements.txt` y PyInstaller instaladas en un entorno
  virtual. En este proyecto se usa `.venv`:

```powershell
cd C:\ruta\al\proyecto\Asher
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
```

> No uses el `python` global si apunta a Python 2.7. Ejecuta siempre
> `.\.venv\Scripts\python.exe`.

### ExifTool incluido

El repositorio no versiona los binarios de ExifTool (ver `.gitignore`). Antes de
compilar, descarga la distribución **Windows 64-bit** de ExifTool 13.65 desde
<https://exiftool.org/> y coloca:

```text
bin\exiftool.exe
bin\exiftool_files\
```

Puedes comprobar la versión con:

```powershell
.\bin\exiftool.exe -ver   # debe mostrar 13.65
```

## Compilación

Desde la raíz del proyecto:

```powershell
.\.venv\Scripts\pyinstaller.exe --noconfirm --clean Asher.spec
```

El ejecutable queda en `dist\Asher.exe`. La especificación `Asher.spec` incluye:

- la interfaz CustomTkinter y sus recursos;
- las plantillas del informe (`app/reports/templates`);
- Matplotlib, Folium, ReportLab y xhtml2pdf con sus datos y submódulos;
- ExifTool (`bin/exiftool.exe` y `bin/exiftool_files`);
- el icono y los metadatos de versión de Windows.

También puedes usar el script de conveniencia:

```powershell
.\build_exe.ps1
```

## Verificación del ejecutable

El `.exe` no tiene consola, por lo que el auto-test escribe un JSON. Verificación
básica (importaciones, plantilla, SQLite y ExifTool):

```powershell
Start-Process .\dist\Asher.exe -ArgumentList '--selftest' -Wait
Get-Content .\dist\asher_selftest.json
```

Verificación **profunda** (flujo forense completo: evidencia, hashes, ExifTool,
ELA, pHash, integridad, hallazgos, gráficos, mapa GPS e informes HTML/PDF con
xhtml2pdf y ReportLab):

```powershell
Start-Process .\dist\Asher.exe -ArgumentList '--selftest','--deep' -Wait
Get-Content .\dist\asher_selftest.json
```

En ambos casos el campo `"ok"` debe ser `true`. El auto-test usa una carpeta
temporal y no modifica los casos reales.

## Distribución

Copia únicamente `dist\Asher.exe` al equipo de destino. En el primer arranque
Windows puede tardar unos segundos porque el modo `onefile` extrae los recursos
comprimidos a una carpeta temporal. Es normal.

Si Windows SmartScreen muestra una advertencia por ser un ejecutable sin firma
digital, selecciona **Más información → Ejecutar de todas formas**. Para evitar
la advertencia en una distribución formal, firma el `.exe` con un certificado de
code signing.

## Solución de problemas

- **`Hidden import ... not found`**: revisa que el paquete opcional esté
  instalado o elimina ese `hiddenimport` de `Asher.spec`.
- **El PDF falla solo en el `.exe`**: suele faltar un submódulo cargado de forma
  diferida. Añade el paquete a `collect_submodules(...)` en `Asher.spec` y
  recompila. El motor de respaldo ReportLab se activa con
  `ASHER_PDF_ENGINE=reportlab`.
- **ExifTool no disponible**: confirma que `bin\exiftool.exe` y
  `bin\exiftool_files\` existen antes de compilar. El auto-test lo verifica en
  `"exiftool": {"available": true}`.
- **Antivirus bloquea el `.exe`**: es un falso positivo habitual de PyInstaller;
  añade una exclusión o firma el binario.

## Paquete de entrega final

El paquete final se llama **`Asher_Entrega_Final_20261215.zip`** y conserva la
estructura `Asher/` de entregas anteriores. Incluye:

- `Asher.exe` y el código fuente (`run.py`, `app/`, `assets/`, `tools/`).
- `bin/exiftool.exe` y `bin/exiftool_files/` para que el ejecutable sea portable.
- `README.md`, `LICENSE`, `requirements.txt`, `Asher.spec` y `build_exe.ps1`.
- `docs/` con manuales, anexo de auditoría, cumplimiento y
  `CONFIGURACION_Y_DEMOSTRACION.md`, `.html` y `.pdf`.
- `docs/demo/` con capturas, fuentes, informe HTML/PDF, mapa y
  `resultados_demo.json`.
- `evidence_samples/demo/` con los cuatro JPEG de práctica y `SOURCES.md`.
- `SHA256SUMS.txt` interno con el hash de cada archivo del paquete.

El ZIP se construyó sin `.venv/`, `build/`, `dist/`, `asher_data/`,
`__pycache__/`, archivos `*.pyc`, el ZIP anterior ni datos temporales de la demo.

El `SHA256SUMS.txt` de la raíz del proyecto, que queda **fuera** del ZIP, contiene
el hash de `Asher.exe` y el hash del ZIP. Para verificar la entrega:

```powershell
Get-FileHash .\Asher.exe -Algorithm SHA256
Get-FileHash .\Asher_Entrega_Final_20261215.zip -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

El manifiesto interno permite comprobar cada archivo extraído con el mismo
formato `HASH  RUTA`; se genera antes de cerrar el ZIP y no incluye su propio
hash.
