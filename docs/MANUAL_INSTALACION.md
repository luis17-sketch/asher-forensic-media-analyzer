# Manual de instalación — Asher Forensic Media Analyzer

Este manual describe la instalación de Asher en Windows 10/11, la preparación de
ExifTool y la resolución de problemas habituales. Para el uso diario consulte
`MANUAL_USUARIO.md`.

---

## 0. Ejecución directa con Asher.exe (sin instalar Python)

Si recibió la carpeta con **`Asher.exe`**, no necesita Python, un entorno
virtual ni instalar dependencias. Ejecute:

```powershell
.\Asher.exe
```

El ejecutable es un paquete único de PyInstaller que contiene la interfaz, las
bibliotecas forenses, la plantilla del informe y ExifTool 13.65. La primera vez
crea `asher_data\` junto al ejecutable; si la ruta no permite escritura, usa
`%LOCALAPPDATA%\Asher\asher_data`.

Compruebe el paquete sin abrir la ventana:

```powershell
.\Asher.exe --version
.\Asher.exe --selftest --deep "$env:TEMP\asher_selftest.json"
```

El archivo no tiene firma digital. Si SmartScreen muestra una advertencia,
verifique el hash SHA-256 entregado antes de elegir **Más información →
Ejecutar de todas formas**. Los pasos siguientes solo son necesarios para
ejecutar desde el código fuente o reconstruir el ejecutable.

## 1. Requisitos del sistema

| Componente | Mínimo | Recomendado |
|---|---|---|
| Sistema operativo | Windows 10 (64 bits) | Windows 11 (64 bits) |
| Python | 3.11 | 3.12 o 3.14 |
| RAM | 4 GB | 8 GB o más |
| Espacio libre | 500 MB | 2 GB (evidencia y artefactos) |
| Pantalla | 1366 × 768 | 1920 × 1080 |
| ExifTool | 12.x (opcional, recomendado) | 13.x |

Asher también puede ejecutarse en Linux o macOS, pero la interfaz y el lanzador
están optimizados para Windows.

---

## 2. Instalar Python

1. Descargue Python desde <https://www.python.org/downloads/windows/>.
2. Ejecute el instalador y marque **Add python.exe to PATH**.
3. Verifique en PowerShell:

```powershell
python --version
py --version
```

Debe mostrarse 3.11 o superior. Si `python` abre Microsoft Store, use el
intérprete `py` o reinstale marcando la opción de PATH.

---

## 3. Obtener el proyecto

Copie la carpeta `Asher` en una ruta local con permisos de escritura. Evite
ejecutarla directamente desde una unidad de red lenta o desde una carpeta
sincronizada mientras analiza evidencia pesada.

```powershell
cd C:\Peritajes\Asher
```

---

## 4. Crear el entorno virtual

> El entorno .venv no es portable entre equipos ni usuarios. Si la carpeta se
> copió desde otro PC, elimine .venv y vuelva a crearlo con el Python de este
> equipo; de lo contrario python apuntará a una ruta inexistente.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
```

Si PowerShell impide activar el entorno:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

También puede usar `cmd`:

```bat
py -3.11 -m venv .venv
.venv\Scripts\activate.bat
python -m pip install --upgrade pip
```

---

## 5. Instalar dependencias

```powershell
pip install -r requirements.txt
```

Dependencias principales:

- `customtkinter` — interfaz oscura moderna.
- `Pillow` — imágenes, miniaturas y ELA.
- `imagehash` — pHash y duplicados visuales.
- `opencv-python` — lectura de video y fotogramas.
- `numpy` — cálculo numérico.
- `matplotlib` — gráficos del dashboard.
- `folium` — mapas HTML.
- `jinja2` — plantilla del informe.
- `xhtml2pdf` — PDF principal.
- `reportlab` — respaldo de PDF.

Compruebe la instalación:

```powershell
python -c "import customtkinter, PIL, imagehash, cv2, numpy, matplotlib, folium, jinja2, xhtml2pdf, reportlab; print('Dependencias OK')"
```

---

## 6. Instalar ExifTool

ExifTool aporta la cobertura forense completa: EXIF, XMP, IPTC, MakerNotes,
QuickTime, miniatura incrustada y número de serie del dispositivo.

### Opción A — dentro del proyecto (recomendada)

1. Descargue `exiftool-XX.XX_64.zip` desde <https://exiftool.org/>.
2. Extraiga el contenido.
3. Copie `exiftool.exe` y la carpeta `exiftool_files` a `Asher\bin\`:

```text
Asher\
└── bin\
    ├── exiftool.exe
    └── exiftool_files\
```

### Opción B — variable de entorno

```powershell
$env:ASHER_EXIFTOOL = "C:\Herramientas\exiftool-13.59_64\exiftool.exe"
```

Para fijarla de forma permanente:

```powershell
[Environment]::SetEnvironmentVariable(
  "ASHER_EXIFTOOL",
  "C:\Herramientas\exiftool-13.59_64\exiftool.exe",
  "User"
)
```

### Opción C — PATH del sistema

Agregue la carpeta que contiene `exiftool.exe` al `PATH` y reinicie la sesión.

### Opción D — selección manual

En la Etapa 4 pulse **Seleccionar exiftool.exe** y elija el binario. La ruta se
guarda en `asher_data/config.json` y se reutiliza en las siguientes sesiones.

### Verificar

```powershell
exiftool -ver
```

La Etapa 4 debe mostrar `ExifTool 13.xx` y el origen detectado. Sin ExifTool,
Asher sigue funcionando con un respaldo Pillow limitado y lo registra como
hallazgo `META-*`.

---

## 7. Primer inicio

```powershell
cd C:\Peritajes\Asher
.\.venv\Scripts\Activate.ps1
python run.py
```

Se crea automáticamente:

```text
asher_data\
├── asher_cases.db
├── config.json
├── cases_json\
└── workspace\
```

La ventana se ajusta al área disponible de la pantalla y recuerda el tamaño
lógico máximo de 1500 × 900.

---

## 8. Ubicación de datos

Por defecto los casos se guardan en `Asher\asher_data\`. Para separar los datos
del código:

```powershell
$env:ASHER_DATA_DIR = "D:\Peritajes\AsherData"
python run.py
```

También puede crear un acceso directo con destino:

```text
C:\Peritajes\Asher\.venv\Scripts\pythonw.exe C:\Peritajes\Asher\run.py
```

Use `pythonw.exe` para abrir la aplicación sin consola.

---

## 9. Acceso directo en Windows

1. Clic derecho en el escritorio → **Nuevo → Acceso directo**.
2. Destino:

```text
C:\Peritajes\Asher\.venv\Scripts\pythonw.exe "C:\Peritajes\Asher\run.py"
```

3. Iniciar en: `C:\Peritajes\Asher`.
4. Nombre: `Asher Forensic Media Analyzer`.

---

## 10. Instalación sin conexión

En un equipo con Internet:

```powershell
pip download -r requirements.txt -d wheels
```

Copie la carpeta `wheels` al equipo sin conexión y ejecute:

```powershell
pip install --no-index --find-links wheels -r requirements.txt
```

No es necesario descargar teselas de mapa para analizar; Folium genera el HTML
localmente.

---

## 11. Actualización

1. Haga copia de seguridad de `asher_data\`.
2. Reemplace los archivos de código (`app\`, `run.py`, `requirements.txt`).
3. Reactive el entorno e instale dependencias:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

4. Abra la aplicación y verifique la versión en la barra lateral.
5. Confirme que los casos anteriores aparecen en **Casos registrados**.

La base SQLite se migra de forma aditiva al iniciar; no elimine
`asher_cases.db`.

---

## 12. Desinstalación

1. Cierre la aplicación.
2. Exporte o copie los casos que desee conservar (`asher_data\cases_json\`).
3. Elimine la carpeta del proyecto y el entorno `.venv`.
4. Los datos de casos permanecen en `asher_data\` hasta que usted los elimine.

---

## 13. Solución de problemas

### `python` no se reconoce

Use `py` o reinstale Python marcando **Add python.exe to PATH**. Compruebe:

```powershell
py -0p
```

### Error al compilar `opencv-python`

Actualice pip y use una rueda binaria:

```powershell
python -m pip install --upgrade pip setuptools wheel
pip install --only-binary=:all: opencv-python
```

### La interfaz se ve borrosa

Ejecute siempre `python run.py` (no importe `app.main` directamente con otro
script) para activar la conciencia de DPI.

### La ventana queda fuera de pantalla

La versión actual calcula el tamaño según la resolución física. Si persiste,
reduzca el escalado de Windows a 100–125 % y reinicie la aplicación.

### ExifTool aparece como no disponible

- Confirme que `bin\exiftool.exe` existe.
- Ejecute `bin\exiftool.exe -ver` en PowerShell.
- Revise que el antivirus no haya puesto el binario en cuarentena.
- Use la ruta manual desde la Etapa 4.
- Compruebe `ASHER_EXIFTOOL` con `echo $env:ASHER_EXIFTOOL`.

### Error `database is locked`

Cierre otras instancias de Asher. Si comparte la carpeta de datos, use una copia
por investigador o un `ASHER_DATA_DIR` distinto.

### El PDF no incluye imágenes

- Use una carpeta de salida con permisos de escritura.
- Mantenga la salida dentro de la carpeta del caso o del proyecto.
- Regenere el informe después de completar la Etapa 5.

### El mapa no se genera

El mapa solo existe si al menos una evidencia contiene latitud y longitud. Revise
que el análisis ExifTool se completó y que la evidencia conserva GPS.

### Antivirus o SmartScreen bloquea el ejecutable

La distribución es código Python. Si empaqueta con PyInstaller, firme el
ejecutable o agregue una exclusión controlada; no desactive la protección del
sistema de forma permanente.

---

## 14. Verificación de la instalación

```powershell
python -m compileall app run.py
python -c "from app.main import AsherApp; print('Importación OK')"
```

Abra la aplicación, cree un caso de prueba con una imagen de
`evidence_samples\`, calcule la línea base, analice, genere hallazgos y emita un
informe. Si las seis etapas se completan sin errores, la instalación es correcta.

---

## 15. Buenas prácticas

- Trabaje siempre sobre copias forenses, nunca sobre el original.
- Documente la cadena de custodia y el hash del soporte antes de cargarlo.
- Use una carpeta de datos por investigación o por equipo.
- Respalde `asher_data\cases_json\` y los informes emitidos.
- Mantenga ExifTool actualizado.
- No instale la aplicación en una ruta sincronizada que pueda modificar archivos
  durante el análisis.
