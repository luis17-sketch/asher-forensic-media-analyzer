# Anexo de auditoría y compilación

**Proyecto:** Asher Forensic Media Analyzer 1.0.0  
**Fecha de actualización:** 15 de diciembre de 2026  
**Alcance:** correcciones de alta prioridad, recompilación del ejecutable, evidencia de verificación y demostración de las seis etapas.

Este anexo complementa `docs/CUMPLIMIENTO_PROYECTO.md` y registra el estado
técnico del binario entregado.

## 1. Registro de compilación

| Dato | Valor |
|---|---|
| Archivo entregado | `Asher.exe` |
| Copia de distribución | `dist\Asher.exe` (idéntica) |
| Fecha y hora de compilación | 2026-12-14 13:19:54 -05:00 |
| Versión | 1.0.0 |
| Python empaquetado | 3.14.10 |
| PyInstaller | 6.22.3 |
| Modo | `onefile`, sin consola |
| Tamaño | 146 987 537 bytes |
| Equivalente | 140,18 MiB (146,99 MB decimales) |
| SHA-256 | `A30A012ED57D1A6BE77013A3E9480D7DE893AC6112CAF898F21BF91F8FFBD131` |

El binario incluye Python, las dependencias y ExifTool 13.65. **No requiere el
`.venv`** para ejecutarse en el equipo de destino.

## 2. Correcciones aplicadas

| # | Corrección | Archivos | Verificación |
|---|---|---|---|
| 1 | La línea base ya no marca `verified_at`; se usa `NULL` hasta la reverificación real. Se unificó el literal `SIN VERIFICAR` (con espacio) y se migran filas antiguas. | `app/core/case_manager.py` | Prueba de regresión: tras la línea base, `verified_at = null` y `verificados = 0`; tras reverificar, `ÍNTEGRO` y `verificados = 1`. |
| 2 | Reparación automática de `workspace_dir`: si la ruta guardada no existe, se recalcula con `_workspace_path` dentro del proyecto actual, se actualiza SQLite y el JSON. | `app/core/case_manager.py`, `app/main.py` | Prueba de regresión: ruta obsoleta no creada; workspace, base de datos y JSON apuntan a la ruta nueva. |
| 3 | Si la reverificación final detecta archivos `ALTERADO`, se regeneran los hallazgos antes de generar gráficos, HTML y PDF. | `app/reports/report_builder.py` | Prueba de regresión: hallazgo obsoleto eliminado; aparece `INT-0001`; HTML y PDF contienen la alteración. |
| 4 | Se recreó el `.venv` con Python 3.14.10, se instalaron las dependencias y se recompiló el ejecutable. | `.venv`, `Asher.exe` | `pip check` sin errores; auto-test profundo del ejecutable en verde. |

## 3. Evidencia de pruebas

| Prueba | Resultado |
|---|---|
| `python run.py --selftest --deep` | `ok: true`, sin errores; ExifTool 13.65; 4 gráficos; mapa GPS; PDF xhtml2pdf y ReportLab. |
| Script de regresión de los cuatro fixes | Todos los asserts pasaron. |
| `Asher.exe --selftest --deep` (binario final) | `ok: true`, `errors: []`, `problems: []`. |
| Recorrido de la GUI (código fuente) | Caso creado, evidencia cargada, línea base con `Verificados = 0`, reverificación íntegra y detección de archivo alterado. |

Métricas del auto-test del ejecutable final:

- Integridad: 1 archivo íntegro, 0 alterados.
- Sin errores de análisis.
- 4 gráficos generados.
- Mapa GPS generado.
- PDF xhtml2pdf: 235 676 bytes, sin errores.
- PDF ReportLab: 214 371 bytes.
- ExifTool 13.65 detectado.
- `frozen: true`.

Los JSON completos están en `docs/auditoria/`:

- `asher_selftest_exe_20261214.json`
- `asher_selftest_source_20261214.json`

### Verificación de interfaz

El ejecutable se abrió en una sesión de escritorio y la ventana principal respondió
correctamente; la captura está en
`docs/auditoria/gui_exe_inicio_20261214.png`. Para no tocar `asher_data/` del
proyecto, la prueba usó un directorio temporal mediante `ASHER_DATA_DIR`.

El flujo de caso y línea base se recorrió con la misma GUI de Tk:

- Caso creado con el formulario real.
- Evidencia de prueba cargada (1 archivo).
- Tras «Calcular línea base»: **Con línea base = 1**, **Verificados = 0**,
  **Íntegros = 0**, **Alterados = 0**; estado en base de datos
  `SIN VERIFICAR` y `verified_at = null`.
- Tras la primera reverificación: **Verificados = 1**, **Íntegros = 1**,
  **Alterados = 0**.
- Tras alterar el archivo y reverificar: **Verificados = 1**,
  **Íntegros = 0**, **Alterados = 1**.

La captura de la Etapa 3 posterior a la línea base está en
`docs/auditoria/gui_stage3_post_baseline_20261214.png`.

## 4. Reproducibilidad

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
.\build_exe.ps1
```

Para ejecutar desde código fuente:

```powershell
.\.venv\Scripts\Activate.ps1
python run.py
```

Para ejecutar el binario final:

```powershell
.\Asher.exe
```

## 5. Defensa oral: puntos clave

1. **Línea base correcta.** `verified_at` se guarda en `NULL` al crear la línea
   base. El contador “Verificados” permanece en 0 hasta que se ejecuta una
   reverificación real. El estado sin verificar usa `SIN VERIFICAR` con espacio.
2. **Portabilidad del workspace.** Si el caso se abre en otro equipo y la ruta
   guardada no existe, Asher recalcula la carpeta dentro del proyecto actual y
   actualiza la base de datos y el JSON. No crea rutas de otras máquinas.
3. **Coherencia del informe.** La Etapa 6 reverifica antes de emitir el
   documento. Si encuentra un archivo `ALTERADO`, regenera los hallazgos para
   que la Sección 7, el HTML y el PDF coincidan con la Sección 3.
4. **Entorno y binario.** El `.venv` se recreó con Python 3.14.10 y las
   dependencias de `requirements.txt`; el `.exe` se recompiló con PyInstaller
   6.22.3. El ejecutable es independiente del `.venv`; el código fuente se
   reproduce con `python run.py`.

## 6. Paquete de entrega

El paquete limpio excluye `.venv/`, `build/`, `dist/`, `asher_data/`,
`__pycache__/` y archivos `*.pyc`. Incluye el ejecutable, el código fuente, los
manuales, las capturas y este anexo. La entrega final del 15 de diciembre añade
`docs/CONFIGURACION_Y_DEMOSTRACION.md` (y sus versiones HTML/PDF),
`docs/demo/` con las capturas y el informe del caso `DEMO-2026-001`, y
`evidence_samples/demo/` con cuatro JPEG de práctica y `SOURCES.md`.

El `SHA256SUMS.txt` interno del ZIP incluye el hash de `Asher.exe` y de los
demás archivos entregados. El hash del ZIP se registra en el `SHA256SUMS.txt` de
la raíz del proyecto, junto con el del ejecutable.

Verificación:

```powershell
Get-FileHash .\Asher.exe -Algorithm SHA256
Get-FileHash .\Asher_Entrega_Final_20261215.zip -Algorithm SHA256
```

## 7. Limitaciones declaradas

Asher analiza los archivos tal como se cargan: no adquiere una imagen forense
del disco, no decodifica audio y no firma una cadena de custodia. ELA, pHash y la
comparación de miniaturas son indicios técnicos, no pruebas concluyentes. Estas
limitaciones están documentadas en el README y en el informe de cumplimiento.
