---
name: Reporte de error (Bug)
about: Informa un fallo reproducible en el análisis, integridad, interfaz o informes
title: "[BUG] "
labels: ["bug"]
assignees: []
---

> **Importante:** No adjuntes evidencia real ni datos personales sensibles. Usa archivos sintéticos o los de `evidence_samples/demo/`.

## Descripción del problema
Explica de forma clara qué ocurrió y qué resultado esperabas.

## Entorno
- Versión de Asher (`python run.py --version` o Release):
- Modo de ejecución (`python run.py` / `Asher.exe`):
- Sistema operativo (ej. Windows 11 24H2):
- Versión de Python y ExifTool:

## Pasos para reproducir
1.
2.
3.

## Salida del auto-test o registro (opcional)
```powershell
python run.py --selftest --deep "$env:TEMP\asher_selftest.json"
```
