# Guía de Contribución

Gracias por tu interés en mejorar **Asher Forensic Media Analyzer**. Para mantener la confiabilidad forense y la reproducibilidad de la herramienta, toda contribución debe respetar las reglas siguientes.

## Reglas fundamentales de confiabilidad forense

1. **Nunca modificar la evidencia de entrada:** cualquier análisis nuevo debe abrir los archivos de evidencia en modo de solo lectura y escribir artefactos únicamente dentro del `workspace` del caso.
2. **Separar hechos de heurísticas:** los hashes criptográficos y las firmas binarias son hechos verificables; técnicas como ELA, pHash o anomalías de fechas deben documentarse y reportarse siempre como *indicios técnicos*, nunca como prueba concluyente de manipulación maliciosa.
3. **Preservar la inmutabilidad de la línea base:** `compute_baselines` no debe marcar archivos como verificados (`verified_at` permanece `NULL` y el estado `SIN VERIFICAR` hasta ejecutar una reverificación explícita).
4. **Sin evidencia privada:** cualquier archivo multimedia agregado a `evidence_samples/` o `tests/` debe ser sintético o contar con licencia libre explícita y verificable documentada en `SOURCES.md`.

## Configuración del entorno de desarrollo

```powershell
git clone https://github.com/luis17-sketch/asher-forensic-media-analyzer.git
cd asher-forensic-media-analyzer
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

*(Opcional)* Coloque `exiftool.exe` y `exiftool_files/` dentro de `bin/` para habilitar la extracción extendida de metadatos.

## Verificación obligatoria antes de abrir un Pull Request

Ejecute tanto el auto-test profundo como la suite de pruebas de regresión usando un directorio temporal:

```powershell
python run.py --selftest --deep "$env:TEMP\asher_selftest.json"
python -m unittest discover -s tests -v
```

Ambas ejecuciones deben finalizar con código `0` y `"ok": true`.

## Flujo de Pull Request

1. Cree una rama descriptiva (`fix/nombre-corto` o `feat/nombre-corto`).
2. Añada o actualice pruebas en `tests/` que cubran el cambio.
3. Verifique que no se hayan incluido carpetas locales (`asher_data/`, `.venv/`, `build/`, `dist/`).
4. Describa claramente en el PR el problema, la causa raíz y cómo se verificó.
