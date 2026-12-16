## Resumen
Describe brevemente el problema o funcionalidad y los módulos modificados.

## Lista de verificación de confiabilidad
- [ ] El cambio no modifica archivos de evidencia originales (solo lectura).
- [ ] `python -m unittest discover -s tests -v` pasa sin errores.
- [ ] `python run.py --selftest --deep "$env:TEMP\asher_selftest.json"` devuelve `"ok": true`.
- [ ] No se incluyeron archivos locales (`asher_data/`, `.venv/`, `build/`, `dist/`) ni evidencia privada.
