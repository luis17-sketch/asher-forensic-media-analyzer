# Política de Seguridad

## Versiones soportadas

| Versión | Soportada |
|---|---|
| `1.0.x` | ✅ Sí |

## Principios de seguridad y manejo forense

Asher Forensic Media Analyzer está diseñado bajo principios defensivos para análisis forense de archivos multimedia:

1. **Lectura no destructiva de la evidencia:** los archivos aportados nunca se modifican en sitio; todos los artefactos derivados (miniaturas, ELA, gráficos, mapas e informes) se escriben en un espacio de trabajo aislado (`asher_data/workspace/` o `ASHER_DATA_DIR`).
2. **Línea base criptográfica inmutable:** los registros iniciales MD5, SHA-1 y SHA-256 son de solo inserción (`insert-only`), con separación estricta entre línea base (`SIN VERIFICAR`) y reverificación (`ÍNTEGRO` / `ALTERADO`).
3. **Verificación de binarios:** cada publicación en [GitHub Releases](https://github.com/luis17-sketch/asher-forensic-media-analyzer/releases) incluye `SHA256SUMS.txt` para validar la integridad del ejecutable `Asher.exe` antes de ejecutarlo.
4. **Aislamiento de subprocesos:** ExifTool se invoca mediante listas de argumentos sin interpolación de shell (`shell=False`) y con tiempos de espera acotados.

## Cómo reportar una vulnerabilidad

Si detecta una vulnerabilidad de seguridad (por ejemplo, inyección a través de metadatos malformados en plantillas HTML/PDF, recorrido de rutas en nombres de archivos o corrupción de integridad):

- **No** publique datos sensibles ni evidencia real en Issues públicos.
- Utilice la pestaña [**Security → Report a vulnerability**](https://github.com/luis17-sketch/asher-forensic-media-analyzer/security/advisories/new) de GitHub (Private Vulnerability Reporting) o abra un Issue técnico mínimo sin cargas útiles explotables indicando versión, sistema operativo y pasos de reproducción con archivos sintéticos.
- Incluya el hash SHA-256 del binario o el commit exacto evaluado.
