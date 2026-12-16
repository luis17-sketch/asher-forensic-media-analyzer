# Manual de usuario — Asher Forensic Media Analyzer

Este manual explica el uso de las seis etapas de Asher, la interpretación de sus
resultados y las buenas prácticas para documentar un análisis pericial de
imágenes y archivos multimedia.

> **Importante:** utilice Asher únicamente sobre copias de trabajo autorizadas.
> Preserve el soporte original y documente la cadena de custodia antes de cargar
> cualquier archivo.

---

## 1. Visión general

La ventana principal se divide en:

- **Barra lateral:** identidad de la aplicación, flujo de seis etapas, estado de
  ExifTool y botones para seleccionar o volver a buscar el motor.
- **Barra superior:** caso activo, investigador, contadores de evidencia,
  analizados y hallazgos, nivel de riesgo, botón **Actualizar** y **Carpeta del
  caso**.
- **Área de trabajo:** contenido de la etapa seleccionada.
- **Barra de estado:** mensajes, progreso, porcentaje y botón **Cancelar**.

Las etapas se habilitan a medida que se completa la anterior. Si intenta avanzar
sin cumplir un requisito, Asher muestra un aviso y mantiene el foco en la etapa
pendiente.

Atajos de teclado:

| Atajo | Acción |
|---|---|
| `Ctrl+O` | Agregar archivos de evidencia. |
| `Ctrl+R` / `F5` | Actualizar el estado desde la base de datos. |
| `Ctrl+Q` | Cerrar la aplicación. |

---

## 2. Etapa 01 — Gestión del caso

### Campos

| Campo | Obligatorio | Descripción |
|---|---|---|
| Número de caso | Sí | Identificador único. Ej.: `CASO-2026-001`. |
| Nombre del caso | Sí | Descripción breve del expediente. |
| Investigador responsable | Sí | Nombre y cargo. |
| Fecha y hora de análisis | Sí | Editable; **Ahora** inserta la fecha local actual. |
| Tipo de evidencia | No | Por defecto `Imágenes Digitales y Archivos Multimedia`. |
| Descripción del caso | No | Contexto, hipótesis y alcance. |
| Observaciones | No | Notas de cadena de custodia, limitaciones o acuerdos. |

### Acciones

- **Crear caso:** guarda el expediente en SQLite y en JSON.
- **Nuevo / limpiar:** prepara el formulario para un caso nuevo.
- **Importar JSON:** incorpora un expediente exportado previamente.
- **Exportar JSON:** genera una copia portable con todos los registros.
- **Cargar caso seleccionado:** abre un caso del historial (doble clic en la fila).

### Buenas prácticas

- Use un número de caso único y coherente con el expediente institucional.
- Registre el investigador y la fecha real de análisis, no la de creación del
  archivo.
- Documente en observaciones cualquier incidencia de adquisición.

---

## 3. Etapa 02 — Carga de evidencia

### Formatos admitidos

- **Imágenes:** JPG, JPEG, PNG, TIFF, WEBP.
- **Video:** MP4, MOV, AVI.

### Cómo cargar

1. **Agregar archivos:** selección múltiple de archivos.
2. **Escanear carpeta:** recorre una carpeta y agrega los formatos admitidos.
3. **Verificar Magic Bytes:** vuelve a validar la firma binaria de los archivos
   registrados.
4. **Quitar seleccionada** o **Limpiar evidencia:** administra el lote.

### Columnas de la tabla

| Columna | Significado |
|---|---|
| Archivo | Nombre del archivo. |
| Ruta completa | Ruta absoluta registrada. |
| Bytes exactos | Tamaño en bytes. |
| KB / MB | Equivalencias legibles. |
| Creado (B) / Modificado (M) / Accedido (A) | Fechas MACB del sistema de archivos. |
| Magic Bytes | Tipo binario detectado por la cabecera. |
| Extensión | Indica si la firma coincide con la extensión. |

El panel **Detalle de la evidencia** muestra además el tipo declarado, la firma
hexadecimal, la validación y la semántica MACB. Use **Abrir archivo** o **Ver en
carpeta** para inspeccionar la evidencia sin modificarla.

### Advertencias

- Las fechas MACB pueden ser alteradas por copias, sistemas de archivos o
  herramientas; no son prueba absoluta de la fecha de captura.
- Un archivo con extensión `.jpg` y firma PNG es un indicio de renombrado o
  camuflaje; Asher lo marca como `MAG-*` en la Etapa 5.
- No agregue el mismo archivo dos veces con nombres distintos: la Etapa 5
  detectará duplicados exactos por SHA-256.

---

## 4. Etapa 03 — Integridad criptográfica

### Cálculo de la línea base

Pulse **Calcular línea base**. Asher calcula en una sola lectura:

- MD5.
- SHA-1.
- SHA-256.

Los valores se registran como **línea base inmutable**. Una vez creada, no se
sobrescribe; si necesita una nueva referencia, cree otro caso o documente la
excepción.

### Reverificación

- **Reverificar todo el caso:** recalcula todos los hashes y compara con la línea
  base.
- **Verificar seleccionada:** solo la fila elegida.
- **Exportar CSV:** guarda la tabla de integridad.

Estados posibles:

| Estado | Significado |
|---|---|
| `ÍNTEGRO` | Los tres hashes coinciden con la línea base. |
| `ALTERADO` | Al menos un hash difiere. |
| `ARCHIVO NO ENCONTRADO` | La ruta ya no existe. |
| `ERROR DE LECTURA` | El archivo no pudo leerse completo. |
| `SIN LÍNEA BASE` | Aún no se calculó la referencia. |

El resultado final aparece en la banda superior de la etapa. La Etapa 6 vuelve a
verificar automáticamente antes de emitir el informe.

### Buenas prácticas

- Calcule la línea base inmediatamente después de cargar la evidencia.
- No modifique ni mueva los archivos durante el análisis.
- Documente cualquier estado `ALTERADO` antes de continuar.
- Conserve el CSV de integridad como anexo.

---

## 5. Etapa 04 — Metadatos y detección de manipulación

### Motor ExifTool

La banda **MOTOR** muestra la versión y el origen:

- Ruta manual.
- Variable `ASHER_EXIFTOOL`.
- Carpeta `bin/`.
- Raíz del proyecto.
- `PATH` del sistema.

Use **Seleccionar exiftool.exe** o **Volver a buscar** si cambia de equipo. Si
ExifTool no está disponible, Asher usa Pillow y registra un hallazgo `META-*`.

### Análisis

- **Analizar lote completo:** procesa toda la evidencia registrada.
- **Analizar seleccionada:** procesa la fila elegida.
- **Abrir artefactos:** abre la carpeta del caso con ELA, miniaturas, metadatos y
  fotogramas.

Durante el análisis se generan:

- Metadatos normalizados y salida ExifTool original.
- Mapa ELA al 90 % para imágenes (`ela_<archivo>.png`).
- Miniatura EXIF incrustada, si existe.
- pHash y comparación original/miniatura.
- Fotogramas representativos para video.
- Comprobación de datos después del EOF.

### Pestañas de resultado

1. **Metadatos:** tabla filtrable de etiquetas normalizadas.
2. **ExifTool original:** salida JSON completa con grupos.
3. **Comparación visual:** original, miniatura EXIF y mapa ELA.
4. **Detalle técnico:** pHash, EOF, miniaturas, video y advertencias.

### Cómo interpretar

- **ELA:** las zonas brillantes indican mayor error de recompresión. Una
  puntuación alta es un indicio, no una prueba de edición.
- **Miniatura EXIF:** si difiere del original, puede haber recorte, rotación o
  reemplazo de la miniatura.
- **pHash:** distancias Hamming ≤ 5 sugieren duplicados visuales.
- **EOF:** bytes después del cierre lógico pueden contener datos anexados,
  firmas de archivos o relleno.
- **Software:** nombres como Photoshop, GIMP, Canva o Snapseed indican
  procesamiento posterior a la captura.

Haga clic en cualquier panel de imagen para abrir el visor con zoom, ajuste y
desplazamiento.

---

## 6. Etapa 05 — Hallazgos y dashboard forense

### Generación

Pulse **Generar hallazgos y dashboard**. Asher evalúa las reglas, guarda
`findings.json`, `dashboard.json` y `exports/hallazgos.csv`, y actualiza la
interfaz.

### Tarjetas

- **Hallazgos:** total.
- **Críticos:** severidad `CRÍTICA`.
- **Alta severidad:** severidad `ALTA`.
- **Archivos afectados:** evidencia con al menos un hallazgo.
- **Puntos GPS:** coordenadas disponibles.

### Tabla de hallazgos

| Columna | Contenido |
|---|---|
| Severidad | `CRÍTICA`, `ALTA`, `MEDIA` o `INFO`. |
| Código | Identificador de la regla (`MAG-0001`, `EOF-0002`, etc.). |
| Categoría | Integridad, Autenticidad, Metadatos, etc. |
| Hallazgo | Título corto. |
| Evidencia | Archivo relacionado. |

Seleccione una fila y pulse **Ver detalle** (o doble clic) para leer descripción,
detalle técnico y recomendación.

### Dashboard

- **Distribución por severidad.**
- **Dispositivos identificados.**
- **Línea de tiempo de captura.**
- **Estado de integridad.**

Cada gráfico puede abrirse en tamaño completo. El botón **Abrir gráficos** lleva a
la carpeta `charts/`.

### Conclusiones

La pestaña **Conclusiones** redacta conclusiones dinámicas a partir de:

- Número y severidad de hallazgos.
- Estado de integridad.
- Dispositivos y software detectados.
- Presencia de GPS y duplicados.
- Cobertura de metadatos.

### Duplicados

- **Exactos:** mismo SHA-256.
- **Visuales:** pHash con distancia Hamming ≤ 5.

### Mapa GPS

Si hay coordenadas, **Abrir mapa GPS** abre el HTML de Folium con marcadores y
popups. El mapa también se incorpora al informe.

### Exportación

**Exportar CSV** genera `exports/hallazgos.csv` con todas las columnas útiles para
análisis externo.

---

## 7. Etapa 06 — Informe pericial

### Configuración

| Opción | Descripción |
|---|---|
| Carpeta de salida | Destino de HTML, PDF y manifiesto. |
| Incluir evidencia gráfica | Añade original, miniatura EXIF y ELA al informe. |
| Motor PDF | `auto`, `xhtml2pdf` o `reportlab`. |
| Abrir el PDF automáticamente | Abre el PDF al finalizar. |

Pulse **Reverificar y generar informe**. Asher:

1. Recalcula la integridad y compara con la línea base.
2. Recupera evidencia, análisis, hallazgos y conclusiones.
3. Genera gráficos y mapa.
4. Prepara la evidencia visual priorizando hallazgos graves.
5. Renderiza HTML autocontenido.
6. Genera el PDF con el motor elegido.
7. Escribe un manifiesto con hashes y rutas.

### Historial

La tabla **Historial de informes** muestra fecha, motor, tamaño HTML, tamaño PDF y
estado. Seleccione un informe para:

- **Abrir HTML.**
- **Abrir PDF.**
- **Manifiesto.**
- **Carpeta.**

### Secciones del informe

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

### Recomendaciones

- Revise el HTML antes de entregar el PDF.
- Verifique que la integridad final sea `ÍNTEGRO`.
- Conserve el manifiesto junto al informe.
- Firme o resguarde los entregables según el procedimiento institucional.
- No edite el HTML/PDF después de emitido; si necesita cambios, genere una nueva
  versión.

---

## 8. Interpretación de hallazgos

| Severidad | Uso recomendado |
|---|---|
| `CRÍTICA` | Requiere atención inmediata y documentación reforzada. |
| `ALTA` | Indicio relevante que debe corroborarse. |
| `MEDIA` | Anomalía contextual o cobertura limitada. |
| `INFO` | Dato útil, duplicado, miniatura o metodología. |

Recuerde:

- Un hallazgo automático **no es una conclusión judicial**.
- ELA y pHash son heurísticas.
- La ausencia de hallazgos no demuestra autenticidad.
- La integridad confirma coincidencia con la línea base, no la veracidad del
  contenido.
- Los metadatos pueden ser editados, eliminados o falsificados.

---

## 9. Preguntas frecuentes

**¿Puedo analizar un video?**
Sí. Se admiten MP4, MOV y AVI. Se extraen fotogramas, pHash y se revisa la
estructura ISO-BMFF/RIFF. No se analiza audio.

**¿Qué pasa si no tengo ExifTool?**
Asher usa Pillow y lo advierte con `META-*`. La cobertura de MakerNotes, XMP/IPTC
y QuickTime será incompleta.

**¿Dónde están los archivos generados?**
En `asher_data/workspace/<caso>_<id>/` y en la carpeta de salida del informe.

**¿Puedo mover la carpeta del proyecto?**
Sí, pero actualice la ruta de ExifTool si la guardó de forma manual.

**¿Puedo trabajar con varios casos?**
Sí. Cada caso tiene su propio espacio de trabajo y línea base.

**¿Cómo respaldo un caso?**
Use **Exportar JSON** en la Etapa 1 y copie la carpeta del caso en
`asher_data/workspace/`.

**¿Por qué un archivo aparece como duplicado visual?**
Porque su pHash está a distancia Hamming ≤ 5 de otro archivo. Puede deberse a
redimensión, recompresión o recorte leve.

**¿Por qué el mapa está vacío?**
Porque ninguna evidencia contiene coordenadas GPS. El mapa solo se genera cuando
hay latitud y longitud.

**¿Puedo cancelar un análisis largo?**
Sí. Use **Cancelar** en la barra de estado. Los resultados parciales se descartan
de forma segura.

---

## 10. Buenas prácticas y ética

- Trabaje sobre copias forenses verificadas.
- Documente la cadena de custodia.
- No modifique la evidencia original.
- Registre la versión de Asher y de ExifTool usada.
- Conserve los hashes y manifiestos.
- Diferencie hechos, indicios e interpretaciones.
- Respete la privacidad de las personas y la normativa aplicable.
- Valide los hallazgos con otras herramientas cuando el caso lo requiera.
- No utilice Asher para vigilancia no autorizada ni para analizar material sin
  consentimiento o base legal.
