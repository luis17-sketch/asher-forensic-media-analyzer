# Evidencia de práctica

Esta carpeta está reservada para archivos de práctica controlados. No se debe
utilizar evidencia real de un caso sin autorización, cadena de custodia y una
copia de trabajo forense.

## Formatos admitidos

- Imágenes: JPG, JPEG, PNG, TIFF, WEBP.
- Video: MP4, MOV, AVI.

## Cómo preparar una práctica

1. Copie una imagen o video de prueba en esta carpeta.
2. Abra Asher, cree un caso y cargue la evidencia con **Agregar archivos** o
   **Escanear carpeta**.
3. Calcule la línea base en la Etapa 3 y ejecute el análisis técnico.
4. Genere hallazgos, revise el mapa y emita el informe HTML/PDF.

## Muestras incluidas para la demostración

La carpeta `demo/` contiene cuatro archivos JPEG pequeños para reproducir el
caso `DEMO-2026-001` que se documenta en
`docs/CONFIGURACION_Y_DEMOSTRACION.md`:

- `km_saeule_althornbach_2.jpg`: fotografía original con GPS.
- `km_saeule_niederhausen_1.jpg`: segunda fotografía original con GPS.
- `km_saeule_althornbach_2_copia_exacta.jpg`: copia byte a byte de la primera
  fotografía, para probar duplicados exactos.
- `km_saeule_althornbach_2_datos_anexados.jpg`: derivado de la primera
  fotografía con 52 bytes ASCII añadidos después del marcador EOI, para probar
  la regla de datos anexados. No cambia la imagen visible.

Las dos fotografías originales provienen de Wikimedia Commons y se distribuyen
con licencia **CC BY-SA 4.0**. La autoría, los enlaces, la licencia y los hashes
están en `demo/SOURCES.md`. Las copias y el derivado se distribuyen bajo la
misma licencia.

El `.gitignore` excluye el contenido general de `evidence_samples/`, pero deja
incluida expresamente la carpeta `demo/` para que la evidencia de práctica
pueda publicarse con el proyecto.
