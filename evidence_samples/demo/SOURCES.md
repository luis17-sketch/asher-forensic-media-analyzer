# Fuentes y licencias de la evidencia de demostración

**Caso:** `DEMO-2026-001`  
**Uso:** evidencia de práctica para la demostración de Asher. No corresponde a
un caso real ni a una cadena de custodia oficial.

## 1. Fotografías originales

### 1.1. Althornbach, Bayrische Kilometersäule (2)

| Campo | Valor |
|---|---|
| Archivo local | `km_saeule_althornbach_2.jpg` |
| Autor | Manfred Schröter, Berga |
| Fuente | Wikimedia Commons |
| Página del archivo | <https://commons.wikimedia.org/wiki/File%3AAlthornbach%2C_Bayrische_Kilometers%C3%A4ule_%282%29.jpg> |
| Archivo original | <https://upload.wikimedia.org/wikipedia/commons/9/9c/Althornbach%2C_Bayrische_Kilometers%C3%A4ule_%282%29.jpg> |
| Licencia | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0) |
| Atribución requerida | Manfred Schröter, Berga, CC BY-SA 4.0, vía Wikimedia Commons |
| Cámara | Garmin Oregon 550t |
| Fecha EXIF | 2026-04-10 13:35:26 |
| GPS | 49.2052044, 7.3730959; altitud 238.37 m |
| Tamaño | 574 093 bytes |
| SHA-256 | `100B3831222A0176C20F4CB80285BCD9E6C14B106ED1206C0F00E83B2DDBA48D` |

### 1.2. Niederhausen (Winterbach), Bayrische Kilometersäule (1)

| Campo | Valor |
|---|---|
| Archivo local | `km_saeule_niederhausen_1.jpg` |
| Autor | Manfred Schröter, Berga |
| Fuente | Wikimedia Commons |
| Página del archivo | <https://commons.wikimedia.org/wiki/File%3ANiederhausen_%28Winterbach%29%2C_Bayrische_Kilometers%C3%A4ule_%281%29.jpg> |
| Archivo original | <https://upload.wikimedia.org/wikipedia/commons/6/60/Niederhausen_%28Winterbach%29%2C_Bayrische_Kilometers%C3%A4ule_%281%29.jpg> |
| Licencia | [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0) |
| Atribución requerida | Manfred Schröter, Berga, CC BY-SA 4.0, vía Wikimedia Commons |
| Cámara | Garmin Oregon 550t |
| Fecha EXIF | 2026-04-10 15:57:21 |
| GPS | 49.2970965, 7.4654940; altitud 251.73 m |
| Tamaño | 598 818 bytes |
| SHA-256 | `FB290A15AE24C721533AF298D8A52D9912B4D7F8E1851EB79A2091033C6C0615` |

## 2. Copias y derivados de práctica

### 2.1. Copia exacta

| Campo | Valor |
|---|---|
| Archivo local | `km_saeule_althornbach_2_copia_exacta.jpg` |
| Origen | Copia byte a byte de `km_saeule_althornbach_2.jpg` |
| Licencia | CC BY-SA 4.0, igual que el original |
| Tamaño | 574 093 bytes |
| SHA-256 | `100B3831222A0176C20F4CB80285BCD9E6C14B106ED1206C0F00E83B2DDBA48D` |

Esta copia conserva el mismo SHA-256 que el original y se usa para comprobar la
detección de duplicados exactos.

### 2.2. Copia con datos anexados después del EOF

| Campo | Valor |
|---|---|
| Archivo local | `km_saeule_althornbach_2_datos_anexados.jpg` |
| Origen | `km_saeule_althornbach_2.jpg` + 52 bytes ASCII después del marcador EOI |
| Texto añadido | `ASHER-DEMO-DATOS-ANEXADOS-DESPUES-DEL-EOF-20261214` (con saltos de línea) |
| Licencia | CC BY-SA 4.0, igual que el original |
| Tamaño | 574 145 bytes |
| SHA-256 | `D3313F7C3CB750E2D4BA53FFF9F13A5D12743A3FBD116DB6AE3C2F5B44CC8ECD` |

El derivado conserva la imagen visible y los metadatos originales. Los bytes
anexados son una manipulación **deliberada y documentada** para probar la regla
`EOF` de Asher; no forman parte de la fotografía original de Wikimedia Commons.

## 3. Captura de la fuente

La página de Wikimedia Commons del primer archivo se capturó para el documento:

- `docs/demo/fuentes/wikimedia_commons_althornbach.png`

La captura muestra el título del archivo, la fotografía y el enlace de descarga.
La licencia y la atribución se documentan en este archivo y en la sección de
anexos de `docs/CONFIGURACION_Y_DEMOSTRACION.md`.

## 4. Verificación de los archivos

Desde la raíz del proyecto:

```powershell
Get-ChildItem .\evidence_samples\demo -Filter *.jpg |
    Get-FileHash -Algorithm SHA256 |
    Format-Table -AutoSize
```

Los cuatro hashes deben coincidir con los valores de las tablas anteriores. La
copia exacta y el original comparten el mismo hash; el derivado con datos
anexados tiene un hash distinto.

## 5. Cumplimiento de la licencia

- Las fotografías originales no se modificaron.
- La copia exacta no es una adaptación; conserva la licencia original.
- El derivado con datos anexados es una adaptación distribuida bajo CC BY-SA 4.0.
- La atribución y el enlace a la licencia se mantienen en este archivo, en el
  documento de demostración y en los metadatos EXIF de las fotografías.
- El uso es académico y de práctica; no se atribuye a Asher la autoría de las
  fotografías.
