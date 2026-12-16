"""Motor de reglas, hallazgos, visualizaciones y conclusiones de Asher.

Las reglas son deterministas y trazables: cada hallazgo incluye código,
severidad, explicación técnica y recomendación. Las visualizaciones se generan
con Matplotlib (PNG) y el mapa de geolocalización con Folium (HTML interactivo).
"""

from __future__ import annotations

import csv
import html
import json
import logging
import math
import re
import threading
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Sequence

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from . import (
    atomic_write_json,
    format_datetime,
    human_size,
    parse_iso_datetime,
    safe_filename,
)
from .tamper_detector import find_duplicates

LOGGER = logging.getLogger(__name__)

SEVERITY_ORDER = ("CRÍTICA", "ALTA", "MEDIA", "INFO")
SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}
SEVERITY_COLORS = {
    "CRÍTICA": "#e11d48",
    "ALTA": "#f97316",
    "MEDIA": "#f59e0b",
    "INFO": "#0ea5e9",
}
EDITOR_PATTERNS = (
    "photoshop",
    "lightroom",
    "gimp",
    "canva",
    "snapseed",
    "picsart",
    "pixlr",
    "affinity",
    "paint.net",
    "paint shop",
    "photopea",
    "facetune",
    "vsco",
    "acdsee",
    "capture one",
    "darktable",
    "rawtherapee",
    "luminar",
    "topaz",
    "pixelmator",
    "photoscape",
    "meitu",
    "retouch",
    "editor",
    "photoroom",
    "remove.bg",
    "befunky",
    "fotor",
)
EDITOR_REGEX = re.compile("|".join(re.escape(pattern) for pattern in EDITOR_PATTERNS), re.IGNORECASE)
EXIF_GROUPS = {"EXIF", "XMP", "IPTC", "MakerNotes", "QuickTime", "Keys", "ItemList", "UserData"}


def _truncate(text: Any, limit: int = 500) -> str:
    value = str(text or "").strip()
    return value if len(value) <= limit else value[: limit - 3] + "..."


def _finding(
    severity: str,
    code: str,
    category: str,
    title: str,
    description: str,
    evidence: dict[str, Any] | None = None,
    technical_detail: str = "",
    recommendation: str = "",
) -> dict[str, Any]:
    return {
        "severity": severity if severity in SEVERITY_RANK else "INFO",
        "category": category,
        "code": code,
        "title": title,
        "description": description,
        "technical_detail": technical_detail,
        "recommendation": recommendation,
        "evidence_id": int(evidence["id"]) if evidence and evidence.get("id") is not None else None,
        "evidence_name": (evidence or {}).get("file_name", ""),
    }


def _metadata(analysis: dict[str, Any] | None) -> dict[str, Any]:
    if not analysis:
        return {}
    return analysis.get("metadata") or {}


def _artifact_name(evidence: dict[str, Any], code: str) -> str:
    return f"{code}-{int(evidence.get('id') or 0):04d}"


def generate_findings(
    case: dict[str, Any],
    evidence: Sequence[dict[str, Any]],
    analyses: dict[int, dict[str, Any]],
    integrity: Sequence[dict[str, Any]] | None = None,
    duplicates: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Evalúa todas las reglas forenses y devuelve hallazgos ordenados."""
    findings: list[dict[str, Any]] = []
    integrity = list(integrity or [])
    integrity_by_evidence = {int(item["evidence_id"]): item for item in integrity}

    for item in evidence:
        evidence_id = int(item["id"])
        analysis = analyses.get(evidence_id) or {}
        metadata = _metadata(analysis)
        suffix = f"{evidence_id:04d}"

        # -------------------------------------------------------------
        # Integridad
        # -------------------------------------------------------------
        integrity_item = integrity_by_evidence.get(evidence_id)
        status = (integrity_item or item).get("verification_status") or ""
        if status == "ALTERADO":
            findings.append(
                _finding(
                    "CRÍTICA",
                    f"INT-{suffix}",
                    "Integridad",
                    "Evidencia alterada respecto a la línea base",
                    f"El archivo «{item.get('file_name')}» no coincide con los hashes registrados "
                    "al inicio del análisis.",
                    item,
                    (integrity_item or item).get("verification_details", "Discrepancia criptográfica."),
                    "Detener el análisis, preservar una copia del estado actual y documentar la cadena de custodia.",
                )
            )
        elif status == "ARCHIVO NO ENCONTRADO":
            findings.append(
                _finding(
                    "ALTA",
                    f"INT-{suffix}",
                    "Integridad",
                    "Archivo de evidencia no localizado",
                    f"El archivo «{item.get('file_name')}» ya no se encuentra en la ruta registrada.",
                    item,
                    item.get("file_path", ""),
                    "Verificar la ubicación de la evidencia y evitar cualquier modificación del soporte original.",
                )
            )

        # -------------------------------------------------------------
        # Magic Bytes / extensión falsificada
        # -------------------------------------------------------------
        if not item.get("magic_match", True):
            findings.append(
                _finding(
                    "CRÍTICA",
                    f"MAG-{suffix}",
                    "Autenticidad",
                    "Extensión del archivo no coincide con su firma binaria",
                    f"El archivo «{item.get('file_name')}» declara ser {item.get('declared_type')} "
                    f"pero su cabecera binaria corresponde a {item.get('magic_type')}.",
                    item,
                    f"Firma hexadecimal: {item.get('magic_hex') or 'No disponible'}\n"
                    f"Extensión declarada: {item.get('extension')}\n"
                    f"Tipo detectado: {item.get('magic_type')}",
                    "Tratar el archivo como posiblemente camuflado; analizarlo como binario y verificar su procedencia.",
                )
            )

        # -------------------------------------------------------------
        # Datos después de EOF
        # -------------------------------------------------------------
        eof = analysis.get("eof") or {}
        if eof.get("suspicious") and (eof.get("meaningful") or eof.get("truncated")):
            has_payload = bool(eof.get("payload_signature"))
            severity = "CRÍTICA" if has_payload else "ALTA"
            findings.append(
                _finding(
                    severity,
                    f"EOF-{suffix}",
                    "Estructura binaria",
                    "Datos anexados después del marcador de fin de archivo",
                    f"Se detectaron {eof.get('trailing_bytes', 0)} bytes después del cierre lógico "
                    f"de «{item.get('file_name')}».",
                    item,
                    f"Marcador: {eof.get('eof_marker')}\n"
                    f"Bytes posteriores: {eof.get('trailing_bytes')} ({eof.get('trailing_human')})\n"
                    f"Contenido: {eof.get('content_kind') or 'desconocido'}\n"
                    f"Detalle: {eof.get('payload_detail') or eof.get('reason')}\n"
                    f"Hex inicial: {eof.get('hex_preview')}\n"
                    f"ASCII: {eof.get('ascii_preview')}",
                    "Extraer y analizar los bytes anexados en un entorno aislado; conservar copia forense del archivo original.",
                )
            )

        # -------------------------------------------------------------
        # GPS
        # -------------------------------------------------------------
        lat, lon = metadata.get("gps_lat"), metadata.get("gps_lon")
        if lat is not None and lon is not None:
            findings.append(
                _finding(
                    "CRÍTICA",
                    f"GPS-{suffix}",
                    "Geolocalización",
                    "Coordenadas GPS expuestas en los metadatos",
                    f"El archivo «{item.get('file_name')}» contiene coordenadas de captura "
                    f"({lat:.7f}, {lon:.7f}).",
                    item,
                    f"Latitud: {lat:.7f}\nLongitud: {lon:.7f}\n"
                    f"Altitud: {metadata.get('gps_altitude') if metadata.get('gps_altitude') is not None else 'No disponible'}\n"
                    f"Referencia: {metadata.get('gps_ref') or 'No disponible'}\n"
                    f"Fuente del dato: {metadata.get('gps_source') or 'No disponible'}\n"
                    f"Google Maps: {metadata.get('gps_maps_url')}\n"
                    f"OpenStreetMap: {metadata.get('gps_osm_url')}",
                    "Preservar la coordenada como dato sensible, verificar la ubicación con fuentes independientes y generar el mapa del caso.",
                )
            )

        # -------------------------------------------------------------
        # Software de edición
        # -------------------------------------------------------------
        software = str(metadata.get("software") or "").strip()
        if software and EDITOR_REGEX.search(software):
            findings.append(
                _finding(
                    "ALTA",
                    f"SW-{suffix}",
                    "Metadatos",
                    "Software de edición detectado en los metadatos",
                    f"El archivo «{item.get('file_name')}» registra el software «{software}», "
                    "lo que indica un procesamiento posterior a la captura.",
                    item,
                    f"Etiqueta Software: {software}\n"
                    f"Fabricante: {metadata.get('make') or 'No disponible'}\n"
                    f"Modelo: {metadata.get('model') or 'No disponible'}\n"
                    f"Fecha original: {metadata.get('datetime_original') or 'No disponible'}\n"
                    f"Fecha de modificación: {metadata.get('modify_date') or 'No disponible'}",
                    "Contrastar con el dispositivo de captura y solicitar el archivo original o la cadena de exportación.",
                )
            )

        # -------------------------------------------------------------
        # ELA
        # -------------------------------------------------------------
        ela = analysis.get("ela") or {}
        if ela.get("applicable"):
            score = float(ela.get("score") or 0.0)
            if score >= 60:
                findings.append(
                    _finding(
                        "ALTA",
                        f"ELA-{suffix}",
                        "Manipulación de imagen",
                        "Anomalía alta en Error Level Analysis (ELA)",
                        f"El mapa ELA de «{item.get('file_name')}» presenta una puntuación de {score:.1f}/100, "
                        "compatible con regiones recompressadas o editadas.",
                        item,
                        f"Puntuación ELA: {score:.2f}\n"
                        f"Media de diferencia: {ela.get('mean')}\n"
                        f"Percentil 95: {ela.get('p95')}\n"
                        f"Percentil 99: {ela.get('p99')}\n"
                        f"Máximo: {ela.get('max')}\n"
                        f"Proporción de píxeles > 30: {ela.get('high_ratio')}\n"
                        f"Mapa: {ela.get('path')}",
                        "Corroborar con inspección visual, miniatura EXIF y análisis de metadatos; ELA es un indicio, no una prueba concluyente.",
                    )
                )
            elif score >= 35:
                findings.append(
                    _finding(
                        "MEDIA",
                        f"ELA-{suffix}",
                        "Manipulación de imagen",
                        "Anomalía moderada en Error Level Analysis (ELA)",
                        f"El mapa ELA de «{item.get('file_name')}» presenta una puntuación de {score:.1f}/100.",
                        item,
                        f"Puntuación ELA: {score:.2f}; media={ela.get('mean')}; p99={ela.get('p99')}; "
                        f"máximo={ela.get('max')}; mapa={ela.get('path')}",
                        "Revisar las zonas resaltadas y contrastar con otras fuentes técnicas.",
                    )
                )

        # -------------------------------------------------------------
        # Discrepancia de fechas
        # -------------------------------------------------------------
        delta = metadata.get("datetime_delta_seconds")
        if delta is not None:
            try:
                delta_value = float(delta)
            except (TypeError, ValueError):
                delta_value = 0.0
            if abs(delta_value) > 60:
                direction = "posterior" if delta_value > 0 else "anterior"
                findings.append(
                    _finding(
                        "MEDIA",
                        f"DATE-{suffix}",
                        "Metadatos",
                        "Discrepancia entre fecha original y fecha de modificación",
                        f"En «{item.get('file_name')}» la fecha de modificación es {direction} "
                        f"a la fecha original por {_human_delta(abs(delta_value))}.",
                        item,
                        f"DateTimeOriginal: {metadata.get('datetime_original') or 'No disponible'}\n"
                        f"ModifyDate: {metadata.get('modify_date') or 'No disponible'}\n"
                        f"Diferencia: {delta_value:.0f} segundos\n"
                        f"Software: {software or 'No disponible'}",
                        "Verificar si la diferencia se explica por zona horaria, exportación o edición.",
                    )
                )

        # -------------------------------------------------------------
        # Ausencia de metadatos EXIF
        # -------------------------------------------------------------
        if analysis.get("media_kind") == "image" or item.get("media_kind") == "image":
            groups = set(metadata.get("groups") or [])
            has_device_data = bool(
                metadata.get("make")
                or metadata.get("model")
                or metadata.get("datetime_original")
                or metadata.get("gps_lat") is not None
            )
            has_exif_group = bool(groups & EXIF_GROUPS)
            if not has_device_data and (not has_exif_group or int(metadata.get("tag_count") or 0) < 5):
                findings.append(
                    _finding(
                        "MEDIA",
                        f"EXIF-{suffix}",
                        "Metadatos",
                        "Ausencia de metadatos EXIF de captura",
                        f"«{item.get('file_name')}» no conserva fabricante, modelo, fecha original ni GPS. "
                        "Es un patrón frecuente en archivos descargados de redes sociales o mensajería.",
                        item,
                        f"Etiquetas extraídas: {metadata.get('tag_count', 0)}\n"
                        f"Grupos: {', '.join(sorted(groups)) or 'ninguno'}\n"
                        f"Método: {analysis.get('method') or 'No disponible'}\n"
                        f"Advertencia: {', '.join(analysis.get('metadata_warnings') or []) or 'ninguna'}",
                        "Solicitar el archivo original al dispositivo o a la fuente de origen; no asumir la fecha de captura.",
                    )
                )

        # -------------------------------------------------------------
        # Miniaturas y comparación
        # -------------------------------------------------------------
        thumbnail = analysis.get("thumbnail") or {}
        if thumbnail.get("found"):
            comparison = thumbnail.get("comparison") or {}
            findings.append(
                _finding(
                    "INFO",
                    f"THUMB-{suffix}",
                    "Evidencia gráfica",
                    "Miniatura EXIF incrustada extraída",
                    f"Se recuperó la miniatura EXIF de «{item.get('file_name')}» "
                    f"({thumbnail.get('width')}x{thumbnail.get('height')} px).",
                    item,
                    f"Etiqueta de origen: {thumbnail.get('source_tag')}\n"
                    f"Dimensiones de miniatura: {thumbnail.get('width')}x{thumbnail.get('height')}\n"
                    f"Dimensiones originales: {comparison.get('original_dimensions') or 'No disponible'}\n"
                    f"Distancia pHash original/miniatura: {comparison.get('phash_distance') if comparison.get('phash_distance') is not None else 'No disponible'}\n"
                    f"Comparación: {comparison.get('note') or 'No disponible'}",
                    "Conservar la miniatura como evidencia derivada y compararla visualmente con la imagen original.",
                )
            )
            if comparison.get("inconsistent"):
                findings.append(
                    _finding(
                        "ALTA",
                        f"THUMB-DIFF-{suffix}",
                        "Manipulación de imagen",
                        "Miniatura EXIF inconsistente con la imagen original",
                        f"La miniatura incrustada de «{item.get('file_name')}» difiere del original "
                        f"(distancia pHash {comparison.get('phash_distance')}, "
                        f"variación de proporción {comparison.get('aspect_delta_percent')} %).",
                        item,
                        f"{comparison.get('note')}\n"
                        f"Original: {comparison.get('original_dimensions')}; miniatura: {comparison.get('thumbnail_dimensions')}\n"
                        f"Distancia de color: {comparison.get('color_distance')}",
                        "Revisar recortes, rotaciones o reemplazo de la miniatura; obtener el archivo original.",
                    )
                )
            elif comparison.get("level") == "DIFERENCIA MODERADA":
                findings.append(
                    _finding(
                        "MEDIA",
                        f"THUMB-DIFF-{suffix}",
                        "Manipulación de imagen",
                        "Diferencia moderada entre miniatura EXIF y original",
                        f"La miniatura de «{item.get('file_name')}» presenta diferencias moderadas con el original.",
                        item,
                        comparison.get("note", ""),
                        "Contrastar visualmente la miniatura y la imagen para descartar recortes o procesamiento.",
                    )
                )

        # -------------------------------------------------------------
        # Extracción limitada / metadatos no disponibles
        # -------------------------------------------------------------
        if analysis.get("method", "").startswith("Pillow"):
            findings.append(
                _finding(
                    "INFO",
                    f"META-{suffix}",
                    "Metodología",
                    "Extracción de metadatos en modo limitado",
                    f"«{item.get('file_name')}» se analizó con el respaldo Pillow porque ExifTool no estaba disponible "
                    "o falló para ese archivo.",
                    item,
                    f"Motivo: {analysis.get('exiftool_error', '') or 'ExifTool no disponible'}\n"
                    "El respaldo no cubre MakerNotes, XMP/IPTC completos ni metadatos QuickTime.",
                    "Instalar ExifTool y repetir el análisis para obtener cobertura forense completa.",
                )
            )

    # -----------------------------------------------------------------
    # Duplicados
    # -----------------------------------------------------------------
    duplicates = duplicates or {}
    for index, group in enumerate(duplicates.get("exact", []), start=1):
        names = [item["name"] for item in group.get("files", [])]
        findings.append(
            _finding(
                "INFO",
                f"DUP-E-{index:02d}",
                "Duplicados",
                "Duplicado exacto detectado en el lote",
                f"{len(names)} archivos comparten el mismo SHA-256: {', '.join(names)}.",
                None,
                f"SHA-256: {group.get('sha256')}\nArchivos: {', '.join(names)}",
                "Conservar una sola copia como referencia y documentar la relación entre los archivos.",
            )
        )
    for index, group in enumerate(duplicates.get("visual", []), start=1):
        names = [item["name"] for item in group.get("files", [])]
        findings.append(
            _finding(
                "INFO",
                f"DUP-V-{index:02d}",
                "Duplicados",
                "Duplicado visual o redimensionado detectado",
                f"{len(names)} archivos son visualmente similares (pHash, distancia máxima "
                f"{group.get('max_distance')}): {', '.join(names)}.",
                None,
                f"Umbral de Hamming: {duplicates.get('threshold')}\n"
                f"Distancia mínima: {group.get('min_distance')}; máxima: {group.get('max_distance')}\n"
                f"Archivos: {', '.join(names)}",
                "Determinar si la similitud corresponde a una copia, una versión redimensionada o una edición.",
            )
        )

    findings.sort(
        key=lambda finding: (
            SEVERITY_RANK.get(finding["severity"], 99),
            finding.get("evidence_name") or "",
            finding["code"],
        )
    )
    return findings


def _human_delta(seconds: float) -> str:
    seconds = abs(float(seconds))
    if seconds < 60:
        return f"{seconds:.0f} segundos"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutos"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} horas"
    return f"{seconds / 86400:.1f} días"


def compute_stats(
    evidence: Sequence[dict[str, Any]],
    analyses: dict[int, dict[str, Any]],
    findings: Sequence[dict[str, Any]],
    integrity: Sequence[dict[str, Any]] | None = None,
    duplicates: dict[str, Any] | None = None,
) -> dict[str, Any]:
    severity_counts = {severity: 0 for severity in SEVERITY_ORDER}
    category_counts: Counter[str] = Counter()
    files_affected: set[int] = set()
    for finding in findings:
        severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1
        category_counts[finding["category"]] += 1
        if finding.get("evidence_id") is not None:
            files_affected.add(int(finding["evidence_id"]))
    integrity = list(integrity or [])
    integrity_counts = Counter(item.get("verification_status") or "SIN VERIFICAR" for item in integrity)
    gps_points = [point for point in gps_summary(analyses) if point["lat"] is not None]
    devices = device_summary(analyses)
    timeline = timeline_summary(analyses)
    metadata_available = sum(
        1
        for analysis in analyses.values()
        if (analysis.get("metadata") or {}).get("tag_count", 0) > 0
    )
    exif_available = sum(
        1
        for analysis in analyses.values()
        if (analysis.get("metadata") or {}).get("datetime_original")
        or (analysis.get("metadata") or {}).get("make")
        or (analysis.get("metadata") or {}).get("model")
    )
    if severity_counts["CRÍTICA"]:
        risk = "CRÍTICO"
    elif severity_counts["ALTA"]:
        risk = "ALTO"
    elif severity_counts["MEDIA"]:
        risk = "MEDIO"
    elif severity_counts["INFO"]:
        risk = "INFORMATIVO"
    else:
        risk = "SIN HALLAZGOS"
    return {
        "evidence_count": len(evidence),
        "image_count": sum(1 for item in evidence if item.get("media_kind") == "image"),
        "video_count": sum(1 for item in evidence if item.get("media_kind") == "video"),
        "analyzed_count": len(analyses),
        "metadata_count": metadata_available,
        "exif_count": exif_available,
        "gps_count": len(gps_points),
        "device_count": len(devices),
        "duplicate_exact_groups": len((duplicates or {}).get("exact", [])),
        "duplicate_visual_groups": len((duplicates or {}).get("visual", [])),
        "duplicate_exact_files": (duplicates or {}).get("exact_count", 0),
        "duplicate_visual_files": (duplicates or {}).get("visual_count", 0),
        "findings_total": len(findings),
        "severity_counts": severity_counts,
        "category_counts": dict(category_counts),
        "files_affected": len(files_affected),
        "integrity_counts": dict(integrity_counts),
        "integrity_total": len(integrity),
        "gps_points": gps_points,
        "devices": devices,
        "timeline": timeline,
        "risk_level": risk,
        "total_size": sum(int(item.get("size_bytes") or 0) for item in evidence),
        "total_size_human": human_size(sum(int(item.get("size_bytes") or 0) for item in evidence)),
    }


def gps_summary(analyses: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    points: list[dict[str, Any]] = []
    for evidence_id, analysis in analyses.items():
        metadata = _metadata(analysis)
        lat, lon = metadata.get("gps_lat"), metadata.get("gps_lon")
        if lat is None or lon is None:
            continue
        try:
            lat_value, lon_value = float(lat), float(lon)
        except (TypeError, ValueError):
            continue
        if not (-90 <= lat_value <= 90 and -180 <= lon_value <= 180):
            continue
        points.append(
            {
                "evidence_id": evidence_id,
                "name": analysis.get("file_name", ""),
                "path": analysis.get("file_path", ""),
                "lat": lat_value,
                "lon": lon_value,
                "altitude": metadata.get("gps_altitude"),
                "device": metadata.get("device") or "No identificado",
                "date": metadata.get("datetime_original") or "",
                "maps_url": metadata.get("gps_maps_url")
                or f"https://www.google.com/maps?q={lat_value:.7f},{lon_value:.7f}",
                "osm_url": metadata.get("gps_osm_url") or "",
            }
        )
    return points


def device_summary(analyses: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for analysis in analyses.values():
        metadata = _metadata(analysis)
        device = (metadata.get("device") or "").strip() or "No identificado"
        groups[device].append(analysis.get("file_name", ""))
    return [
        {"device": device, "count": len(files), "files": files}
        for device, files in sorted(groups.items(), key=lambda item: (-len(item[1]), item[0].lower()))
    ]


def timeline_summary(analyses: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    dates: Counter[str] = Counter()
    files_by_date: dict[str, list[str]] = defaultdict(list)
    for analysis in analyses.values():
        metadata = _metadata(analysis)
        dt = parse_iso_datetime(metadata.get("datetime_original"))
        if not dt:
            continue
        label = dt.strftime("%Y-%m-%d")
        dates[label] += 1
        files_by_date[label].append(analysis.get("file_name", ""))
    return [
        {"date": date, "count": count, "files": files_by_date[date]}
        for date, count in sorted(dates.items())
    ]


# ----------------------------------------------------------------------
# Visualizaciones
# ----------------------------------------------------------------------
def _style_axes(ax: plt.Axes) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#cbd5e1")
    ax.spines["bottom"].set_color("#cbd5e1")
    ax.tick_params(colors="#334155", labelsize=9)
    ax.yaxis.grid(True, color="#e2e8f0", linewidth=0.8)
    ax.set_axisbelow(True)


def _watermark(fig: plt.Figure) -> None:
    fig.text(
        0.99,
        0.01,
        "Asher Forensic Media Analyzer",
        ha="right",
        va="bottom",
        fontsize=7,
        color="#94a3b8",
    )


def _placeholder(ax: plt.Axes, message: str) -> None:
    ax.axis("off")
    ax.text(
        0.5,
        0.5,
        message,
        ha="center",
        va="center",
        fontsize=10,
        color="#64748b",
        wrap=True,
        transform=ax.transAxes,
    )


def generate_charts(
    findings: Sequence[dict[str, Any]],
    analyses: dict[int, dict[str, Any]],
    integrity: Sequence[dict[str, Any]],
    output_dir: str | Path,
) -> dict[str, str]:
    """Genera gráficos PNG con fondo claro para GUI e informe."""
    directory = Path(output_dir).expanduser().resolve()
    directory.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titlesize": 13,
            "axes.titleweight": "bold",
            "axes.titlecolor": "#0f172a",
            "figure.facecolor": "white",
            "axes.facecolor": "white",
        }
    )
    charts: dict[str, str] = {}

    # Severidad
    try:
        counts = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in findings:
            counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
        fig, ax = plt.subplots(figsize=(7.2, 4.0))
        labels = list(SEVERITY_ORDER)
        values = [counts[label] for label in labels]
        bars = ax.bar(
            labels,
            values,
            color=[SEVERITY_COLORS[label] for label in labels],
            width=0.62,
            edgecolor="white",
        )
        ax.set_title("Distribución de hallazgos por severidad")
        ax.set_ylabel("Cantidad de hallazgos")
        ax.set_ylim(0, max(values) + 1 if max(values) else 2)
        for bar, value in zip(bars, values):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.05,
                str(value),
                ha="center",
                va="bottom",
                fontsize=11,
                fontweight="bold",
                color="#334155",
            )
        _style_axes(ax)
        fig.tight_layout()
        _watermark(fig)
        path = directory / "distribucion_severidad.png"
        fig.savefig(path, dpi=180, bbox_inches="tight", facecolor="white")
        plt.close(fig)
        charts["severity"] = str(path)
    except Exception:
        plt.close("all")

    # Dispositivos
    try:
        devices = device_summary(analyses)
        fig, ax = plt.subplots(figsize=(7.2, 4.2))
        if devices:
            top = devices[:10][::-1]
            labels = [item["device"] for item in top]
            values = [item["count"] for item in top]
            bars = ax.barh(labels, values, color="#0ea5e9", height=0.6)
            ax.set_title("Dispositivos identificados")
            ax.set_xlabel("Cantidad de archivos")
            ax.set_xlim(0, max(values) + 1)
            for bar, value in zip(bars, values):
                ax.text(
                    bar.get_width() + 0.05,
                    bar.get_y() + bar.get_height() / 2,
                    str(value),
                    va="center",
                    fontsize=9,
                    color="#334155",
                )
            _style_axes(ax)
            ax.xaxis.grid(True, color="#e2e8f0", linewidth=0.8)
            ax.yaxis.grid(False)
        else:
            _placeholder(ax, "Sin dispositivos identificados en los metadatos.")
        fig.tight_layout()
        _watermark(fig)
        path = directory / "dispositivos_identificados.png"
        fig.savefig(path, dpi=180, bbox_inches="tight", facecolor="white")
        plt.close(fig)
        charts["devices"] = str(path)
    except Exception:
        plt.close("all")

    # Línea de tiempo
    try:
        timeline = timeline_summary(analyses)
        fig, ax = plt.subplots(figsize=(7.6, 4.0))
        if timeline:
            labels = [item["date"] for item in timeline]
            values = [item["count"] for item in timeline]
            if len(labels) > 40:
                month_counts: Counter[str] = Counter()
                for item in timeline:
                    month_counts[item["date"][:7]] += item["count"]
                labels = sorted(month_counts)
                values = [month_counts[label] for label in labels]
                title = "Línea de tiempo de captura (agrupada por mes)"
            else:
                title = "Línea de tiempo de captura"
            ax.bar(range(len(labels)), values, color="#6366f1", width=0.7)
            ax.set_title(title)
            ax.set_ylabel("Archivos")
            ax.set_xticks(range(len(labels)))
            rotation = 45 if len(labels) > 6 else 0
            ax.set_xticklabels(labels, rotation=rotation, ha="right" if rotation else "center")
            ax.set_ylim(0, max(values) + 1)
            _style_axes(ax)
        else:
            _placeholder(ax, "No hay fechas DateTimeOriginal válidas para construir la línea de tiempo.")
        fig.tight_layout()
        _watermark(fig)
        path = directory / "linea_tiempo_captura.png"
        fig.savefig(path, dpi=180, bbox_inches="tight", facecolor="white")
        plt.close(fig)
        charts["timeline"] = str(path)
    except Exception:
        plt.close("all")

    # Integridad
    try:
        statuses = Counter()
        for item in integrity:
            statuses[item.get("verification_status") or "SIN VERIFICAR"] += 1
        fig, ax = plt.subplots(figsize=(5.2, 4.0))
        if statuses:
            labels = list(statuses.keys())
            values = [statuses[label] for label in labels]
            palette = ["#16a34a" if label == "ÍNTEGRO" else "#e11d48" if label == "ALTERADO" else "#f59e0b" for label in labels]
            ax.pie(values, labels=labels, autopct="%1.0f%%", colors=palette, startangle=90, wedgeprops={"edgecolor": "white"})
            ax.set_title("Estado de integridad")
        else:
            _placeholder(ax, "Sin línea base de integridad registrada.")
        fig.tight_layout()
        _watermark(fig)
        path = directory / "estado_integridad.png"
        fig.savefig(path, dpi=180, bbox_inches="tight", facecolor="white")
        plt.close(fig)
        charts["integrity"] = str(path)
    except Exception:
        plt.close("all")

    return charts


# ----------------------------------------------------------------------
# Mapa Folium
# ----------------------------------------------------------------------
def generate_gps_map(
    analyses: dict[int, dict[str, Any]],
    output_dir: str | Path,
    case_label: str,
) -> dict[str, Any] | None:
    """Genera un mapa interactivo Folium con todas las coordenadas del caso."""
    points = gps_summary(analyses)
    if not points:
        return None
    try:
        import folium
        from folium import plugins

        latitudes = [point["lat"] for point in points]
        longitudes = [point["lon"] for point in points]
        center = [sum(latitudes) / len(latitudes), sum(longitudes) / len(longitudes)]
        mapa = folium.Map(
            location=center,
            zoom_start=15 if len(points) == 1 else 5,
            tiles="OpenStreetMap",
            control_scale=True,
            prefer_canvas=True,
        )
        folium.TileLayer(
            tiles="https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png",
            attr="OpenTopoMap",
            name="Mapa topográfico",
        ).add_to(mapa)
        layer = folium.FeatureGroup(name="Evidencia geolocalizada")
        for index, point in enumerate(points, start=1):
            popup = (
                f"<div style='font-family:Arial,sans-serif;min-width:220px'>"
                f"<b>Asher · Evidencia {index}</b><br>"
                f"<b>Archivo:</b> {html.escape(point['name'])}<br>"
                f"<b>Dispositivo:</b> {html.escape(str(point['device']))}<br>"
                f"<b>Fecha:</b> {html.escape(str(point['date']) or 'No disponible')}<br>"
                f"<b>Coordenadas:</b> {point['lat']:.7f}, {point['lon']:.7f}<br>"
                f"<a href='{html.escape(point['maps_url'])}' target='_blank'>Abrir en Google Maps</a>"
                f"</div>"
            )
            folium.Marker(
                location=[point["lat"], point["lon"]],
                popup=folium.Popup(popup, max_width=360),
                tooltip=f"{point['name']} · {point['lat']:.6f}, {point['lon']:.6f}",
                icon=folium.Icon(color="red", icon="camera", prefix="fa"),
            ).add_to(layer)
            folium.Circle(
                location=[point["lat"], point["lon"]],
                radius=35,
                color="#e11d48",
                fill=True,
                fill_opacity=0.08,
            ).add_to(layer)
        layer.add_to(mapa)
        if len(points) > 1:
            mapa.fit_bounds([[min(latitudes), min(longitudes)], [max(latitudes), max(longitudes)]], padding=(40, 40))
        plugins.Fullscreen(position="topright").add_to(mapa)
        plugins.MiniMap(toggle_display=True).add_to(mapa)
        plugins.MousePosition(position="bottomleft", separator=" | ", prefix="Coordenadas:").add_to(mapa)
        folium.LayerControl(collapsed=False).add_to(mapa)
        title = html.escape(f"Asher · Geolocalización · Caso {case_label}")
        mapa.get_root().html.add_child(
            folium.Element(
                f"<div style='position:fixed;top:12px;left:52px;z-index:9999;"
                f"background:rgba(15,23,42,.92);color:white;padding:10px 14px;"
                f"border-radius:8px;font-family:Arial,sans-serif;font-size:13px'>"
                f"<b>{title}</b><br><span style='font-size:11px;color:#cbd5e1'>"
                f"{len(points)} punto(s) geolocalizado(s)</span></div>"
            )
        )
        directory = Path(output_dir).expanduser().resolve()
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"mapa_gps_{safe_filename(case_label, 'caso', 60)}.html"
        mapa.save(str(path))
        return {"path": str(path), "points": len(points)}
    except Exception as exc:
        return {"path": "", "points": len(points), "error": str(exc)}


# ----------------------------------------------------------------------
# Conclusiones dinámicas
# ----------------------------------------------------------------------
def build_conclusions(
    case: dict[str, Any],
    evidence: Sequence[dict[str, Any]],
    analyses: dict[int, dict[str, Any]],
    findings: Sequence[dict[str, Any]],
    integrity: Sequence[dict[str, Any]],
    duplicates: dict[str, Any] | None,
    stats: dict[str, Any],
) -> list[dict[str, str]]:
    conclusions: list[dict[str, str]] = []
    intact = stats["integrity_counts"].get("ÍNTEGRO", 0)
    altered = stats["integrity_counts"].get("ALTERADO", 0)
    missing = stats["integrity_counts"].get("ARCHIVO NO ENCONTRADO", 0)
    integrity_text = (
        f"Se registró línea base criptográfica para {stats['integrity_total']} archivo(s). "
        f"La reverificación final reportó {intact} archivo(s) íntegro(s)"
    )
    if altered:
        integrity_text += f", {altered} archivo(s) alterado(s)"
    if missing:
        integrity_text += f", {missing} archivo(s) no localizado(s)"
    if not stats["integrity_total"]:
        integrity_text = "No se registró línea base de integridad para este caso."
    integrity_text += ". La integridad se evaluó mediante comparación de MD5, SHA-1 y SHA-256."
    conclusions.append({"title": "Integridad de la evidencia", "text": integrity_text})

    media_text = (
        f"El lote analizado contiene {stats['evidence_count']} archivo(s): "
        f"{stats['image_count']} imagen(es) y {stats['video_count']} video(s), con un tamaño total de "
        f"{stats['total_size_human']}. Se analizaron {stats['analyzed_count']} archivo(s)."
    )
    if stats["devices"]:
        devices = ", ".join(f"{item['device']} ({item['count']})" for item in stats["devices"][:5])
        media_text += f" Los dispositivos identificados fueron: {devices}."
    else:
        media_text += " No se identificaron fabricante/modelo de dispositivo en los metadatos."
    conclusions.append({"title": "Naturaleza y cobertura del análisis", "text": media_text})

    if stats["gps_points"]:
        gps_text = (
            f"Se localizaron {len(stats['gps_points'])} archivo(s) con coordenadas GPS. "
            "La exposición de geolocalización se clasifica como CRÍTICA por su valor probatorio y "
            "por la posibilidad de reconstruir ubicaciones de captura. El mapa interactivo del caso "
            "acompaña al informe HTML."
        )
    else:
        gps_text = "No se encontraron coordenadas GPS válidas en los metadatos de la evidencia analizada."
    conclusions.append({"title": "Geolocalización", "text": gps_text})

    manipulation = [
        finding
        for finding in findings
        if finding["category"] in {"Manipulación de imagen", "Estructura binaria", "Autenticidad"}
    ]
    if manipulation:
        manipulation_text = (
            f"Se identificaron {len(manipulation)} indicio(s) técnicos relacionados con autenticidad, "
            "estructura binaria o manipulación de imagen. Estos hallazgos deben interpretarse como "
            "indicios que requieren corroboración; ELA, diferencias de miniatura y datos tras EOF no "
            "determinan por sí solos la intención ni el autor de una edición."
        )
    else:
        manipulation_text = (
            "No se detectaron indicios técnicos de manipulación en las comprobaciones automatizadas "
            "(Magic Bytes, ELA, miniatura EXIF y datos tras EOF). Esta ausencia no constituye una "
            "garantía absoluta de autenticidad."
        )
    conclusions.append({"title": "Indicios de manipulación", "text": manipulation_text})

    duplicates = duplicates or {}
    duplicate_text = (
        f"Se detectaron {len(duplicates.get('exact', []))} grupo(s) de duplicados exactos y "
        f"{len(duplicates.get('visual', []))} grupo(s) de duplicados visuales. "
        "Los duplicados exactos comparten SHA-256; los visuales se agruparon con un umbral de "
        "distancia de Hamming menor o igual a 5 sobre pHash."
    )
    conclusions.append({"title": "Duplicidad de archivos", "text": duplicate_text})

    limitations: list[str] = []
    if any((analysis.get("exiftool_error") or "") for analysis in analyses.values()):
        limitations.append("ExifTool no estuvo disponible para parte del lote; se usó un respaldo limitado con Pillow.")
    if any(not (analysis.get("ela") or {}).get("applicable") for analysis in analyses.values()):
        limitations.append("ELA solo aplica a imágenes JPEG; otros formatos se evaluaron con las demás técnicas.")
    no_metadata = sum(1 for analysis in analyses.values() if int((analysis.get("metadata") or {}).get("tag_count", 0)) == 0)
    if no_metadata:
        limitations.append(f"{no_metadata} archivo(s) no aportaron metadatos extraíbles.")
    limitations.append("Los resultados automatizados deben ser revisados por un perito y correlacionados con otras fuentes.")
    conclusions.append(
        {
            "title": "Limitaciones del análisis",
            "text": " ".join(limitations),
        }
    )

    recommendation_text = (
        "Se recomienda preservar la evidencia original y las copias forenses, documentar la cadena de "
        "custodia, repetir la reverificación de integridad antes de cualquier presentación y contrastar "
        "los indicios con declaraciones, registros del dispositivo y otras fuentes independientes. "
        "Cualquier extracción de datos anexados o análisis destructivo debe realizarse sobre una copia de trabajo."
    )
    conclusions.append({"title": "Recomendaciones", "text": recommendation_text})
    return conclusions


# ----------------------------------------------------------------------
# Orquestación
# ----------------------------------------------------------------------
def generate(
    case: dict[str, Any],
    evidence: Sequence[dict[str, Any]],
    analyses: dict[int, dict[str, Any]],
    integrity: Sequence[dict[str, Any]] | None,
    workspace: str | Path,
    duplicates: dict[str, Any] | None = None,
    progress_callback: Callable[[str, float], None] | None = None,
) -> dict[str, Any]:
    """Genera hallazgos, estadísticas, gráficos, mapa y conclusiones."""
    workspace_path = Path(workspace).expanduser().resolve()
    charts_dir = workspace_path / "charts"
    maps_dir = workspace_path / "maps"
    charts_dir.mkdir(parents=True, exist_ok=True)
    maps_dir.mkdir(parents=True, exist_ok=True)
    if progress_callback:
        progress_callback("Evaluando reglas", 0.1)
    if duplicates is None:
        duplicates = find_duplicates(evidence, analyses)
    findings = generate_findings(case, evidence, analyses, integrity, duplicates)
    if progress_callback:
        progress_callback("Calculando estadísticas", 0.35)
    stats = compute_stats(evidence, analyses, findings, integrity, duplicates)
    if progress_callback:
        progress_callback("Generando gráficos", 0.55)
    charts = generate_charts(findings, analyses, integrity or [], charts_dir)
    if progress_callback:
        progress_callback("Generando mapa de geolocalización", 0.8)
    gps_map = generate_gps_map(analyses, maps_dir, str(case.get("case_number", "caso")))
    if progress_callback:
        progress_callback("Redactando conclusiones", 0.9)
    conclusions = build_conclusions(case, evidence, analyses, findings, integrity or [], duplicates, stats)
    result = {
        "findings": findings,
        "stats": stats,
        "charts": charts,
        "gps_map": gps_map,
        "conclusions": conclusions,
        "duplicates": duplicates,
        "gps_points": stats["gps_points"],
        "devices": stats["devices"],
        "timeline": stats["timeline"],
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    try:
        atomic_write_json(workspace_path / "findings.json", findings)
        atomic_write_json(
            workspace_path / "dashboard.json",
            {
                "stats": stats,
                "duplicates": duplicates,
                "conclusions": conclusions,
                "gps_map": gps_map,
            },
        )
        export_findings_csv(findings, workspace_path / "exports" / "hallazgos.csv")
    except OSError:
        LOGGER.debug("No se pudieron persistir los artefactos de hallazgos", exc_info=True)
    if progress_callback:
        progress_callback("Hallazgos completados", 1.0)
    return result


def export_findings_csv(findings: Sequence[dict[str, Any]], destination: str | Path) -> Path:
    path = Path(destination).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.writer(stream, delimiter=";")
        writer.writerow(
            [
                "Código",
                "Severidad",
                "Categoría",
                "Título",
                "Archivo",
                "Descripción",
                "Detalle técnico",
                "Recomendación",
            ]
        )
        for finding in findings:
            writer.writerow(
                [
                    finding.get("code", ""),
                    finding.get("severity", ""),
                    finding.get("category", ""),
                    finding.get("title", ""),
                    finding.get("evidence_name", ""),
                    finding.get("description", ""),
                    finding.get("technical_detail", "").replace("\n", " | "),
                    finding.get("recommendation", ""),
                ]
            )
    return path


__all__ = [
    "SEVERITY_ORDER",
    "SEVERITY_RANK",
    "SEVERITY_COLORS",
    "generate_findings",
    "compute_stats",
    "generate_charts",
    "generate_gps_map",
    "build_conclusions",
    "generate",
    "gps_summary",
    "device_summary",
    "timeline_summary",
    "export_findings_csv",
]
