"""Detección de manipulación y anomalías en imágenes y videos.

Incluye ELA (Error Level Analysis), extracción de miniaturas EXIF,
comparación original/miniatura, hashes perceptuales, agrupación de duplicados
y análisis de bytes anexados después del marcador de fin de archivo.
"""

from __future__ import annotations

import math
import mmap
import os
import threading
from io import BytesIO
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

import cv2
import imagehash
import numpy as np
from PIL import Image, ImageChops, ImageFile, ImageOps

from . import atomic_write_json, human_size, safe_filename
from .evidence_loader import detect_signature, media_kind, validate_magic
from .metadata_engine import MetadataEngine, OperationCancelled

ImageFile.LOAD_TRUNCATED_IMAGES = True

HAMMING_THRESHOLD = 5
ELA_QUALITY = 90
ELA_SCALE = 20
PAYLOAD_SIGNATURES = {
    b"\xff\xd8\xff": "JPEG",
    b"\x89PNG\r\n\x1a\n": "PNG",
    b"PK\x03\x04": "ZIP/Office",
    b"Rar!\x1a\x07": "RAR",
    b"7z\xbc\xaf\x27\x1c": "7-Zip",
    b"%PDF-": "PDF",
    b"MZ": "Ejecutable Windows (PE)",
    b"\x7fELF": "Ejecutable Linux (ELF)",
    b"SQLite format 3\x00": "SQLite",
    b"GIF89a": "GIF",
    b"GIF87a": "GIF",
    b"\x1aE\xdf\xa3": "Matroska/WebM",
    b"OggS": "Ogg",
}


# ----------------------------------------------------------------------
# Utilidades de imagen / video
# ----------------------------------------------------------------------
def hamming_hex(first: str, second: str) -> int:
    """Distancia de Hamming entre dos hashes perceptuales hexadecimales."""
    if not first or not second:
        raise ValueError("Los hashes perceptuales están vacíos.")
    value = int(first, 16) ^ int(second, 16)
    return int(value.bit_count())


def _load_rgb(path: str | Path) -> Image.Image:
    with Image.open(path) as image:
        image.load()
        return image.convert("RGB")


def phash_image(path: str | Path) -> dict[str, Any]:
    """Calcula pHash de 64 bits y dimensiones de una imagen."""
    try:
        with Image.open(path) as image:
            image.load()
            width, height = image.size
            rgb = image.convert("RGB")
            value = imagehash.phash(rgb, hash_size=8, highfreq_factor=4)
            return {
                "ok": True,
                "phash": str(value),
                "bits": 64,
                "width": width,
                "height": height,
                "error": "",
            }
    except Exception as exc:
        return {
            "ok": False,
            "phash": "",
            "bits": 0,
            "width": None,
            "height": None,
            "error": str(exc),
        }


def _fourcc_to_text(value: float | int) -> str:
    try:
        integer = int(value)
    except (TypeError, ValueError):
        return ""
    chars = "".join(chr((integer >> (8 * index)) & 0xFF) for index in range(4))
    return "".join(char if 32 <= ord(char) < 127 else "?" for char in chars).strip()


def probe_video(path: str | Path, destination_dir: str | Path, stem: str | None = None) -> dict[str, Any]:
    """Inspecciona un video con OpenCV y guarda un fotograma de referencia."""
    source = Path(path).expanduser().resolve()
    destination = Path(destination_dir).expanduser().resolve()
    destination.mkdir(parents=True, exist_ok=True)
    frame_path = destination / f"frame_{safe_filename(stem or source.stem, 'video', 100)}.jpg"
    result: dict[str, Any] = {
        "ok": False,
        "width": None,
        "height": None,
        "fps": None,
        "frame_count": None,
        "duration_seconds": None,
        "fourcc": "",
        "backend": "",
        "preview_path": "",
        "phash": "",
        "error": "",
    }
    capture = None
    try:
        capture = cv2.VideoCapture(str(source))
        if not capture.isOpened():
            raise RuntimeError("OpenCV no pudo abrir el contenedor de video.")
        width = int(capture.get(cv2.CAP_PROP_FRAME_WIDTH) or 0)
        height = int(capture.get(cv2.CAP_PROP_FRAME_HEIGHT) or 0)
        fps = float(capture.get(cv2.CAP_PROP_FPS) or 0.0)
        frame_count = int(capture.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        fourcc_value = float(capture.get(cv2.CAP_PROP_FOURCC) or 0)
        duration = (frame_count / fps) if fps > 0 and frame_count > 0 else None
        result.update(
            {
                "ok": True,
                "width": width or None,
                "height": height or None,
                "fps": round(fps, 3) if fps else None,
                "frame_count": frame_count or None,
                "duration_seconds": round(duration, 3) if duration else None,
                "fourcc": _fourcc_to_text(fourcc_value),
                "backend": capture.getBackendName() if hasattr(capture, "getBackendName") else "",
            }
        )
        seek_ms = 1000.0
        if duration and duration > 4:
            seek_ms = min(duration * 1000.0 * 0.25, 5000.0)
        capture.set(cv2.CAP_PROP_POS_MSEC, seek_ms)
        success, frame = capture.read()
        if not success:
            capture.set(cv2.CAP_PROP_POS_FRAMES, 0)
            success, frame = capture.read()
        if success and frame is not None:
            frame = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
            image = Image.fromarray(frame)
            image.save(frame_path, format="JPEG", quality=92)
            result["preview_path"] = str(frame_path)
            result["phash"] = str(imagehash.phash(image, hash_size=8, highfreq_factor=4))
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        if capture is not None:
            capture.release()
    return result


# ----------------------------------------------------------------------
# Error Level Analysis
# ----------------------------------------------------------------------
def create_ela(
    path: str | Path,
    output_path: str | Path,
    quality: int = ELA_QUALITY,
    scale: int = ELA_SCALE,
    max_output_dimension: int = 4200,
) -> dict[str, Any]:
    """Genera el mapa de calor ELA de un JPEG recomprimido en memoria al 90 %."""
    source = Path(path)
    destination = Path(output_path)
    result: dict[str, Any] = {
        "applicable": False,
        "path": "",
        "score": 0.0,
        "level": "NO APLICA",
        "mean": 0.0,
        "p95": 0.0,
        "p99": 0.0,
        "max": 0.0,
        "high_ratio": 0.0,
        "quality": quality,
        "scale": scale,
        "width": None,
        "height": None,
        "reason": "",
        "error": "",
    }
    try:
        with Image.open(source) as image:
            image.load()
            image_format = (image.format or "").upper()
            if image_format != "JPEG":
                result["reason"] = (
                    f"ELA está optimizado para JPEG; el archivo real es {image_format or 'desconocido'}."
                )
                return result
            original = image.convert("RGB")
            width, height = original.size
            buffer = BytesIO()
            original.save(buffer, format="JPEG", quality=quality, optimize=False)
            buffer.seek(0)
            with Image.open(buffer) as recompressed_image:
                recompressed = recompressed_image.convert("RGB")
            difference = ImageChops.difference(original, recompressed)
            array = np.asarray(difference, dtype=np.int16)
            if array.size == 0:
                result["reason"] = "La imagen no contiene píxeles analizables."
                return result
            channel_diff = np.max(array, axis=2)
            mean = float(np.mean(channel_diff))
            p95 = float(np.percentile(channel_diff, 95))
            p99 = float(np.percentile(channel_diff, 99))
            maximum = float(np.max(channel_diff))
            high_ratio = float(np.mean(channel_diff >= 30))
            score = min(
                100.0,
                (p99 * 1.65) + (high_ratio * 140.0) + (maximum * 0.10) + (mean * 0.8),
            )
            if score >= 60:
                level = "ALTA"
            elif score >= 35:
                level = "MEDIA"
            else:
                level = "BAJA"

            heat = np.clip(channel_diff.astype(np.float32) * scale, 0, 255).astype(np.uint8)
            colored = cv2.applyColorMap(heat, cv2.COLORMAP_JET)
            colored = cv2.cvtColor(colored, cv2.COLOR_BGR2RGB)
            heat_image = Image.fromarray(colored)
            if max(heat_image.size) > max_output_dimension:
                heat_image.thumbnail((max_output_dimension, max_output_dimension), Image.Resampling.LANCZOS)
            destination.parent.mkdir(parents=True, exist_ok=True)
            heat_image.save(destination, format="PNG")
            result.update(
                {
                    "applicable": True,
                    "path": str(destination),
                    "score": round(score, 2),
                    "level": level,
                    "mean": round(mean, 3),
                    "p95": round(p95, 3),
                    "p99": round(p99, 3),
                    "max": round(maximum, 3),
                    "high_ratio": round(high_ratio, 6),
                    "width": width,
                    "height": height,
                    "reason": "Mapa ELA generado mediante recomprima JPEG al 90 %.",
                }
            )
    except Exception as exc:
        result["error"] = str(exc)
        result["reason"] = "No fue posible generar el mapa ELA."
    return result


def compare_thumbnail(original_path: str | Path, thumbnail_path: str | Path) -> dict[str, Any]:
    """Compara original y miniatura EXIF para detectar recortes o ediciones."""
    result: dict[str, Any] = {
        "comparable": False,
        "phash_distance": None,
        "aspect_delta_percent": None,
        "color_distance": None,
        "similarity": None,
        "inconsistent": False,
        "level": "NO COMPARABLE",
        "note": "",
        "original_dimensions": "",
        "thumbnail_dimensions": "",
        "error": "",
    }
    try:
        with Image.open(original_path) as original_image:
            original_image.load()
            original = original_image.convert("RGB")
            original_size = original.size
        with Image.open(thumbnail_path) as thumbnail_image:
            thumbnail_image.load()
            thumbnail = thumbnail_image.convert("RGB")
            thumbnail_size = thumbnail_image.size
        result["original_dimensions"] = f"{original_size[0]}x{original_size[1]}"
        result["thumbnail_dimensions"] = f"{thumbnail_size[0]}x{thumbnail_size[1]}"
        original_aspect = original_size[0] / original_size[1] if original_size[1] else 1.0
        thumbnail_aspect = thumbnail_size[0] / thumbnail_size[1] if thumbnail_size[1] else 1.0
        aspect_delta = abs(original_aspect - thumbnail_aspect) / max(original_aspect, 1e-9) * 100
        distance = imagehash.phash(original) - imagehash.phash(thumbnail)
        fitted_thumbnail = ImageOps.fit(thumbnail, (256, 256), method=Image.Resampling.LANCZOS)
        fitted_original = ImageOps.fit(original, (256, 256), method=Image.Resampling.LANCZOS)
        original_array = np.asarray(fitted_original, dtype=np.float32)
        thumbnail_array = np.asarray(fitted_thumbnail, dtype=np.float32)
        color_distance = float(np.mean(np.abs(original_array - thumbnail_array)))
        inconsistent = distance > 18 or aspect_delta > 8.0
        if distance <= 8 and aspect_delta <= 4.0:
            level = "CONSISTENTE"
            note = "La miniatura es visualmente coherente con la imagen original."
        elif distance <= 18 and aspect_delta <= 8.0:
            level = "DIFERENCIA MODERADA"
            note = "Existen diferencias moderadas; pueden deberse a recorte, compresión o rotación."
        else:
            level = "INCONSISTENTE"
            note = "La miniatura difiere del original; posible recorte, edición o reemplazo de miniatura."
        result.update(
            {
                "comparable": True,
                "phash_distance": int(distance),
                "aspect_delta_percent": round(aspect_delta, 3),
                "color_distance": round(color_distance, 3),
                "similarity": round(max(0.0, 100.0 - (distance / 64.0 * 100.0)), 2),
                "inconsistent": inconsistent,
                "level": level,
                "note": note,
            }
        )
    except Exception as exc:
        result["error"] = str(exc)
        result["note"] = "No fue posible comparar la miniatura con el original."
    return result


# ----------------------------------------------------------------------
# Datos tras EOF
# ----------------------------------------------------------------------
def _payload_kind(sample: bytes) -> tuple[str, str]:
    for signature, label in PAYLOAD_SIGNATURES.items():
        index = sample.find(signature)
        if index >= 0:
            return label, f"Firma {label} encontrada en el desplazamiento {index} de los datos anexados."
    detection = detect_signature(sample[:64])
    if detection["key"] not in {"unknown", "empty"}:
        return detection["type"], f"Firma reconocida: {detection['type']}."
    if sample and not any(sample):
        return "Relleno de ceros", "Los bytes anexados son todos cero."
    if sample:
        printable = sum(1 for byte in sample if 32 <= byte < 127 or byte in (9, 10, 13))
        if printable / len(sample) > 0.85:
            return "Texto", "Los bytes anexados parecen texto legible."
        return "Datos binarios desconocidos", "Los bytes anexados no coinciden con una firma conocida."
    return "", ""


def _ascii_preview(sample: bytes, limit: int = 120) -> str:
    chars = []
    for byte in sample[:limit]:
        if 32 <= byte < 127:
            chars.append(chr(byte))
        elif byte in (9, 10, 13):
            chars.append(" ")
        else:
            chars.append(".")
    return "".join(chars)


def _empty_eof(reason: str = "Tipo de archivo sin marcador EOF aplicable.") -> dict[str, Any]:
    return {
        "applicable": False,
        "suspicious": False,
        "meaningful": False,
        "valid_structure": True,
        "truncated": False,
        "trailing_bytes": 0,
        "trailing_human": "0 B",
        "data_end_offset": None,
        "eof_marker": "",
        "payload_signature": "",
        "payload_detail": "",
        "content_kind": "",
        "hex_preview": "",
        "ascii_preview": "",
        "severity_hint": "",
        "reason": reason,
        "error": "",
    }


def _analyze_png_eof(mm: mmap.mmap, size: int) -> tuple[int | None, str, bool]:
    search_end = size
    while True:
        position = mm.rfind(b"IEND", 0, search_end)
        if position < 4:
            return None, "", False
        length = int.from_bytes(mm[position - 4 : position], "big")
        if length == 0 and position + 8 <= size:
            return position + 8, "IEND", True
        search_end = position


def _analyze_riff_eof(mm: mmap.mmap, size: int) -> tuple[int | None, str, bool, bool]:
    if size < 12:
        return None, "RIFF", False, False
    declared = int.from_bytes(mm[4:8], "little") + 8
    if declared > size:
        return size, "Tamaño RIFF declarado", False, True
    return min(declared, size), "Tamaño RIFF declarado", True, False


def _analyze_isobmff_eof(mm: mmap.mmap, size: int) -> tuple[int | None, str, bool, bool, str]:
    offset = 0
    boxes = 0
    while offset + 8 <= size:
        boxes += 1
        if boxes > 200000:
            return None, "Estructura ISO-BMFF", False, False, "Demasiadas cajas; análisis estructural abortado."
        box_size = int.from_bytes(mm[offset : offset + 4], "big")
        box_type = bytes(mm[offset + 4 : offset + 8]).decode("latin-1", "replace")
        header = 8
        if box_size == 1:
            if offset + 16 > size:
                return None, "Estructura ISO-BMFF", False, False, "Caja truncada."
            box_size = int.from_bytes(mm[offset + 8 : offset + 16], "big")
            header = 16
        elif box_size == 0:
            box_size = size - offset
        if box_size < header or offset + box_size > size:
            return None, "Estructura ISO-BMFF", False, False, f"Caja «{box_type}» con tamaño inválido."
        offset += box_size
    return offset, "Estructura ISO-BMFF", True, False, ""


def check_eof(path: str | Path, magic: dict[str, Any] | None = None) -> dict[str, Any]:
    """Busca bytes ocultos después del final lógico del archivo."""
    file_path = Path(path).expanduser().resolve()
    result = _empty_eof()
    result["applicable"] = True
    try:
        size = file_path.stat().st_size
        if size < 4:
            result.update(
                {
                    "suspicious": False,
                    "valid_structure": size > 0,
                    "reason": "El archivo es demasiado pequeño para contener un marcador EOF.",
                }
            )
            return result
        signature = magic or validate_magic(file_path)
        key = signature.get("detected_key", "")
        end_offset: int | None = None
        marker = ""
        valid = True
        truncated = False
        parse_error = ""
        with file_path.open("rb") as stream:
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as memory:
                if key == "jpeg":
                    position = memory.rfind(b"\xff\xd9")
                    if position < 0:
                        valid = False
                        truncated = True
                        end_offset = size
                        marker = "EOI ausente (FF D9)"
                    else:
                        end_offset = position + 2
                        marker = "FF D9 (EOI)"
                elif key == "png":
                    end_offset, marker, valid = _analyze_png_eof(memory, size)
                    if end_offset is None:
                        truncated = True
                        end_offset = size
                        marker = "IEND no encontrado"
                elif key in {"webp", "avi", "wav", "riff"}:
                    end_offset, marker, valid, truncated = _analyze_riff_eof(memory, size)
                elif key in {"isobmff", "heif", "avif"}:
                    end_offset, marker, valid, truncated, parse_error = _analyze_isobmff_eof(memory, size)
                else:
                    result["applicable"] = False
                    result["reason"] = (
                        f"El tipo detectado ({signature.get('detected_type', 'desconocido')}) "
                        "no utiliza un marcador EOF soportado."
                    )
                    return result

                if end_offset is None:
                    result.update(
                        {
                            "valid_structure": False,
                            "truncated": truncated,
                            "reason": parse_error or "No fue posible determinar el fin lógico del archivo.",
                            "eof_marker": marker,
                            "error": parse_error,
                        }
                    )
                    return result

                trailing = max(0, size - end_offset)
                sample = bytes(memory[end_offset : end_offset + min(1024, trailing)]) if trailing else b""
                payload_signature, payload_detail = _payload_kind(sample)
                hex_preview = " ".join(f"{byte:02X}" for byte in sample[:64])
                if len(sample) > 64:
                    hex_preview += " ..."
                ascii_preview = _ascii_preview(sample)
                content_kind = payload_signature or ("Relleno de ceros" if sample and not any(sample) else "")
                meaningful = trailing > 0 and content_kind != "Relleno de ceros"
                result.update(
                    {
                        "applicable": True,
                        "suspicious": trailing > 0,
                        "meaningful": meaningful,
                        "valid_structure": valid,
                        "truncated": truncated,
                        "trailing_bytes": trailing,
                        "trailing_human": human_size(trailing),
                        "data_end_offset": end_offset,
                        "eof_marker": marker,
                        "payload_signature": payload_signature,
                        "payload_detail": payload_detail,
                        "content_kind": content_kind,
                        "hex_preview": hex_preview,
                        "ascii_preview": ascii_preview,
                        "severity_hint": "CRÍTICA" if payload_signature else ("ALTA" if meaningful else "INFO"),
                        "reason": (
                            f"Se encontraron {trailing} bytes después del marcador {marker}."
                            if trailing
                            else "No se encontraron datos anexados después del marcador de fin de archivo."
                        ),
                        "error": parse_error,
                    }
                )
        if truncated:
            result["suspicious"] = True
            result["meaningful"] = True
            result["severity_hint"] = "ALTA"
            result["content_kind"] = result["content_kind"] or "Estructura truncada"
            result["reason"] = f"El archivo no contiene el marcador de cierre esperado ({marker})."
        return result
    except Exception as exc:
        result["error"] = str(exc)
        result["reason"] = "No fue posible analizar los bytes finales del archivo."
        return result


# ----------------------------------------------------------------------
# Duplicados exactos y perceptuales
# ----------------------------------------------------------------------
class _BKTree:
    """Árbol BK para consultas de distancia de Hamming sobre pHash de 64 bits."""

    class Node:
        __slots__ = ("value", "index", "children")

        def __init__(self, value: int, index: int) -> None:
            self.value = value
            self.index = index
            self.children: dict[int, "_BKTree.Node"] = {}

    def __init__(self) -> None:
        self.root: _BKTree.Node | None = None

    @staticmethod
    def distance(first: int, second: int) -> int:
        return int((first ^ second).bit_count())

    def insert(self, value: int, index: int) -> None:
        if self.root is None:
            self.root = self.Node(value, index)
            return
        node = self.root
        while True:
            dist = self.distance(value, node.value)
            if dist == 0:
                # Conservar todas las variantes con el mismo hash en la cadena.
                dist = 0
            child = node.children.get(dist)
            if child is None:
                node.children[dist] = self.Node(value, index)
                return
            node = child

    def query(self, value: int, radius: int) -> list[tuple[int, int]]:
        results: list[tuple[int, int]] = []
        if self.root is None:
            return results
        stack = [self.root]
        while stack:
            node = stack.pop()
            dist = self.distance(value, node.value)
            if dist <= radius:
                results.append((node.index, dist))
            low, high = dist - radius, dist + radius
            for child_dist, child in node.children.items():
                if low <= child_dist <= high:
                    stack.append(child)
        return results


def find_duplicates(
    evidence: Sequence[dict[str, Any]],
    analyses: dict[int, dict[str, Any]],
    threshold: int = HAMMING_THRESHOLD,
) -> dict[str, Any]:
    """Agrupa duplicados exactos por SHA-256 y visuales por pHash <= 5."""
    exact_map: dict[str, list[dict[str, Any]]] = {}
    for item in evidence:
        sha256 = (item.get("sha256") or item.get("baseline_sha256") or "").lower()
        if sha256:
            exact_map.setdefault(sha256, []).append(item)
    exact_groups = [
        {
            "kind": "exact",
            "sha256": sha256,
            "files": [
                {
                    "id": int(item["id"]),
                    "name": item.get("file_name", ""),
                    "path": item.get("file_path", ""),
                    "size_bytes": item.get("size_bytes"),
                }
                for item in items
            ],
            "count": len(items),
        }
        for sha256, items in exact_map.items()
        if len(items) > 1
    ]
    exact_groups.sort(key=lambda group: group["count"], reverse=True)

    phash_items: list[tuple[int, int, str]] = []
    for item in evidence:
        analysis = analyses.get(int(item["id"]))
        if not analysis:
            continue
        phash = (analysis.get("phash") or {}).get("phash") or analysis.get("phash", "")
        if not phash:
            continue
        try:
            value = int(phash, 16)
        except (TypeError, ValueError):
            continue
        phash_items.append((int(item["id"]), value, phash))

    parent = {evidence_id: evidence_id for evidence_id, _, _ in phash_items}

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(first: int, second: int) -> None:
        root_a, root_b = find(first), find(second)
        if root_a != root_b:
            parent[root_b] = root_a

    tree = _BKTree()
    pair_distances: dict[tuple[int, int], int] = {}
    for position, (evidence_id, value, _) in enumerate(phash_items):
        if position > 0:
            for other_index, distance in tree.query(value, threshold):
                other_id = phash_items[other_index][0]
                if other_id != evidence_id:
                    union(evidence_id, other_id)
                    pair_distances[(min(evidence_id, other_id), max(evidence_id, other_id))] = distance
        tree.insert(value, position)

    grouped: dict[int, list[int]] = {}
    for evidence_id, _, _ in phash_items:
        grouped.setdefault(find(evidence_id), []).append(evidence_id)

    evidence_by_id = {int(item["id"]): item for item in evidence}
    visual_groups: list[dict[str, Any]] = []
    for members in grouped.values():
        if len(members) < 2:
            continue
        sha_values = {
            (evidence_by_id[evidence_id].get("sha256") or "").lower() for evidence_id in members
        }
        # Los duplicados exactos ya se reportan aparte; aquí interesan los visuales.
        if len(sha_values) == 1 and "" not in sha_values:
            continue
        distances = [
            distance
            for (first, second), distance in pair_distances.items()
            if first in members and second in members
        ]
        visual_groups.append(
            {
                "kind": "visual",
                "count": len(members),
                "min_distance": min(distances) if distances else 0,
                "max_distance": max(distances) if distances else 0,
                "files": [
                    {
                        "id": evidence_id,
                        "name": evidence_by_id[evidence_id].get("file_name", ""),
                        "path": evidence_by_id[evidence_id].get("file_path", ""),
                        "sha256": evidence_by_id[evidence_id].get("sha256", ""),
                        "phash": next(
                            (item[2] for item in phash_items if item[0] == evidence_id), ""
                        ),
                    }
                    for evidence_id in sorted(members)
                ],
            }
        )
    visual_groups.sort(key=lambda group: group["count"], reverse=True)
    return {
        "exact": exact_groups,
        "visual": visual_groups,
        "threshold": threshold,
        "hashed_items": len(phash_items),
        "exact_count": sum(group["count"] for group in exact_groups),
        "visual_count": sum(group["count"] for group in visual_groups),
    }


# ----------------------------------------------------------------------
# Orquestador de análisis
# ----------------------------------------------------------------------
class TamperDetector:
    """Ejecuta todos los análisis técnicos de un archivo multimedia."""

    def __init__(self, metadata_engine: MetadataEngine | None = None) -> None:
        self.metadata_engine = metadata_engine or MetadataEngine()

    def analyze(
        self,
        evidence: dict[str, Any],
        workspace: str | Path,
        metadata_result: dict[str, Any] | None = None,
        progress_callback: Callable[[str, float], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        evidence_id = int(evidence["id"])
        source = Path(evidence["file_path"]).expanduser().resolve()
        workspace_path = Path(workspace).expanduser().resolve()
        base = workspace_path
        ela_dir = base / "ela" / str(evidence_id)
        thumb_dir = base / "thumbnails" / str(evidence_id)
        metadata_dir = base / "metadata" / str(evidence_id)
        video_dir = base / "video_frames" / str(evidence_id)
        for directory in (ela_dir, thumb_dir, metadata_dir, video_dir):
            directory.mkdir(parents=True, exist_ok=True)
        stem = safe_filename(source.stem, "evidencia", 110)
        errors: list[str] = []
        analysis: dict[str, Any] = {
            "evidence_id": evidence_id,
            "file_name": evidence.get("file_name") or source.name,
            "file_path": str(source),
            "extension": evidence.get("extension") or source.suffix.lower(),
            "media_kind": evidence.get("media_kind") or media_kind(source),
            "size_bytes": evidence.get("size_bytes"),
            "metadata": {},
            "metadata_raw": {},
            "method": "",
            "exiftool_version": "",
            "ela": {"applicable": False, "reason": "No aplicable."},
            "thumbnail": {"found": False, "reason": "No procesada."},
            "phash": {},
            "eof": {},
            "video": {},
            "errors": errors,
            "analyzed_at": "",
        }

        def report(stage: str, fraction: float) -> None:
            if progress_callback is not None:
                progress_callback(stage, max(0.0, min(1.0, fraction)))

        # 1. Metadatos
        report("Metadatos", 0.05)
        if cancel_event is not None and cancel_event.is_set():
            raise OperationCancelled("Análisis cancelado por el usuario.")
        if metadata_result is None:
            try:
                metadata_result = self.metadata_engine.extract(source)
            except Exception as exc:
                errors.append(f"Metadatos: {exc}")
                metadata_result = {
                    "metadata": {},
                    "metadata_raw": {},
                    "method": "No disponible",
                    "exiftool_version": "",
                    "warnings": [str(exc)],
                    "exiftool_error": str(exc),
                }
        analysis["metadata"] = metadata_result.get("metadata", {})
        analysis["metadata_raw"] = metadata_result.get("metadata_raw", {})
        analysis["method"] = metadata_result.get("method", "")
        analysis["exiftool_version"] = metadata_result.get("exiftool_version", "")
        analysis["metadata_warnings"] = metadata_result.get("warnings", [])
        analysis["exiftool_error"] = metadata_result.get("exiftool_error", "")
        try:
            atomic_write_json(
                metadata_dir / f"metadata_{stem}.json",
                {
                    "source": str(source),
                    "extraction": metadata_result,
                },
            )
            analysis["metadata_artifact"] = str(metadata_dir / f"metadata_{stem}.json")
        except OSError as exc:
            errors.append(f"No fue posible guardar metadatos JSON: {exc}")

        # 2. ELA
        report("ELA", 0.30)
        if analysis["media_kind"] == "image" and analysis["extension"] in {".jpg", ".jpeg"}:
            try:
                ela = create_ela(source, ela_dir / f"ela_{stem}.png")
                analysis["ela"] = ela
                if ela.get("error"):
                    errors.append(f"ELA: {ela['error']}")
            except Exception as exc:
                errors.append(f"ELA: {exc}")

        # 3. Miniatura EXIF
        report("Miniatura EXIF", 0.45)
        try:
            thumbnail = self.metadata_engine.extract_thumbnail(source, thumb_dir, stem)
            if thumbnail.get("found") and analysis["media_kind"] == "image":
                thumbnail["comparison"] = compare_thumbnail(source, thumbnail["path"])
            analysis["thumbnail"] = thumbnail
        except Exception as exc:
            errors.append(f"Miniatura EXIF: {exc}")
            analysis["thumbnail"] = {"found": False, "reason": str(exc)}

        # 4. pHash y video
        report("Huella perceptual", 0.60)
        if analysis["media_kind"] == "image":
            analysis["phash"] = phash_image(source)
            if not analysis["phash"].get("ok"):
                errors.append(f"pHash: {analysis['phash'].get('error', '')}")
        elif analysis["media_kind"] == "video":
            try:
                video = probe_video(source, video_dir, stem)
                analysis["video"] = video
                if video.get("phash"):
                    analysis["phash"] = {
                        "ok": True,
                        "phash": video["phash"],
                        "bits": 64,
                        "width": video.get("width"),
                        "height": video.get("height"),
                        "source": "fotograma de referencia",
                    }
                if video.get("error"):
                    errors.append(f"Video: {video['error']}")
            except Exception as exc:
                errors.append(f"Video: {exc}")

        # 5. EOF
        report("Datos tras EOF", 0.80)
        try:
            analysis["eof"] = check_eof(source)
        except Exception as exc:
            errors.append(f"EOF: {exc}")
            analysis["eof"] = _empty_eof(str(exc))

        # 6. Cierre
        from . import iso_now

        analysis["analyzed_at"] = iso_now()
        report("Completado", 1.0)
        return analysis


__all__ = [
    "TamperDetector",
    "create_ela",
    "compare_thumbnail",
    "check_eof",
    "find_duplicates",
    "hamming_hex",
    "phash_image",
    "probe_video",
    "HAMMING_THRESHOLD",
]
