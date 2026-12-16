"""Identificación de evidencia multimedia y validación de Magic Bytes.

La lectura se limita a los primeros bytes del archivo (firma) y a una llamada
``stat`` para conservar las fechas MACB sin modificar la evidencia. El escaneo
de carpetas es no destructivo y tolera errores de permisos por archivo.
"""

from __future__ import annotations

import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from . import human_size

SUPPORTED_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp"}
SUPPORTED_VIDEO_EXTENSIONS = {".mp4", ".mov", ".avi"}
SUPPORTED_EXTENSIONS = SUPPORTED_IMAGE_EXTENSIONS | SUPPORTED_VIDEO_EXTENSIONS

DECLARED_TYPES = {
    ".jpg": "Imagen JPEG",
    ".jpeg": "Imagen JPEG",
    ".png": "Imagen PNG",
    ".tif": "Imagen TIFF",
    ".tiff": "Imagen TIFF",
    ".webp": "Imagen WebP",
    ".mp4": "Contenedor de video MP4",
    ".mov": "Contenedor de video QuickTime (MOV)",
    ".avi": "Contenedor de video AVI",
}

EXPECTED_SIGNATURES = {
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".png": {"png"},
    ".tif": {"tiff"},
    ".tiff": {"tiff"},
    ".webp": {"webp"},
    ".mp4": {"isobmff"},
    ".mov": {"isobmff"},
    ".avi": {"avi"},
}

SKIP_FOLDERS = {
    "$RECYCLE.BIN",
    "System Volume Information",
    ".git",
    "__pycache__",
    "node_modules",
}


def extension_of(path: str | Path) -> str:
    return Path(path).suffix.lower()


def is_supported(path: str | Path) -> bool:
    return extension_of(path) in SUPPORTED_EXTENSIONS


def declared_type(path: str | Path) -> str:
    return DECLARED_TYPES.get(extension_of(path), "Tipo no soportado")


def media_kind(path: str | Path) -> str:
    ext = extension_of(path)
    if ext in SUPPORTED_IMAGE_EXTENSIONS:
        return "image"
    if ext in SUPPORTED_VIDEO_EXTENSIONS:
        return "video"
    return "other"


def _isobmff_label(brand: str) -> tuple[str, str]:
    normalized = brand.replace("\x00", " ").strip().lower()
    if normalized in {"qt", "qt  "} or normalized.startswith("qt"):
        return "isobmff", "QuickTime (MOV)"
    if normalized in {"heic", "heix", "hevc", "hevx", "mif1", "msf1"}:
        return "heif", "HEIF/HEIC"
    if normalized in {"avif", "avis"}:
        return "avif", "AVIF"
    if normalized in {"m4a", "m4b", "m4p"}:
        return "isobmff", "Contenedor MPEG-4 de audio"
    return "isobmff", f"Contenedor MP4/QuickTime (marca {normalized or 'desconocida'})"


def detect_signature(header: bytes) -> dict[str, Any]:
    """Compara la cabecera binaria contra firmas forenses conocidas."""
    head = header or b""
    key = "unknown"
    label = "Desconocido"
    detail = ""

    if head.startswith(b"\xff\xd8\xff"):
        key, label = "jpeg", "JPEG"
    elif head.startswith(b"\x89PNG\r\n\x1a\n"):
        key, label = "png", "PNG"
    elif head[:4] in {b"II*\x00", b"MM\x00*"}:
        key, label = "tiff", "TIFF"
    elif len(head) >= 12 and head[:4] == b"RIFF":
        subtype = head[8:12]
        if subtype == b"WEBP":
            key, label = "webp", "WebP"
        elif subtype == b"AVI ":
            key, label = "avi", "AVI"
        elif subtype == b"WAVE":
            key, label = "wav", "WAV (audio)"
        else:
            key, label = "riff", f"RIFF ({subtype.decode('ascii', 'replace').strip()})"
    elif len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12].decode("latin-1", "replace")
        key, label = _isobmff_label(brand)
        detail = f"marca ftyp: {brand!r}"
    elif head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        key, label = "gif", "GIF"
    elif head.startswith(b"BM"):
        key, label = "bmp", "BMP"
    elif head.startswith(b"%PDF-"):
        key, label = "pdf", "Documento PDF"
    elif head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        key, label = "zip", "Archivo ZIP/Office"
    elif head.startswith(b"Rar!\x1a\x07"):
        key, label = "rar", "Archivo RAR"
    elif head.startswith(b"7z\xbc\xaf\x27\x1c"):
        key, label = "7z", "Archivo 7-Zip"
    elif head.startswith(b"MZ"):
        key, label = "pe", "Ejecutable Windows (PE/MZ)"
    elif head.startswith(b"\x7fELF"):
        key, label = "elf", "Ejecutable ELF"
    elif head.startswith(b"SQLite format 3\x00"):
        key, label = "sqlite", "Base de datos SQLite"
    elif head.startswith(b"ID3") or (len(head) > 2 and head[0] == 0xFF and head[1] in {0xFB, 0xF3, 0xF2}):
        key, label = "mp3", "Audio MP3"
    elif head.startswith(b"OggS"):
        key, label = "ogg", "Audio Ogg"
    elif head.startswith(b"fLaC"):
        key, label = "flac", "Audio FLAC"
    elif head.startswith(b"\x1aE\xdf\xa3"):
        key, label = "matroska", "Contenedor Matroska/WebM"
    elif not head:
        key, label = "empty", "Archivo vacío"

    hex_preview = " ".join(f"{byte:02X}" for byte in head[:16])
    if len(head) > 16:
        hex_preview += " ..."
    return {
        "key": key,
        "type": label,
        "hex": hex_preview,
        "detail": detail,
        "header_size": len(head),
    }


def _read_header(path: Path, size: int = 64) -> bytes:
    with path.open("rb") as stream:
        return stream.read(size)


def validate_magic(path: str | Path, header: bytes | None = None) -> dict[str, Any]:
    """Valida la firma real contra la extensión declarada del archivo."""
    file_path = Path(path)
    ext = extension_of(file_path)
    declared = declared_type(file_path)
    expected = EXPECTED_SIGNATURES.get(ext, set())
    try:
        data = header if header is not None else _read_header(file_path)
        signature = detect_signature(data)
        match = signature["key"] in expected
        if match:
            reason = f"La firma {signature['type']} coincide con la extensión {ext}."
        elif signature["key"] == "empty":
            reason = "El archivo está vacío o no contiene una firma verificable."
        else:
            reason = (
                f"La firma detectada es {signature['type']}, pero la extensión declara "
                f"{declared}. Posible archivo renombrado o camuflado."
            )
        return {
            "declared_type": declared,
            "declared_extension": ext,
            "detected_type": signature["type"],
            "detected_key": signature["key"],
            "magic_hex": signature["hex"],
            "magic_detail": signature["detail"],
            "magic_match": match,
            "reason": reason,
            "error": "",
        }
    except OSError as exc:
        return {
            "declared_type": declared,
            "declared_extension": ext,
            "detected_type": "No verificable",
            "detected_key": "error",
            "magic_hex": "",
            "magic_detail": "",
            "magic_match": False,
            "reason": "No fue posible leer la cabecera del archivo.",
            "error": str(exc),
        }


def _timestamp_iso(timestamp: float | None) -> str | None:
    if not timestamp:
        return None
    try:
        return datetime.fromtimestamp(timestamp).astimezone().isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


def _file_timestamps(stat_result: os.stat_result) -> dict[str, Any]:
    if os.name == "nt":
        creation = float(stat_result.st_ctime)
        semantics = "Creación del archivo (Windows)"
    else:
        birth = getattr(stat_result, "st_birthtime", None)
        if birth is not None:
            creation = float(birth)
            semantics = "Creación del archivo (sistema de archivos)"
        else:
            creation = float(stat_result.st_ctime)
            semantics = "Cambio de metadatos (ctime, POSIX; no equivale a creación)"
    return {
        "created_ts": _timestamp_iso(creation),
        "modified_ts": _timestamp_iso(stat_result.st_mtime),
        "accessed_ts": _timestamp_iso(stat_result.st_atime),
        "creation_semantics": semantics,
        "size_bytes": int(stat_result.st_size),
    }


def build_evidence_record(path: str | Path) -> dict[str, Any]:
    """Obtiene MACB, tamaño y firma real de un archivo sin modificarlo."""
    file_path = Path(path).expanduser().resolve()
    if not file_path.exists():
        raise FileNotFoundError(f"No existe el archivo: {file_path}")
    if not file_path.is_file():
        raise ValueError(f"La ruta no es un archivo regular: {file_path}")
    stat_result = file_path.stat()
    header = _read_header(file_path)
    magic = validate_magic(file_path, header)
    timestamps = _file_timestamps(stat_result)
    size_bytes = timestamps["size_bytes"]
    kind = media_kind(file_path)
    record = {
        "file_name": file_path.name,
        "file_path": str(file_path),
        "file_path_key": os.path.normcase(os.path.abspath(str(file_path))),
        "extension": extension_of(file_path),
        "size_bytes": size_bytes,
        "size_human": human_size(size_bytes),
        "size_kb": round(size_bytes / 1024.0, 2),
        "size_mb": round(size_bytes / (1024.0 * 1024.0), 4),
        "media_kind": kind,
        "declared_type": magic["declared_type"],
        "magic_type": magic["detected_type"],
        "magic_hex": magic["magic_hex"],
        "magic_detail": magic["magic_detail"],
        "magic_match": magic["magic_match"],
        "magic_reason": magic["reason"],
        "magic_error": magic["error"],
        "extension_supported": extension_of(file_path) in SUPPORTED_EXTENSIONS,
        **timestamps,
    }
    return record


def collect_supported_files(
    folder: str | Path,
    recursive: bool = True,
    cancel_event: threading.Event | None = None,
) -> tuple[list[Path], list[str]]:
    """Enumera archivos soportados, registrando carpetas inaccesibles."""
    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"La carpeta no existe o no es válida: {root}")
    files: list[Path] = []
    warnings: list[str] = []
    if recursive:
        for current_root, dirnames, filenames in os.walk(root):
            if cancel_event is not None and cancel_event.is_set():
                break
            dirnames[:] = sorted(
                name for name in dirnames if name not in SKIP_FOLDERS and not name.startswith(".")
            )
            for filename in sorted(filenames):
                candidate = Path(current_root) / filename
                if extension_of(candidate) in SUPPORTED_EXTENSIONS:
                    files.append(candidate)
    else:
        try:
            for candidate in sorted(root.iterdir(), key=lambda item: item.name.lower()):
                if candidate.is_file() and extension_of(candidate) in SUPPORTED_EXTENSIONS:
                    files.append(candidate)
        except OSError as exc:
            warnings.append(f"{root}: {exc}")
    return files, warnings


def load_paths(
    paths: Iterable[str | Path],
    progress_callback: Callable[[int, int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Construye registros de evidencia para una lista de archivos.

    Devuelve ``(registros, errores)``. Un archivo ilegible no cancela el lote.
    """
    unique: list[Path] = []
    seen: set[str] = set()
    for raw in paths:
        path = Path(raw).expanduser().resolve()
        key = os.path.normcase(os.path.abspath(str(path)))
        if key in seen:
            continue
        seen.add(key)
        unique.append(path)
    records: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    total = len(unique)
    for index, path in enumerate(unique, start=1):
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            records.append(build_evidence_record(path))
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": str(exc)})
        if progress_callback is not None:
            progress_callback(index, total, str(path))
    return records, errors


def scan_folder(
    folder: str | Path,
    recursive: bool = True,
    progress_callback: Callable[[int, int, str], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], list[str]]:
    """Escanea una carpeta y devuelve registros, errores y advertencias."""
    files, warnings = collect_supported_files(folder, recursive=recursive, cancel_event=cancel_event)
    records, errors = load_paths(files, progress_callback=progress_callback, cancel_event=cancel_event)
    return records, errors, warnings


def summarize_records(records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Resumen rápido para encabezados y estado de la interfaz."""
    total = len(records)
    images = sum(1 for item in records if item.get("media_kind") == "image")
    videos = sum(1 for item in records if item.get("media_kind") == "video")
    mismatches = sum(1 for item in records if not item.get("magic_match"))
    total_bytes = sum(int(item.get("size_bytes") or 0) for item in records)
    return {
        "total": total,
        "images": images,
        "videos": videos,
        "mismatches": mismatches,
        "total_bytes": total_bytes,
        "total_human": human_size(total_bytes),
    }


__all__ = [
    "SUPPORTED_IMAGE_EXTENSIONS",
    "SUPPORTED_VIDEO_EXTENSIONS",
    "SUPPORTED_EXTENSIONS",
    "DECLARED_TYPES",
    "detect_signature",
    "validate_magic",
    "build_evidence_record",
    "collect_supported_files",
    "load_paths",
    "scan_folder",
    "summarize_records",
    "is_supported",
    "declared_type",
    "media_kind",
    "extension_of",
]
