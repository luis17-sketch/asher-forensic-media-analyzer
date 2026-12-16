"""Núcleo de Asher Forensic Media Analyzer.

Este paquete concentra la lógica forense independiente de la interfaz gráfica:
gestión de casos, identificación de evidencia, integridad, metadatos,
detección de manipulación, hallazgos y utilidades compartidas.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOGGER = logging.getLogger(__name__)

APP_NAME = "Asher"
APP_LONG_NAME = "Asher Forensic Media Analyzer"
APP_VERSION = "1.0.0"
APP_AUTHOR = "Proyecto Asher"
APP_LICENSE = "MIT"
DEFAULT_EVIDENCE_TYPE = "Imágenes Digitales y Archivos Multimedia"

_IS_FROZEN = bool(getattr(sys, "frozen", False))

# ``RESOURCE_ROOT`` apunta a los archivos empaquetados (plantillas, binarios).
# En un ejecutable PyInstaller onefile viven en la carpeta temporal _MEIPASS.
if _IS_FROZEN:
    _MEIPASS = getattr(sys, "_MEIPASS", "")
    RESOURCE_ROOT = Path(_MEIPASS).resolve() if _MEIPASS else Path(sys.executable).resolve().parent
    PROJECT_ROOT = Path(sys.executable).resolve().parent
else:
    RESOURCE_ROOT = Path(__file__).resolve().parents[2]
    PROJECT_ROOT = RESOURCE_ROOT

_DATA_ENV = os.environ.get("ASHER_DATA_DIR", "").strip()


def _default_data_dir() -> Path:
    """Prefiere ``asher_data`` junto al ejecutable y usa LOCALAPPDATA si no hay permiso."""
    candidate = PROJECT_ROOT / "asher_data"
    try:
        candidate.mkdir(parents=True, exist_ok=True)
        probe = candidate / ".asher_write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        return candidate
    except OSError:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home())
        fallback = Path(base) / "Asher" / "asher_data"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


DATA_DIR = Path(_DATA_ENV).expanduser().resolve() if _DATA_ENV else _default_data_dir()
DB_PATH = DATA_DIR / "asher_cases.db"
CASES_JSON_DIR = DATA_DIR / "cases_json"
WORKSPACE_ROOT = DATA_DIR / "workspace"
CONFIG_PATH = DATA_DIR / "config.json"
TEMPLATES_DIR = RESOURCE_ROOT / "app" / "reports" / "templates"

REPORT_SUBDIRS = (
    "ela",
    "thumbnails",
    "charts",
    "maps",
    "metadata",
    "reports",
    "video_frames",
    "report_assets",
    "exports",
)

_WINDOWS_RESERVED = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def ensure_directories() -> None:
    """Crea la estructura de datos local de la aplicación."""
    for directory in (DATA_DIR, CASES_JSON_DIR, WORKSPACE_ROOT):
        directory.mkdir(parents=True, exist_ok=True)


def now_local() -> datetime:
    """Fecha y hora local con zona horaria."""
    return datetime.now().astimezone()


def iso_now() -> str:
    """Timestamp ISO-8601 local con desplazamiento de zona horaria."""
    return now_local().isoformat(timespec="seconds")


def format_datetime(value: str | datetime | None, fallback: str = "No disponible") -> str:
    """Presenta una fecha ISO de forma legible sin perder información."""
    if not value:
        return fallback
    if isinstance(value, datetime):
        dt = value
    else:
        text = str(value).strip()
        if not text:
            return fallback
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return text
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.strftime("%Y-%m-%d %H:%M:%S %Z").strip()


def parse_iso_datetime(value: Any) -> datetime | None:
    """Convierte valores ISO, EXIF o de sistema de archivos a datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.astimezone()
    text = str(value).strip()
    if not text:
        return None
    candidates = [text.replace("Z", "+00:00")]
    # Formato EXIF: 2024:05:01 12:30:00 o 2024:05:01 12:30:00.123
    exif_match = re.match(
        r"^(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*(.*)$",
        text,
    )
    if exif_match:
        year, month, day, hour, minute, second, fraction, suffix = exif_match.groups()
        micro = int((fraction or "0")[:6].ljust(6, "0"))
        base = f"{year}-{month}-{day}T{hour}:{minute}:{second}.{micro:06d}"
        suffix = (suffix or "").strip()
        if suffix in {"Z", "z"}:
            base += "+00:00"
        elif re.match(r"^[+-]\d{2}:?\d{2}$", suffix):
            suffix = suffix if ":" in suffix else f"{suffix[:3]}:{suffix[3:]}"
            base += suffix
        candidates.insert(0, base)
    date_only = re.match(r"^(\d{4})[:\-](\d{2})[:\-](\d{2})$", text)
    if date_only:
        candidates.append(f"{date_only.group(1)}-{date_only.group(2)}-{date_only.group(3)}T00:00:00")
    for candidate in candidates:
        try:
            dt = datetime.fromisoformat(candidate)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.astimezone()
        return dt
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try:
            return datetime.strptime(text, fmt).astimezone()
        except ValueError:
            continue
    return None


def human_size(num_bytes: int | float | None) -> str:
    """Tamaño legible con unidades binarias y precisión útil."""
    if num_bytes is None:
        return "No disponible"
    value = float(num_bytes)
    units = ("B", "KB", "MB", "GB", "TB")
    for unit in units:
        if abs(value) < 1024.0 or unit == units[-1]:
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} TB"


def safe_filename(name: Any, fallback: str = "sin_nombre", max_length: int = 140) -> str:
    """Genera un nombre seguro para Windows/Linux conservando legibilidad."""
    text = str(name or "").strip()
    text = _INVALID_FILENAME_CHARS.sub("_", text)
    text = re.sub(r"\s+", " ", text).strip(" .")
    if not text:
        text = fallback
    if text.split(".")[0].upper() in _WINDOWS_RESERVED:
        text = f"_{text}"
    if len(text) > max_length:
        stem = Path(text).stem[: max_length - 16]
        suffix = Path(text).suffix[:12]
        text = f"{stem}{suffix}"
    return text or fallback


def unique_path(path: Path) -> Path:
    """Devuelve una ruta libre añadiendo un contador si ya existe."""
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    for index in range(2, 10000):
        candidate = path.with_name(f"{stem}_{index}{suffix}")
        if not candidate.exists():
            return candidate
    raise RuntimeError(f"No fue posible generar una ruta única para {path}")


def json_default(value: Any) -> Any:
    """Serializador JSON para tipos usados por los motores de Asher."""
    if isinstance(value, (datetime,)):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    if isinstance(value, bytes):
        return value.hex().upper()
    if hasattr(value, "item"):
        try:
            return value.item()
        except Exception:  # pragma: no cover - tipos exóticos
            LOGGER.debug("No se pudo normalizar el valor %r al serializar JSON", value, exc_info=True)
    return str(value)


def atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(handle, "w", encoding=encoding, newline="\n") as stream:
            stream.write(content)
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            try:
                os.remove(temp_name)
            except OSError:
                LOGGER.debug("No se pudo eliminar el temporal %s", temp_name, exc_info=True)


def atomic_write_bytes(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(content)
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            try:
                os.remove(temp_name)
            except OSError:
                LOGGER.debug("No se pudo eliminar el temporal %s", temp_name, exc_info=True)


def atomic_write_json(path: Path, payload: Any) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2, default=json_default)
    atomic_write_text(path, text + "\n")


def read_json(path: Path, default: Any = None) -> Any:
    try:
        with path.open("r", encoding="utf-8") as stream:
            return json.load(stream)
    except (OSError, ValueError, TypeError):
        return default


def load_config() -> dict[str, Any]:
    data = read_json(CONFIG_PATH, {})
    return data if isinstance(data, dict) else {}


def save_config(config: dict[str, Any]) -> None:
    atomic_write_json(CONFIG_PATH, config)


__all__ = [
    "APP_NAME",
    "APP_LONG_NAME",
    "APP_VERSION",
    "APP_AUTHOR",
    "APP_LICENSE",
    "DEFAULT_EVIDENCE_TYPE",
    "RESOURCE_ROOT",
    "PROJECT_ROOT",
    "DATA_DIR",
    "DB_PATH",
    "CASES_JSON_DIR",
    "WORKSPACE_ROOT",
    "CONFIG_PATH",
    "TEMPLATES_DIR",
    "REPORT_SUBDIRS",
    "ensure_directories",
    "now_local",
    "iso_now",
    "format_datetime",
    "parse_iso_datetime",
    "human_size",
    "safe_filename",
    "unique_path",
    "json_default",
    "atomic_write_text",
    "atomic_write_bytes",
    "atomic_write_json",
    "read_json",
    "load_config",
    "save_config",
]
