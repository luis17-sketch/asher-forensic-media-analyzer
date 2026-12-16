"""Detección de ExifTool y extracción/normalización de metadatos.

Asher busca ExifTool de forma automática en ``./bin``, en la raíz del proyecto,
en el ``PATH`` y permite fijar una ruta manual persistente. Toda invocación se
realiza sin consola visible y con tiempos de espera para no congelar la GUI.
"""

from __future__ import annotations

import json
import logging
import mimetypes
import os
import re
import shutil
import subprocess
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence

from . import (
    APP_VERSION,
    CONFIG_PATH,
    PROJECT_ROOT,
    RESOURCE_ROOT,
    load_config,
    parse_iso_datetime,
    safe_filename,
    save_config,
)
from .evidence_loader import extension_of, media_kind

LOGGER = logging.getLogger(__name__)

EXIFTOOL_NAMES = (
    "exiftool.exe",
    "exiftool(-k).exe",
    "exiftool",
    "exiftool(-k)",
)

PREFERRED_GROUPS = (
    "Composite",
    "EXIF",
    "XMP",
    "QuickTime",
    "Keys",
    "ItemList",
    "UserData",
    "IPTC",
    "MakerNotes",
    "PNG",
    "RIFF",
    "File",
)


class ExifToolError(RuntimeError):
    """ExifTool no está disponible o devolvió una respuesta inválida."""


class OperationCancelled(RuntimeError):
    """Operación cancelada por el usuario."""


def _hidden_startupinfo() -> subprocess.STARTUPINFO | None:
    if os.name != "nt":
        return None
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    return startupinfo


def _no_window_flags() -> int:
    if os.name == "nt":
        return getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return 0


def _run_command(
    command: Sequence[str], timeout: float = 300.0, binary: bool = False
) -> subprocess.CompletedProcess:
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "timeout": timeout,
        "startupinfo": _hidden_startupinfo(),
        "creationflags": _no_window_flags(),
    }
    if not binary:
        kwargs.update({"text": True, "encoding": "utf-8", "errors": "replace"})
    return subprocess.run(list(command), **kwargs)


class ExifToolLocator:
    """Localizador inteligente con caché y ruta manual persistente."""

    def __init__(
        self,
        project_root: str | Path | None = None,
        config_path: str | Path | None = None,
    ) -> None:
        self.project_root = Path(project_root or PROJECT_ROOT).resolve()
        self.config_path = Path(config_path or CONFIG_PATH).resolve()
        self._resolved: Path | None = None
        self._version = ""
        self._source = ""
        self._last_error = ""

    # ------------------------------------------------------------------
    # Búsqueda
    # ------------------------------------------------------------------
    def _configured_candidate(self) -> Path | None:
        config = load_config()
        raw = str(config.get("exiftool_path", "") or "").strip()
        if not raw:
            return None
        path = Path(raw).expanduser()
        if path.is_dir():
            for name in EXIFTOOL_NAMES:
                candidate = path / name
                if candidate.is_file():
                    return candidate
            return None
        return path if path.is_file() else None

    def _name_candidates(
        self, directory: Path, source: str, recursive: bool = False
    ) -> Iterable[tuple[Path, str]]:
        if not directory.is_dir():
            return
        for name in EXIFTOOL_NAMES:
            candidate = directory / name
            if candidate.is_file():
                yield candidate, source
        # Distribuciones portables que ubican el binario en subcarpetas.
        try:
            for pattern in ("exiftool*.exe", "exiftool"):
                for candidate in sorted(directory.glob(pattern)):
                    if candidate.is_file():
                        yield candidate, source
            if not recursive:
                return
            for candidate in sorted(directory.glob("**/exiftool*.exe")):
                if candidate.is_file():
                    yield candidate, source
            for candidate in sorted(directory.glob("**/exiftool")):
                if candidate.is_file():
                    yield candidate, source
        except OSError:
            return

    def _path_candidates(self) -> Iterable[tuple[Path, str]]:
        for name in EXIFTOOL_NAMES:
            found = shutil.which(name)
            if found:
                yield Path(found), "PATH del sistema"

    def candidates(self) -> Iterable[tuple[Path, str]]:
        env_path = os.environ.get("ASHER_EXIFTOOL", "").strip()
        if env_path:
            candidate = Path(env_path).expanduser()
            if candidate.is_file():
                yield candidate, "variable ASHER_EXIFTOOL"
        manual = self._configured_candidate()
        if manual is not None:
            yield manual, "ruta manual"
        yield from self._name_candidates(self.project_root / "bin", "carpeta ./bin", recursive=True)
        if RESOURCE_ROOT != self.project_root:
            # ExifTool empaquetado dentro del ejecutable (carpeta temporal _MEIPASS).
            yield from self._name_candidates(
                RESOURCE_ROOT / "bin", "recursos integrados", recursive=True
            )
        yield from self._name_candidates(self.project_root, "raíz del proyecto")
        yield from self._path_candidates()

    def validate(self, path: str | Path) -> tuple[bool, str]:
        candidate = Path(path).expanduser()
        if not candidate.is_file():
            return False, "La ruta no corresponde a un archivo ejecutable."
        try:
            result = _run_command([str(candidate), "-ver"], timeout=20.0)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"No fue posible ejecutar ExifTool: {exc}"
        if result.returncode != 0:
            error = (result.stderr or result.stdout or "").strip()
            return False, f"ExifTool devolvió un error: {error[:500]}"
        version = (result.stdout or "").strip().splitlines()[0] if result.stdout else ""
        if not version:
            return False, "ExifTool no devolvió un número de versión."
        return True, version

    def find(self, force: bool = False) -> Path | None:
        if self._resolved is not None and not force and self._resolved.is_file():
            return self._resolved
        self._resolved = None
        self._version = ""
        self._source = ""
        self._last_error = ""
        seen: set[str] = set()
        for candidate, source in self.candidates():
            key = os.path.normcase(os.path.abspath(str(candidate)))
            if key in seen:
                continue
            seen.add(key)
            valid, detail = self.validate(candidate)
            if valid:
                self._resolved = candidate.resolve()
                self._version = detail
                self._source = source
                return self._resolved
            self._last_error = detail
        return None

    @property
    def path(self) -> Path | None:
        return self.find()

    @property
    def version(self) -> str:
        if self.find() is None:
            return ""
        return self._version

    def status(self, force: bool = False) -> dict[str, Any]:
        path = self.find(force=force)
        return {
            "available": path is not None,
            "path": str(path) if path else "",
            "version": self._version if path else "",
            "source": self._source if path else "",
            "error": self._last_error if path is None else "",
        }

    def set_manual_path(self, path: str | Path) -> dict[str, Any]:
        candidate = Path(path).expanduser()
        if candidate.is_dir():
            for name in EXIFTOOL_NAMES:
                if (candidate / name).is_file():
                    candidate = candidate / name
                    break
        candidate = candidate.resolve()
        valid, detail = self.validate(candidate)
        if not valid:
            raise ExifToolError(detail)
        config = load_config()
        config["exiftool_path"] = str(candidate)
        save_config(config)
        self._resolved = candidate
        self._version = detail
        self._source = "ruta manual"
        return self.status(force=True)

    def clear_manual_path(self) -> None:
        config = load_config()
        config.pop("exiftool_path", None)
        save_config(config)
        self._resolved = None
        self._version = ""
        self._source = ""


# ----------------------------------------------------------------------
# Utilidades de normalización
# ----------------------------------------------------------------------
def _string(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        parts = [_string(item) for item in value]
        return "; ".join(part for part in parts if part)
    if isinstance(value, dict):
        try:
            return json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError):
            return str(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value).strip()


def _clean(value: Any) -> str:
    text = _string(value)
    text = text.replace("\x00", " ").strip()
    text = re.sub(r"\s+", " ", text)
    if text.lower() in {"n/a", "na", "none", "unknown", "desconocido", "-"}:
        return ""
    return text


def _to_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, (list, tuple)):
        try:
            if len(value) == 3:
                return float(value[0]) + float(value[1]) / 60.0 + float(value[2]) / 3600.0
            if len(value) == 2:
                return float(value[0]) + float(value[1]) / 60.0
        except (TypeError, ValueError, ZeroDivisionError):
            return None
    text = _string(value).replace(",", ".")
    match = re.search(r"[-+]?\d+(?:\.\d+)?", text)
    if not match:
        return None
    try:
        return float(match.group(0))
    except ValueError:
        return None


def _dms_to_decimal(value: Any) -> float | None:
    """Convierte grados/minutos/segundos o una cadena DMS a decimal."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, (list, tuple)):
        try:
            parts = [float(item) for item in value]
        except (TypeError, ValueError):
            return None
        if len(parts) >= 3:
            return parts[0] + parts[1] / 60.0 + parts[2] / 3600.0
        if len(parts) == 2:
            return parts[0] + parts[1] / 60.0
        if len(parts) == 1:
            return parts[0]
        return None
    text = _string(value).strip().replace(",", ".")
    if not text:
        return None
    try:
        return float(text.split()[0])
    except ValueError:
        LOGGER.debug("No se pudo parsear el valor numérico %s", text, exc_info=True)
    match = re.match(
        r"^\s*([+-]?\d+(?:\.\d+)?)\s*(?:deg|°|d)?\s*(?:(\d+(?:\.\d+)?)\s*['′m])?\s*"
        r"(?:(\d+(?:\.\d+)?)\s*[\"″s])?\s*([NSEW])?\s*$",
        text,
        re.IGNORECASE,
    )
    if not match:
        return None
    degrees = float(match.group(1))
    minutes = float(match.group(2) or 0)
    seconds = float(match.group(3) or 0)
    return degrees + minutes / 60.0 + seconds / 3600.0


def _apply_ref(value: float | None, ref: Any) -> float | None:
    if value is None:
        return None
    ref_text = _clean(ref).upper()
    if value < 0:
        return value
    if ref_text.startswith("S") or ref_text.startswith("W"):
        return -abs(value)
    return value


def _parse_coordinate_pair(value: Any) -> tuple[float | None, float | None]:
    text = _string(value).strip().replace(",", " ")
    if not text:
        return None, None
    coords = re.findall(r"[-+]?\d+(?:\.\d+)?", text)
    if len(coords) >= 2:
        try:
            return float(coords[0]), float(coords[1])
        except ValueError:
            return None, None
    return None, None


def _parse_duration(value: Any) -> float | None:
    if isinstance(value, (int, float)):
        return float(value)
    text = _string(value).strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        LOGGER.debug("No se pudo parsear la duración %s", text, exc_info=True)
    match = re.match(r"^(\d+):(\d{2}):(\d{2}(?:\.\d+)?)$", text)
    if match:
        return int(match.group(1)) * 3600 + int(match.group(2)) * 60 + float(match.group(3))
    return None


def _parse_int(value: Any) -> int | None:
    number = _to_float(value)
    return int(round(number)) if number is not None else None


class MetadataIndex:
    """Índice de etiquetas por nombre base con prioridad de grupos."""

    def __init__(self, raw: dict[str, Any]) -> None:
        self.raw = raw
        self.by_base: dict[str, list[tuple[str, Any]]] = {}
        for key, value in raw.items():
            base = key.split(":", 1)[1] if ":" in key else key
            self.by_base.setdefault(base.lower(), []).append((key, value))

    def values(self, *names: str) -> list[tuple[str, Any]]:
        output: list[tuple[str, Any]] = []
        for name in names:
            output.extend(self.by_base.get(name.lower(), []))
        return output

    def get(
        self,
        *names: str,
        groups: Sequence[str] | None = None,
        default: Any = None,
    ) -> Any:
        candidates = self.values(*names)
        if not candidates:
            return default
        if groups:
            order = {group.lower(): index for index, group in enumerate(groups)}

            def sort_key(item: tuple[str, Any]) -> tuple[int, int]:
                full = item[0]
                group = full.split(":", 1)[0].lower() if ":" in full else ""
                return (order.get(group, len(order) + 1), len(full))

            candidates = sorted(candidates, key=sort_key)
        for _, value in candidates:
            if value is not None and _string(value) != "":
                return value
        return default

    def get_float(self, *names: str, groups: Sequence[str] | None = None) -> float | None:
        return _to_float(self.get(*names, groups=groups))

    def get_int(self, *names: str, groups: Sequence[str] | None = None) -> int | None:
        return _parse_int(self.get(*names, groups=groups))

    def groups(self) -> list[str]:
        return sorted(
            {
                key.split(":", 1)[0]
                for key in self.raw
                if ":" in key and key.split(":", 1)[0]
            }
        )


def _normalized_date(value: Any) -> tuple[str, str]:
    raw = _string(value)
    if not raw:
        return "", ""
    parsed = parse_iso_datetime(raw)
    return raw, parsed.isoformat(timespec="seconds") if parsed else raw


def _gps_from_index(index: MetadataIndex) -> dict[str, Any]:
    groups = ("Composite", "EXIF", "XMP", "QuickTime", "Keys", "ItemList", "MakerNotes")
    lat_raw = index.get("GPSLatitude", groups=groups)
    lon_raw = index.get("GPSLongitude", groups=groups)
    lat_ref = index.get("GPSLatitudeRef", groups=groups)
    lon_ref = index.get("GPSLongitudeRef", groups=groups)
    lat = _dms_to_decimal(lat_raw) if lat_raw is not None else None
    lon = _dms_to_decimal(lon_raw) if lon_raw is not None else None
    lat = _apply_ref(lat, lat_ref)
    lon = _apply_ref(lon, lon_ref)

    if lat is None or lon is None:
        for pair_name in ("GPSPosition", "GPSCoordinates", "Location", "Geolocation"):
            pair = index.get(pair_name, groups=groups)
            if pair is not None:
                pair_lat, pair_lon = _parse_coordinate_pair(pair)
                if pair_lat is not None and pair_lon is not None:
                    lat, lon = pair_lat, pair_lon
                    break

    alt_raw = index.get("GPSAltitude", "GPSAltitudeRef", groups=groups)
    altitude: float | None = None
    if alt_raw is not None:
        if isinstance(alt_raw, dict):
            altitude = _to_float(alt_raw.get("Altitude") or alt_raw.get("value"))
        else:
            altitude = _to_float(alt_raw)

    if lat is None or lon is None:
        return {
            "gps_lat": None,
            "gps_lon": None,
            "gps_altitude": None,
            "gps_ref": "",
            "gps_source": "",
            "gps_maps_url": "",
            "gps_osm_url": "",
        }
    if not (-90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0):
        return {
            "gps_lat": None,
            "gps_lon": None,
            "gps_altitude": None,
            "gps_ref": "",
            "gps_source": "Coordenadas inválidas descartadas",
            "gps_maps_url": "",
            "gps_osm_url": "",
        }
    lat = round(lat, 7)
    lon = round(lon, 7)
    source_key = ""
    for key, value in index.values("GPSLatitude", "GPSPosition", "GPSCoordinates"):
        if value is not None and _string(value):
            source_key = key
            break
    refs = " ".join(part for part in (_clean(lat_ref), _clean(lon_ref)) if part)
    return {
        "gps_lat": lat,
        "gps_lon": lon,
        "gps_altitude": round(altitude, 2) if altitude is not None else None,
        "gps_ref": refs,
        "gps_source": source_key,
        "gps_maps_url": f"https://www.google.com/maps?q={lat:.7f},{lon:.7f}",
        "gps_osm_url": f"https://www.openstreetmap.org/?mlat={lat:.7f}&mlon={lon:.7f}#map=16/{lat:.7f}/{lon:.7f}",
    }


def _image_dimensions(path: str | Path) -> tuple[int | None, int | None]:
    try:
        from PIL import Image

        with Image.open(path) as image:
            return image.width, image.height
    except Exception:
        return None, None


def normalize_metadata(
    raw: dict[str, Any],
    path: str | Path,
    method: str = "ExifTool",
    exiftool_version: str = "",
    warnings: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Normaliza metadatos heterogéneos a un contrato estable para Asher."""
    file_path = Path(path)
    index = MetadataIndex(raw)
    make = _clean(index.get("Make", "CameraManufacturer", "Manufacturer"))
    model = _clean(index.get("Model", "CameraModelName", "UniqueCameraModel", "DeviceModel"))
    if make and model and not model.lower().startswith(make.lower()):
        device = f"{make} {model}"
    else:
        device = model or make
    software_raw = index.get(
        "Software", "CreatorTool", "SoftwareVersion", "EditingSoftware", "Encoder"
    )
    software = _clean(software_raw)

    serial = _clean(
        index.get(
            "SerialNumber",
            "InternalSerialNumber",
            "BodySerialNumber",
            "CameraSerialNumber",
            "LensSerialNumber",
        )
    )
    lens = _clean(index.get("LensModel", "Lens", "LensInfo"))

    original_raw = index.get(
        "DateTimeOriginal",
        "CreateDate",
        "MediaCreateDate",
        "CreationDate",
        "DateTimeCreated",
        "DateCreated",
    )
    create_raw = index.get("CreateDate", "MediaCreateDate", "CreationDate", "DateTimeCreated")
    modify_raw = index.get("ModifyDate", "MetadataDate", "TimeStamp", "DateModified")
    file_modify_raw = index.get("FileModifyDate", "FileModificationDate")
    original_raw_text, original = _normalized_date(original_raw)
    create_raw_text, create_date = _normalized_date(create_raw)
    modify_raw_text, modify_date = _normalized_date(modify_raw)
    file_modify_raw_text, file_modify_date = _normalized_date(file_modify_raw)

    delta_seconds: float | None = None
    original_dt = parse_iso_datetime(original)
    modify_dt = parse_iso_datetime(modify_date)
    if original_dt and modify_dt:
        delta_seconds = (modify_dt - original_dt).total_seconds()

    width = index.get_int(
        "ImageWidth", "ExifImageWidth", "PixelXDimension", "SourceImageWidth", "Width"
    )
    height = index.get_int(
        "ImageHeight", "ExifImageHeight", "PixelYDimension", "SourceImageHeight", "Height"
    )
    if (width is None or height is None) and media_kind(file_path) == "image":
        fallback_width, fallback_height = _image_dimensions(file_path)
        width = width or fallback_width
        height = height or fallback_height

    duration = _parse_duration(
        index.get("Duration", "MediaDuration", "TrackDuration", "PlayDuration")
    )
    frame_rate = index.get_float("VideoFrameRate", "FrameRate", "AvgFrameRate")
    codec = _clean(
        index.get("CompressorID", "VideoCodec", "CodecID", "Compression", "Format")
    )
    audio_channels = index.get_int("AudioChannels", "ChannelCount", "Channels")
    orientation = _clean(index.get("Orientation", "Rotation"))
    iso = index.get_int("ISO", "ISOSpeedRatings", "PhotographicSensitivity")
    exposure = _clean(index.get("ExposureTime", "ShutterSpeedValue"))
    f_number = index.get_float("FNumber", "ApertureValue")
    focal_length = _to_float(index.get("FocalLength"))
    file_type = _clean(index.get("FileType", "MIMEType"))
    mime_type = mimetypes.guess_type(file_path.name)[0] or _clean(index.get("MIMEType"))

    gps = _gps_from_index(index)
    groups = index.groups()
    return {
        "file_name": file_path.name,
        "file_path": str(file_path),
        "extension": extension_of(file_path),
        "media_kind": media_kind(file_path),
        "make": make,
        "model": model,
        "device": device,
        "software": software,
        "serial_number": serial,
        "lens": lens,
        "datetime_original_raw": original_raw_text,
        "datetime_original": original,
        "create_date_raw": create_raw_text,
        "create_date": create_date,
        "modify_date_raw": modify_raw_text,
        "modify_date": modify_date,
        "file_modify_date_raw": file_modify_raw_text,
        "file_modify_date": file_modify_date,
        "datetime_delta_seconds": delta_seconds,
        "width": width,
        "height": height,
        "orientation": orientation,
        "iso": iso,
        "exposure_time": exposure,
        "f_number": f_number,
        "focal_length": focal_length,
        "duration_seconds": duration,
        "frame_rate": frame_rate,
        "video_codec": codec,
        "audio_channels": audio_channels,
        "file_type": file_type,
        "mime_type": mime_type,
        "tag_count": len(raw),
        "groups": groups,
        "extraction_method": method,
        "exiftool_version": exiftool_version,
        "warnings": list(warnings or []),
        **gps,
    }


# ----------------------------------------------------------------------
# Motor principal
# ----------------------------------------------------------------------
class MetadataEngine:
    """Extracción de metadatos con ExifTool y respaldo limitado con Pillow."""

    def __init__(
        self,
        locator: ExifToolLocator | None = None,
        exiftool_path: str | Path | None = None,
    ) -> None:
        self.locator = locator or ExifToolLocator()
        self.exiftool_path = Path(exiftool_path).resolve() if exiftool_path else self.locator.find()
        self._version = self.locator.version if self.exiftool_path else ""

    @property
    def available(self) -> bool:
        return self.exiftool_path is not None and Path(self.exiftool_path).is_file()

    @property
    def version(self) -> str:
        if self.available and not self._version:
            self._version = self.locator.version
        return self._version

    def refresh(self) -> bool:
        self.exiftool_path = self.locator.find(force=True)
        self._version = self.locator.version
        return self.available

    def status(self) -> dict[str, Any]:
        status = self.locator.status()
        status["engine_ready"] = self.available
        return status

    def _base_command(self) -> list[str]:
        if not self.available:
            raise ExifToolError("ExifTool no está disponible.")
        return [str(self.exiftool_path)]

    def _parse_exiftool_json(self, stdout: str, stderr: str) -> dict[str, Any]:
        try:
            payload = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise ExifToolError(
                f"ExifTool devolvió JSON inválido. Detalle: {(stderr or stdout)[:500]}"
            ) from exc
        if not isinstance(payload, list) or not payload:
            raise ExifToolError(
                f"ExifTool no devolvió metadatos. Detalle: {(stderr or stdout)[:500]}"
            )
        item = payload[0]
        if not isinstance(item, dict):
            raise ExifToolError("La respuesta de ExifTool no tiene el formato esperado.")
        if "Error" in item and len(item) <= 3:
            raise ExifToolError(_string(item.get("Error")))
        return item

    def extract(self, path: str | Path, allow_fallback: bool = True) -> dict[str, Any]:
        file_path = Path(path).expanduser().resolve()
        if not file_path.is_file():
            raise FileNotFoundError(f"No existe el archivo: {file_path}")
        if self.available:
            command = self._base_command() + [
                "-j",
                "-G1",
                "-a",
                "-s",
                "-n",
                "-charset",
                "filename=UTF8",
                "-api",
                "largefilesupport=1",
                str(file_path),
            ]
            try:
                result = _run_command(command, timeout=600.0)
                stderr = (result.stderr or "").strip()
                if result.returncode != 0 and not (result.stdout or "").strip():
                    raise ExifToolError(
                        stderr or f"ExifTool terminó con código {result.returncode}."
                    )
                raw = self._parse_exiftool_json(result.stdout or "", stderr)
                warnings = []
                if stderr:
                    warnings.extend(
                        line.strip() for line in stderr.splitlines() if line.strip()
                    )
                if raw.get("Error"):
                    warnings.append(_string(raw.get("Error")))
                normalized = normalize_metadata(
                    raw,
                    file_path,
                    method="ExifTool",
                    exiftool_version=self.version,
                    warnings=warnings,
                )
                return {
                    "metadata_raw": raw,
                    "metadata": normalized,
                    "method": "ExifTool",
                    "exiftool_version": self.version,
                    "tag_count": len(raw),
                    "groups": normalized["groups"],
                    "warnings": warnings,
                    "exiftool_error": "",
                }
            except (ExifToolError, OSError, subprocess.SubprocessError) as exc:
                if not allow_fallback:
                    raise
                fallback = self._extract_with_pillow(file_path, str(exc))
                fallback["exiftool_error"] = str(exc)
                return fallback
        fallback = self._extract_with_pillow(
            file_path, "ExifTool no fue localizado en el sistema."
        )
        fallback["exiftool_error"] = "ExifTool no fue localizado en el sistema."
        return fallback

    def _extract_with_pillow(self, path: Path, reason: str) -> dict[str, Any]:
        """Respaldo limitado para imágenes; nunca se presenta como ExifTool."""
        raw: dict[str, Any] = {}
        warnings = [f"Extracción de respaldo con Pillow: {reason}"]
        if media_kind(path) == "image":
            try:
                from PIL import ExifTags, Image

                with Image.open(path) as image:
                    exif = image.getexif()
                    for tag_id, value in exif.items():
                        name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        raw[f"EXIF:{name}"] = self._json_safe(value)
                    try:
                        exif_ifd = exif.get_ifd(ExifTags.IFD.Exif)
                    except (AttributeError, KeyError, TypeError):
                        exif_ifd = {}
                    for tag_id, value in exif_ifd.items():
                        name = ExifTags.TAGS.get(tag_id, str(tag_id))
                        raw[f"EXIF:{name}"] = self._json_safe(value)
                    try:
                        gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
                    except (AttributeError, KeyError, TypeError):
                        gps_ifd = {}
                    for tag_id, value in gps_ifd.items():
                        name = ExifTags.GPSTAGS.get(tag_id, str(tag_id))
                        raw[f"EXIF:{name}"] = self._json_safe(value)
                    raw["File:FileType"] = image.format or ""
                    raw["File:ImageWidth"] = image.width
                    raw["File:ImageHeight"] = image.height
            except Exception as exc:
                warnings.append(f"No fue posible leer EXIF con Pillow: {exc}")
        else:
            warnings.append("El respaldo Pillow no extrae metadatos de video.")
        normalized = normalize_metadata(
            raw,
            path,
            method="Pillow (respaldo limitado)",
            exiftool_version="",
            warnings=warnings,
        )
        return {
            "metadata_raw": raw,
            "metadata": normalized,
            "method": "Pillow (respaldo limitado)",
            "exiftool_version": "",
            "tag_count": len(raw),
            "groups": normalized["groups"],
            "warnings": warnings,
            "exiftool_error": reason,
        }

    @staticmethod
    def _json_safe(value: Any) -> Any:
        from PIL.TiffImagePlugin import IFDRational

        if isinstance(value, IFDRational):
            return float(value)
        if isinstance(value, bytes):
            return value.hex().upper() if len(value) <= 64 else f"<{len(value)} bytes>"
        if isinstance(value, dict):
            return {str(key): MetadataEngine._json_safe(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [MetadataEngine._json_safe(item) for item in value]
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        return str(value)

    def extract_many(
        self,
        paths: Iterable[str | Path],
        progress_callback: Callable[[int, int, str, dict[str, Any] | None, str], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        items = list(paths)
        total = len(items)
        for index, path in enumerate(items, start=1):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("Extracción de metadatos cancelada.")
            result: dict[str, Any] | None = None
            error = ""
            try:
                result = self.extract(path)
                results.append({"path": str(path), "result": result, "error": ""})
            except (ExifToolError, OSError, ValueError) as exc:
                error = str(exc)
                results.append({"path": str(path), "result": None, "error": error})
            if progress_callback is not None:
                progress_callback(index, total, str(path), result, error)
        return results

    def extract_thumbnail(
        self,
        source: str | Path,
        destination_dir: str | Path,
        stem: str | None = None,
    ) -> dict[str, Any]:
        """Extrae la miniatura EXIF incrustada y la normaliza a PNG."""
        source_path = Path(source).expanduser().resolve()
        destination = Path(destination_dir).expanduser().resolve()
        destination.mkdir(parents=True, exist_ok=True)
        base_stem = safe_filename(stem or source_path.stem, "evidencia", 100)
        output_path = destination / f"thumb_{base_stem}.png"
        if not self.available:
            return {
                "found": False,
                "path": "",
                "source_tag": "",
                "width": None,
                "height": None,
                "format": "",
                "reason": "ExifTool no está disponible para extraer la miniatura incrustada.",
            }
        tags = ("ThumbnailImage", "PreviewImage", "JpgFromRaw", "OtherImage")
        errors: list[str] = []
        for tag in tags:
            command = self._base_command() + [
                "-b",
                f"-{tag}",
                "-charset",
                "filename=UTF8",
                str(source_path),
            ]
            try:
                result = _run_command(command, timeout=120.0, binary=True)
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(f"{tag}: {exc}")
                continue
            payload = result.stdout or b""
            if not payload:
                if result.stderr:
                    errors.append(f"{tag}: {result.stderr.decode('utf-8', 'replace').strip()[:300]}")
                continue
            try:
                from io import BytesIO

                from PIL import Image

                with Image.open(BytesIO(payload)) as image:
                    image.load()
                    width, height = image.size
                    fmt = image.format or "desconocido"
                    if image.mode not in {"RGB", "RGBA"}:
                        image = image.convert("RGBA" if "A" in image.getbands() else "RGB")
                    image.save(output_path, format="PNG")
                return {
                    "found": True,
                    "path": str(output_path),
                    "source_tag": tag,
                    "width": width,
                    "height": height,
                    "format": fmt,
                    "bytes": len(payload),
                    "reason": "",
                }
            except Exception as exc:
                errors.append(f"{tag}: imagen incrustada inválida ({exc})")
        return {
            "found": False,
            "path": "",
            "source_tag": "",
            "width": None,
            "height": None,
            "format": "",
            "reason": "; ".join(errors)[:1000] or "No se encontró una miniatura EXIF incrustada.",
        }


def collect_tool_versions(locator: ExifToolLocator | None = None) -> dict[str, str]:
    """Versiones reales de las herramientas usadas en el informe."""
    import platform
    import sqlite3

    versions = {
        "Asher Forensic Media Analyzer": APP_VERSION,
        "Python": platform.python_version(),
        "Sistema operativo": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "SQLite": sqlite3.sqlite_version,
    }
    try:
        import cv2

        versions["OpenCV"] = cv2.__version__
    except Exception:
        versions["OpenCV"] = "No disponible"
    try:
        import numpy

        versions["NumPy"] = numpy.__version__
    except Exception:
        versions["NumPy"] = "No disponible"
    try:
        import PIL

        versions["Pillow"] = PIL.__version__
    except Exception:
        versions["Pillow"] = "No disponible"
    try:
        import imagehash

        versions["ImageHash"] = imagehash.__version__
    except Exception:
        versions["ImageHash"] = "No disponible"
    try:
        import matplotlib

        versions["Matplotlib"] = matplotlib.__version__
    except Exception:
        versions["Matplotlib"] = "No disponible"
    try:
        import folium

        versions["Folium"] = folium.__version__
    except Exception:
        versions["Folium"] = "No disponible"
    try:
        import jinja2

        versions["Jinja2"] = jinja2.__version__
    except Exception:
        versions["Jinja2"] = "No disponible"
    try:
        import xhtml2pdf

        versions["xhtml2pdf"] = getattr(xhtml2pdf, "__version__", "instalado")
    except Exception:
        versions["xhtml2pdf"] = "No disponible"
    try:
        import reportlab

        versions["ReportLab"] = reportlab.Version
    except Exception:
        versions["ReportLab"] = "No disponible"
    tool_locator = locator or ExifToolLocator()
    status = tool_locator.status()
    versions["ExifTool"] = (
        f"{status['version']} ({status['source']})" if status["available"] else "No localizado"
    )
    return versions


__all__ = [
    "ExifToolLocator",
    "ExifToolError",
    "MetadataEngine",
    "MetadataIndex",
    "OperationCancelled",
    "normalize_metadata",
    "collect_tool_versions",
]
