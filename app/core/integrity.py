"""Cálculo y reverificación de integridad criptográfica.

La línea base (MD5, SHA-1 y SHA-256) se calcula en una sola lectura secuencial
y se almacena de forma inmutable. La reverificación compara el estado actual
contra esa línea base y nunca la sobrescribe.
"""

from __future__ import annotations

import hashlib
import logging
import threading
from pathlib import Path
from typing import Any, Callable, Iterable

from .case_manager import BaselineExistsError, CaseManager, CaseManagerError

LOGGER = logging.getLogger(__name__)

STATUS_INTACT = "ÍNTEGRO"
STATUS_ALTERED = "ALTERADO"
STATUS_MISSING = "ARCHIVO NO ENCONTRADO"
STATUS_ERROR = "ERROR DE LECTURA"
STATUS_NOT_VERIFIED = "SIN VERIFICAR"
STATUS_NO_BASELINE = "SIN LÍNEA BASE"

CHUNK_SIZE = 4 * 1024 * 1024
ALGORITHMS = ("md5", "sha1", "sha256")


class IntegrityError(RuntimeError):
    """Error durante el cálculo de integridad."""


class OperationCancelled(IntegrityError):
    """El usuario solicitó cancelar la operación."""


def calculate_hashes(
    path: str | Path,
    progress_callback: Callable[[int, int], None] | None = None,
    cancel_event: threading.Event | None = None,
    chunk_size: int = CHUNK_SIZE,
) -> dict[str, Any]:
    """Calcula MD5, SHA-1 y SHA-256 en una sola pasada.

    ``progress_callback(bytes_leídos, total_bytes)`` permite reflejar el avance
    de archivos grandes sin bloquear la interfaz.
    """
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"No existe el archivo: {file_path}")
    total = file_path.stat().st_size
    hashers = {name: hashlib.new(name) for name in ALGORITHMS}
    read = 0
    try:
        with file_path.open("rb") as stream:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise OperationCancelled("Cálculo de hashes cancelado por el usuario.")
                chunk = stream.read(chunk_size)
                if not chunk:
                    break
                read += len(chunk)
                for hasher in hashers.values():
                    hasher.update(chunk)
                if progress_callback is not None:
                    progress_callback(read, total)
    except OSError as exc:
        raise IntegrityError(f"No fue posible leer «{file_path.name}»: {exc}") from exc
    return {
        "path": str(file_path),
        "size_bytes": total,
        "md5": hashers["md5"].hexdigest(),
        "sha1": hashers["sha1"].hexdigest(),
        "sha256": hashers["sha256"].hexdigest(),
        "bytes_read": read,
    }


def compare_hashes(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Compara los tres algoritmos y explica cualquier discrepancia."""
    mismatched: list[str] = []
    for algorithm in ALGORITHMS:
        expected = str(baseline.get(algorithm) or "").lower()
        actual = str(current.get(algorithm) or "").lower()
        if expected != actual:
            mismatched.append(algorithm.upper())
    if not mismatched:
        return {
            "status": STATUS_INTACT,
            "mismatched": [],
            "message": "Coinciden MD5, SHA-1 y SHA-256 con la línea base.",
        }
    return {
        "status": STATUS_ALTERED,
        "mismatched": mismatched,
        "message": (
            "Discrepancia detectada en "
            + ", ".join(mismatched)
            + ". El archivo no coincide con la línea base registrada."
        ),
    }


def verify_file(path: str | Path, baseline: dict[str, Any]) -> dict[str, Any]:
    """Recalcula y compara un archivo contra su línea base sin modificarla."""
    file_path = Path(path)
    if not file_path.is_file():
        return {
            "path": str(file_path),
            "status": STATUS_MISSING,
            "mismatched": list(ALGORITHMS),
            "message": "El archivo ya no se encuentra en la ruta registrada.",
            "current": {},
        }
    try:
        current = calculate_hashes(file_path)
    except (IntegrityError, OSError) as exc:
        return {
            "path": str(file_path),
            "status": STATUS_ERROR,
            "mismatched": list(ALGORITHMS),
            "message": str(exc),
            "current": {},
        }
    comparison = compare_hashes(baseline, current)
    return {
        "path": str(file_path),
        "status": comparison["status"],
        "mismatched": comparison["mismatched"],
        "message": comparison["message"],
        "current": current,
    }


class IntegrityService:
    """Orquesta la línea base y las reverificaciones de un caso."""

    def __init__(self, case_manager: CaseManager) -> None:
        self.case_manager = case_manager

    def compute_baselines(
        self,
        case_id: int,
        evidence: Iterable[dict[str, Any]] | None = None,
        progress_callback: Callable[[int, int, str, float], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Registra la línea base de toda evidencia que aún no la tenga.

        Las líneas base existentes se conservan intactas.
        """
        items = list(evidence) if evidence is not None else self.case_manager.get_evidence(case_id)
        total = len(items)
        results: list[dict[str, Any]] = []
        created = 0
        skipped = 0
        errors = 0
        for index, item in enumerate(items, start=1):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("Cálculo de línea base cancelado por el usuario.")
            evidence_id = int(item["id"])
            name = item.get("file_name") or Path(item.get("file_path", "")).name
            if item.get("baseline_sha256"):
                skipped += 1
                results.append(
                    {
                        "evidence_id": evidence_id,
                        "file_name": name,
                        "status": "YA_REGISTRADA",
                        "message": "La línea base ya estaba registrada; se conserva sin cambios.",
                    }
                )
                if progress_callback is not None:
                    progress_callback(index, total, name, 1.0)
                continue
            if progress_callback is not None:
                progress_callback(index - 1, total, name, 0.0)

            def file_progress(done: int, total_bytes: int, idx: int = index) -> None:
                if progress_callback is not None:
                    fraction = (done / total_bytes) if total_bytes else 1.0
                    progress_callback(idx - 1, total, name, min(1.0, fraction))

            try:
                hashes = calculate_hashes(
                    item["file_path"], progress_callback=file_progress, cancel_event=cancel_event
                )
                self.case_manager.save_baseline(evidence_id, hashes, sync=False)
                created += 1
                results.append(
                    {
                        "evidence_id": evidence_id,
                        "file_name": name,
                        "status": "REGISTRADA",
                        "message": "Línea base registrada correctamente.",
                        "hashes": hashes,
                    }
                )
            except BaselineExistsError:
                skipped += 1
                results.append(
                    {
                        "evidence_id": evidence_id,
                        "file_name": name,
                        "status": "YA_REGISTRADA",
                        "message": "La línea base ya estaba registrada.",
                    }
                )
            except OperationCancelled:
                raise
            except (IntegrityError, OSError, CaseManagerError) as exc:
                errors += 1
                results.append(
                    {
                        "evidence_id": evidence_id,
                        "file_name": name,
                        "status": "ERROR",
                        "message": str(exc),
                    }
                )
            if progress_callback is not None:
                progress_callback(index, total, name, 1.0)
        if total:
            self.case_manager.sync_case_json(case_id)
        return {
            "total": total,
            "created": created,
            "skipped": skipped,
            "errors": errors,
            "results": results,
            "summary": self.case_manager.integrity_summary(case_id),
        }

    def verify_case(
        self,
        case_id: int,
        evidence: Iterable[dict[str, Any]] | None = None,
        progress_callback: Callable[[int, int, str, float], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Reverifica todos los archivos con línea base y actualiza su estado."""
        items = list(evidence) if evidence is not None else self.case_manager.get_evidence(case_id)
        total = len(items)
        results: list[dict[str, Any]] = []
        intact = altered = missing = errors = not_baselined = 0
        for index, item in enumerate(items, start=1):
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled("Reverificación cancelada por el usuario.")
            evidence_id = int(item["id"])
            name = item.get("file_name") or Path(item.get("file_path", "")).name
            baseline = {
                "md5": item.get("baseline_md5"),
                "sha1": item.get("baseline_sha1"),
                "sha256": item.get("baseline_sha256"),
            }
            if not baseline["sha256"]:
                not_baselined += 1
                results.append(
                    {
                        "evidence_id": evidence_id,
                        "file_name": name,
                        "status": STATUS_NO_BASELINE,
                        "message": "No existe línea base; regístrela antes de verificar.",
                    }
                )
                if progress_callback is not None:
                    progress_callback(index, total, name, 1.0)
                continue
            if progress_callback is not None:
                progress_callback(index - 1, total, name, 0.0)

            def file_progress(done: int, total_bytes: int, idx: int = index) -> None:
                if progress_callback is not None:
                    fraction = (done / total_bytes) if total_bytes else 1.0
                    progress_callback(idx - 1, total, name, min(1.0, fraction))

            current: dict[str, Any] = {}
            try:
                current = calculate_hashes(
                    item["file_path"], progress_callback=file_progress, cancel_event=cancel_event
                )
                comparison = compare_hashes(baseline, current)
                status = comparison["status"]
                message = comparison["message"]
                self.case_manager.update_verification(
                    evidence_id, status, message, current_hashes=current, sync=False
                )
            except OperationCancelled:
                raise
            except FileNotFoundError:
                status = STATUS_MISSING
                message = "El archivo ya no se encuentra en la ruta registrada."
                self.case_manager.update_verification(evidence_id, status, message, sync=False)
            except (IntegrityError, OSError, CaseManagerError) as exc:
                status = STATUS_ERROR
                message = str(exc)
                try:
                    self.case_manager.update_verification(evidence_id, status, message, sync=False)
                except CaseManagerError:
                    LOGGER.debug("No se pudo registrar la incidencia de integridad", exc_info=True)
            if status == STATUS_INTACT:
                intact += 1
            elif status == STATUS_ALTERED:
                altered += 1
            elif status == STATUS_MISSING:
                missing += 1
            else:
                errors += 1
            results.append(
                {
                    "evidence_id": evidence_id,
                    "file_name": name,
                    "status": status,
                    "message": message,
                    "current": current,
                }
            )
            if progress_callback is not None:
                progress_callback(index, total, name, 1.0)
        if total:
            self.case_manager.sync_case_json(case_id)
        return {
            "total": total,
            "intact": intact,
            "altered": altered,
            "missing": missing,
            "errors": errors,
            "not_baselined": not_baselined,
            "results": results,
            "summary": self.case_manager.integrity_summary(case_id),
        }

    def verify_evidence(
        self,
        evidence: dict[str, Any],
        progress_callback: Callable[[int, int], None] | None = None,
        cancel_event: threading.Event | None = None,
    ) -> dict[str, Any]:
        """Reverifica una sola evidencia y persiste el resultado."""
        evidence_id = int(evidence["id"])
        baseline = {
            "md5": evidence.get("baseline_md5"),
            "sha1": evidence.get("baseline_sha1"),
            "sha256": evidence.get("baseline_sha256"),
        }
        if not baseline["sha256"]:
            return {
                "evidence_id": evidence_id,
                "status": STATUS_NO_BASELINE,
                "message": "No existe línea base para esta evidencia.",
            }
        path = evidence["file_path"]
        if not Path(path).is_file():
            status, message = STATUS_MISSING, "El archivo ya no se encuentra en la ruta registrada."
            self.case_manager.update_verification(evidence_id, status, message)
            return {"evidence_id": evidence_id, "status": status, "message": message}
        try:
            current = calculate_hashes(
                path, progress_callback=progress_callback, cancel_event=cancel_event
            )
        except OperationCancelled:
            raise
        except (IntegrityError, OSError) as exc:
            status, message = STATUS_ERROR, str(exc)
            self.case_manager.update_verification(evidence_id, status, message)
            return {"evidence_id": evidence_id, "status": status, "message": message}
        comparison = compare_hashes(baseline, current)
        self.case_manager.update_verification(
            evidence_id, comparison["status"], comparison["message"], current_hashes=current
        )
        return {
            "evidence_id": evidence_id,
            "status": comparison["status"],
            "message": comparison["message"],
            "current": current,
        }


__all__ = [
    "IntegrityService",
    "IntegrityError",
    "OperationCancelled",
    "calculate_hashes",
    "compare_hashes",
    "verify_file",
    "STATUS_INTACT",
    "STATUS_ALTERED",
    "STATUS_MISSING",
    "STATUS_ERROR",
    "STATUS_NOT_VERIFIED",
    "STATUS_NO_BASELINE",
]
