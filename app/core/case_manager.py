"""Gestión y persistencia de casos forenses de Asher.

La base de datos SQLite conserva la información estructurada del caso y una
copia JSON independiente permite auditar/exportar el expediente completo.
La línea base de hashes es inmutable: una vez registrada no se sobrescribe.
"""

from __future__ import annotations

import csv
import json
import logging
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import (
    APP_VERSION,
    CASES_JSON_DIR,
    DATA_DIR,
    DB_PATH,
    DEFAULT_EVIDENCE_TYPE,
    REPORT_SUBDIRS,
    WORKSPACE_ROOT,
    atomic_write_json,
    ensure_directories,
    iso_now,
    now_local,
    read_json,
    safe_filename,
)
from . import json_default


LOGGER = logging.getLogger(__name__)


class CaseManagerError(RuntimeError):
    """Error base del gestor de casos."""


class CaseNotFoundError(CaseManagerError):
    """El caso solicitado no existe."""


class CaseNumberExistsError(CaseManagerError):
    """Ya existe un caso con el mismo número."""


class BaselineExistsError(CaseManagerError):
    """La línea base de integridad ya fue registrada y es inmutable."""


SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_number TEXT NOT NULL UNIQUE,
    case_name TEXT NOT NULL,
    investigator TEXT NOT NULL,
    analysis_date TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    observations TEXT NOT NULL DEFAULT '',
    workspace_dir TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    file_name TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_path_key TEXT NOT NULL,
    extension TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    created_ts TEXT,
    modified_ts TEXT,
    accessed_ts TEXT,
    creation_semantics TEXT,
    magic_type TEXT,
    magic_hex TEXT,
    magic_match INTEGER NOT NULL DEFAULT 0,
    declared_type TEXT,
    media_kind TEXT NOT NULL DEFAULT 'other',
    md5 TEXT,
    sha1 TEXT,
    sha256 TEXT,
    added_at TEXT NOT NULL,
    UNIQUE(case_id, file_path_key),
    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS integrity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL UNIQUE,
    md5 TEXT NOT NULL,
    sha1 TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    baseline_at TEXT NOT NULL,
    verified_at TEXT,
    verification_status TEXT NOT NULL DEFAULT 'SIN VERIFICAR',
    verification_details TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id INTEGER NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(evidence_id) REFERENCES evidence(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    evidence_id INTEGER,
    evidence_name TEXT,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    technical_detail TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id INTEGER NOT NULL,
    html_path TEXT NOT NULL DEFAULT '',
    pdf_path TEXT NOT NULL DEFAULT '',
    manifest_path TEXT NOT NULL DEFAULT '',
    report_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY(case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(case_id, severity);
CREATE INDEX IF NOT EXISTS idx_analyses_evidence ON analyses(evidence_id);
CREATE INDEX IF NOT EXISTS idx_reports_case ON reports(case_id);
"""

_CASE_FIELDS = (
    "case_number",
    "case_name",
    "investigator",
    "analysis_date",
    "evidence_type",
    "description",
    "observations",
)

_EVIDENCE_FIELDS = (
    "file_name",
    "file_path",
    "file_path_key",
    "extension",
    "size_bytes",
    "created_ts",
    "modified_ts",
    "accessed_ts",
    "creation_semantics",
    "magic_type",
    "magic_hex",
    "magic_match",
    "declared_type",
    "media_kind",
)


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    data = dict(row)
    if "magic_match" in data:
        data["magic_match"] = bool(data["magic_match"])
    return data


def _decode_analysis(row: sqlite3.Row) -> dict[str, Any]:
    payload = json.loads(row["payload"])
    payload.setdefault("evidence_id", row["evidence_id"])
    payload.setdefault("analysis_created_at", row["created_at"])
    payload.setdefault("analysis_updated_at", row["updated_at"])
    return payload


class CaseManager:
    """Acceso transaccional a la base de datos y a los espejos JSON."""

    def __init__(self, db_path: str | Path | None = None, data_dir: str | Path | None = None) -> None:
        ensure_directories()
        self.data_dir = Path(data_dir).expanduser().resolve() if data_dir else DATA_DIR
        self.db_path = Path(db_path).expanduser().resolve() if db_path else DB_PATH
        self.cases_json_dir = self.data_dir / "cases_json" if data_dir else CASES_JSON_DIR
        self.workspace_root = self.data_dir / "workspace" if data_dir else WORKSPACE_ROOT
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.cases_json_dir.mkdir(parents=True, exist_ok=True)
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize_schema()

    # ------------------------------------------------------------------
    # Infraestructura
    # ------------------------------------------------------------------
    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=45.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 45000")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize_schema(self) -> None:
        with self._lock, self._connection() as conn:
            conn.executescript(SCHEMA)
            conn.execute("PRAGMA user_version = 1")
            # Migraciones defensivas para bases creadas por versiones previas.
            existing = {row["name"] for row in conn.execute("PRAGMA table_info(evidence)")}
            additions = {
                "file_path_key": "TEXT NOT NULL DEFAULT ''",
                "creation_semantics": "TEXT",
                "magic_type": "TEXT",
                "magic_hex": "TEXT",
                "magic_match": "INTEGER NOT NULL DEFAULT 0",
                "declared_type": "TEXT",
                "media_kind": "TEXT NOT NULL DEFAULT 'other'",
                "md5": "TEXT",
                "sha1": "TEXT",
                "sha256": "TEXT",
            }
            for column, definition in additions.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE evidence ADD COLUMN {column} {definition}")
            # Normaliza bases creadas con versiones anteriores: el estado sin
            # verificar usa espacio y no debe conservar una fecha de verificación.
            conn.execute(
                """
                UPDATE integrity
                   SET verification_status = 'SIN VERIFICAR',
                       verified_at = NULL
                 WHERE verification_status = 'SIN_VERIFICAR'
                """
            )

    # ------------------------------------------------------------------
    # Casos
    # ------------------------------------------------------------------
    def _validate_case_payload(self, payload: dict[str, Any]) -> dict[str, str]:
        values: dict[str, str] = {}
        for field in _CASE_FIELDS:
            raw = payload.get(field, "")
            values[field] = str(raw if raw is not None else "").strip()
        if not values["case_number"]:
            raise CaseManagerError("El número de caso es obligatorio.")
        if not values["case_name"]:
            raise CaseManagerError("El nombre del caso es obligatorio.")
        if not values["investigator"]:
            raise CaseManagerError("El investigador responsable es obligatorio.")
        if len(values["case_number"]) > 120:
            raise CaseManagerError("El número de caso no puede superar 120 caracteres.")
        if len(values["case_name"]) > 240:
            raise CaseManagerError("El nombre del caso no puede superar 240 caracteres.")
        if not values["analysis_date"]:
            values["analysis_date"] = now_local().strftime("%Y-%m-%d %H:%M:%S")
        if not values["evidence_type"]:
            values["evidence_type"] = DEFAULT_EVIDENCE_TYPE
        return values

    def create_case(self, payload: dict[str, Any]) -> dict[str, Any]:
        values = self._validate_case_payload(payload)
        timestamp = iso_now()
        with self._lock, self._connection() as conn:
            try:
                cursor = conn.execute(
                    """
                    INSERT INTO cases
                        (case_number, case_name, investigator, analysis_date,
                         evidence_type, description, observations, workspace_dir,
                         created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?)
                    """,
                    (
                        values["case_number"],
                        values["case_name"],
                        values["investigator"],
                        values["analysis_date"],
                        values["evidence_type"],
                        values["description"],
                        values["observations"],
                        timestamp,
                        timestamp,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                if "case_number" in str(exc).lower() or "unique" in str(exc).lower():
                    raise CaseNumberExistsError(
                        f"Ya existe un caso con el número «{values['case_number']}»."
                    ) from exc
                raise CaseManagerError(f"No fue posible crear el caso: {exc}") from exc
            case_id = int(cursor.lastrowid)
            workspace = self._workspace_path(values["case_number"], case_id)
            conn.execute("UPDATE cases SET workspace_dir = ? WHERE id = ?", (str(workspace), case_id))
        self.ensure_workspace(case_id)
        case = self.get_case(case_id)
        self.sync_case_json(case_id)
        return case

    def update_case(self, case_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        current = self.get_case(case_id)
        merged = {**current, **payload}
        values = self._validate_case_payload(merged)
        timestamp = iso_now()
        with self._lock, self._connection() as conn:
            try:
                conn.execute(
                    """
                    UPDATE cases SET
                        case_number = ?, case_name = ?, investigator = ?,
                        analysis_date = ?, evidence_type = ?, description = ?,
                        observations = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        values["case_number"],
                        values["case_name"],
                        values["investigator"],
                        values["analysis_date"],
                        values["evidence_type"],
                        values["description"],
                        values["observations"],
                        timestamp,
                        case_id,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise CaseNumberExistsError(
                    f"Ya existe otro caso con el número «{values['case_number']}»."
                ) from exc
        self.sync_case_json(case_id)
        return self.get_case(case_id)

    def get_case(self, case_id: int) -> dict[str, Any]:
        with self._lock, self._connection() as conn:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        data = _row_to_dict(row)
        if not data:
            raise CaseNotFoundError(f"El caso con ID {case_id} no existe.")
        return data

    def get_case_by_number(self, case_number: str) -> dict[str, Any] | None:
        with self._lock, self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM cases WHERE case_number = ?", (case_number.strip(),)
            ).fetchone()
        return _row_to_dict(row)

    def list_cases(self) -> list[dict[str, Any]]:
        with self._lock, self._connection() as conn:
            rows = conn.execute(
                """
                SELECT c.*,
                       (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id) AS evidence_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.case_id = c.id) AS findings_count,
                       (SELECT COUNT(*) FROM reports r WHERE r.case_id = c.id) AS reports_count
                FROM cases c
                ORDER BY c.updated_at DESC, c.id DESC
                """
            ).fetchall()
        return [_row_to_dict(row) or {} for row in rows]

    def delete_case(self, case_id: int, delete_workspace: bool = False) -> None:
        case = self.get_case(case_id)
        with self._lock, self._connection() as conn:
            conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        json_path = self._json_path(case)
        try:
            json_path.unlink(missing_ok=True)
        except OSError:
            LOGGER.debug("No se pudo eliminar el JSON de respaldo %s", json_path, exc_info=True)
        if delete_workspace:
            workspace = Path(case.get("workspace_dir") or "")
            if workspace.is_dir():
                import shutil

                shutil.rmtree(workspace, ignore_errors=True)

    def ensure_workspace(self, case_id: int) -> Path:
        case = self.get_case(case_id)
        raw = str(case.get("workspace_dir") or "").strip()
        workspace = Path(raw).expanduser() if raw else self._workspace_path(case["case_number"], case_id)
        if not workspace.is_dir():
            # La ruta guardada puede venir de otra máquina o de una carpeta
            # movida. En ese caso se recalcula dentro del proyecto actual.
            workspace = self._workspace_path(case["case_number"], case_id)
        workspace = workspace.resolve()
        workspace.mkdir(parents=True, exist_ok=True)
        for subdir in REPORT_SUBDIRS:
            (workspace / subdir).mkdir(parents=True, exist_ok=True)
        if str(workspace) != raw:
            with self._lock, self._connection() as conn:
                conn.execute(
                    "UPDATE cases SET workspace_dir = ? WHERE id = ?", (str(workspace), case_id)
                )
            try:
                self.sync_case_json(case_id)
            except OSError:
                LOGGER.debug("No se pudo actualizar el JSON tras reparar el workspace", exc_info=True)
        return workspace

    def get_workspace(self, case_id: int) -> Path:
        return self.ensure_workspace(case_id)

    def _workspace_path(self, case_number: str, case_id: int) -> Path:
        folder = f"{safe_filename(case_number, 'caso', 70)}_{case_id}"
        return self.workspace_root / folder

    # ------------------------------------------------------------------
    # Evidencia
    # ------------------------------------------------------------------
    def add_evidence(
        self, case_id: int, record: dict[str, Any], sync: bool = True
    ) -> dict[str, Any]:
        self.get_case(case_id)
        file_path = str(Path(record["file_path"]).expanduser().resolve())
        key = os.path.normcase(os.path.abspath(file_path))
        timestamp = iso_now()
        values = {
            "file_name": record.get("file_name") or Path(file_path).name,
            "file_path": file_path,
            "file_path_key": key,
            "extension": (record.get("extension") or Path(file_path).suffix).lower(),
            "size_bytes": int(record.get("size_bytes") or 0),
            "created_ts": record.get("created_ts"),
            "modified_ts": record.get("modified_ts"),
            "accessed_ts": record.get("accessed_ts"),
            "creation_semantics": record.get("creation_semantics"),
            "magic_type": record.get("magic_type"),
            "magic_hex": record.get("magic_hex"),
            "magic_match": 1 if record.get("magic_match") else 0,
            "declared_type": record.get("declared_type"),
            "media_kind": record.get("media_kind") or "other",
        }
        with self._lock, self._connection() as conn:
            conn.execute(
                """
                INSERT INTO evidence
                    (case_id, file_name, file_path, file_path_key, extension, size_bytes,
                     created_ts, modified_ts, accessed_ts, creation_semantics, magic_type,
                     magic_hex, magic_match, declared_type, media_kind, md5, sha1, sha256,
                     added_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?)
                ON CONFLICT(case_id, file_path_key) DO UPDATE SET
                    file_name = excluded.file_name,
                    file_path = excluded.file_path,
                    extension = excluded.extension,
                    size_bytes = excluded.size_bytes,
                    created_ts = excluded.created_ts,
                    modified_ts = excluded.modified_ts,
                    accessed_ts = excluded.accessed_ts,
                    creation_semantics = excluded.creation_semantics,
                    magic_type = excluded.magic_type,
                    magic_hex = excluded.magic_hex,
                    magic_match = excluded.magic_match,
                    declared_type = excluded.declared_type,
                    media_kind = excluded.media_kind
                """,
                (
                    case_id,
                    values["file_name"],
                    values["file_path"],
                    values["file_path_key"],
                    values["extension"],
                    values["size_bytes"],
                    values["created_ts"],
                    values["modified_ts"],
                    values["accessed_ts"],
                    values["creation_semantics"],
                    values["magic_type"],
                    values["magic_hex"],
                    values["magic_match"],
                    values["declared_type"],
                    values["media_kind"],
                    timestamp,
                ),
            )
            row = conn.execute(
                "SELECT * FROM evidence WHERE case_id = ? AND file_path_key = ?",
                (case_id, key),
            ).fetchone()
        if sync:
            self.sync_case_json(case_id)
        return _row_to_dict(row) or {}

    def get_evidence(self, case_id: int) -> list[dict[str, Any]]:
        with self._lock, self._connection() as conn:
            rows = conn.execute(
                """
                SELECT e.*,
                       i.md5 AS baseline_md5, i.sha1 AS baseline_sha1,
                       i.sha256 AS baseline_sha256, i.baseline_at,
                       i.verified_at, i.verification_status, i.verification_details
                FROM evidence e
                LEFT JOIN integrity i ON i.evidence_id = e.id
                WHERE e.case_id = ?
                ORDER BY e.id ASC
                """,
                (case_id,),
            ).fetchall()
        return [_row_to_dict(row) or {} for row in rows]

    def get_evidence_item(self, evidence_id: int) -> dict[str, Any]:
        with self._lock, self._connection() as conn:
            row = conn.execute(
                """
                SELECT e.*,
                       i.md5 AS baseline_md5, i.sha1 AS baseline_sha1,
                       i.sha256 AS baseline_sha256, i.baseline_at,
                       i.verified_at, i.verification_status, i.verification_details
                FROM evidence e
                LEFT JOIN integrity i ON i.evidence_id = e.id
                WHERE e.id = ?
                """,
                (evidence_id,),
            ).fetchone()
        data = _row_to_dict(row)
        if not data:
            raise CaseManagerError(f"La evidencia con ID {evidence_id} no existe.")
        return data

    def remove_evidence(
        self, evidence_id: int, case_id: int | None = None, sync: bool = True
    ) -> None:
        with self._lock, self._connection() as conn:
            if case_id is None:
                row = conn.execute("SELECT case_id FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
                if row is None:
                    return
                case_id = int(row["case_id"])
            conn.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
        if sync and case_id is not None:
            self.sync_case_json(case_id)

    def clear_evidence(self, case_id: int, sync: bool = True) -> None:
        with self._lock, self._connection() as conn:
            conn.execute("DELETE FROM evidence WHERE case_id = ?", (case_id,))
        if sync:
            self.sync_case_json(case_id)

    # ------------------------------------------------------------------
    # Integridad
    # ------------------------------------------------------------------
    def save_baseline(
        self, evidence_id: int, hashes: dict[str, str], sync: bool = True
    ) -> dict[str, Any]:
        for algorithm in ("md5", "sha1", "sha256"):
            if not hashes.get(algorithm):
                raise CaseManagerError(f"Falta el hash {algorithm.upper()} de la evidencia.")
        timestamp = iso_now()
        with self._lock, self._connection() as conn:
            exists = conn.execute(
                "SELECT id FROM integrity WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
            if exists:
                raise BaselineExistsError(
                    "La línea base de integridad ya está registrada y no puede modificarse."
                )
            try:
                conn.execute(
                    """
                    INSERT INTO integrity
                        (evidence_id, md5, sha1, sha256, baseline_at,
                         verified_at, verification_status, verification_details)
                    VALUES (?, ?, ?, ?, ?, NULL, 'SIN VERIFICAR', '')
                    """,
                    (
                        evidence_id,
                        hashes["md5"],
                        hashes["sha1"],
                        hashes["sha256"],
                        timestamp,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise BaselineExistsError(
                    "La línea base de integridad ya está registrada."
                ) from exc
            conn.execute(
                "UPDATE evidence SET md5 = ?, sha1 = ?, sha256 = ? WHERE id = ?",
                (hashes["md5"], hashes["sha1"], hashes["sha256"], evidence_id),
            )
            row = conn.execute("SELECT case_id FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        if row and sync:
            self.sync_case_json(int(row["case_id"]))
        return self.get_integrity_record(evidence_id)

    def update_verification(
        self,
        evidence_id: int,
        status: str,
        details: str = "",
        current_hashes: dict[str, str] | None = None,
        sync: bool = True,
    ) -> dict[str, Any]:
        timestamp = iso_now()
        details_text = details
        if current_hashes:
            details_text = json.dumps(
                {"message": details, "current_hashes": current_hashes},
                ensure_ascii=False,
            )
        with self._lock, self._connection() as conn:
            row = conn.execute(
                "SELECT case_id FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()
            if row is None:
                raise CaseManagerError("La evidencia no existe.")
            updated = conn.execute(
                """
                UPDATE integrity SET verified_at = ?, verification_status = ?,
                    verification_details = ?
                WHERE evidence_id = ?
                """,
                (timestamp, status, details_text, evidence_id),
            ).rowcount
            if not updated:
                raise CaseManagerError("No existe línea base para esta evidencia.")
            case_id = int(row["case_id"])
        if sync:
            self.sync_case_json(case_id)
        return self.get_integrity_record(evidence_id)

    def get_integrity_record(self, evidence_id: int) -> dict[str, Any]:
        with self._lock, self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM integrity WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
        data = _row_to_dict(row)
        if not data:
            raise CaseManagerError("No existe línea base para esta evidencia.")
        return data

    def get_integrity(self, case_id: int) -> list[dict[str, Any]]:
        with self._lock, self._connection() as conn:
            rows = conn.execute(
                """
                SELECT i.*, e.file_name, e.file_path, e.size_bytes, e.extension,
                       e.magic_match, e.magic_type, e.media_kind
                FROM integrity i
                JOIN evidence e ON e.id = i.evidence_id
                WHERE e.case_id = ?
                ORDER BY e.id ASC
                """,
                (case_id,),
            ).fetchall()
        return [_row_to_dict(row) or {} for row in rows]

    def integrity_summary(self, case_id: int) -> dict[str, int]:
        evidence = self.get_evidence(case_id)
        summary = {
            "total": len(evidence),
            "baselined": 0,
            "verified": 0,
            "intact": 0,
            "altered": 0,
            "missing": 0,
            "pending": 0,
        }
        for item in evidence:
            if item.get("baseline_sha256"):
                summary["baselined"] += 1
                if item.get("verified_at"):
                    summary["verified"] += 1
                status = item.get("verification_status") or ""
                if status == "ÍNTEGRO":
                    summary["intact"] += 1
                elif status == "ALTERADO":
                    summary["altered"] += 1
                elif status == "ARCHIVO NO ENCONTRADO":
                    summary["missing"] += 1
                else:
                    summary["pending"] += 1
            else:
                summary["pending"] += 1
        return summary

    # ------------------------------------------------------------------
    # Análisis y hallazgos
    # ------------------------------------------------------------------
    def save_analysis(
        self, evidence_id: int, payload: dict[str, Any], sync: bool = True
    ) -> dict[str, Any]:
        self.get_evidence_item(evidence_id)
        timestamp = iso_now()
        text = json.dumps(payload, ensure_ascii=False, default=json_default)
        with self._lock, self._connection() as conn:
            conn.execute(
                """
                INSERT INTO analyses (evidence_id, payload, created_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(evidence_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                """,
                (evidence_id, text, timestamp, timestamp),
            )
            case_row = conn.execute(
                "SELECT case_id FROM evidence WHERE id = ?", (evidence_id,)
            ).fetchone()
        if case_row and sync:
            self.sync_case_json(int(case_row["case_id"]))
        return payload

    def get_analysis(self, evidence_id: int) -> dict[str, Any] | None:
        with self._lock, self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM analyses WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
        return _decode_analysis(row) if row else None

    def get_analyses(self, case_id: int) -> dict[int, dict[str, Any]]:
        with self._lock, self._connection() as conn:
            rows = conn.execute(
                """
                SELECT a.* FROM analyses a
                JOIN evidence e ON e.id = a.evidence_id
                WHERE e.case_id = ?
                ORDER BY a.evidence_id ASC
                """,
                (case_id,),
            ).fetchall()
        return {int(row["evidence_id"]): _decode_analysis(row) for row in rows}

    def replace_findings(
        self, case_id: int, findings: Iterable[dict[str, Any]], sync: bool = True
    ) -> list[dict[str, Any]]:
        self.get_case(case_id)
        timestamp = iso_now()
        rows = list(findings)
        with self._lock, self._connection() as conn:
            conn.execute("DELETE FROM findings WHERE case_id = ?", (case_id,))
            for finding in rows:
                evidence_id = finding.get("evidence_id")
                if evidence_id is not None:
                    exists = conn.execute(
                        "SELECT id FROM evidence WHERE id = ? AND case_id = ?",
                        (evidence_id, case_id),
                    ).fetchone()
                    if not exists:
                        evidence_id = None
                conn.execute(
                    """
                    INSERT INTO findings
                        (case_id, evidence_id, evidence_name, severity, category, code,
                         title, description, technical_detail, recommendation, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        case_id,
                        evidence_id,
                        finding.get("evidence_name", ""),
                        finding.get("severity", "INFO"),
                        finding.get("category", "General"),
                        finding.get("code", "ASHER"),
                        finding.get("title", ""),
                        finding.get("description", ""),
                        finding.get("technical_detail", ""),
                        finding.get("recommendation", ""),
                        timestamp,
                    ),
                )
        if sync:
            self.sync_case_json(case_id)
        return self.get_findings(case_id)

    def get_findings(self, case_id: int) -> list[dict[str, Any]]:
        with self._lock, self._connection() as conn:
            rows = conn.execute(
                """
                SELECT * FROM findings WHERE case_id = ?
                ORDER BY CASE severity
                    WHEN 'CRÍTICA' THEN 1
                    WHEN 'ALTA' THEN 2
                    WHEN 'MEDIA' THEN 3
                    ELSE 4 END, id ASC
                """,
                (case_id,),
            ).fetchall()
        return [_row_to_dict(row) or {} for row in rows]

    # ------------------------------------------------------------------
    # Informes
    # ------------------------------------------------------------------
    def save_report(
        self, case_id: int, result: dict[str, Any], sync: bool = True
    ) -> dict[str, Any]:
        timestamp = iso_now()
        with self._lock, self._connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO reports
                    (case_id, html_path, pdf_path, manifest_path, report_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    result.get("html_path", ""),
                    result.get("pdf_path", ""),
                    result.get("manifest_path", ""),
                    result.get("report_id", ""),
                    timestamp,
                ),
            )
            report_id = int(cursor.lastrowid)
        if sync:
            self.sync_case_json(case_id)
        return self.get_report(report_id)

    def get_report(self, report_id: int) -> dict[str, Any]:
        with self._lock, self._connection() as conn:
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (report_id,)).fetchone()
        if not row:
            raise CaseManagerError("El informe solicitado no existe.")
        return _row_to_dict(row) or {}

    def get_reports(self, case_id: int) -> list[dict[str, Any]]:
        with self._lock, self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM reports WHERE case_id = ? ORDER BY id DESC", (case_id,)
            ).fetchall()
        return [_row_to_dict(row) or {} for row in rows]

    # ------------------------------------------------------------------
    # Ajustes
    # ------------------------------------------------------------------
    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock, self._connection() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except (TypeError, ValueError):
            return row["value"]

    def set_setting(self, key: str, value: Any) -> None:
        text = json.dumps(value, ensure_ascii=False, default=json_default)
        with self._lock, self._connection() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, text),
            )

    # ------------------------------------------------------------------
    # Exportación JSON / importación
    # ------------------------------------------------------------------
    def case_summary(self, case_id: int) -> dict[str, Any]:
        evidence = self.get_evidence(case_id)
        analyses = self.get_analyses(case_id)
        findings = self.get_findings(case_id)
        reports = self.get_reports(case_id)
        integrity = self.get_integrity(case_id)
        severity_counts = {"CRÍTICA": 0, "ALTA": 0, "MEDIA": 0, "INFO": 0}
        for finding in findings:
            severity_counts[finding["severity"]] = severity_counts.get(finding["severity"], 0) + 1
        return {
            "evidence_count": len(evidence),
            "analyzed_count": len(analyses),
            "findings_count": len(findings),
            "severity_counts": severity_counts,
            "integrity": self.integrity_summary(case_id),
            "integrity_records": len(integrity),
            "reports_count": len(reports),
            "image_count": sum(1 for item in evidence if item.get("media_kind") == "image"),
            "video_count": sum(1 for item in evidence if item.get("media_kind") == "video"),
            "gps_count": sum(
                1
                for analysis in analyses.values()
                if analysis.get("metadata", {}).get("gps_lat") is not None
                and analysis.get("metadata", {}).get("gps_lon") is not None
            ),
        }

    def snapshot_case(self, case_id: int) -> dict[str, Any]:
        case = self.get_case(case_id)
        evidence = self.get_evidence(case_id)
        analyses = self.get_analyses(case_id)
        enriched: list[dict[str, Any]] = []
        for item in evidence:
            entry = dict(item)
            analysis = analyses.get(int(item["id"]))
            if analysis is not None:
                entry["analysis"] = analysis
            enriched.append(entry)
        return {
            "format": "asher-case",
            "format_version": 1,
            "application": "Asher Forensic Media Analyzer",
            "application_version": APP_VERSION,
            "exported_at": iso_now(),
            "case": case,
            "evidence": enriched,
            "findings": self.get_findings(case_id),
            "reports": self.get_reports(case_id),
            "summary": self.case_summary(case_id),
        }

    def sync_case_json(self, case_id: int) -> Path:
        case = self.get_case(case_id)
        path = self._json_path(case)
        atomic_write_json(path, self.snapshot_case(case_id))
        return path

    def export_case_json(self, case_id: int, destination: str | Path) -> Path:
        destination = Path(destination).expanduser()
        if destination.suffix.lower() != ".json":
            destination = destination / f"caso_{safe_filename(self.get_case(case_id)['case_number'])}_{case_id}.json"
        atomic_write_json(destination, self.snapshot_case(case_id))
        return destination

    def import_case_json(self, source: str | Path, make_unique: bool = True) -> dict[str, Any]:
        payload = read_json(Path(source).expanduser(), None)
        if not isinstance(payload, dict) or "case" not in payload:
            raise CaseManagerError("El archivo no contiene un expediente Asher válido.")
        case_data = dict(payload["case"])
        case_number = str(case_data.get("case_number", "")).strip()
        if not case_number:
            raise CaseManagerError("El expediente importado no tiene número de caso.")
        existing = self.get_case_by_number(case_number)
        if existing and not make_unique:
            raise CaseNumberExistsError(f"Ya existe un caso con el número «{case_number}».")
        if existing:
            case_data["case_number"] = (
                f"{case_number} (importado {now_local().strftime('%Y%m%d-%H%M%S')})"
            )
        case_data.pop("id", None)
        case_data.pop("workspace_dir", None)
        new_case = self.create_case(case_data)
        evidence_map: dict[int, int] = {}
        for item in payload.get("evidence", []):
            original_id = item.get("id")
            record = {
                "file_name": item.get("file_name"),
                "file_path": item.get("file_path"),
                "extension": item.get("extension"),
                "size_bytes": item.get("size_bytes"),
                "created_ts": item.get("created_ts"),
                "modified_ts": item.get("modified_ts"),
                "accessed_ts": item.get("accessed_ts"),
                "creation_semantics": item.get("creation_semantics"),
                "magic_type": item.get("magic_type"),
                "magic_hex": item.get("magic_hex"),
                "magic_match": item.get("magic_match"),
                "declared_type": item.get("declared_type"),
                "media_kind": item.get("media_kind"),
            }
            if not record["file_path"]:
                continue
            saved = self.add_evidence(new_case["id"], record)
            if original_id is not None:
                evidence_map[int(original_id)] = int(saved["id"])
            if item.get("baseline_sha256"):
                try:
                    self.save_baseline(
                        int(saved["id"]),
                        {
                            "md5": item.get("baseline_md5") or item.get("md5"),
                            "sha1": item.get("baseline_sha1") or item.get("sha1"),
                            "sha256": item.get("baseline_sha256") or item.get("sha256"),
                        },
                    )
                except (BaselineExistsError, CaseManagerError):
                    LOGGER.debug(
                        "Línea base ya existente al importar la evidencia %s",
                        saved.get("id"),
                        exc_info=True,
                    )
            analysis = item.get("analysis")
            if isinstance(analysis, dict):
                analysis = dict(analysis)
                analysis["evidence_id"] = int(saved["id"])
                self.save_analysis(int(saved["id"]), analysis)
        imported_findings: list[dict[str, Any]] = []
        for finding in payload.get("findings", []):
            finding = dict(finding)
            old_evidence = finding.pop("evidence_id", None)
            finding["evidence_id"] = evidence_map.get(int(old_evidence)) if old_evidence else None
            imported_findings.append(finding)
        if imported_findings:
            self.replace_findings(new_case["id"], imported_findings)
        return self.get_case(new_case["id"])

    def _json_path(self, case: dict[str, Any]) -> Path:
        name = safe_filename(case.get("case_number", "caso"), "caso", 80)
        return self.cases_json_dir / f"caso_{name}_{int(case['id'])}.json"

    def export_integrity_csv(self, case_id: int, destination: str | Path) -> Path:
        destination = Path(destination).expanduser()
        if destination.is_dir() or not destination.suffix:
            destination = destination / f"integridad_caso_{case_id}.csv"
        rows = self.get_integrity(case_id)
        with destination.open("w", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream, delimiter=";")
            writer.writerow(
                [
                    "Archivo",
                    "Ruta",
                    "Tamaño (bytes)",
                    "MD5",
                    "SHA-1",
                    "SHA-256",
                    "Fecha línea base",
                    "Última verificación",
                    "Estado",
                ]
            )
            for row in rows:
                writer.writerow(
                    [
                        row.get("file_name", ""),
                        row.get("file_path", ""),
                        row.get("size_bytes", ""),
                        row.get("md5", ""),
                        row.get("sha1", ""),
                        row.get("sha256", ""),
                        row.get("baseline_at", ""),
                        row.get("verified_at", ""),
                        row.get("verification_status", ""),
                    ]
                )
        return destination


__all__ = [
    "CaseManager",
    "CaseManagerError",
    "CaseNotFoundError",
    "CaseNumberExistsError",
    "BaselineExistsError",
]
