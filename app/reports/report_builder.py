"""Construcción del informe pericial de Asher en HTML y PDF.

El HTML se renderiza con Jinja2 e incrusta los gráficos en base64. El PDF se
genera con xhtml2pdf y, si el motor HTML no está disponible o falla, se usa un
generador nativo con ReportLab. El resultado incluye un manifiesto con los
hashes de los archivos exportados.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import logging
import mimetypes
import os
import shutil
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Sequence
from xml.sax.saxutils import escape as xml_escape

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from ..core import (
    APP_AUTHOR,
    APP_LICENSE,
    APP_LONG_NAME,
    APP_NAME,
    APP_VERSION,
    TEMPLATES_DIR,
    atomic_write_json,
    format_datetime,
    human_size,
    iso_now,
    now_local,
    safe_filename,
    unique_path,
)
from ..core.case_manager import CaseManager, CaseManagerError
from ..core.findings_engine import (
    SEVERITY_COLORS,
    SEVERITY_ORDER,
    build_conclusions,
    compute_stats,
    generate_charts,
    generate_findings,
    generate_gps_map,
)
from ..core.integrity import STATUS_ALTERED
from ..core.metadata_engine import collect_tool_versions
from ..core.tamper_detector import find_duplicates

logger = logging.getLogger(__name__)


class ReportError(RuntimeError):
    """Error al construir el informe pericial."""


METHODOLOGY = [
    {
        "title": "Adquisición y preservación",
        "text": (
            "La evidencia se registró sin modificar los archivos originales. Asher opera sobre la ruta "
            "aportada, calcula hashes en modo lectura y genera artefactos derivados en el espacio de "
            "trabajo del caso. Toda interpretación debe realizarse sobre copias forenses verificadas."
        ),
    },
    {
        "title": "Identificación y validación de formato",
        "text": (
            "Se comparó la firma binaria (Magic Bytes) de cada archivo contra la extensión declarada "
            "para detectar archivos renombrados, camuflados o con contenedores incompatibles."
        ),
    },
    {
        "title": "Integridad criptográfica",
        "text": (
            "Antes del procesamiento forense se calculó MD5, SHA-1 y SHA-256 en una sola lectura "
            "secuencial. La línea base se conserva de forma inmutable y se reverificó al finalizar el "
            "análisis para clasificar cada archivo como íntegro, alterado o no localizado."
        ),
    },
    {
        "title": "Extracción de metadatos",
        "text": (
            "Se utilizó ExifTool con salida JSON agrupada (-j -G1 -a -s) para recuperar EXIF, XMP, IPTC, "
            "MakerNotes, QuickTime/MP4 y metadatos del sistema de archivos. Los valores se normalizaron "
            "para identificar dispositivo, número de serie, software, fechas y coordenadas GPS."
        ),
    },
    {
        "title": "Error Level Analysis (ELA)",
        "text": (
            "Las imágenes JPEG se recomprimieron en memoria al 90 % de calidad. La diferencia absoluta "
            "por píxel se amplificó y se representó como mapa de calor. Una puntuación alta es un indicio "
            "de recompresión desigual y requiere corroboración con otras técnicas."
        ),
    },
    {
        "title": "Miniatura EXIF incrustada",
        "text": (
            "Se extrajo el bloque binario ThumbnailImage con ExifTool y se comparó con la imagen original "
            "mediante dimensiones, relación de aspecto, distancia de color y distancia pHash. Una "
            "inconsistencia puede sugerir recorte, reemplazo de miniatura o edición posterior."
        ),
    },
    {
        "title": "Duplicados exactos y perceptuales",
        "text": (
            "Los duplicados exactos se agruparon por SHA-256. Los duplicados visuales o redimensionados "
            "se detectaron con pHash de 64 bits y un umbral de distancia de Hamming menor o igual a 5, "
            "utilizando un árbol BK para agrupar el lote."
        ),
    },
    {
        "title": "Análisis de estructura y datos tras EOF",
        "text": (
            "Se localizó el cierre lógico de los contenedores JPEG (FF D9), PNG (IEND), RIFF y MP4/MOV "
            "para detectar bytes anexados, firmas de archivos ocultos, texto embebido o truncamiento."
        ),
    },
    {
        "title": "Motor de reglas y revisión",
        "text": (
            "Las observaciones se clasificaron como CRÍTICA, ALTA, MEDIA o INFO mediante reglas "
            "deterministas. Los resultados automatizados deben ser revisados por el investigador y "
            "correlacionados con la cadena de custodia y otras fuentes independientes."
        ),
    },
]


def _wrap_hash(value: Any, width: int = 24) -> Markup:
    text = str(value or "")
    if not text:
        return Markup("")
    chunks = [html.escape(text[index : index + width]) for index in range(0, len(text), width)]
    return Markup("<br>".join(chunks))


def _display(value: Any, fallback: str = "No disponible") -> str:
    if value is None or value == "":
        return fallback
    if isinstance(value, bool):
        return "Sí" if value else "No"
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return f"{value:g}"
    return str(value)


def _short(value: Any, limit: int = 220) -> str:
    text = _display(value, "")
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text


def _data_uri(path: str | Path) -> str:
    file_path = Path(path)
    mime = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    payload = base64.b64encode(file_path.read_bytes()).decode("ascii")
    return f"data:{mime};base64,{payload}"


def _file_uri(path: str | Path) -> str:
    return Path(path).resolve().as_uri()


def _sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _prepare_image(
    source: str | Path | None,
    destination: Path,
    max_width: int = 900,
    max_height: int = 900,
    mode: str = "RGB",
    quality: int = 86,
) -> Path | None:
    if not source:
        return None
    source_path = Path(source)
    if not source_path.is_file():
        return None
    try:
        from PIL import Image, ImageOps

        with Image.open(source_path) as image:
            image.load()
            image = ImageOps.exif_transpose(image)
            if mode == "RGB":
                if image.mode in {"RGBA", "LA"}:
                    background = Image.new("RGB", image.size, (255, 255, 255))
                    alpha = image.convert("RGBA")
                    background.paste(alpha, mask=alpha.getchannel("A"))
                    image = background
                else:
                    image = image.convert("RGB")
            else:
                image = image.convert(mode)
            image.thumbnail((max_width, max_height), Image.Resampling.LANCZOS)
            destination.parent.mkdir(parents=True, exist_ok=True)
            if mode == "RGB":
                image.save(destination, format="JPEG", quality=quality, optimize=True)
            else:
                image.save(destination, format="PNG", optimize=True)
        return destination
    except Exception as exc:
        logger.warning("No fue posible preparar la imagen %s: %s", source, exc)
        return None


class ReportBuilder:
    """Genera el paquete de informe (HTML, PDF y manifiesto)."""

    def __init__(self, case_manager: CaseManager) -> None:
        self.case_manager = case_manager
        self.template_dir = TEMPLATES_DIR
        self.template_name = "report.html"

    # ------------------------------------------------------------------
    # API pública
    # ------------------------------------------------------------------
    def build(
        self,
        case_id: int,
        output_dir: str | Path,
        include_visuals: bool = True,
        progress_callback: Callable[[str, float], None] | None = None,
        pdf_engine: str | None = None,
    ) -> dict[str, Any]:
        def report(stage: str, fraction: float) -> None:
            if progress_callback is not None:
                progress_callback(stage, max(0.0, min(1.0, fraction)))

        report("Recopilando expediente", 0.02)
        case = self.case_manager.get_case(case_id)
        evidence = self.case_manager.get_evidence(case_id)
        analyses = self.case_manager.get_analyses(case_id)
        integrity = self.case_manager.get_integrity(case_id)
        findings = self.case_manager.get_findings(case_id)
        if not evidence:
            raise ReportError("El caso no contiene evidencia registrada.")
        if not analyses:
            raise ReportError("No existen análisis técnicos. Ejecute la Etapa 4 antes de generar el informe.")
        if not integrity:
            raise ReportError("No existe línea base de integridad. Complete la Etapa 3 antes del informe.")
        workspace = Path(case.get("workspace_dir") or self.case_manager.ensure_workspace(case_id))
        workspace.mkdir(parents=True, exist_ok=True)
        output_path = Path(output_dir).expanduser().resolve()
        output_path.mkdir(parents=True, exist_ok=True)

        report("Agrupando duplicados", 0.08)
        duplicates = find_duplicates(evidence, analyses)
        integrity_altered = any(
            str(record.get("verification_status") or "").strip() == STATUS_ALTERED
            for record in integrity
        )
        if not findings or integrity_altered:
            # La Etapa 6 reverifica antes de construir el informe. Si aparece
            # evidencia alterada, los hallazgos persistidos de la Etapa 5 ya no
            # son válidos y deben recalcularse antes de renderizar HTML/PDF.
            if integrity_altered:
                logger.info("Reverificación final con archivos alterados; regenerando hallazgos.")
            report("Evaluando hallazgos", 0.12)
            findings = generate_findings(case, evidence, analyses, integrity, duplicates)
            self.case_manager.replace_findings(case_id, findings)
        stats = compute_stats(evidence, analyses, findings, integrity, duplicates)
        conclusions = build_conclusions(
            case, evidence, analyses, findings, integrity, duplicates, stats
        )

        timestamp = now_local().strftime("%Y%m%d-%H%M%S")
        report_id = f"ASHER-{safe_filename(case['case_number'], 'CASO', 48)}-{timestamp}"
        report("Preparando gráficos", 0.20)
        charts = generate_charts(findings, analyses, integrity, workspace / "charts")
        report("Generando mapa", 0.32)
        gps_map = generate_gps_map(analyses, workspace / "maps", str(case["case_number"]))
        report("Preparando evidencia gráfica", 0.40)
        asset_dir = workspace / "report_assets" / safe_filename(report_id, "informe", 90)
        asset_dir.mkdir(parents=True, exist_ok=True)
        evidence_by_id = {int(item["id"]): item for item in evidence}
        integrity_by_evidence = {int(item["evidence_id"]): item for item in integrity}
        priority = self._finding_priority(findings)
        visual_items, omitted = (
            self._prepare_visual_items(
                evidence, analyses, findings, asset_dir, priority, limit=30
            )
            if include_visuals
            else ([], 0)
        )
        chart_items = self._prepare_chart_items(charts)
        report("Preparando anexos", 0.52)
        enriched_evidence = self._enrich_evidence(evidence)
        integrity_rows = self._integrity_rows(evidence, integrity_by_evidence)
        annexes = self._build_annexes(evidence, analyses, integrity_by_evidence, findings)
        tools = collect_tool_versions()
        integrity_summary = self._integrity_summary(integrity_rows)
        map_file = self._copy_map(gps_map, output_path)
        base_name = f"Informe_Asher_{safe_filename(case['case_number'], 'caso', 60)}_{timestamp}"
        html_path = unique_path(output_path / f"{base_name}.html")
        pdf_path = unique_path(output_path / f"{base_name}.pdf")
        manifest_path = unique_path(output_path / f"{base_name}_manifest.json")

        context: dict[str, Any] = {
            "app": {
                "name": APP_NAME,
                "long_name": APP_LONG_NAME,
                "version": APP_VERSION,
                "author": APP_AUTHOR,
                "license": APP_LICENSE,
            },
            "case": case,
            "report": {
                "id": report_id,
                "generated_at": iso_now(),
                "generated_display": format_datetime(iso_now()),
                "investigator": case.get("investigator", ""),
                "confidence_note": (
                    "Los resultados automatizados son indicios técnicos y requieren revisión pericial."
                ),
            },
            "stats": stats,
            "evidence": enriched_evidence,
            "integrity_rows": integrity_rows,
            "integrity_summary": integrity_summary,
            "methodology": METHODOLOGY,
            "tools": [{"name": name, "version": version} for name, version in tools.items()],
            "devices": stats["devices"],
            "gps_points": stats["gps_points"],
            "timeline": stats["timeline"],
            "findings": findings,
            "findings_by_severity": self._group_findings(findings),
            "charts": chart_items,
            "visual_items": visual_items,
            "visual_omitted": omitted,
            "include_visuals": include_visuals,
            "conclusions": conclusions,
            "annexes": annexes,
            "map_file": map_file,
            "has_gps": bool(stats["gps_points"]),
            "duplicates": duplicates,
            "for_pdf": False,
            "notes": self._case_notes(case, analyses, stats),
        }
        report("Renderizando HTML", 0.62)
        html_text = self._render_html(context)
        from ..core import atomic_write_text

        atomic_write_text(html_path, html_text)
        report("Generando PDF", 0.74)
        engine = (pdf_engine or os.environ.get("ASHER_PDF_ENGINE", "auto")).lower()
        pdf_errors: list[str] = []
        actual_engine = ""
        if engine in {"auto", "xhtml2pdf"}:
            try:
                self._render_pdf_xhtml2pdf(context, pdf_path, output_path)
                actual_engine = "xhtml2pdf"
            except Exception as exc:
                pdf_errors.append(f"xhtml2pdf: {exc}")
                logger.warning("Fallo xhtml2pdf; se intentará ReportLab: %s", exc)
                if engine == "xhtml2pdf":
                    raise ReportError(f"No fue posible generar el PDF con xhtml2pdf: {exc}") from exc
        if engine == "reportlab" or not pdf_path.exists() or pdf_path.stat().st_size < 1024:
            try:
                self._render_pdf_reportlab(context, pdf_path)
                actual_engine = "reportlab"
            except Exception as exc:
                pdf_errors.append(f"ReportLab: {exc}")
                raise ReportError(
                    "No fue posible generar el PDF: " + " | ".join(pdf_errors)
                ) from exc
        report("Sellando manifiesto", 0.94)
        manifest = {
            "report_id": report_id,
            "case_id": case_id,
            "case_number": case.get("case_number"),
            "case_name": case.get("case_name"),
            "investigator": case.get("investigator"),
            "generated_at": iso_now(),
            "application": APP_LONG_NAME,
            "version": APP_VERSION,
            "html_path": str(html_path),
            "pdf_path": str(pdf_path),
            "map_path": str(output_path / map_file) if map_file else "",
            "files": {
                "html_sha256": _sha256_file(html_path),
                "pdf_sha256": _sha256_file(pdf_path),
                "html_size": html_path.stat().st_size,
                "pdf_size": pdf_path.stat().st_size,
            },
            "sections": [
                "1. Información general del caso",
                "2. Información de la evidencia",
                "3. Validación de integridad",
                "4. Metodología utilizada",
                "5. Herramientas empleadas",
                "6. Resultados del análisis",
                "7. Hallazgos relevantes",
                "8. Evidencia gráfica",
                "9. Conclusiones técnicas",
                "10. Anexos",
            ],
            "counts": {
                "evidence": len(evidence),
                "analyses": len(analyses),
                "findings": len(findings),
                "integrity": len(integrity),
                "visual_items": len(visual_items),
            },
            "tool_versions": tools,
            "pdf_engine": actual_engine or "desconocido",
            "pdf_errors": pdf_errors,
        }
        atomic_write_json(manifest_path, manifest)
        report("Informe completado", 1.0)
        return {
            "report_id": report_id,
            "html_path": str(html_path),
            "pdf_path": str(pdf_path),
            "manifest_path": str(manifest_path),
            "map_path": manifest["map_path"],
            "manifest": manifest,
            "charts": chart_items,
            "visual_items": len(visual_items),
            "omitted": omitted,
        }

    # ------------------------------------------------------------------
    # Preparación de contexto
    # ------------------------------------------------------------------
    @staticmethod
    def _finding_priority(findings: Sequence[dict[str, Any]]) -> dict[int, int]:
        priority: dict[int, int] = {}
        for finding in findings:
            evidence_id = finding.get("evidence_id")
            if evidence_id is None:
                continue
            rank = SEVERITY_ORDER.index(finding["severity"]) if finding["severity"] in SEVERITY_ORDER else 4
            evidence_id = int(evidence_id)
            priority[evidence_id] = min(priority.get(evidence_id, 99), rank)
        return priority

    def _prepare_visual_items(
        self,
        evidence: Sequence[dict[str, Any]],
        analyses: dict[int, dict[str, Any]],
        findings: Sequence[dict[str, Any]],
        asset_dir: Path,
        priority: dict[int, int],
        limit: int = 30,
    ) -> tuple[list[dict[str, Any]], int]:
        by_evidence: dict[int, list[str]] = {}
        for finding in findings:
            if finding.get("evidence_id") is not None:
                by_evidence.setdefault(int(finding["evidence_id"]), []).append(finding["title"])
        items: list[dict[str, Any]] = []
        for evidence_id, analysis in analyses.items():
            original_source = None
            if analysis.get("media_kind") == "video":
                original_source = (analysis.get("video") or {}).get("preview_path")
            else:
                original_source = analysis.get("file_path")
            ela_path = (analysis.get("ela") or {}).get("path")
            thumb_path = (analysis.get("thumbnail") or {}).get("path")
            if not any((original_source, ela_path, thumb_path)):
                continue
            base_stem = f"{evidence_id:04d}"
            original_asset = _prepare_image(
                original_source, asset_dir / f"original_{base_stem}.jpg", 900, 700, "RGB", 86
            )
            ela_asset = _prepare_image(
                ela_path, asset_dir / f"ela_{base_stem}.png", 760, 620, "RGB", 86
            )
            thumb_asset = _prepare_image(
                thumb_path, asset_dir / f"thumbnail_{base_stem}.png", 480, 480, "RGB", 86
            )
            if not any((original_asset, ela_asset, thumb_asset)):
                continue
            metadata = analysis.get("metadata") or {}
            item = {
                "evidence_id": evidence_id,
                "name": analysis.get("file_name") or f"Evidencia {evidence_id}",
                "device": metadata.get("device") or "No identificado",
                "date": format_datetime(metadata.get("datetime_original"), "No disponible"),
                "dimensions": (
                    f"{metadata.get('width')}x{metadata.get('height')}"
                    if metadata.get("width") and metadata.get("height")
                    else "No disponible"
                ),
                "ela_score": (analysis.get("ela") or {}).get("score"),
                "ela_level": (analysis.get("ela") or {}).get("level", "NO APLICA"),
                "thumbnail_level": (
                    (analysis.get("thumbnail") or {}).get("comparison") or {}
                ).get("level", "NO COMPARABLE"),
                "findings": list(dict.fromkeys(by_evidence.get(evidence_id, [])))[:8],
                "priority": priority.get(evidence_id, 9),
                "original_file": str(original_asset) if original_asset else "",
                "ela_file": str(ela_asset) if ela_asset else "",
                "thumbnail_file": str(thumb_asset) if thumb_asset else "",
                "html_original": _data_uri(original_asset) if original_asset else "",
                "html_ela": _data_uri(ela_asset) if ela_asset else "",
                "html_thumbnail": _data_uri(thumb_asset) if thumb_asset else "",
                "pdf_original": _file_uri(original_asset) if original_asset else "",
                "pdf_ela": _file_uri(ela_asset) if ela_asset else "",
                "pdf_thumbnail": _file_uri(thumb_asset) if thumb_asset else "",
            }
            items.append(item)
        items.sort(key=lambda item: (item["priority"], item["evidence_id"]))
        omitted = max(0, len(items) - limit)
        return items[:limit], omitted

    @staticmethod
    def _prepare_chart_items(charts: dict[str, str]) -> list[dict[str, Any]]:
        definitions = {
            "severity": ("Distribución de hallazgos por severidad", "Clasificación CRÍTICA, ALTA, MEDIA e INFO."),
            "devices": ("Dispositivos identificados", "Fabricante/modelo recuperado de los metadatos."),
            "timeline": ("Línea de tiempo de captura", "Agrupación por fecha DateTimeOriginal."),
            "integrity": ("Estado de integridad", "Resultado de la reverificación criptográfica."),
        }
        output: list[dict[str, Any]] = []
        for key, path in charts.items():
            if not path or not Path(path).is_file():
                continue
            title, description = definitions.get(key, (key, ""))
            output.append(
                {
                    "key": key,
                    "title": title,
                    "description": description,
                    "file": str(path),
                    "html_src": _data_uri(path),
                    "pdf_src": _file_uri(path),
                }
            )
        return output

    @staticmethod
    def _enrich_evidence(evidence: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        output: list[dict[str, Any]] = []
        for item in evidence:
            entry = dict(item)
            entry["size_human"] = human_size(item.get("size_bytes"))
            entry["created_display"] = format_datetime(item.get("created_ts"))
            entry["modified_display"] = format_datetime(item.get("modified_ts"))
            entry["accessed_display"] = format_datetime(item.get("accessed_ts"))
            entry["magic_status"] = "COINCIDE" if item.get("magic_match") else "NO COINCIDE"
            output.append(entry)
        return output

    @staticmethod
    def _integrity_rows(
        evidence: Sequence[dict[str, Any]],
        integrity_by_evidence: dict[int, dict[str, Any]],
    ) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for item in evidence:
            evidence_id = int(item["id"])
            record = integrity_by_evidence.get(evidence_id)
            if record:
                status = record.get("verification_status") or "SIN VERIFICAR"
                if not record.get("verified_at"):
                    status = "SIN VERIFICAR"
                rows.append(
                    {
                        "evidence_id": evidence_id,
                        "file_name": item.get("file_name", ""),
                        "file_path": item.get("file_path", ""),
                        "size_human": human_size(item.get("size_bytes")),
                        "md5": record.get("md5", ""),
                        "sha1": record.get("sha1", ""),
                        "sha256": record.get("sha256", ""),
                        "baseline_at": format_datetime(record.get("baseline_at")),
                        "verified_at": format_datetime(record.get("verified_at")),
                        "status": status,
                        "details": record.get("verification_details", ""),
                    }
                )
            else:
                rows.append(
                    {
                        "evidence_id": evidence_id,
                        "file_name": item.get("file_name", ""),
                        "file_path": item.get("file_path", ""),
                        "size_human": human_size(item.get("size_bytes")),
                        "md5": "",
                        "sha1": "",
                        "sha256": "",
                        "baseline_at": "No registrada",
                        "verified_at": "No verificada",
                        "status": "SIN LÍNEA BASE",
                        "details": "",
                    }
                )
        return rows

    @staticmethod
    def _integrity_summary(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["status"]] = counts.get(row["status"], 0) + 1
        return {
            "total": len(rows),
            "counts": counts,
            "intact": counts.get("ÍNTEGRO", 0),
            "altered": counts.get("ALTERADO", 0),
            "missing": counts.get("ARCHIVO NO ENCONTRADO", 0),
            "unverified": counts.get("SIN VERIFICAR", 0),
            "no_baseline": counts.get("SIN LÍNEA BASE", 0),
        }

    @staticmethod
    def _group_findings(findings: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        groups: list[dict[str, Any]] = []
        for severity in SEVERITY_ORDER:
            items = [finding for finding in findings if finding["severity"] == severity]
            if items:
                groups.append(
                    {
                        "severity": severity,
                        "color": SEVERITY_COLORS.get(severity, "#64748b"),
                        "count": len(items),
                        "items": items,
                    }
                )
        return groups

    @staticmethod
    def _case_notes(
        case: dict[str, Any],
        analyses: dict[int, dict[str, Any]],
        stats: dict[str, Any],
    ) -> list[str]:
        notes: list[str] = []
        if stats.get("duplicate_exact_groups") or stats.get("duplicate_visual_groups"):
            notes.append(
                f"Se identificaron {stats['duplicate_exact_groups']} grupo(s) de duplicados exactos y "
                f"{stats['duplicate_visual_groups']} grupo(s) de duplicados visuales."
            )
        limited = sum(1 for analysis in analyses.values() if str(analysis.get("method", "")).startswith("Pillow"))
        if limited:
            notes.append(
                f"{limited} archivo(s) se analizaron con extracción de metadatos limitada (Pillow)."
            )
        if not stats.get("gps_count"):
            notes.append("No se identificaron coordenadas GPS válidas en la evidencia analizada.")
        return notes

    def _build_annexes(
        self,
        evidence: Sequence[dict[str, Any]],
        analyses: dict[int, dict[str, Any]],
        integrity_by_evidence: dict[int, dict[str, Any]],
        findings: Sequence[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        by_evidence: dict[int, list[dict[str, Any]]] = {}
        for finding in findings:
            if finding.get("evidence_id") is not None:
                by_evidence.setdefault(int(finding["evidence_id"]), []).append(finding)
        annexes: list[dict[str, Any]] = []
        for index, item in enumerate(evidence, start=1):
            evidence_id = int(item["id"])
            analysis = analyses.get(evidence_id) or {}
            metadata = analysis.get("metadata") or {}
            integrity = integrity_by_evidence.get(evidence_id) or {}
            technical = [
                {"label": "Archivo", "value": _display(item.get("file_name"))},
                {"label": "Ruta registrada", "value": _display(item.get("file_path"))},
                {"label": "Tamaño", "value": f"{human_size(item.get('size_bytes'))} ({item.get('size_bytes', 0)} bytes)"},
                {"label": "Extensión / tipo declarado", "value": f"{_display(item.get('extension'))} / {_display(item.get('declared_type'))}"},
                {"label": "Tipo real (Magic Bytes)", "value": _display(item.get("magic_type"))},
                {"label": "Validación de firma", "value": "COINCIDE" if item.get("magic_match") else "NO COINCIDE"},
                {"label": "Firma hexadecimal", "value": _display(item.get("magic_hex"))},
                {"label": "Fecha de creación", "value": format_datetime(item.get("created_ts"))},
                {"label": "Fecha de modificación", "value": format_datetime(item.get("modified_ts"))},
                {"label": "Fecha de acceso", "value": format_datetime(item.get("accessed_ts"))},
                {"label": "Semántica de creación", "value": _display(item.get("creation_semantics"))},
                {"label": "MD5 línea base", "value": _display(integrity.get("md5"))},
                {"label": "SHA-1 línea base", "value": _display(integrity.get("sha1"))},
                {"label": "SHA-256 línea base", "value": _display(integrity.get("sha256"))},
                {"label": "Estado de integridad", "value": _display(integrity.get("verification_status"), "SIN LÍNEA BASE")},
                {"label": "pHash", "value": _display((analysis.get("phash") or {}).get("phash"))},
                {"label": "Método de metadatos", "value": _display(analysis.get("method"))},
                {"label": "ExifTool", "value": _display(analysis.get("exiftool_version"), "No utilizado")},
            ]
            metadata_rows = [
                ("Dispositivo", metadata.get("device")),
                ("Fabricante", metadata.get("make")),
                ("Modelo", metadata.get("model")),
                ("Número de serie", metadata.get("serial_number")),
                ("Software", metadata.get("software")),
                ("Lente", metadata.get("lens")),
                ("DateTimeOriginal", metadata.get("datetime_original")),
                ("CreateDate", metadata.get("create_date")),
                ("ModifyDate", metadata.get("modify_date")),
                ("Fecha de archivo", metadata.get("file_modify_date")),
                ("Latitud GPS", metadata.get("gps_lat")),
                ("Longitud GPS", metadata.get("gps_lon")),
                ("Altitud GPS", metadata.get("gps_altitude")),
                ("Dimensiones", f"{metadata.get('width')}x{metadata.get('height')}" if metadata.get("width") and metadata.get("height") else None),
                ("Orientación", metadata.get("orientation")),
                ("ISO", metadata.get("iso")),
                ("Exposición", metadata.get("exposure_time")),
                ("Apertura", metadata.get("f_number")),
                ("Distancia focal", metadata.get("focal_length")),
                ("Duración", metadata.get("duration_seconds")),
                ("Fotogramas por segundo", metadata.get("frame_rate")),
                ("Códec", metadata.get("video_codec")),
                ("MIME", metadata.get("mime_type")),
                ("Etiquetas extraídas", metadata.get("tag_count")),
                ("Grupos", ", ".join(metadata.get("groups") or [])),
            ]
            metadata_rows = [
                {"label": label, "value": _display(value)}
                for label, value in metadata_rows
                if value is not None and value != ""
            ]
            raw = analysis.get("metadata_raw") or {}
            raw_rows: list[dict[str, str]] = []
            ordered_keys = sorted(
                raw.keys(),
                key=lambda key: (
                    0 if key.split(":", 1)[0] in {"EXIF", "XMP", "IPTC", "Composite"} else 1,
                    key.lower(),
                ),
            )
            for key in ordered_keys:
                value = raw[key]
                text = _short(value, 360)
                if not text:
                    continue
                raw_rows.append({"key": key, "value": text})
                if len(raw_rows) >= 35:
                    break
            eof = analysis.get("eof") or {}
            ela = analysis.get("ela") or {}
            thumbnail = analysis.get("thumbnail") or {}
            video = analysis.get("video") or {}
            indicators = [
                {"label": "Magic Bytes", "value": "Coincide" if item.get("magic_match") else "No coincide"},
                {"label": "Datos tras EOF", "value": f"{eof.get('trailing_bytes', 0)} bytes" if eof.get("applicable") else "No aplica"},
                {"label": "Firma anexada", "value": _display(eof.get("payload_signature"), "Ninguna")},
                {"label": "ELA", "value": f"{ela.get('score')} / 100 ({ela.get('level')})" if ela.get("applicable") else _display(ela.get("reason"), "No aplica")},
                {"label": "Miniatura EXIF", "value": f"{thumbnail.get('width')}x{thumbnail.get('height')} ({thumbnail.get('source_tag')})" if thumbnail.get("found") else "No encontrada"},
                {"label": "Comparación miniatura", "value": _display((thumbnail.get("comparison") or {}).get("level"))},
                {"label": "Video", "value": f"{video.get('width')}x{video.get('height')} · {video.get('duration_seconds')} s" if video.get("ok") else "No aplica"},
                {"label": "Errores de análisis", "value": "; ".join(analysis.get("errors") or []) or "Ninguno"},
            ]
            annexes.append(
                {
                    "index": index,
                    "evidence_id": evidence_id,
                    "file_name": item.get("file_name", ""),
                    "technical": technical,
                    "metadata_rows": metadata_rows,
                    "raw_rows": raw_rows,
                    "raw_total": len(raw),
                    "indicators": indicators,
                    "findings": by_evidence.get(evidence_id, []),
                    "warnings": analysis.get("metadata_warnings") or [],
                }
            )
        return annexes

    # ------------------------------------------------------------------
    # HTML y PDF
    # ------------------------------------------------------------------
    def _render_html(self, context: dict[str, Any]) -> str:
        try:
            environment = Environment(
                loader=FileSystemLoader(str(self.template_dir)),
                autoescape=select_autoescape(["html", "xml"]),
                trim_blocks=True,
                lstrip_blocks=True,
            )
            environment.filters["wrap_hash"] = _wrap_hash
            environment.filters["display"] = _display
            environment.filters["fmt_date"] = format_datetime
            template = environment.get_template(self.template_name)
            return template.render(**context)
        except Exception as exc:
            raise ReportError(f"No fue posible renderizar la plantilla HTML: {exc}") from exc

    def _render_pdf_xhtml2pdf(
        self, context: dict[str, Any], pdf_path: Path, output_dir: Path
    ) -> None:
        try:
            from xhtml2pdf import pisa
            from xhtml2pdf.config.resources import ResourceAccessPolicy
        except Exception as exc:
            raise ReportError(f"xhtml2pdf no está instalado: {exc}") from exc
        pdf_context = dict(context)
        pdf_context["for_pdf"] = True
        html_text = self._render_html(pdf_context)
        temporary = pdf_path.with_suffix(".pdf.tmp")
        try:
            workspace = Path(
                context.get("case", {}).get("workspace_dir") or output_dir
            ).expanduser()
            roots = tuple(
                dict.fromkeys(
                    path.resolve()
                    for path in (output_dir.expanduser(), workspace)
                    if path
                )
            )
            resource_policy = ResourceAccessPolicy(
                base_dir=output_dir.expanduser().resolve(),
                extra_roots=roots,
            )
            with temporary.open("wb") as stream:
                status = pisa.CreatePDF(
                    src=html_text,
                    dest=stream,
                    encoding="utf-8",
                    path=str(output_dir) + os.sep,
                    link_callback=None,
                    resource_policy=resource_policy,
                )
            if getattr(status, "err", 1):
                raise ReportError(
                    "xhtml2pdf reportó errores durante la conversión. "
                    "Active ASHER_PDF_ENGINE=reportlab para usar el generador nativo."
                )
            if not temporary.exists() or temporary.stat().st_size < 1024:
                raise ReportError("El PDF generado por xhtml2pdf está vacío.")
            os.replace(temporary, pdf_path)
            self._set_pdf_metadata(
                pdf_path,
                title=f"Informe pericial Asher - Caso {context['case'].get('case_number')}",
                author=context["case"].get("investigator", "Asher"),
                subject="Análisis forense de imágenes y multimedia",
                keywords="Asher, forense, multimedia, EXIF, ELA, integridad",
            )
        finally:
            if temporary.exists():
                try:
                    temporary.unlink()
                except OSError:
                    LOGGER.debug("No se pudo eliminar el temporal del PDF %s", temporary, exc_info=True)

    @staticmethod
    def _set_pdf_metadata(path: Path, title: str, author: str, subject: str, keywords: str) -> None:
        try:
            from pypdf import PdfReader, PdfWriter

            reader = PdfReader(str(path))
            writer = PdfWriter(clone_from=reader)
            writer.add_metadata(
                {
                    "/Title": title,
                    "/Author": author,
                    "/Subject": subject,
                    "/Keywords": keywords,
                    "/Creator": f"Asher Forensic Media Analyzer {APP_VERSION}",
                    "/Producer": "Asher / ReportLab / xhtml2pdf",
                }
            )
            temporary = path.with_suffix(".meta.pdf")
            with temporary.open("wb") as stream:
                writer.write(stream)
            os.replace(temporary, path)
        except Exception as exc:
            logger.debug("No fue posible fijar metadatos PDF: %s", exc)

    def _render_pdf_reportlab(self, context: dict[str, Any], pdf_path: Path) -> None:
        """Respaldo nativo y completo con ReportLab (10 secciones)."""
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER, TA_LEFT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            HRFlowable,
            Image as RLImage,
            KeepTogether,
            PageBreak,
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Table,
            TableStyle,
        )

        ink = colors.HexColor("#0f172a")
        muted = colors.HexColor("#475569")
        accent = colors.HexColor("#0ea5e9")
        light = colors.HexColor("#f1f5f9")
        line = colors.HexColor("#cbd5e1")
        styles = getSampleStyleSheet()
        styles.add(
            ParagraphStyle(
                name="AsherTitle",
                parent=styles["Title"],
                fontName="Helvetica-Bold",
                fontSize=32,
                leading=38,
                textColor=ink,
                alignment=TA_CENTER,
                spaceAfter=8,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherSubtitle",
                parent=styles["Normal"],
                fontName="Helvetica",
                fontSize=12,
                leading=16,
                textColor=muted,
                alignment=TA_CENTER,
                spaceAfter=20,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherH1",
                parent=styles["Heading1"],
                fontName="Helvetica-Bold",
                fontSize=15,
                leading=19,
                textColor=ink,
                spaceBefore=14,
                spaceAfter=8,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherH2",
                parent=styles["Heading2"],
                fontName="Helvetica-Bold",
                fontSize=11,
                leading=14,
                textColor=ink,
                spaceBefore=10,
                spaceAfter=5,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherBody",
                parent=styles["BodyText"],
                fontName="Helvetica",
                fontSize=8.8,
                leading=12.2,
                textColor=colors.HexColor("#1e293b"),
                spaceAfter=5,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherSmall",
                parent=styles["BodyText"],
                fontName="Helvetica",
                fontSize=6.8,
                leading=9,
                textColor=ink,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherTiny",
                parent=styles["BodyText"],
                fontName="Helvetica",
                fontSize=5.4,
                leading=7,
                textColor=ink,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherCell",
                parent=styles["BodyText"],
                fontName="Helvetica",
                fontSize=6.6,
                leading=8.6,
                textColor=ink,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherCellHead",
                parent=styles["BodyText"],
                fontName="Helvetica-Bold",
                fontSize=6.6,
                leading=8.6,
                textColor=colors.white,
            )
        )
        styles.add(
            ParagraphStyle(
                name="AsherCaption",
                parent=styles["BodyText"],
                fontName="Helvetica-Oblique",
                fontSize=7,
                leading=9,
                textColor=muted,
                alignment=TA_CENTER,
                spaceAfter=8,
            )
        )

        def p(text: Any, style: str = "AsherBody") -> Paragraph:
            return Paragraph(xml_escape(_display(text, "")), styles[style])

        def cell(text: Any, style: str = "AsherCell") -> Paragraph:
            return Paragraph(xml_escape(_display(text, "")), styles[style])

        def table(
            rows: Sequence[Sequence[Any]],
            widths: Sequence[float] | None = None,
            header: bool = True,
            font_size: float | None = None,
        ) -> Table:
            data = []
            for row_index, row in enumerate(rows):
                data.append(
                    [
                        cell(value, "AsherCellHead" if header and row_index == 0 else "AsherCell")
                        for value in row
                    ]
                )
            instance = Table(data, colWidths=widths, repeatRows=1 if header else 0, hAlign="LEFT")
            commands = [
                ("GRID", (0, 0), (-1, -1), 0.35, line),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2.4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.4),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, light]),
            ]
            if header:
                commands.append(("BACKGROUND", (0, 0), (-1, 0), ink))
            instance.setStyle(TableStyle(commands))
            return instance

        def image(path: str | Path | None, max_width: float, max_height: float | None = None) -> RLImage | None:
            if not path:
                return None
            candidate = Path(path)
            if not candidate.is_file():
                return None
            try:
                from PIL import Image as PILImage

                with PILImage.open(candidate) as pil:
                    width, height = pil.size
                ratio = width / height if height else 1
                draw_width = max_width
                draw_height = draw_width / ratio if ratio else max_width
                if max_height and draw_height > max_height:
                    draw_height = max_height
                    draw_width = draw_height * ratio
                return RLImage(str(candidate), width=draw_width, height=draw_height)
            except Exception:
                return None

        page_width, page_height = A4
        margin = 15 * mm
        content_width = page_width - 2 * margin

        def on_page(canvas, doc) -> None:
            canvas.saveState()
            canvas.setStrokeColor(line)
            canvas.setLineWidth(0.5)
            canvas.line(margin, page_height - 12 * mm, page_width - margin, page_height - 12 * mm)
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(muted)
            canvas.drawString(margin, page_height - 9.5 * mm, "Asher Forensic Media Analyzer")
            canvas.drawRightString(
                page_width - margin,
                page_height - 9.5 * mm,
                f"Informe {context['report']['id']}",
            )
            canvas.line(margin, 12 * mm, page_width - margin, 12 * mm)
            canvas.drawString(margin, 8.5 * mm, f"Caso {context['case'].get('case_number', '')}")
            canvas.drawRightString(
                page_width - margin,
                8.5 * mm,
                f"Página {doc.page}",
            )
            canvas.restoreState()

        doc = SimpleDocTemplate(
            str(pdf_path),
            pagesize=A4,
            rightMargin=margin,
            leftMargin=margin,
            topMargin=19 * mm,
            bottomMargin=17 * mm,
            title=f"Informe pericial Asher - Caso {context['case'].get('case_number')}",
            author=context["case"].get("investigator", "Asher"),
            subject="Análisis forense de imágenes y multimedia",
        )
        story: list[Any] = []
        case = context["case"]
        report_data = context["report"]
        stats = context["stats"]
        story.extend(
            [
                Spacer(1, 35 * mm),
                Paragraph("ASHER", styles["AsherTitle"]),
                Paragraph("FORENSIC MEDIA ANALYZER", styles["AsherSubtitle"]),
                HRFlowable(width="55%", thickness=2, color=accent, hAlign="CENTER"),
                Spacer(1, 8 * mm),
                Paragraph("INFORME PERICIAL DE ANÁLISIS FORENSE DIGITAL", styles["AsherH1"]),
                Paragraph("Imágenes digitales y archivos multimedia", styles["AsherSubtitle"]),
                Spacer(1, 16 * mm),
            ]
        )
        cover_rows = [
            ["Número de caso", case.get("case_number", "")],
            ["Nombre del caso", case.get("case_name", "")],
            ["Investigador responsable", case.get("investigator", "")],
            ["Fecha de análisis", case.get("analysis_date", "")],
            ["Tipo de evidencia", case.get("evidence_type", "")],
            ["ID del informe", report_data["id"]],
            ["Generado", report_data["generated_display"]],
            ["Archivos / hallazgos", f"{stats['evidence_count']} / {stats['findings_total']}"],
        ]
        cover_table = Table(
            [[cell(label, "AsherCellHead"), cell(value)] for label, value in cover_rows],
            colWidths=[48 * mm, 92 * mm],
            hAlign="CENTER",
        )
        cover_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), ink),
                    ("GRID", (0, 0), (-1, -1), 0.4, line),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(cover_table)
        story.extend(
            [
                Spacer(1, 18 * mm),
                Paragraph(
                    "Documento generado automáticamente por Asher. Su contenido debe ser revisado, "
                    "firmado y contextualizado por el profesional responsable del caso.",
                    styles["AsherSubtitle"],
                ),
                PageBreak(),
            ]
        )

        # 1
        story.append(Paragraph("1. Información general del caso", styles["AsherH1"]))
        story.append(
            table(
                [
                    ["Campo", "Valor"],
                    ["Número de caso", case.get("case_number", "")],
                    ["Nombre del caso", case.get("case_name", "")],
                    ["Investigador responsable", case.get("investigator", "")],
                    ["Fecha de análisis", case.get("analysis_date", "")],
                    ["Tipo de evidencia", case.get("evidence_type", "")],
                    ["Descripción", case.get("description", "") or "Sin descripción"],
                    ["Observaciones", case.get("observations", "") or "Sin observaciones"],
                    ["Fecha de registro", case.get("created_at", "")],
                    ["ID del informe", report_data["id"]],
                ],
                widths=[48 * mm, content_width - 48 * mm],
            )
        )
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph("Resumen ejecutivo", styles["AsherH2"]))
        story.append(
            p(
                f"El caso contiene {stats['evidence_count']} archivo(s): {stats['image_count']} imagen(es), "
                f"{stats['video_count']} video(s). Se analizaron {stats['analyzed_count']} archivo(s), se "
                f"registraron {stats['integrity_total']} línea(s) base y se generaron {stats['findings_total']} "
                f"hallazgo(s). Nivel de riesgo técnico: {stats['risk_level']}."
            )
        )
        for note in context.get("notes", []):
            story.append(p(f"• {note}"))

        # 2
        story.append(Paragraph("2. Información de la evidencia", styles["AsherH1"]))
        evidence_rows = [["#", "Archivo", "Tamaño", "Tipo real", "Firma", "Creado", "Modificado"]]
        for index, item in enumerate(context["evidence"], start=1):
            evidence_rows.append(
                [
                    str(index),
                    item.get("file_name", ""),
                    item.get("size_human", ""),
                    item.get("magic_type", ""),
                    item.get("magic_status", ""),
                    item.get("created_display", ""),
                    item.get("modified_display", ""),
                ]
            )
        story.append(
            table(
                evidence_rows,
                widths=[7 * mm, 38 * mm, 19 * mm, 33 * mm, 18 * mm, 35 * mm, 35 * mm],
            )
        )
        story.append(Spacer(1, 3 * mm))
        story.append(
            Paragraph(
                "La firma se validó comparando los Magic Bytes reales contra la extensión declarada. "
                "Las fechas corresponden a los metadatos del sistema de archivos.",
                styles["AsherSmall"],
            )
        )

        # 3
        story.append(Paragraph("3. Validación de integridad", styles["AsherH1"]))
        integrity_summary = context["integrity_summary"]
        story.append(
            p(
                f"Líneas base registradas: {integrity_summary['total']}. Íntegros: {integrity_summary['intact']}. "
                f"Alterados: {integrity_summary['altered']}. No localizados: {integrity_summary['missing']}. "
                f"Sin verificar: {integrity_summary['unverified']}."
            )
        )
        integrity_rows = [["Archivo", "MD5", "SHA-1", "SHA-256", "Estado"]]
        for row in context["integrity_rows"]:
            integrity_rows.append(
                [
                    row["file_name"],
                    row.get("md5", "") or "No registrado",
                    row.get("sha1", "") or "No registrado",
                    row.get("sha256", "") or "No registrado",
                    row.get("status", ""),
                ]
            )
        story.append(
            table(
                integrity_rows,
                widths=[32 * mm, 30 * mm, 36 * mm, 44 * mm, 23 * mm],
            )
        )
        story.append(Spacer(1, 3 * mm))
        story.append(
            Paragraph(
                "MD5 y SHA-1 se incluyen por compatibilidad; SHA-256 es el algoritmo de referencia para "
                "la verificación de esta línea base. La línea base no se sobrescribe durante la reverificación.",
                styles["AsherSmall"],
            )
        )

        # 4
        story.append(Paragraph("4. Metodología utilizada", styles["AsherH1"]))
        for index, step in enumerate(context["methodology"], start=1):
            story.append(Paragraph(f"{index}. {xml_escape(step['title'])}", styles["AsherH2"]))
            story.append(p(step["text"]))

        # 5
        story.append(Paragraph("5. Herramientas empleadas", styles["AsherH1"]))
        tool_rows = [["Herramienta", "Versión / detalle"]]
        for tool in context["tools"]:
            tool_rows.append([tool["name"], tool["version"]])
        story.append(table(tool_rows, widths=[70 * mm, content_width - 70 * mm]))

        # 6
        story.append(Paragraph("6. Resultados del análisis", styles["AsherH1"]))
        stat_rows = [
            ["Indicador", "Valor"],
            ["Archivos de evidencia", stats["evidence_count"]],
            ["Imágenes / videos", f"{stats['image_count']} / {stats['video_count']}"],
            ["Archivos analizados", stats["analyzed_count"]],
            ["Con metadatos extraídos", f"{stats['metadata_count']} ({stats['exif_count']} con datos de captura)"],
            ["Dispositivos identificados", stats["device_count"]],
            ["Archivos con GPS", stats["gps_count"]],
            ["Duplicados exactos (grupos/archivos)", f"{stats['duplicate_exact_groups']} / {stats['duplicate_exact_files']}"],
            ["Duplicados visuales (grupos/archivos)", f"{stats['duplicate_visual_groups']} / {stats['duplicate_visual_files']}"],
            ["Hallazgos totales", stats["findings_total"]],
            ["Nivel de riesgo técnico", stats["risk_level"]],
        ]
        story.append(table(stat_rows, widths=[80 * mm, content_width - 80 * mm]))
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph("Dispositivos identificados", styles["AsherH2"]))
        if context["devices"]:
            device_rows = [["Dispositivo", "Archivos", "Archivos asociados"]]
            for item in context["devices"]:
                device_rows.append(
                    [item["device"], str(item["count"]), ", ".join(item["files"])]
                )
            story.append(
                table(device_rows, widths=[48 * mm, 18 * mm, content_width - 66 * mm])
            )
        else:
            story.append(p("No se identificaron dispositivos en los metadatos."))
        story.append(Spacer(1, 4 * mm))
        story.append(Paragraph("Fechas y geolocalización", styles["AsherH2"]))
        if context["gps_points"]:
            gps_rows = [["Archivo", "Fecha", "Dispositivo", "Latitud", "Longitud", "Enlace"]]
            for point in context["gps_points"]:
                gps_rows.append(
                    [
                        point["name"],
                        point.get("date", ""),
                        point.get("device", ""),
                        f"{point['lat']:.7f}",
                        f"{point['lon']:.7f}",
                        point.get("maps_url", ""),
                    ]
                )
            story.append(
                table(
                    gps_rows,
                    widths=[33 * mm, 29 * mm, 29 * mm, 19 * mm, 19 * mm, 36 * mm],
                )
            )
        else:
            story.append(p("No se identificaron coordenadas GPS válidas."))
        if context["timeline"]:
            story.append(Spacer(1, 3 * mm))
            timeline_rows = [["Fecha de captura", "Archivos"]]
            for item in context["timeline"]:
                timeline_rows.append([item["date"], str(item["count"])])
            story.append(table(timeline_rows, widths=[50 * mm, 25 * mm]))

        # 7
        story.append(PageBreak())
        story.append(Paragraph("7. Hallazgos relevantes", styles["AsherH1"]))
        if not context["findings"]:
            story.append(p("No se generaron hallazgos con las reglas automatizadas."))
        else:
            for group in context["findings_by_severity"]:
                story.append(
                    Paragraph(
                        f"{group['severity']} ({group['count']})",
                        styles["AsherH2"],
                    )
                )
                for finding in group["items"]:
                    block = [
                        Paragraph(
                            f"{xml_escape(finding['code'])} · {xml_escape(finding['title'])}",
                            styles["AsherCellHead"],
                        ),
                        Spacer(1, 1.5 * mm),
                        p(finding.get("description", "")),
                        p(f"Archivo: {finding.get('evidence_name') or 'Nivel de lote'}"),
                        p(f"Explicación técnica: {finding.get('technical_detail') or 'No disponible'}"),
                        p(f"Recomendación: {finding.get('recommendation') or 'No especificada'}"),
                    ]
                    inner = Table([[block]], colWidths=[content_width])
                    inner.setStyle(
                        TableStyle(
                            [
                                ("BOX", (0, 0), (-1, -1), 0.5, line),
                                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                                ("TOPPADDING", (0, 0), (-1, -1), 6),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                                ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                                ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(group["color"])),
                            ]
                        )
                    )
                    story.append(inner)
                    story.append(Spacer(1, 3 * mm))

        # 8
        story.append(PageBreak())
        story.append(Paragraph("8. Evidencia gráfica", styles["AsherH1"]))
        if not context["charts"] and not context["visual_items"]:
            story.append(p("No se generaron visualizaciones para este caso."))
        for chart in context["charts"]:
            chart_image = image(chart["file"], content_width - 10 * mm, 95 * mm)
            if chart_image is None:
                continue
            story.append(Paragraph(chart["title"], styles["AsherH2"]))
            story.append(chart_image)
            story.append(Paragraph(chart["description"], styles["AsherCaption"]))
        if context["visual_items"]:
            story.append(Paragraph("Comparativa Original / Miniatura EXIF / ELA", styles["AsherH1"]))
            story.append(
                p(
                    "Cada bloque compara la imagen original con la miniatura incrustada y el mapa de calor "
                    "ELA. La miniatura y el mapa son artefactos derivados; el original no se modifica."
                )
            )
            for item in context["visual_items"]:
                visual_cells = []
                captions = []
                for label, path_key in (
                    ("Original", "original_file"),
                    ("Miniatura EXIF", "thumbnail_file"),
                    ("Mapa ELA", "ela_file"),
                ):
                    visual = image(item.get(path_key), 55 * mm, 48 * mm)
                    visual_cells.append(visual if visual is not None else p("No disponible", "AsherSmall"))
                    captions.append(Paragraph(label, styles["AsherCaption"]))
                comparison = Table([visual_cells, captions], colWidths=[content_width / 3] * 3)
                comparison.setStyle(
                    TableStyle(
                        [
                            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 2),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
                        ]
                    )
                )
                story.append(Paragraph(xml_escape(item["name"]), styles["AsherH2"]))
                story.append(comparison)
                story.append(
                    p(
                        f"Dispositivo: {item['device']} · Fecha: {item['date']} · Dimensiones: {item['dimensions']} · "
                        f"ELA: {item['ela_score'] if item['ela_score'] is not None else 'No aplica'} · "
                        f"Miniatura: {item['thumbnail_level']}"
                    )
                )
                if item["findings"]:
                    story.append(p("Hallazgos: " + "; ".join(item["findings"])))
                story.append(Spacer(1, 4 * mm))
        if context.get("has_gps") and context.get("map_file"):
            story.append(
                p(
                    "El informe HTML incluye un mapa interactivo Folium con las coordenadas del caso. "
                    f"Archivo: {context['map_file']}"
                )
            )

        # 9
        story.append(PageBreak())
        story.append(Paragraph("9. Conclusiones técnicas", styles["AsherH1"]))
        for conclusion in context["conclusions"]:
            story.append(Paragraph(xml_escape(conclusion["title"]), styles["AsherH2"]))
            story.append(p(conclusion["text"]))

        # 10
        story.append(PageBreak())
        story.append(Paragraph("10. Anexos", styles["AsherH1"]))
        story.append(
            p(
                "Ficha técnica detallada y metadatos clave por cada archivo analizado. Los valores "
                "mostrados son una selección normalizada; el JSON de metadatos completo se conserva "
                "en el espacio de trabajo del caso."
            )
        )
        for annex in context["annexes"]:
            story.append(
                Paragraph(
                    f"Anexo {annex['index']} · {xml_escape(annex['file_name'])}",
                    styles["AsherH2"],
                )
            )
            technical_rows = [["Campo", "Valor"]] + [
                [item["label"], item["value"]] for item in annex["technical"]
            ]
            story.append(table(technical_rows, widths=[48 * mm, content_width - 48 * mm]))
            story.append(Spacer(1, 2 * mm))
            if annex["metadata_rows"]:
                story.append(Paragraph("Metadatos clave", styles["AsherH2"]))
                rows = [["Etiqueta", "Valor"]] + [
                    [item["label"], item["value"]] for item in annex["metadata_rows"]
                ]
                story.append(table(rows, widths=[48 * mm, content_width - 48 * mm]))
            if annex["indicators"]:
                story.append(Spacer(1, 2 * mm))
                story.append(Paragraph("Indicadores técnicos", styles["AsherH2"]))
                rows = [["Indicador", "Valor"]] + [
                    [item["label"], item["value"]] for item in annex["indicators"]
                ]
                story.append(table(rows, widths=[48 * mm, content_width - 48 * mm]))
            if annex["raw_rows"]:
                story.append(Spacer(1, 2 * mm))
                story.append(
                    Paragraph(
                        f"Metadatos originales (selección de {len(annex['raw_rows'])} de {annex['raw_total']})",
                        styles["AsherH2"],
                    )
                )
                rows = [["Etiqueta original", "Valor"]] + [
                    [item["key"], item["value"]] for item in annex["raw_rows"]
                ]
                story.append(table(rows, widths=[55 * mm, content_width - 55 * mm]))
            if annex["warnings"]:
                story.append(p("Advertencias: " + "; ".join(annex["warnings"])))
            story.append(PageBreak())
        story.append(Paragraph("Control del documento", styles["AsherH2"]))
        story.append(
            table(
                [
                    ["Campo", "Valor"],
                    ["ID del informe", report_data["id"]],
                    ["Generado", report_data["generated_display"]],
                    ["Aplicación", f"{context['app']['long_name']} {context['app']['version']}"],
                    ["Licencia", context["app"]["license"]],
                    [
                        "Nota",
                        "Los hashes SHA-256 del HTML y del PDF se registran en el manifiesto JSON adjunto.",
                    ],
                ],
                widths=[48 * mm, content_width - 48 * mm],
            )
        )
        doc.build(story, onFirstPage=on_page, onLaterPages=on_page)

    # ------------------------------------------------------------------
    # Auxiliares
    # ------------------------------------------------------------------
    @staticmethod
    def _copy_map(gps_map: dict[str, Any] | None, output_dir: Path) -> str:
        if not gps_map or not gps_map.get("path"):
            return ""
        source = Path(gps_map["path"])
        if not source.is_file():
            return ""
        destination = unique_path(output_dir / "mapa_gps_interactivo.html")
        try:
            shutil.copy2(source, destination)
            return destination.name
        except OSError:
            return ""


__all__ = ["ReportBuilder", "ReportError", "METHODOLOGY"]
