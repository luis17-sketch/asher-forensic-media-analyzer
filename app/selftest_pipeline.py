"""Prueba profunda del flujo forense para el ejecutable empaquetado.

Se ejecuta desde ``run.py --selftest --deep`` y valida, dentro del entorno
congelado de PyInstaller, que la cadena completa (evidencia, hashes, ExifTool,
ELA, pHash, hallazgos, gráficos, mapa y ambos motores de PDF) funciona sin la
interfaz gráfica. Devuelve un diccionario serializable con el resultado.
"""

from __future__ import annotations

import json
import traceback
from pathlib import Path
from typing import Any


def _make_sample(path: Path) -> bool:
    """Crea un JPEG sintético con EXIF y GPS. Devuelve True si hay GPS."""
    import subprocess

    from PIL import Image, ImageDraw

    image = Image.new("RGB", (640, 480), (40, 90, 160))
    draw = ImageDraw.Draw(image)
    draw.rectangle((80, 60, 560, 420), outline=(230, 230, 230), width=6)
    draw.text((120, 100), "ASHER FROZEN SAMPLE", fill=(255, 255, 255))
    exif = Image.Exif()
    exif[0x010F] = "AsherCam"
    exif[0x0110] = "Model-X"
    exif[0x0131] = "Asher Frozen Suite"
    exif[0x0132] = "2026:01:15 10:30:00"
    exif[0x9003] = "2026:01:15 10:30:00"
    exif[0x9004] = "2026:01:15 10:30:00"
    exif[0x0112] = 1
    image.save(path, format="JPEG", quality=92, exif=exif)

    try:
        from app.core.metadata_engine import ExifToolLocator

        exiftool = ExifToolLocator().path
        if exiftool is None:
            return False
        completed = subprocess.run(
            [
                str(exiftool),
                "-overwrite_original",
                "-GPSLatitude=-12.5",
                "-GPSLatitudeRef=S",
                "-GPSLongitude=-45.1667",
                "-GPSLongitudeRef=W",
                "-GPSAltitude=100",
                str(path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return completed.returncode == 0
    except Exception:  # noqa: BLE001 - el GPS es opcional para la prueba
        return False


def run(sandbox: Path) -> dict[str, Any]:
    """Ejecuta el flujo completo en ``sandbox`` y devuelve métricas."""
    from app.core.case_manager import CaseManager
    from app.core.evidence_loader import load_paths
    from app.core.findings_engine import generate as generate_bundle
    from app.core.integrity import IntegrityService
    from app.core.metadata_engine import MetadataEngine
    from app.core.tamper_detector import TamperDetector, find_duplicates
    from app.reports.report_builder import ReportBuilder

    sandbox = Path(sandbox)
    samples = sandbox / "samples"
    samples.mkdir(parents=True, exist_ok=True)
    sample = samples / "evidencia_frozen.jpg"
    gps_expected = _make_sample(sample)

    manager = CaseManager()
    case = manager.create_case(
        {
            "case_number": "FROZEN-2026-001",
            "case_name": "Prueba profunda del ejecutable",
            "investigator": "Asher SelfTest",
            "analysis_date": "2026-01-15 10:00:00",
            "evidence_type": "Imágenes Digitales y Archivos Multimedia",
        }
    )
    case_id = int(case["id"])

    records, load_errors = load_paths([sample])
    if load_errors:
        raise RuntimeError(f"Errores al cargar evidencia: {load_errors}")
    saved = manager.add_evidence(case_id, records[0])
    evidence_id = int(saved["id"])

    baseline = IntegrityService(manager).compute_baselines(case_id)
    if baseline.get("errors"):
        raise RuntimeError(f"Errores de línea base: {baseline['results']}")

    engine = MetadataEngine()
    metadata_result = engine.extract(sample)
    item = manager.get_evidence_item(evidence_id)
    workspace = manager.ensure_workspace(case_id)
    analysis = TamperDetector(engine).analyze(item, workspace, metadata_result=metadata_result)
    manager.save_analysis(evidence_id, analysis)
    verification = IntegrityService(manager).verify_case(case_id)

    evidence = manager.get_evidence(case_id)
    analyses = manager.get_analyses(case_id)
    integrity = manager.get_integrity(case_id)
    duplicates = find_duplicates(evidence, analyses)
    bundle = generate_bundle(
        manager.get_case(case_id), evidence, analyses, integrity, workspace, duplicates=duplicates
    )
    findings = manager.replace_findings(case_id, bundle.get("findings") or [])

    builder = ReportBuilder(manager)
    xhtml = builder.build(case_id, sandbox / "report_xhtml", pdf_engine="xhtml2pdf")
    reportlab = builder.build(case_id, sandbox / "report_reportlab", pdf_engine="reportlab")
    manifest = json.loads(Path(xhtml["manifest_path"]).read_text(encoding="utf-8"))
    xhtml_pdf = Path(xhtml["pdf_path"])
    reportlab_pdf = Path(reportlab["pdf_path"])

    charts = bundle.get("charts") or {}
    gps_map = bundle.get("gps_map")
    gps_map_ok = bool(gps_map and gps_map.get("path") and Path(gps_map["path"]).is_file())
    result = {
        "case_id": case_id,
        "evidence": len(evidence),
        "exiftool_version": metadata_result.get("exiftool_version"),
        "metadata_method": metadata_result.get("method"),
        "ela_level": (analysis.get("ela") or {}).get("level"),
        "phash_ok": bool((analysis.get("phash") or {}).get("ok")),
        "analysis_errors": analysis.get("errors") or [],
        "integrity_intact": verification.get("intact"),
        "integrity_altered": verification.get("altered"),
        "findings": len(findings),
        "charts": {key: Path(value).is_file() for key, value in charts.items()},
        "gps_expected": gps_expected,
        "gps_map_ok": gps_map_ok,
        "gps_map_error": (gps_map or {}).get("error", ""),
        "xhtml_engine": manifest.get("pdf_engine"),
        "xhtml_pdf_bytes": xhtml_pdf.stat().st_size,
        "xhtml_pdf_errors": manifest.get("pdf_errors"),
        "reportlab_pdf_bytes": reportlab_pdf.stat().st_size,
    }
    problems: list[str] = []
    if not result["phash_ok"]:
        problems.append("pHash falló")
    if result["analysis_errors"]:
        problems.append(f"errores de análisis: {result['analysis_errors']}")
    if result["integrity_intact"] != 1:
        problems.append("la reverificación no reportó el archivo íntegro")
    if not all(result["charts"].values()) or len(result["charts"]) < 4:
        problems.append("faltan gráficos")
    if gps_expected and not gps_map_ok:
        problems.append(f"no se generó el mapa: {result['gps_map_error'] or 'sin detalle'}")
    if result["xhtml_engine"] != "xhtml2pdf" or result["xhtml_pdf_bytes"] < 4096:
        problems.append("el PDF xhtml2pdf no se generó correctamente")
    if result["reportlab_pdf_bytes"] < 4096:
        problems.append("el PDF ReportLab no se generó correctamente")
    result["problems"] = problems
    result["ok"] = not problems
    return result


def safe_run(sandbox: Path) -> dict[str, Any]:
    """Envuelve :func:`run` para no romper el auto-test ante un fallo."""
    try:
        return run(sandbox)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "problems": [str(exc)], "traceback": traceback.format_exc()}
