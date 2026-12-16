"""Suite de pruebas automatizadas y de regresión de Asher Forensic Media Analyzer.

Ejecuta las verificaciones de integridad, detección de firmas binarias, datos
anexados tras EOF y las regresiones documentadas en ``docs/ANEXO_AUDITORIA.md``
utilizando un directorio de datos aislado para cada ejecución.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from PIL import Image

# Aísla el directorio de datos ANTES de importar app.core para no escribir en asher_data/
_TEST_SANDBOX = Path(tempfile.mkdtemp(prefix="asher_unittest_"))
os.environ["ASHER_DATA_DIR"] = str(_TEST_SANDBOX / "asher_data")

from app.core.case_manager import CaseManager  # noqa: E402
from app.core.evidence_loader import detect_signature, load_paths  # noqa: E402
from app.core.findings_engine import generate as generate_bundle  # noqa: E402
from app.core.integrity import (  # noqa: E402
    STATUS_ALTERED,
    STATUS_INTACT,
    STATUS_NOT_VERIFIED,
    IntegrityService,
)
from app.core.metadata_engine import MetadataEngine  # noqa: E402
from app.core.tamper_detector import TamperDetector, find_duplicates  # noqa: E402
from app.reports.report_builder import ReportBuilder  # noqa: E402


def _create_jpeg(path: Path, color: tuple[int, int, int] = (30, 100, 180), trailing: bytes = b"") -> Path:
    img = Image.new("RGB", (320, 240), color)
    img.save(path, format="JPEG", quality=92)
    if trailing:
        with path.open("ab") as fh:
            fh.write(trailing)
    return path


class AsherForensicPipelineTests(unittest.TestCase):
    """Valida confiabilidad forense y regresiones de auditoría (Fixes 1, 2 y 3)."""

    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="asher_case_", dir=str(_TEST_SANDBOX)))
        self.manager = CaseManager()

    def test_magic_bytes_detection_and_mismatch(self) -> None:
        real_png = self.tmpdir / "camuflado.jpg"
        Image.new("RGB", (64, 64), (10, 20, 30)).save(real_png, format="PNG")
        sig = detect_signature(real_png.read_bytes()[:32])
        self.assertEqual(sig["key"], "png")

        records, errors = load_paths([real_png])
        self.assertEqual(errors, [])
        self.assertEqual(len(records), 1)
        self.assertFalse(records[0]["magic_match"])
        self.assertEqual(records[0]["magic_type"], "PNG")

    def test_fix1_baseline_stays_unverified_until_reverification(self) -> None:
        sample = _create_jpeg(self.tmpdir / "evidencia_fix1.jpg")
        case = self.manager.create_case(
            {
                "case_number": f"TEST-FIX1-{os.urandom(3).hex()}",
                "case_name": "Regresión Fix 1",
                "investigator": "CI",
                "analysis_date": "2026-12-15 12:00:00",
                "evidence_type": "Imágenes Digitales y Archivos Multimedia",
            }
        )
        case_id = int(case["id"])
        records, _ = load_paths([sample])
        self.manager.add_evidence(case_id, records[0])

        service = IntegrityService(self.manager)
        service.compute_baselines(case_id)

        rows = self.manager.get_integrity(case_id)
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["verified_at"])
        self.assertEqual(rows[0]["verification_status"], STATUS_NOT_VERIFIED)

        summary_pre = self.manager.integrity_summary(case_id)
        self.assertEqual(summary_pre["verified"], 0)

        verif = service.verify_case(case_id)
        self.assertEqual(verif["intact"], 1)
        self.assertEqual(verif["altered"], 0)
        rows_after = self.manager.get_integrity(case_id)
        self.assertEqual(rows_after[0]["verification_status"], STATUS_INTACT)
        self.assertIsNotNone(rows_after[0]["verified_at"])

    def test_fix2_stale_workspace_path_is_repaired(self) -> None:
        case = self.manager.create_case(
            {
                "case_number": f"TEST-FIX2-{os.urandom(3).hex()}",
                "case_name": "Regresión Fix 2",
                "investigator": "CI",
                "analysis_date": "2026-12-15 12:00:00",
                "evidence_type": "Imágenes Digitales y Archivos Multimedia",
            }
        )
        case_id = int(case["id"])
        stale_path = r"Z:\equipo_anterior\ruta_inexistente\workspace_viejo"
        conn = sqlite3.connect(self.manager.db_path)
        try:
            conn.execute("UPDATE cases SET workspace_dir = ? WHERE id = ?", (stale_path, case_id))
            conn.commit()
        finally:
            conn.close()

        repaired = self.manager.ensure_workspace(case_id)
        self.assertTrue(repaired.is_dir())
        self.assertNotEqual(str(repaired), stale_path)
        reloaded = self.manager.get_case(case_id)
        self.assertEqual(Path(reloaded["workspace_dir"]).resolve(), repaired.resolve())

    def test_fix3_report_regenerates_findings_when_evidence_is_altered(self) -> None:
        sample = _create_jpeg(
            self.tmpdir / "evidencia_fix3.jpg",
            trailing=b"ASHER-TRAILING-TEST-PAYLOAD-AFTER-EOI",
        )
        case = self.manager.create_case(
            {
                "case_number": f"TEST-FIX3-{os.urandom(3).hex()}",
                "case_name": "Regresión Fix 3",
                "investigator": "CI",
                "analysis_date": "2026-12-15 12:00:00",
                "evidence_type": "Imágenes Digitales y Archivos Multimedia",
            }
        )
        case_id = int(case["id"])
        records, _ = load_paths([sample])
        saved = self.manager.add_evidence(case_id, records[0])
        ev_id = int(saved["id"])

        service = IntegrityService(self.manager)
        service.compute_baselines(case_id)
        service.verify_case(case_id)

        engine = MetadataEngine()
        meta = engine.extract(sample)
        ws = self.manager.ensure_workspace(case_id)
        analysis = TamperDetector(engine).analyze(
            self.manager.get_evidence_item(ev_id), ws, metadata_result=meta
        )
        self.assertTrue(analysis["eof"]["suspicious"])
        self.manager.save_analysis(ev_id, analysis)

        evidence = self.manager.get_evidence(case_id)
        analyses = self.manager.get_analyses(case_id)
        integrity = self.manager.get_integrity(case_id)
        bundle = generate_bundle(
            self.manager.get_case(case_id),
            evidence,
            analyses,
            integrity,
            ws,
            duplicates=find_duplicates(evidence, analyses),
        )
        initial_findings = self.manager.replace_findings(case_id, bundle.get("findings") or [])
        self.assertFalse(any(f["code"].startswith("INT-") for f in initial_findings))

        # Simula una alteración posterior a la Etapa 5 y el paso de reverificación
        # final de la Etapa 6 antes de emitir el informe con ReportBuilder.build().
        with sample.open("ab") as fh:
            fh.write(b"ALTERACION-POST-ANALISIS")

        final_verif = service.verify_case(case_id)
        self.assertEqual(final_verif["altered"], 1)

        out_dir = self.tmpdir / "report_out"
        built = ReportBuilder(self.manager).build(case_id, out_dir, pdf_engine="reportlab")
        self.assertTrue(Path(built["html_path"]).is_file())
        self.assertTrue(Path(built["pdf_path"]).is_file())

        final_integrity = self.manager.get_integrity(case_id)
        self.assertEqual(final_integrity[0]["verification_status"], STATUS_ALTERED)

        updated_findings = self.manager.get_findings(case_id)
        self.assertTrue(any(f["code"].startswith("INT-") for f in updated_findings))

        manifest = json.loads(Path(built["manifest_path"]).read_text(encoding="utf-8"))
        self.assertEqual(len(manifest.get("sections", [])), 10)

    def test_demo_samples_sha256_integrity(self) -> None:
        demo_dir = Path(__file__).resolve().parents[1] / "evidence_samples" / "demo"
        expected = {
            "km_saeule_althornbach_2.jpg": "100b3831222a0176c20f4cb80285bcd9e6c14b106ed1206c0f00e83b2ddba48d",
            "km_saeule_niederhausen_1.jpg": "fb290a15ae24c721533af298d8a52d9912b4d7f8e1851eb79a2091033c6c0615",
            "km_saeule_althornbach_2_copia_exacta.jpg": "100b3831222a0176c20f4cb80285bcd9e6c14b106ed1206c0f00e83b2ddba48d",
            "km_saeule_althornbach_2_datos_anexados.jpg": "d3313f7c3cb750e2d4ba53fff9f13a5d12743a3fbd116db6ae3c2f5b44cc8ecd",
        }
        import hashlib

        for name, digest in expected.items():
            file_path = demo_dir / name
            self.assertTrue(file_path.is_file(), f"Falta evidencia demo: {file_path}")
            calc = hashlib.sha256(file_path.read_bytes()).hexdigest().lower()
            self.assertEqual(calc, digest)


if __name__ == "__main__":
    unittest.main()
