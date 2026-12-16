"""Lanzador de escritorio de Asher Forensic Media Analyzer.

Permite ejecutar la aplicación desde la raíz del proyecto con ``python run.py``
y también sirve como punto de entrada del ejecutable generado con PyInstaller.

Opciones de línea de comandos:

    run.py                 Inicia la interfaz gráfica.
    run.py --selftest      Verifica el entorno empaquetado y escribe un informe
                           JSON (útil para diagnosticar el .exe sin consola).
    run.py --version       Muestra la versión de la aplicación.
"""

from __future__ import annotations

import ctypes
import json
import os
import sys
import tempfile
import traceback
from pathlib import Path

PROJECT_ROOT = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

_LOG_STREAM = None


def enable_windows_dpi_awareness() -> None:
    """Activa el escalado nítido de la ventana en Windows 10/11."""
    if not sys.platform.startswith("win"):
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            # Los fallos de API son tolerables en esta capa de compatibilidad.
            return


def _log_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()
    folder = Path(base) / "Asher"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        return folder / "asher.log"
    except OSError:
        return Path(tempfile.gettempdir()) / "asher.log"


def _configure_frozen_streams() -> None:
    """En un .exe sin consola ``stdout``/``stderr`` son None; se redirigen a un log."""
    global _LOG_STREAM
    if not getattr(sys, "frozen", False):
        return
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        _LOG_STREAM = _log_path().open("a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = _LOG_STREAM
        if sys.stderr is None:
            sys.stderr = _LOG_STREAM
        print("\n===== Asher iniciado =====")
    except Exception:
        # Si no se puede abrir el log, se usa un sumidero para no romper la GUI.
        import io

        _LOG_STREAM = io.StringIO()
        if sys.stdout is None:
            sys.stdout = _LOG_STREAM
        if sys.stderr is None:
            sys.stderr = _LOG_STREAM


def _install_crash_handlers() -> None:
    """Registra errores no controlados en el log y muestra un aviso al usuario."""

    def _report(exc_type, exc_value, exc_tb) -> None:
        text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        try:
            print(text)
        except Exception:
            pass
        try:
            import tkinter as tk
            from tkinter import messagebox

            root = tk._default_root
            if root is not None:
                messagebox.showerror(
                    "Asher · Error inesperado",
                    f"Se produjo un error inesperado:\n\n{exc_value}\n\n"
                    f"Detalle técnico en:\n{_log_path()}",
                    parent=root,
                )
        except Exception:
            pass

    sys.excepthook = _report
    try:
        import tkinter as tk

        tk.Tk.report_callback_exception = _report
    except Exception:
        pass


def _selftest() -> int:
    """Comprueba que el ejecutable contiene todos los recursos y dependencias."""
    import platform
    import sqlite3

    # Un directorio temporal evita ensuciar la carpeta del ejecutable.
    sandbox = Path(tempfile.mkdtemp(prefix="asher_selftest_"))
    os.environ["ASHER_DATA_DIR"] = str(sandbox / "data")

    checks: dict[str, object] = {
        "application": "Asher Forensic Media Analyzer",
        "python": platform.python_version(),
        "frozen": bool(getattr(sys, "frozen", False)),
        "executable": sys.executable,
        "sandbox": str(sandbox),
    }
    errors: list[str] = []

    def check(name: str, func) -> None:
        try:
            value = func()
            checks[name] = value if value is not None else True
        except Exception as exc:  # pragma: no cover - diagnóstico
            checks[name] = f"ERROR: {exc}"
            errors.append(f"{name}: {exc}")
            traceback.print_exc()

    from app.core import APP_VERSION, DATA_DIR, PROJECT_ROOT as APP_ROOT, RESOURCE_ROOT, TEMPLATES_DIR

    checks["version"] = APP_VERSION
    checks["project_root"] = str(APP_ROOT)
    checks["resource_root"] = str(RESOURCE_ROOT)
    checks["data_dir"] = str(DATA_DIR)
    checks["template_exists"] = (TEMPLATES_DIR / "report.html").is_file()
    if not checks["template_exists"]:
        errors.append("No se encontró app/reports/templates/report.html")

    def _jinja() -> str:
        from jinja2 import Environment, FileSystemLoader

        env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)))
        env.get_template("report.html")
        return "plantilla cargada"

    def _imports() -> str:
        import cv2
        import customtkinter
        import folium
        import imagehash
        import jinja2
        import matplotlib
        import numpy
        import PIL
        import reportlab
        import xhtml2pdf
        from PIL import Image  # noqa: F401
        from reportlab.pdfgen import canvas  # noqa: F401

        matplotlib.use("Agg")
        checks["versions"] = {
            "CustomTkinter": getattr(customtkinter, "__version__", "?"),
            "Pillow": PIL.__version__,
            "NumPy": numpy.__version__,
            "OpenCV": cv2.__version__,
            "ImageHash": getattr(imagehash, "__version__", "?"),
            "Matplotlib": matplotlib.__version__,
            "Folium": folium.__version__,
            "Jinja2": jinja2.__version__,
            "ReportLab": reportlab.Version,
            "xhtml2pdf": getattr(xhtml2pdf, "__version__", "?"),
            "SQLite": sqlite3.sqlite_version,
        }
        return "dependencias importadas"

    def _exiftool() -> dict:
        from app.core.metadata_engine import ExifToolLocator

        return ExifToolLocator().status(force=True)

    def _database() -> str:
        from app.core.case_manager import CaseManager

        manager = CaseManager()
        case = manager.create_case(
            {
                "case_number": "SELFTEST-001",
                "case_name": "Verificación de empaquetado",
                "investigator": "Asher",
                "analysis_date": "2026-01-01 00:00:00",
                "evidence_type": "Imágenes Digitales y Archivos Multimedia",
            }
        )
        loaded = manager.get_case(int(case["id"]))
        manager.delete_case(int(case["id"]), delete_workspace=True)
        return f"caso {loaded['case_number']} creado y eliminado"

    check("jinja2", _jinja)
    check("dependencias", _imports)
    check("exiftool", _exiftool)
    check("sqlite", _database)

    if "--deep" in {argument.lower() for argument in sys.argv[1:]}:
        def _deep() -> dict:
            from app.selftest_pipeline import safe_run

            outcome = safe_run(sandbox)
            if not outcome.get("ok"):
                raise RuntimeError("; ".join(outcome.get("problems") or ["flujo profundo falló"]))
            return outcome

        check("flujo_completo", _deep)

    checks["ok"] = not errors
    checks["errors"] = errors
    destination = APP_ROOT / "asher_selftest.json"
    for argument in sys.argv[2:]:
        if not argument.startswith("-"):
            destination = Path(argument)
            break
    else:
        override = os.environ.get("ASHER_SELFTEST_OUT", "").strip()
        if override:
            destination = Path(override)
    try:
        destination.write_text(json.dumps(checks, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        destination = sandbox / "asher_selftest.json"
        destination.write_text(json.dumps(checks, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Selftest: {'OK' if not errors else 'CON ERRORES'} -> {destination}")
    if errors:
        print("\n".join(errors))
    return 0 if not errors else 1


def main() -> None:
    enable_windows_dpi_awareness()
    _configure_frozen_streams()
    _install_crash_handlers()

    if len(sys.argv) > 1 and sys.argv[1].lower() == "--version":
        from app.core import APP_LONG_NAME, APP_VERSION

        print(f"{APP_LONG_NAME} {APP_VERSION}")
        return
    if len(sys.argv) > 1 and sys.argv[1].lower() == "--selftest":
        raise SystemExit(_selftest())

    from app.main import main as run_app

    run_app()


if __name__ == "__main__":
    import multiprocessing

    multiprocessing.freeze_support()
    main()
