# -*- mode: python ; coding: utf-8 -*-
"""Especificación de PyInstaller para Asher Forensic Media Analyzer.

Genera un único ejecutable portable ``dist/Asher.exe`` que incluye:
- la interfaz CustomTkinter y sus temas/fuentes,
- las plantillas del informe y los recursos de Matplotlib/Folium/ReportLab,
- ExifTool 13.65 para Windows (bin/exiftool.exe + bin/exiftool_files).

Compilar con:
    .\\.venv\\Scripts\\pyinstaller.exe --noconfirm --clean Asher.spec
"""

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).resolve()

datas = [
    (str(ROOT / "app" / "reports" / "templates"), "app/reports/templates"),
    (str(ROOT / "bin" / "exiftool.exe"), "bin"),
    (str(ROOT / "bin" / "exiftool_files"), "bin/exiftool_files"),
]
datas += collect_data_files("customtkinter")
datas += collect_data_files("folium")
datas += collect_data_files("matplotlib")
datas += collect_data_files("reportlab")
datas += collect_data_files("xhtml2pdf")

hiddenimports = [
    "PIL._tkinter_finder",
    "matplotlib.backends.backend_agg",
    "pypdf",
    "pypdf._crypt_providers",
    "xhtml2pdf.config.resources",
    "reportlab.graphics.barcode",
    "reportlab.pdfbase._fontdata",
]
hiddenimports += collect_submodules("customtkinter")
hiddenimports += collect_submodules("folium")
# xhtml2pdf y ReportLab cargan varios submódulos de forma diferida
# (por ejemplo reportlab.graphics.barcode.code128), que el análisis
# estático no detecta; se incluyen explícitamente.
hiddenimports += collect_submodules("reportlab")
hiddenimports += collect_submodules("xhtml2pdf")

excludes = [
    "IPython",
    "PyQt5",
    "PyQt6",
    "PySide2",
    "PySide6",
    "notebook",
    "jupyter",
    "pytest",
    "tkinter.test",
    "matplotlib.tests",
    "numpy.tests",
    "scipy.tests",
]

a = Analysis(
    ["run.py"],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="Asher",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ROOT / "assets" / "asher.ico"),
    version=str(ROOT / "tools" / "version_info.txt"),
)
