"""Interfaz gráfica principal de Asher Forensic Media Analyzer.

La ventana organiza el flujo pericial en seis etapas secuenciales:
caso, evidencia, integridad, metadatos/manipulación, hallazgos e informe.
Todo el procesamiento pesado se ejecuta en hilos y los resultados se publican
en la interfaz mediante una cola, de modo que la ventana nunca se congela.
"""

from __future__ import annotations

import json
import queue
import threading
import traceback
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Callable, Sequence

import customtkinter as ctk
from PIL import Image

from .core import (
    APP_LONG_NAME,
    APP_VERSION,
    DATA_DIR,
    human_size,
    now_local,
    read_json,
)
from .core.case_manager import CaseManager, CaseManagerError
from .core.evidence_loader import (
    SUPPORTED_EXTENSIONS,
    load_paths,
    media_kind,
    scan_folder,
    summarize_records,
    validate_magic,
)
from .core.findings_engine import (
    SEVERITY_ORDER,
    compute_stats,
    export_findings_csv,
    generate as generate_findings_bundle,
)
from .core.integrity import (
    STATUS_ALTERED,
    STATUS_INTACT,
    STATUS_MISSING,
    IntegrityService,
    OperationCancelled as IntegrityCancelled,
)
from .core.metadata_engine import (
    ExifToolError,
    ExifToolLocator,
    MetadataEngine,
    OperationCancelled as MetadataCancelled,
)
from .core.tamper_detector import (
    HAMMING_THRESHOLD,
    TamperDetector,
    find_duplicates,
)
from .reports.report_builder import ReportBuilder
from .ui.components import (
    COLORS,
    Card,
    ComparableViewer,
    DataTable,
    DetailDialog,
    ImagePanel,
    MetadataViewer,
    PageHeader,
    StatCard,
    configure_ttk_style,
    font,
    open_path,
    reveal_path,
)

KIND_LABELS = {"image": "Imagen", "video": "Video", "other": "Otro"}
STATUS_TAGS = {
    STATUS_INTACT: "ok",
    STATUS_ALTERED: "bad",
    STATUS_MISSING: "bad",
    "ERROR DE LECTURA": "bad",
    "SIN VERIFICAR": "warn",
    "SIN LÍNEA BASE": "warn",
}
STAGE_TITLES = (
    ("Gestión del caso", "Expediente y datos generales"),
    ("Evidencia", "Carga, MACB y Magic Bytes"),
    ("Integridad", "MD5, SHA-1, SHA-256"),
    ("Metadatos", "EXIF, ELA y miniaturas"),
    ("Hallazgos", "Reglas, dashboard y GPS"),
    ("Informe", "HTML y PDF pericial"),
)


def _short(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _display_date(value: Any) -> str:
    if not value:
        return "No disponible"
    text = str(value)
    return text.replace("T", " ").replace("+00:00", " UTC")


def _severity_tag(severity: str) -> str:
    return severity if severity in SEVERITY_ORDER else "INFO"


class StageButton(ctk.CTkButton):
    """Botón de navegación con número, título y estado de la etapa."""

    def __init__(self, master: Any, index: int, command: Callable[[], None]) -> None:
        self.index = index
        self._locked = True
        self._active = False
        self._status = "Bloqueado"
        title, subtitle = STAGE_TITLES[index]
        super().__init__(
            master,
            text=self._compose(index, title, subtitle, "Bloqueado"),
            anchor="w",
            height=61,
            corner_radius=9,
            border_width=1,
            border_color=COLORS["border"],
            fg_color="transparent",
            hover_color=COLORS["card_hover"],
            text_color=COLORS["muted"],
            font=font(11, "bold"),
            command=command,
        )
        self.title_text = title
        self.subtitle_text = subtitle

    @staticmethod
    def _compose(index: int, title: str, subtitle: str, status: str) -> str:
        marker = "●" if status == "Listo" else "○"
        return f"0{index + 1}   {title}\n       {marker} {status}"

    def set_state(self, active: bool, locked: bool, status: str) -> None:
        self._active = active
        self._locked = locked
        self._status = status
        self.configure(
            text=self._compose(self.index, self.title_text, self.subtitle_text, status),
            fg_color=COLORS["accent_dark"] if active else ("transparent" if not locked else "#0a1322"),
            border_color=COLORS["accent"] if active else COLORS["border"],
            text_color="#ffffff" if active else (COLORS["muted"] if not locked else COLORS["dim"]),
        )

    @property
    def locked(self) -> bool:
        return self._locked


class AsherApp(ctk.CTk):
    """Ventana principal y coordinadora del flujo de seis etapas."""

    def __init__(self) -> None:
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")
        super().__init__()
        self.title(f"{APP_LONG_NAME} · v{APP_VERSION}")
        self.update_idletasks()
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        window_width = min(1500, max(1100, int(screen_width * 0.94)))
        window_height = min(900, max(700, int(screen_height * 0.88)))
        self.geometry(f"{window_width}x{window_height}+20+20")
        self.minsize(1100, 680)
        self.configure(fg_color=COLORS["bg"])
        configure_ttk_style(self)

        self.case_manager = CaseManager()
        self.exiftool_locator = ExifToolLocator()
        self.metadata_engine = MetadataEngine(locator=self.exiftool_locator)
        self.tamper_detector = TamperDetector(self.metadata_engine)
        self.integrity_service = IntegrityService(self.case_manager)
        self.report_builder = ReportBuilder(self.case_manager)

        self.current_case: dict[str, Any] | None = None
        self.editing_case_id: int | None = None
        self.current_stage = 0
        self.evidence: list[dict[str, Any]] = []
        self.analyses: dict[int, dict[str, Any]] = {}
        self.integrity_records: list[dict[str, Any]] = []
        self.findings: list[dict[str, Any]] = []
        self.reports: list[dict[str, Any]] = []
        self.duplicates: dict[str, Any] = {}
        self.dashboard: dict[str, Any] | None = None
        self.gps_points: list[dict[str, Any]] = []
        self.last_report: dict[str, Any] | None = None
        self.last_directory = str(Path.home())

        self._ui_queue: queue.Queue[tuple[Callable[..., Any], tuple[Any, ...]]] = queue.Queue()
        self._task_active = False
        self._cancel_event = threading.Event()
        self._task_title = ""
        self._progress_value = 0.0

        self.stage_buttons: list[StageButton] = []
        self.stages: list[ctk.CTkFrame] = []
        self._build_shell()
        self._build_sidebar()
        self._build_topbar()
        self._build_content()
        self._build_statusbar()
        self._build_overlay()
        self._bind_shortcuts()
        self._refresh_case_list()
        self._update_topbar()
        self._update_navigation()
        self._show_stage(0, force=True)

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(80, self._poll_queue)
        self.after(450, self._startup_checks)

    # ------------------------------------------------------------------
    # Construcción de la ventana
    # ------------------------------------------------------------------
    def _build_shell(self) -> None:
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=0)

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(
            self,
            width=256,
            fg_color=COLORS["sidebar"],
            corner_radius=0,
            border_width=0,
        )
        sidebar.grid(row=0, column=0, rowspan=3, sticky="nsw")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(9, weight=1)
        self.sidebar = sidebar

        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=18, pady=(22, 6))
        ctk.CTkLabel(
            brand,
            text="ASHER",
            font=font(27, "bold"),
            text_color=COLORS["accent"],
            anchor="w",
        ).pack(anchor="w")
        ctk.CTkLabel(
            brand,
            text="FORENSIC MEDIA ANALYZER",
            font=font(8, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).pack(anchor="w", pady=(0, 2))
        ctk.CTkLabel(
            brand,
            text=f"Versión {APP_VERSION} · Licencia MIT",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="w",
        ).pack(anchor="w")

        ctk.CTkFrame(sidebar, height=1, fg_color=COLORS["border"]).grid(
            row=1, column=0, sticky="ew", padx=16, pady=(8, 10)
        )
        ctk.CTkLabel(
            sidebar,
            text="FLUJO PERICIAL",
            font=font(8, "bold"),
            text_color=COLORS["dim"],
            anchor="w",
        ).grid(row=2, column=0, sticky="ew", padx=20, pady=(0, 5))

        for index in range(6):
            button = StageButton(sidebar, index, lambda i=index: self._navigate(i))
            button.grid(row=3 + index, column=0, sticky="ew", padx=12, pady=3)
            self.stage_buttons.append(button)

        footer = ctk.CTkFrame(sidebar, fg_color=COLORS["card_alt"], corner_radius=10)
        footer.grid(row=10, column=0, sticky="ew", padx=12, pady=12)
        footer.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            footer,
            text="MOTOR ExifTool",
            font=font(8, "bold"),
            text_color=COLORS["dim"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w", padx=11, pady=(9, 1))
        self.exiftool_status_label = ctk.CTkLabel(
            footer,
            text="Buscando…",
            font=font(9),
            text_color=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=200,
        )
        self.exiftool_status_label.grid(row=1, column=0, sticky="ew", padx=11)
        ctk.CTkButton(
            footer,
            text="Seleccionar ruta manual",
            height=27,
            font=font(9),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._choose_exiftool,
        ).grid(row=2, column=0, sticky="ew", padx=9, pady=(7, 3))
        ctk.CTkButton(
            footer,
            text="Volver a buscar",
            height=25,
            font=font(9),
            fg_color="transparent",
            border_width=1,
            border_color=COLORS["border"],
            hover_color=COLORS["card_hover"],
            command=self._search_exiftool_again,
        ).grid(row=3, column=0, sticky="ew", padx=9, pady=(0, 8))
        ctk.CTkLabel(
            footer,
            text="Los datos del caso se guardan en asher_data",
            font=font(7),
            text_color=COLORS["dim"],
            anchor="w",
            wraplength=200,
        ).grid(row=4, column=0, sticky="ew", padx=11, pady=(0, 8))
        ctk.CTkButton(
            footer,
            text="Abrir carpeta de datos",
            height=24,
            font=font(8),
            fg_color="transparent",
            text_color=COLORS["accent"],
            hover_color=COLORS["card_hover"],
            command=lambda: open_path(DATA_DIR),
        ).grid(row=5, column=0, sticky="ew", padx=7, pady=(0, 6))

    def _build_topbar(self) -> None:
        topbar = ctk.CTkFrame(
            self,
            height=72,
            fg_color=COLORS["sidebar"],
            corner_radius=0,
            border_width=0,
        )
        topbar.grid(row=0, column=1, sticky="ew")
        topbar.pack_propagate(False)
        self.topbar = topbar

        ctk.CTkFrame(topbar, width=1, fg_color=COLORS["border"]).pack(
            side="left", fill="y", padx=(18, 14), pady=14
        )
        case_box = ctk.CTkFrame(topbar, fg_color="transparent")
        case_box.pack(side="left", pady=11)
        self.case_number_label = ctk.CTkLabel(
            case_box,
            text="SIN CASO ACTIVO",
            font=font(15, "bold"),
            text_color=COLORS["text"],
            anchor="w",
        )
        self.case_number_label.pack(anchor="w")
        self.case_name_label = ctk.CTkLabel(
            case_box,
            text="Cree o cargue un expediente para comenzar",
            font=font(9),
            text_color=COLORS["muted"],
            anchor="w",
        )
        self.case_name_label.pack(anchor="w", pady=(1, 0))

        right = ctk.CTkFrame(topbar, fg_color="transparent")
        right.pack(side="right", padx=16)
        self.case_meta_label = ctk.CTkLabel(
            right,
            text="Evidencia 0 · Hallazgos 0",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
        )
        self.case_meta_label.pack(side="left", padx=(0, 10))
        self.risk_label = ctk.CTkLabel(
            right,
            text="SIN ANALIZAR",
            font=font(9, "bold"),
            text_color=COLORS["dim"],
            fg_color=COLORS["card_alt"],
            corner_radius=8,
            padx=10,
            height=25,
        )
        self.risk_label.pack(side="left", padx=(0, 10))
        ctk.CTkButton(
            right,
            text="Actualizar",
            width=88,
            height=29,
            font=font(9, "bold"),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._manual_refresh,
        ).pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            right,
            text="Carpeta del caso",
            width=112,
            height=29,
            font=font(9),
            fg_color="transparent",
            border_width=1,
            border_color=COLORS["border"],
            hover_color=COLORS["card_hover"],
            command=self._open_workspace,
        ).pack(side="left")

    def _build_content(self) -> None:
        self.content = ctk.CTkFrame(self, fg_color=COLORS["bg"], corner_radius=0)
        self.content.grid(row=1, column=1, sticky="nsew")
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)
        builders = (
            self._build_stage_case,
            self._build_stage_evidence,
            self._build_stage_integrity,
            self._build_stage_metadata,
            self._build_stage_findings,
            self._build_stage_report,
        )
        for builder in builders:
            frame = ctk.CTkFrame(self.content, fg_color="transparent", corner_radius=0)
            frame.grid(row=0, column=0, sticky="nsew")
            builder(frame)
            self.stages.append(frame)
        self.stages[0].tkraise()

    def _build_statusbar(self) -> None:
        bar = ctk.CTkFrame(
            self,
            height=40,
            fg_color=COLORS["sidebar"],
            corner_radius=0,
            border_width=0,
        )
        bar.grid(row=2, column=1, sticky="ew")
        bar.grid_propagate(False)
        bar.grid_columnconfigure(1, weight=1)
        self.statusbar = bar
        ctk.CTkLabel(
            bar,
            text="ESTADO",
            font=font(8, "bold"),
            text_color=COLORS["dim"],
        ).grid(row=0, column=0, padx=(16, 8), pady=10)
        self.status_label = ctk.CTkLabel(
            bar,
            text="Listo. Seleccione o cree un caso.",
            font=font(9),
            text_color=COLORS["muted"],
            anchor="w",
        )
        self.status_label.grid(row=0, column=1, sticky="ew", padx=(0, 10))
        self.progress = ctk.CTkProgressBar(
            bar,
            width=280,
            height=9,
            progress_color=COLORS["accent"],
            fg_color=COLORS["card_alt"],
        )
        self.progress.set(0)
        self.progress.grid(row=0, column=2, sticky="e", padx=(0, 10))
        self.progress_meta = ctk.CTkLabel(
            bar,
            text="0 %",
            font=font(8, "bold"),
            text_color=COLORS["muted"],
            width=42,
        )
        self.progress_meta.grid(row=0, column=3, sticky="e", padx=(0, 8))
        self.cancel_button = ctk.CTkButton(
            bar,
            text="Cancelar",
            width=76,
            height=25,
            font=font(8, "bold"),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["danger"],
            state="disabled",
            command=self._cancel_task,
        )
        self.cancel_button.grid(row=0, column=4, padx=(0, 14))

    def _build_overlay(self) -> None:
        self.busy_overlay = ctk.CTkFrame(self.content, fg_color=COLORS["bg"], corner_radius=0)
        card = Card(self.busy_overlay, title="Procesamiento en curso")
        card.place(relx=0.5, rely=0.46, anchor="center", relwidth=0.46)
        self.busy_title = ctk.CTkLabel(
            card.body,
            text="Trabajando…",
            font=font(14, "bold"),
            text_color=COLORS["text"],
            anchor="w",
        )
        self.busy_title.pack(anchor="w", pady=(2, 3))
        self.busy_stage = ctk.CTkLabel(
            card.body,
            text="La evidencia no se modifica durante el análisis.",
            font=font(9),
            text_color=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=560,
        )
        self.busy_stage.pack(anchor="w", pady=(0, 10))
        self.busy_bar = ctk.CTkProgressBar(
            card.body,
            height=10,
            progress_color=COLORS["accent"],
            fg_color=COLORS["card_alt"],
        )
        self.busy_bar.pack(fill="x", pady=(0, 8))
        self.busy_hint = ctk.CTkLabel(
            card.body,
            text="Puede cancelar desde la barra inferior.",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="w",
        )
        self.busy_hint.pack(anchor="w")

    def _bind_shortcuts(self) -> None:
        self.bind("<Control-o>", lambda _event: self._add_files())
        self.bind("<Control-r>", lambda _event: self._manual_refresh())
        self.bind("<F5>", lambda _event: self._manual_refresh())
        self.bind("<Control-q>", lambda _event: self._on_close())

    # ------------------------------------------------------------------
    # Navegación y estado
    # ------------------------------------------------------------------
    def _show_stage(self, index: int, force: bool = False) -> None:
        if not 0 <= index < len(self.stages):
            return
        if self._task_active and not force:
            return
        self.current_stage = index
        self.stages[index].tkraise()
        self._update_navigation()
        if index == 0:
            self._refresh_case_list()
        elif index == 4:
            self._refresh_stage5()
        elif index == 5:
            self._refresh_stage6()

    def _navigate(self, index: int) -> None:
        if self._task_active:
            self._set_status("Espere a que finalice la tarea actual.")
            return
        button = self.stage_buttons[index]
        if button.locked:
            reasons = {
                1: "Cree o cargue un caso para habilitar la evidencia.",
                2: "Agregue evidencia al caso para calcular la integridad.",
                3: "Registre la línea base de toda la evidencia antes de analizarla.",
                4: "Ejecute el análisis de metadatos y manipulación (Etapa 4).",
                5: "Complete los análisis técnicos antes de generar el informe.",
            }
            message = reasons.get(index, "Complete las etapas anteriores.")
            self._set_status(message)
            messagebox.showinfo("Etapa bloqueada", message, parent=self)
            return
        self._show_stage(index)

    def _stage_availability(self) -> dict[int, bool]:
        has_case = self.current_case is not None
        has_evidence = bool(self.evidence)
        baselined = bool(self.evidence) and all(item.get("baseline_sha256") for item in self.evidence)
        has_analysis = bool(self.analyses)
        return {
            0: True,
            1: has_case,
            2: has_evidence,
            3: has_evidence and baselined,
            4: has_analysis,
            5: has_analysis and has_evidence and bool(self.integrity_records),
        }

    def _update_navigation(self) -> None:
        available = self._stage_availability()
        labels: dict[int, str] = {}
        if not self.current_case:
            labels[0] = "En curso"
        else:
            labels[0] = "Listo"
        labels[1] = (
            f"{len(self.evidence)} archivo(s)" if self.evidence else ("Pendiente" if available[1] else "Bloqueado")
        )
        if self.evidence:
            baselined = sum(1 for item in self.evidence if item.get("baseline_sha256"))
            labels[2] = (
                f"{baselined}/{len(self.evidence)} con línea base"
                if available[2]
                else f"{baselined}/{len(self.evidence)} línea base"
            )
        else:
            labels[2] = "Pendiente" if available[2] else "Bloqueado"
        if self.analyses:
            labels[3] = f"{len(self.analyses)} analizado(s)"
        else:
            labels[3] = "Pendiente" if available[3] else "Bloqueado"
        if self.findings:
            labels[4] = f"{len(self.findings)} hallazgo(s)"
        else:
            labels[4] = "Pendiente" if available[4] else "Bloqueado"
        labels[5] = f"{len(self.reports)} informe(s)" if self.reports else ("Pendiente" if available[5] else "Bloqueado")
        for index, button in enumerate(self.stage_buttons):
            active = index == self.current_stage
            button.set_state(active, not available[index], labels[index])

    def _set_status(self, message: str, color: str | None = None) -> None:
        if not hasattr(self, "status_label"):
            return
        self.status_label.configure(text=message, text_color=color or COLORS["muted"])

    def _post(self, callback: Callable[..., Any], *args: Any) -> None:
        self._ui_queue.put((callback, args))

    def _poll_queue(self) -> None:
        try:
            while True:
                callback, args = self._ui_queue.get_nowait()
                try:
                    callback(*args)
                except Exception:
                    traceback.print_exc()
        except queue.Empty:
            self.after(80, self._poll_queue)

    def _stage_progress(self, stage: str, fraction: float) -> None:
        self._post(self._apply_progress, stage, fraction)

    def _apply_progress(self, stage: str, fraction: float) -> None:
        fraction = max(0.0, min(1.0, float(fraction)))
        self._progress_value = fraction
        percent = int(round(fraction * 100))
        self.progress.set(fraction)
        self.progress_meta.configure(text=f"{percent} %")
        self.busy_bar.set(fraction)
        self.status_label.configure(text=stage, text_color=COLORS["muted"])
        self.busy_stage.configure(text=stage)

    def _set_busy(self, active: bool, title: str = "") -> None:
        self._task_active = active
        if active:
            self._task_title = title
            self.busy_title.configure(text=title)
            self.busy_stage.configure(text="Preparando la operación…")
            self.busy_bar.set(0)
            self.busy_overlay.place(relx=0, rely=0, relwidth=1, relheight=1)
            self.busy_overlay.lift()
            self.cancel_button.configure(state="normal", text="Cancelar")
            self.progress.set(0)
            self.progress_meta.configure(text="0 %")
        else:
            self.busy_overlay.place_forget()
            self.cancel_button.configure(state="disabled", text="Cancelar")
        self._update_navigation()

    def _cancel_task(self) -> None:
        if not self._task_active:
            return
        self._cancel_event.set()
        self.cancel_button.configure(state="disabled", text="Cancelando…")
        self._set_status("Cancelación solicitada; se detendrá al terminar el paso actual.", COLORS["warning"])

    def _run_task(
        self,
        title: str,
        worker: Callable[[threading.Event], Any],
        on_success: Callable[[Any], None] | None = None,
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        if self._task_active:
            messagebox.showwarning("Tarea en curso", "Ya existe un procesamiento activo.", parent=self)
            return
        cancel_event = threading.Event()
        self._cancel_event = cancel_event
        self._set_busy(True, title)
        self._set_status(title, COLORS["accent"])

        def runner() -> None:
            try:
                result = worker(cancel_event)
            except (IntegrityCancelled, MetadataCancelled) as exc:
                self._post(self._finish_task, title, None, on_success, str(exc), True, "")
            except Exception as exc:
                self._post(
                    self._finish_task,
                    title,
                    None,
                    on_success,
                    str(exc),
                    False,
                    traceback.format_exc(),
                )
            else:
                self._post(self._finish_task, title, result, on_success, "", False, "")

        threading.Thread(target=runner, name="asher-worker", daemon=True).start()

    def _finish_task(
        self,
        title: str,
        result: Any,
        on_success: Callable[[Any], None] | None,
        error: str,
        cancelled: bool,
        traceback_text: str,
    ) -> None:
        self._set_busy(False)
        if error:
            if cancelled:
                self._set_status(f"{title}: cancelado por el usuario.", COLORS["warning"])
                messagebox.showinfo("Operación cancelada", "El procesamiento fue cancelado.", parent=self)
            else:
                self._set_status(f"{title}: error.", COLORS["danger"])
                messagebox.showerror("Error en el procesamiento", error, parent=self)
                if traceback_text:
                    DetailDialog(
                        self,
                        "Detalle técnico del error",
                        rows=[("Operación", title), ("Mensaje", error)],
                        body=traceback_text,
                        width=860,
                        height=620,
                    )
            self.progress.set(0)
            self.progress_meta.configure(text="0 %")
            return
        self.progress.set(1)
        self.progress_meta.configure(text="100 %")
        self._set_status(f"{title}: completado.", COLORS["success"])
        self._update_navigation()
        if on_success is not None:
            try:
                on_success(result)
            except Exception as exc:
                traceback.print_exc()
                messagebox.showerror(
                    "Error al actualizar la interfaz",
                    f"El procesamiento terminó pero la vista no pudo actualizarse:\n{exc}",
                    parent=self,
                )

    # ------------------------------------------------------------------
    # Actualización general
    # ------------------------------------------------------------------
    def _manual_refresh(self) -> None:
        if self._task_active:
            return
        if not self.current_case:
            self._refresh_case_list()
            self._update_topbar()
            self._update_navigation()
            self._set_status("Listo. Seleccione o cree un caso.")
            return
        self._refresh_all()
        self._set_status("Vista actualizada desde la base de datos.", COLORS["success"])

    def _refresh_all(self) -> None:
        if not self.current_case:
            self._clear_case_views()
            self._update_topbar()
            self._update_navigation()
            return
        case_id = int(self.current_case["id"])
        try:
            self.current_case = self.case_manager.get_case(case_id)
        except Exception as exc:
            messagebox.showerror("Caso no disponible", str(exc), parent=self)
            self.current_case = None
            self.editing_case_id = None
            self._clear_case_views()
            self._update_topbar()
            self._update_navigation()
            return
        self.case_manager.ensure_workspace(case_id)
        self.evidence = self.case_manager.get_evidence(case_id)
        self.analyses = self.case_manager.get_analyses(case_id)
        self.integrity_records = self.case_manager.get_integrity(case_id)
        self.findings = self.case_manager.get_findings(case_id)
        self.reports = self.case_manager.get_reports(case_id)
        self.duplicates = find_duplicates(self.evidence, self.analyses)
        self._load_dashboard_cache()
        self._populate_case_form(self.current_case)
        self._update_topbar()
        self._refresh_stage2()
        self._refresh_stage3()
        self._refresh_stage4()
        self._refresh_stage5()
        self._refresh_stage6()
        self._update_navigation()

    def _clear_case_views(self) -> None:
        self.evidence = []
        self.analyses = {}
        self.integrity_records = []
        self.findings = []
        self.reports = []
        self.duplicates = {}
        self.dashboard = None
        self.gps_points = []
        self._refresh_stage2()
        self._refresh_stage3()
        self._refresh_stage4()
        self._refresh_stage5()
        self._refresh_stage6()
        self._refresh_case_list()

    def _update_topbar(self) -> None:
        if not self.current_case:
            self.case_number_label.configure(text="SIN CASO ACTIVO")
            self.case_name_label.configure(text="Cree o cargue un expediente para comenzar")
            self.case_meta_label.configure(text="Evidencia 0 · Hallazgos 0")
            self.risk_label.configure(text="SIN ANALIZAR", fg_color=COLORS["card_alt"], text_color=COLORS["dim"])
            return
        case = self.current_case
        self.case_number_label.configure(text=f"CASO {case.get('case_number', '')}")
        details = [case.get("case_name", ""), f"Investigador: {case.get('investigator', '')}"]
        self.case_name_label.configure(text=" · ".join(part for part in details if part))
        self.case_meta_label.configure(
            text=(
                f"Evidencia {len(self.evidence)} · Analizados {len(self.analyses)} · "
                f"Hallazgos {len(self.findings)}"
            )
        )
        counts = {severity: 0 for severity in SEVERITY_ORDER}
        for finding in self.findings:
            severity = finding.get("severity") or "INFO"
            counts[severity] = counts.get(severity, 0) + 1
        if counts.get("CRÍTICA"):
            text, color = f"RIESGO CRÍTICO · {counts['CRÍTICA']}", COLORS["danger"]
        elif counts.get("ALTA"):
            text, color = f"RIESGO ALTO · {counts['ALTA']}", COLORS["high"]
        elif counts.get("MEDIA"):
            text, color = f"RIESGO MEDIO · {counts['MEDIA']}", COLORS["warning"]
        elif self.analyses:
            text, color = "RIESGO INFORMATIVO", COLORS["info"]
        else:
            text, color = "SIN ANALIZAR", COLORS["dim"]
        self.risk_label.configure(text=text, fg_color="#1b2333", text_color=color)

    def _open_workspace(self) -> None:
        if not self.current_case:
            messagebox.showinfo("Sin caso", "No hay un caso activo.", parent=self)
            return
        try:
            open_path(self.case_manager.ensure_workspace(int(self.current_case["id"])))
        except Exception as exc:
            messagebox.showerror("Carpeta no disponible", str(exc), parent=self)

    # ------------------------------------------------------------------
    # Etapa 1 · Gestión del caso
    # ------------------------------------------------------------------
    def _build_stage_case(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(1, weight=1)
        PageHeader(
            parent,
            "ETAPA 01",
            "Gestión del caso",
            "Registre los datos del expediente pericial. La fecha y hora de análisis son editables; "
            "el tipo de evidencia se propone por defecto para imágenes y multimedia.",
        ).grid(row=0, column=0, sticky="ew", padx=26, pady=(22, 12))

        body = ctk.CTkFrame(parent, fg_color="transparent")
        body.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 18))
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)

        form_card = Card(
            body,
            title="Datos del expediente",
            subtitle="Los campos marcados con * son obligatorios.",
            scrollable=True,
        )
        form_card.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        form_card.body.grid_columnconfigure(0, weight=1)
        form = form_card.body

        self.case_form_mode = ctk.CTkLabel(
            form,
            text="NUEVO CASO",
            font=font(9, "bold"),
            text_color=COLORS["accent"],
            anchor="w",
        )
        self.case_form_mode.grid(row=0, column=0, sticky="ew", pady=(0, 4))

        self.case_number_var = ctk.StringVar()
        self.case_name_var = ctk.StringVar()
        self.investigator_var = ctk.StringVar()
        self.analysis_date_var = ctk.StringVar()
        self.evidence_type_var = ctk.StringVar()

        self._add_form_field(form, 1, "Número de caso *", self.case_number_var, "Ej.: CASO-2026-001")
        self._add_form_field(form, 3, "Nombre del caso *", self.case_name_var, "Descripción breve del expediente")
        self._add_form_field(form, 5, "Investigador responsable *", self.investigator_var, "Nombre y cargo")

        ctk.CTkLabel(
            form,
            text="Fecha y hora de análisis *",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=7, column=0, sticky="w", pady=(7, 2))
        date_row = ctk.CTkFrame(form, fg_color="transparent")
        date_row.grid(row=8, column=0, sticky="ew")
        date_row.grid_columnconfigure(0, weight=1)
        ctk.CTkEntry(
            date_row,
            textvariable=self.analysis_date_var,
            height=32,
            fg_color=COLORS["card_alt"],
            border_color=COLORS["border"],
            text_color=COLORS["text"],
        ).grid(row=0, column=0, sticky="ew", padx=(0, 6))
        ctk.CTkButton(
            date_row,
            text="Ahora",
            width=64,
            height=32,
            font=font(9),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._set_case_date_now,
        ).grid(row=0, column=1)

        ctk.CTkLabel(
            form,
            text="Tipo de evidencia",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=9, column=0, sticky="w", pady=(7, 2))
        self.evidence_type_combo = ctk.CTkComboBox(
            form,
            variable=self.evidence_type_var,
            values=[
                "Imágenes Digitales y Archivos Multimedia",
                "Imágenes digitales",
                "Archivos multimedia",
                "Video digital",
            ],
            height=32,
            fg_color=COLORS["card_alt"],
            border_color=COLORS["border"],
            button_color=COLORS["card_hover"],
            button_hover_color=COLORS["border"],
            dropdown_fg_color=COLORS["card"],
            text_color=COLORS["text"],
        )
        self.evidence_type_combo.grid(row=10, column=0, sticky="ew")

        ctk.CTkLabel(
            form,
            text="Descripción del caso",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=11, column=0, sticky="w", pady=(7, 2))
        self.case_description = ctk.CTkTextbox(
            form,
            height=76,
            fg_color=COLORS["card_alt"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text"],
            font=font(10),
            wrap="word",
        )
        self.case_description.grid(row=12, column=0, sticky="ew")

        ctk.CTkLabel(
            form,
            text="Observaciones",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=13, column=0, sticky="w", pady=(7, 2))
        self.case_observations = ctk.CTkTextbox(
            form,
            height=76,
            fg_color=COLORS["card_alt"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text"],
            font=font(10),
            wrap="word",
        )
        self.case_observations.grid(row=14, column=0, sticky="ew")

        actions = ctk.CTkFrame(form, fg_color="transparent")
        actions.grid(row=15, column=0, sticky="ew", pady=(12, 0))
        self.save_case_button = ctk.CTkButton(
            actions,
            text="Crear caso",
            height=34,
            width=132,
            font=font(10, "bold"),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color="#04121d",
            command=self._save_case,
        )
        self.save_case_button.pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            actions,
            text="Nuevo / limpiar",
            height=34,
            width=112,
            font=font(9),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._new_case_form,
        ).pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            actions,
            text="Importar JSON",
            height=34,
            width=112,
            font=font(9),
            fg_color="transparent",
            border_width=1,
            border_color=COLORS["border"],
            hover_color=COLORS["card_hover"],
            command=self._import_case,
        ).pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            actions,
            text="Exportar JSON",
            height=34,
            width=112,
            font=font(9),
            fg_color="transparent",
            border_width=1,
            border_color=COLORS["border"],
            hover_color=COLORS["card_hover"],
            command=self._export_case,
        ).pack(side="left")

        recent_card = Card(
            body,
            title="Casos registrados",
            subtitle="Doble clic sobre un caso para cargarlo y continuar el análisis.",
        )
        recent_card.grid(row=0, column=1, sticky="nsew")
        recent_card.body.grid_rowconfigure(0, weight=1)
        recent_card.body.grid_columnconfigure(0, weight=1)
        self.cases_table = DataTable(
            recent_card.body,
            [
                {"key": "case_number", "label": "Número", "width": 125, "stretch": False},
                {"key": "case_name", "label": "Nombre", "width": 200},
                {"key": "investigator", "label": "Investigador", "width": 130},
                {"key": "analysis_date", "label": "Fecha análisis", "width": 128, "stretch": False},
                {"key": "evidence_count", "label": "Evid.", "width": 55, "stretch": False, "anchor": "center"},
                {"key": "findings_count", "label": "Hallaz.", "width": 55, "stretch": False, "anchor": "center"},
            ],
            height=10,
            on_double_click=self._load_selected_case,
        )
        self.cases_table.grid(row=0, column=0, sticky="nsew", pady=(0, 8))
        row = ctk.CTkFrame(recent_card.body, fg_color="transparent")
        row.grid(row=1, column=0, sticky="ew")
        ctk.CTkButton(
            row,
            text="Cargar caso seleccionado",
            height=31,
            font=font(9, "bold"),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._load_selected_case,
        ).pack(side="left")
        self.case_status_label = ctk.CTkLabel(
            recent_card.body,
            text="",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="w",
            wraplength=430,
            justify="left",
        )
        self.case_status_label.grid(row=2, column=0, sticky="ew", pady=(7, 0))
        self._new_case_form()

    def _add_form_field(
        self,
        parent: ctk.CTkFrame,
        row: int,
        label: str,
        variable: ctk.StringVar,
        placeholder: str,
    ) -> None:
        ctk.CTkLabel(
            parent,
            text=label,
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=row, column=0, sticky="w", pady=(7, 2))
        ctk.CTkEntry(
            parent,
            textvariable=variable,
            placeholder_text=placeholder,
            height=32,
            fg_color=COLORS["card_alt"],
            border_color=COLORS["border"],
            text_color=COLORS["text"],
        ).grid(row=row + 1, column=0, sticky="ew")

    def _set_case_date_now(self) -> None:
        self.analysis_date_var.set(now_local().strftime("%Y-%m-%d %H:%M:%S"))

    def _new_case_form(self) -> None:
        self.editing_case_id = None
        self.current_case = None
        self.case_form_mode.configure(text="NUEVO CASO", text_color=COLORS["accent"])
        self.save_case_button.configure(text="Crear caso")
        self.case_number_var.set("")
        self.case_name_var.set("")
        self.investigator_var.set("")
        self.analysis_date_var.set(now_local().strftime("%Y-%m-%d %H:%M:%S"))
        self.evidence_type_combo.set("Imágenes Digitales y Archivos Multimedia")
        self.case_description.delete("1.0", "end")
        self.case_observations.delete("1.0", "end")
        self.case_status_label.configure(text="Complete los datos y presione «Crear caso».")
        self._clear_case_views()
        self._update_topbar()
        self._update_navigation()
        self._set_status("Formulario limpio. Registre un nuevo caso.")

    def _populate_case_form(self, case: dict[str, Any]) -> None:
        self.editing_case_id = int(case["id"])
        self.case_form_mode.configure(
            text=f"EDITANDO CASO #{case.get('id')}", text_color=COLORS["success"]
        )
        self.save_case_button.configure(text="Guardar cambios")
        self.case_number_var.set(case.get("case_number", ""))
        self.case_name_var.set(case.get("case_name", ""))
        self.investigator_var.set(case.get("investigator", ""))
        self.analysis_date_var.set(case.get("analysis_date", ""))
        self.evidence_type_combo.set(case.get("evidence_type", ""))
        self.case_description.delete("1.0", "end")
        self.case_description.insert("1.0", case.get("description", ""))
        self.case_observations.delete("1.0", "end")
        self.case_observations.insert("1.0", case.get("observations", ""))
        self.case_status_label.configure(
            text=(
                f"Caso cargado desde la base de datos. Espacio de trabajo: "
                f"{case.get('workspace_dir', '')}"
            )
        )

    def _collect_case_form(self) -> dict[str, Any]:
        return {
            "case_number": self.case_number_var.get().strip(),
            "case_name": self.case_name_var.get().strip(),
            "investigator": self.investigator_var.get().strip(),
            "analysis_date": self.analysis_date_var.get().strip(),
            "evidence_type": self.evidence_type_var.get().strip(),
            "description": self.case_description.get("1.0", "end").strip(),
            "observations": self.case_observations.get("1.0", "end").strip(),
        }

    def _save_case(self) -> None:
        payload = self._collect_case_form()
        missing = [
            name
            for name, key in (
                ("número de caso", "case_number"),
                ("nombre del caso", "case_name"),
                ("investigador responsable", "investigator"),
            )
            if not payload[key]
        ]
        if missing:
            messagebox.showwarning(
                "Datos incompletos",
                "Complete los siguientes campos obligatorios: " + ", ".join(missing) + ".",
                parent=self,
            )
            return
        try:
            if self.editing_case_id is None:
                case = self.case_manager.create_case(payload)
                message = f"Caso «{case['case_number']}» creado correctamente."
            else:
                case = self.case_manager.update_case(self.editing_case_id, payload)
                message = f"Caso «{case['case_number']}» actualizado correctamente."
        except CaseManagerError as exc:
            messagebox.showerror("No fue posible guardar el caso", str(exc), parent=self)
            return
        except Exception as exc:
            messagebox.showerror("Error inesperado", str(exc), parent=self)
            traceback.print_exc()
            return
        self.current_case = case
        self._refresh_all()
        self._refresh_case_list()
        self.case_status_label.configure(text=message, text_color=COLORS["success"])
        self._set_status(message, COLORS["success"])
        self._show_stage(1)

    def _load_case(self, case_id: int) -> None:
        try:
            case = self.case_manager.get_case(case_id)
            workspace = self.case_manager.ensure_workspace(case_id)
            case["workspace_dir"] = str(workspace)
        except Exception as exc:
            messagebox.showerror("No fue posible cargar el caso", str(exc), parent=self)
            return
        self.current_case = case
        self.editing_case_id = int(case["id"])
        self._refresh_all()
        self.case_status_label.configure(
            text=f"Caso «{case['case_number']}» cargado.", text_color=COLORS["success"]
        )
        self._set_status(f"Caso «{case['case_number']}» cargado. Continúe con la Etapa 2.", COLORS["success"])
        self._show_stage(1)

    def _load_selected_case(self, _event: Any = None) -> None:
        row = self.cases_table.selected_row()
        if not row:
            messagebox.showinfo("Seleccione un caso", "Elija un caso de la lista.", parent=self)
            return
        try:
            case_id = int(row["_iid"])
        except (KeyError, TypeError, ValueError):
            return
        self._load_case(case_id)

    def _refresh_case_list(self) -> None:
        try:
            cases = self.case_manager.list_cases()
        except Exception:
            cases = []
        rows: list[dict[str, Any]] = []
        for case in cases:
            rows.append(
                {
                    "_iid": str(case["id"]),
                    "case_number": case.get("case_number", ""),
                    "case_name": _short(case.get("case_name", ""), 60),
                    "investigator": _short(case.get("investigator", ""), 38),
                    "analysis_date": _display_date(case.get("analysis_date")),
                    "evidence_count": case.get("evidence_count", 0),
                    "findings_count": case.get("findings_count", 0),
                }
            )
        self.cases_table.set_rows(rows)

    def _import_case(self) -> None:
        path = filedialog.askopenfilename(
            title="Importar expediente Asher",
            filetypes=[("Expediente Asher", "*.json"), ("Todos los archivos", "*.*")],
            parent=self,
        )
        if not path:
            return
        try:
            case = self.case_manager.import_case_json(path)
        except Exception as exc:
            messagebox.showerror("Importación fallida", str(exc), parent=self)
            return
        self._refresh_case_list()
        self._load_case(int(case["id"]))
        messagebox.showinfo(
            "Expediente importado",
            f"Se importó el caso «{case['case_number']}».\n"
            "Las rutas de evidencia deben seguir existiendo para reverificar la integridad.",
            parent=self,
        )

    def _export_case(self) -> None:
        if not self.current_case:
            messagebox.showinfo("Sin caso", "Cargue un caso antes de exportarlo.", parent=self)
            return
        default_name = f"expediente_{self.current_case.get('case_number', 'caso')}.json"
        destination = filedialog.asksaveasfilename(
            title="Exportar expediente del caso",
            defaultextension=".json",
            initialfile=default_name,
            initialdir=self.last_directory,
            filetypes=[("Expediente Asher", "*.json")],
            parent=self,
        )
        if not destination:
            return
        try:
            path = self.case_manager.export_case_json(int(self.current_case["id"]), destination)
        except Exception as exc:
            messagebox.showerror("Exportación fallida", str(exc), parent=self)
            return
        self.last_directory = str(Path(destination).parent)
        self._set_status(f"Expediente exportado en {path}", COLORS["success"])
        messagebox.showinfo("Expediente exportado", f"Archivo generado:\n{path}", parent=self)

    # ------------------------------------------------------------------
    # Etapa 2 · Evidencia
    # ------------------------------------------------------------------
    def _build_stage_evidence(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(3, weight=1)
        PageHeader(
            parent,
            "ETAPA 02",
            "Carga de evidencia",
            "Agregue archivos o escanee carpetas. Se registran nombre, ruta completa, tamaño exacto, "
            "fechas MACB y la validación de Magic Bytes contra la extensión declarada.",
        ).grid(row=0, column=0, sticky="ew", padx=26, pady=(22, 10))

        stats = ctk.CTkFrame(parent, fg_color="transparent")
        stats.grid(row=1, column=0, sticky="ew", padx=20)
        for index in range(5):
            stats.grid_columnconfigure(index, weight=1, uniform="evstat")
        self.evidence_stats: dict[str, StatCard] = {}
        definitions = (
            ("files", "Archivos", COLORS["accent"]),
            ("images", "Imágenes", COLORS["success"]),
            ("videos", "Videos", COLORS["purple"]),
            ("mismatches", "Magic distinto", COLORS["danger"]),
            ("size", "Tamaño total", COLORS["info"]),
        )
        for index, (key, label, color) in enumerate(definitions):
            card = StatCard(stats, label, "0", color)
            card.grid(row=0, column=index, sticky="ew", padx=(0 if index == 0 else 5, 0 if index == 4 else 5))
            self.evidence_stats[key] = card

        toolbar = ctk.CTkFrame(parent, fg_color="transparent")
        toolbar.grid(row=2, column=0, sticky="ew", padx=20, pady=(10, 6))
        toolbar.grid_columnconfigure(6, weight=1)
        self._action_button(toolbar, "Agregar archivos", self._add_files, primary=True).grid(row=0, column=0, padx=(0, 5))
        self._action_button(toolbar, "Escanear carpeta", self._scan_folder_dialog).grid(row=0, column=1, padx=5)
        self._action_button(toolbar, "Verificar Magic Bytes", self._revalidate_magic).grid(row=0, column=2, padx=5)
        self._action_button(toolbar, "Quitar seleccionada", self._remove_evidence).grid(row=0, column=3, padx=5)
        self._action_button(toolbar, "Limpiar evidencia", self._clear_evidence).grid(row=0, column=4, padx=5)
        ctk.CTkLabel(
            toolbar,
            text="Las fechas MACB se leen del sistema de archivos sin modificar la evidencia.",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="e",
        ).grid(row=0, column=7, sticky="e")

        body = ctk.CTkFrame(parent, fg_color="transparent")
        body.grid(row=3, column=0, sticky="nsew", padx=20, pady=(0, 16))
        body.grid_columnconfigure(0, weight=4)
        body.grid_columnconfigure(1, weight=2, minsize=340)
        body.grid_rowconfigure(0, weight=1)
        self.stage_evidence = parent

        self.evidence_table = DataTable(
            body,
            [
                {"key": "index", "label": "#", "width": 42, "stretch": False, "anchor": "center"},
                {"key": "file_name", "label": "Archivo", "width": 190, "stretch": False},
                {"key": "file_path", "label": "Ruta completa", "width": 330},
                {"key": "size_bytes", "label": "Bytes exactos", "width": 95, "stretch": False, "anchor": "e"},
                {"key": "size_kb", "label": "KB", "width": 72, "stretch": False, "anchor": "e"},
                {"key": "size_mb", "label": "MB", "width": 72, "stretch": False, "anchor": "e"},
                {"key": "created_ts", "label": "Creado (B)", "width": 138, "stretch": False},
                {"key": "modified_ts", "label": "Modificado (M)", "width": 138, "stretch": False},
                {"key": "accessed_ts", "label": "Accedido (A)", "width": 138, "stretch": False},
                {"key": "magic_type", "label": "Magic Bytes", "width": 160},
                {"key": "magic_ok", "label": "Extensión", "width": 86, "stretch": False, "anchor": "center"},
            ],
            height=10,
            on_select=self._select_evidence,
            on_double_click=lambda _iid: self._open_selected_evidence("file"),
        )
        self.evidence_table.grid(row=0, column=0, sticky="nsew", padx=(0, 10))

        detail = Card(
            body,
            title="Detalle de la evidencia",
            subtitle="Seleccione una fila para inspeccionarla.",
            scrollable=True,
        )
        detail.grid(row=0, column=1, sticky="nsew")
        detail.body.grid_columnconfigure(1, weight=1)
        self.evidence_detail: dict[str, ctk.CTkLabel] = {}
        fields = (
            ("name", "Archivo"),
            ("path", "Ruta completa"),
            ("size", "Tamaño"),
            ("kind", "Categoría"),
            ("declared", "Tipo declarado"),
            ("magic", "Magic Bytes"),
            ("match", "Validación"),
            ("hex", "Firma hexadecimal"),
            ("created", "Creado"),
            ("modified", "Modificado"),
            ("accessed", "Accedido"),
            ("macb", "Semántica MACB"),
        )
        for row_index, (key, label) in enumerate(fields):
            ctk.CTkLabel(
                detail.body,
                text=label,
                font=font(8, "bold"),
                text_color=COLORS["dim"],
                anchor="nw",
                width=92,
            ).grid(row=row_index, column=0, sticky="nw", pady=3)
            value = ctk.CTkLabel(
                detail.body,
                text="—",
                font=font(9),
                text_color=COLORS["text"],
                anchor="nw",
                justify="left",
                wraplength=200,
            )
            value.grid(row=row_index, column=1, sticky="nw", pady=3)
            self.evidence_detail[key] = value
        buttons = ctk.CTkFrame(detail.body, fg_color="transparent")
        buttons.grid(row=len(fields), column=0, columnspan=2, sticky="ew", pady=(10, 0))
        ctk.CTkButton(
            buttons,
            text="Abrir archivo",
            height=28,
            width=104,
            font=font(8),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=lambda: self._open_selected_evidence("file"),
        ).pack(side="left", padx=(0, 5))
        ctk.CTkButton(
            buttons,
            text="Ver en carpeta",
            height=28,
            width=104,
            font=font(8),
            fg_color="transparent",
            border_width=1,
            border_color=COLORS["border"],
            hover_color=COLORS["card_hover"],
            command=lambda: self._open_selected_evidence("folder"),
        ).pack(side="left")
        self._refresh_stage2()

    def _action_button(
        self,
        parent: Any,
        text: str,
        command: Callable[[], None],
        primary: bool = False,
        width: int = 138,
    ) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent,
            text=text,
            width=width,
            height=31,
            font=font(9, "bold" if primary else "normal"),
            fg_color=COLORS["accent"] if primary else COLORS["card_hover"],
            hover_color=COLORS["accent_hover"] if primary else COLORS["border"],
            text_color="#04121d" if primary else COLORS["text"],
            command=command,
        )

    def _refresh_stage2(self) -> None:
        if not hasattr(self, "evidence_table"):
            return
        rows: list[dict[str, Any]] = []
        for index, item in enumerate(self.evidence, start=1):
            status = "COINCIDE" if item.get("magic_match") else "NO COINCIDE"
            rows.append(
                {
                    "_iid": str(item["id"]),
                    "_tags": ["ok"] if item.get("magic_match") else ["bad"],
                    "index": index,
                    "file_name": item.get("file_name", ""),
                    "file_path": item.get("file_path", ""),
                    "size_bytes": f"{int(item.get('size_bytes') or 0):,}".replace(",", "."),
                    "size_kb": f"{(int(item.get('size_bytes') or 0) / 1024):.2f}",
                    "size_mb": f"{(int(item.get('size_bytes') or 0) / (1024 * 1024)):.4f}",
                    "created_ts": _display_date(item.get("created_ts")),
                    "modified_ts": _display_date(item.get("modified_ts")),
                    "accessed_ts": _display_date(item.get("accessed_ts")),
                    "magic_type": item.get("magic_type") or "Desconocido",
                    "magic_ok": status,
                }
            )
        self.evidence_table.set_rows(rows)
        summary = summarize_records(self.evidence)
        self.evidence_stats["files"].set_value(summary["total"], f"{summary['total']} archivo(s)")
        self.evidence_stats["images"].set_value(summary["images"])
        self.evidence_stats["videos"].set_value(summary["videos"])
        self.evidence_stats["mismatches"].set_value(summary["mismatches"])
        self.evidence_stats["size"].set_value(human_size(summary["total_bytes"]))

    def _selected_evidence(self) -> dict[str, Any] | None:
        row = self.evidence_table.selected_row()
        if not row:
            return None
        try:
            evidence_id = int(row["_iid"])
        except (KeyError, TypeError, ValueError):
            return None
        return next((item for item in self.evidence if int(item["id"]) == evidence_id), None)

    def _select_evidence(self, iid: str) -> None:
        try:
            evidence_id = int(iid)
        except (TypeError, ValueError):
            return
        item = next((entry for entry in self.evidence if int(entry["id"]) == evidence_id), None)
        if not item:
            return
        magic = None
        try:
            magic = validate_magic(item["file_path"])
        except Exception:
            magic = None
        detected = item.get("magic_type") or (magic or {}).get("detected_type", "No verificable")
        reason = (magic or {}).get("reason") or (
            "La firma coincide con la extensión." if item.get("magic_match") else
            "La firma no coincide con la extensión declarada."
        )
        size = int(item.get("size_bytes") or 0)
        self.evidence_detail["name"].configure(text=item.get("file_name") or "—")
        self.evidence_detail["path"].configure(text=item.get("file_path") or "—")
        self.evidence_detail["size"].configure(
            text=f"{size:,} bytes · {size / 1024:.2f} KB · {size / (1024 * 1024):.4f} MB".replace(",", ".")
        )
        self.evidence_detail["kind"].configure(
            text=KIND_LABELS.get(item.get("media_kind") or media_kind(item.get("file_path", "")), "Otro")
        )
        self.evidence_detail["declared"].configure(text=item.get("declared_type") or "—")
        self.evidence_detail["magic"].configure(text=detected)
        self.evidence_detail["match"].configure(
            text=("COINCIDE · " if item.get("magic_match") else "NO COINCIDE · ") + reason,
            text_color=COLORS["success"] if item.get("magic_match") else COLORS["danger"],
        )
        self.evidence_detail["hex"].configure(text=item.get("magic_hex") or "—")
        self.evidence_detail["created"].configure(text=_display_date(item.get("created_ts")))
        self.evidence_detail["modified"].configure(text=_display_date(item.get("modified_ts")))
        self.evidence_detail["accessed"].configure(text=_display_date(item.get("accessed_ts")))
        self.evidence_detail["macb"].configure(text=item.get("creation_semantics") or "No disponible")

    def _supported_filetypes(self) -> list[tuple[str, str]]:
        patterns = " ".join(f"*{extension}" for extension in sorted(SUPPORTED_EXTENSIONS))
        specific = " ".join(f"*{extension}" for extension in sorted(SUPPORTED_EXTENSIONS))
        return [
            ("Multimedia compatible (JPG, PNG, TIFF, WEBP, MP4, MOV, AVI)", specific or patterns),
            ("Todos los archivos", "*.*"),
        ]

    def _add_files(self) -> None:
        if not self._require_case():
            return
        if self._task_active:
            return
        paths = filedialog.askopenfilenames(
            title="Agregar evidencia multimedia",
            initialdir=self.last_directory,
            filetypes=self._supported_filetypes(),
            parent=self,
        )
        if not paths:
            return
        self.last_directory = str(Path(paths[0]).parent)
        self._ingest_paths(list(paths))

    def _scan_folder_dialog(self) -> None:
        if not self._require_case():
            return
        if self._task_active:
            return
        folder = filedialog.askdirectory(
            title="Escanear carpeta de evidencia",
            initialdir=self.last_directory,
            mustexist=True,
            parent=self,
        )
        if not folder:
            return
        self.last_directory = folder
        recursive = messagebox.askyesno(
            "Escaneo recursivo",
            "¿Desea incluir subcarpetas en el escaneo?",
            parent=self,
        )

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            records, errors, warnings = scan_folder(
                folder,
                recursive=recursive,
                progress_callback=lambda index, total, path: self._stage_progress(
                    f"Leyendo {index}/{max(1, total)}: {Path(path).name}",
                    index / max(1, total),
                ),
                cancel_event=cancel_event,
            )
            if cancel_event.is_set():
                raise IntegrityCancelled("Escaneo cancelado por el usuario.")
            return self._persist_records(records, errors, warnings, cancel_event)

        self._run_task(f"Escaneando carpeta {Path(folder).name}", worker, self._after_ingest)

    def _ingest_paths(self, paths: Sequence[str]) -> None:
        if not self._require_case():
            return

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            records, errors = load_paths(
                paths,
                progress_callback=lambda index, total, path: self._stage_progress(
                    f"Leyendo {index}/{max(1, total)}: {Path(path).name}",
                    index / max(1, total),
                ),
                cancel_event=cancel_event,
            )
            if cancel_event.is_set():
                raise IntegrityCancelled("Carga cancelada por el usuario.")
            return self._persist_records(records, errors, [], cancel_event)

        self._run_task(f"Agregando {len(paths)} archivo(s)", worker, self._after_ingest)

    def _persist_records(
        self,
        records: Sequence[dict[str, Any]],
        errors: Sequence[dict[str, str]],
        warnings: Sequence[str],
        cancel_event: threading.Event,
    ) -> dict[str, Any]:
        if not self.current_case:
            raise CaseManagerError("No hay un caso activo.")
        case_id = int(self.current_case["id"])
        existing = {
            item.get("file_path_key")
            for item in self.case_manager.get_evidence(case_id)
        }
        added = 0
        updated = 0
        for record in records:
            if cancel_event.is_set():
                raise IntegrityCancelled("Carga cancelada por el usuario.")
            key = record.get("file_path_key")
            self.case_manager.add_evidence(case_id, record, sync=False)
            if key in existing:
                updated += 1
            else:
                added += 1
                existing.add(key)
        if records:
            self.case_manager.sync_case_json(case_id)
        return {
            "added": added,
            "updated": updated,
            "errors": list(errors),
            "warnings": list(warnings),
            "total": len(records),
        }

    def _after_ingest(self, result: dict[str, Any]) -> None:
        self._refresh_all()
        summary = (
            f"{result['added']} archivo(s) nuevo(s), {result['updated']} actualizado(s)."
        )
        self._set_status("Evidencia actualizada: " + summary, COLORS["success"])
        if result["errors"] or result["warnings"]:
            rows = [("Resultado", summary)]
            body_parts = []
            if result["errors"]:
                body_parts.append("ERRORES:\n" + "\n".join(
                    f"- {item.get('path')}: {item.get('error')}" for item in result["errors"]
                ))
            if result["warnings"]:
                body_parts.append("ADVERTENCIAS:\n" + "\n".join(f"- {item}" for item in result["warnings"]))
            DetailDialog(
                self,
                "Incidencias durante la carga",
                rows=rows,
                body="\n\n".join(body_parts),
                width=860,
                height=560,
            )
        else:
            messagebox.showinfo(
                "Evidencia agregada",
                f"{summary}\n\nContinúe con la Etapa 3 para registrar la línea base de integridad.",
                parent=self,
            )

    def _revalidate_magic(self) -> None:
        if not self.evidence:
            messagebox.showinfo("Sin evidencia", "Agregue evidencia antes de validar sus firmas.", parent=self)
            return
        updated = 0
        changed = 0
        for item in self.case_manager.get_evidence(int(self.current_case["id"])) if self.current_case else []:
            try:
                magic = validate_magic(item["file_path"])
            except Exception:
                continue
            old = bool(item.get("magic_match"))
            if old != bool(magic["magic_match"]):
                changed += 1
            record = {
                **item,
                "magic_type": magic["detected_type"],
                "magic_hex": magic["magic_hex"],
                "magic_match": magic["magic_match"],
                "declared_type": magic["declared_type"],
            }
            self.case_manager.add_evidence(int(self.current_case["id"]), record, sync=False)
            updated += 1
        if self.current_case:
            self.case_manager.sync_case_json(int(self.current_case["id"]))
        self._refresh_all()
        self._set_status(
            f"Magic Bytes revisados en {updated} archivo(s); {changed} cambio(s).",
            COLORS["success"],
        )

    def _remove_evidence(self) -> None:
        item = self._selected_evidence()
        if not item:
            messagebox.showinfo("Seleccione evidencia", "Elija una fila de la tabla.", parent=self)
            return
        if not messagebox.askyesno(
            "Quitar evidencia",
            f"¿Eliminar «{item.get('file_name')}» del expediente?\n"
            "El archivo original no se borra; solo se retira del caso.",
            parent=self,
        ):
            return
        try:
            self.case_manager.remove_evidence(int(item["id"]))
        except Exception as exc:
            messagebox.showerror("No fue posible quitar la evidencia", str(exc), parent=self)
            return
        self._refresh_all()
        self._set_status("Evidencia retirada del expediente.", COLORS["success"])

    def _clear_evidence(self) -> None:
        if not self.evidence:
            return
        if not messagebox.askyesno(
            "Limpiar evidencia",
            f"Se retirarán {len(self.evidence)} archivo(s) del expediente, junto con sus análisis, "
            "líneas base y hallazgos asociados. Los archivos originales no se modifican.\n\n¿Continuar?",
            parent=self,
        ):
            return
        try:
            self.case_manager.clear_evidence(int(self.current_case["id"]))
        except Exception as exc:
            messagebox.showerror("No fue posible limpiar la evidencia", str(exc), parent=self)
            return
        self._refresh_all()
        self._set_status("Evidencia del caso eliminada.", COLORS["success"])

    def _open_selected_evidence(self, kind: str) -> None:
        item = self._selected_evidence()
        if not item:
            return
        path = Path(item.get("file_path", ""))
        if not path.exists():
            messagebox.showwarning("Archivo no localizado", f"No existe:\n{path}", parent=self)
            return
        if kind == "folder":
            reveal_path(path)
        else:
            open_path(path)

    def _require_case(self) -> bool:
        if self.current_case:
            return True
        messagebox.showinfo(
            "Caso requerido",
            "Primero cree o cargue un caso en la Etapa 1.",
            parent=self,
        )
        self._show_stage(0)
        return False

    # ------------------------------------------------------------------
    # Etapa 3 · Integridad
    # ------------------------------------------------------------------
    def _build_stage_integrity(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(4, weight=1)
        PageHeader(
            parent,
            "ETAPA 03",
            "Integridad criptográfica",
            "Calcule MD5, SHA-1 y SHA-256 en una sola lectura antes del procesamiento forense. "
            "La línea base es inmutable y se compara al finalizar el análisis.",
        ).grid(row=0, column=0, sticky="ew", padx=26, pady=(22, 10))

        stats = ctk.CTkFrame(parent, fg_color="transparent")
        stats.grid(row=1, column=0, sticky="ew", padx=20)
        for index in range(5):
            stats.grid_columnconfigure(index, weight=1, uniform="intstat")
        self.integrity_stats: dict[str, StatCard] = {}
        definitions = (
            ("total", "Evidencia", COLORS["accent"]),
            ("baselined", "Con línea base", COLORS["info"]),
            ("verified", "Verificados", COLORS["purple"]),
            ("intact", "Íntegros", COLORS["success"]),
            ("altered", "Alterados", COLORS["danger"]),
        )
        for index, (key, label, color) in enumerate(definitions):
            card = StatCard(stats, label, "0", color)
            card.grid(row=0, column=index, sticky="ew", padx=(0 if index == 0 else 5, 0 if index == 4 else 5))
            self.integrity_stats[key] = card

        banner = ctk.CTkFrame(parent, fg_color=COLORS["card_alt"], corner_radius=9)
        banner.grid(row=2, column=0, sticky="ew", padx=20, pady=(9, 4))
        banner.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(
            banner,
            text="RESULTADO FINAL",
            font=font(8, "bold"),
            text_color=COLORS["dim"],
        ).grid(row=0, column=0, padx=(12, 10), pady=8)
        self.integrity_banner = ctk.CTkLabel(
            banner,
            text="Aún no se ha reverificado la integridad.",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        )
        self.integrity_banner.grid(row=0, column=1, sticky="ew", pady=8)
        self.integrity_detail = ctk.CTkLabel(
            banner,
            text="La línea base se registra antes de analizar metadatos, ELA o miniaturas.",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="e",
        )
        self.integrity_detail.grid(row=0, column=2, sticky="e", padx=(10, 12), pady=8)

        toolbar = ctk.CTkFrame(parent, fg_color="transparent")
        toolbar.grid(row=3, column=0, sticky="ew", padx=20, pady=(6, 6))
        self._action_button(toolbar, "Calcular línea base", self._compute_baselines, primary=True, width=152).pack(
            side="left", padx=(0, 5)
        )
        self._action_button(toolbar, "Reverificar todo el caso", self._verify_case_integrity, width=172).pack(
            side="left", padx=5
        )
        self._action_button(toolbar, "Verificar seleccionada", self._verify_selected_integrity, width=160).pack(
            side="left", padx=5
        )
        self._action_button(toolbar, "Exportar CSV", self._export_integrity_csv, width=112).pack(
            side="left", padx=5
        )
        ctk.CTkLabel(
            toolbar,
            text="Una vez registrada, la línea base no puede sobrescribirse.",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="e",
        ).pack(side="right")

        self.integrity_table = DataTable(
            parent,
            [
                {"key": "file_name", "label": "Archivo", "width": 210, "stretch": False},
                {"key": "size", "label": "Tamaño", "width": 90, "stretch": False, "anchor": "e"},
                {"key": "md5", "label": "MD5", "width": 250, "stretch": False},
                {"key": "sha1", "label": "SHA-1", "width": 250, "stretch": False},
                {"key": "sha256", "label": "SHA-256", "width": 300},
                {"key": "baseline_at", "label": "Línea base", "width": 138, "stretch": False},
                {"key": "verified_at", "label": "Verificado", "width": 138, "stretch": False},
                {"key": "status", "label": "Estado", "width": 132, "stretch": False, "anchor": "center"},
            ],
            height=10,
        )
        self.integrity_table.grid(row=4, column=0, sticky="nsew", padx=20, pady=(0, 16))
        self._refresh_stage3()

    def _refresh_stage3(self) -> None:
        if not hasattr(self, "integrity_table"):
            return
        rows: list[dict[str, Any]] = []
        baselined = verified = intact = altered = 0
        last_verified = ""
        for item in self.evidence:
            has_baseline = bool(item.get("baseline_sha256"))
            status = item.get("verification_status") or ("SIN VERIFICAR" if has_baseline else "SIN LÍNEA BASE")
            if has_baseline:
                baselined += 1
            if item.get("verified_at"):
                verified += 1
                if item["verified_at"] > last_verified:
                    last_verified = item["verified_at"]
            if status == STATUS_INTACT:
                intact += 1
            elif status == STATUS_ALTERED:
                altered += 1
            rows.append(
                {
                    "_iid": str(item["id"]),
                    "_tags": [STATUS_TAGS.get(status, "warn")],
                    "file_name": item.get("file_name", ""),
                    "size": human_size(item.get("size_bytes")),
                    "md5": item.get("baseline_md5") or "—",
                    "sha1": item.get("baseline_sha1") or "—",
                    "sha256": item.get("baseline_sha256") or "—",
                    "baseline_at": _display_date(item.get("baseline_at")),
                    "verified_at": _display_date(item.get("verified_at")),
                    "status": status,
                }
            )
        self.integrity_table.set_rows(rows)
        self.integrity_stats["total"].set_value(len(self.evidence))
        self.integrity_stats["baselined"].set_value(baselined)
        self.integrity_stats["verified"].set_value(verified)
        self.integrity_stats["intact"].set_value(intact)
        self.integrity_stats["altered"].set_value(altered)

        if not self.evidence:
            self.integrity_banner.configure(
                text="Agregue evidencia para registrar su línea base.",
                text_color=COLORS["muted"],
            )
            self.integrity_detail.configure(text="")
        elif altered:
            self.integrity_banner.configure(
                text=f"ÚLTIMA REVERIFICACIÓN: {altered} ARCHIVO(S) ALTERADO(S)",
                text_color=COLORS["danger"],
            )
            self.integrity_detail.configure(
                text=f"Verificado: {_display_date(last_verified)} · Revise los hashes discrepantes.",
                text_color=COLORS["danger"],
            )
        elif verified and intact == len(self.evidence):
            self.integrity_banner.configure(
                text="ÚLTIMA REVERIFICACIÓN: TODA LA EVIDENCIA ESTÁ ÍNTEGRA",
                text_color=COLORS["success"],
            )
            self.integrity_detail.configure(
                text=f"Verificado: {_display_date(last_verified)} · MD5, SHA-1 y SHA-256 coinciden.",
                text_color=COLORS["success"],
            )
        elif verified:
            self.integrity_banner.configure(
                text=f"Reverificación parcial: {verified}/{len(self.evidence)} archivo(s) verificado(s).",
                text_color=COLORS["warning"],
            )
            self.integrity_detail.configure(
                text=f"Íntegros: {intact} · Alterados: {altered} · Última: {_display_date(last_verified)}",
                text_color=COLORS["warning"],
            )
        else:
            self.integrity_banner.configure(
                text=f"Línea base registrada en {baselined}/{len(self.evidence)} archivo(s); falta reverificar.",
                text_color=COLORS["warning"],
            )
            self.integrity_detail.configure(
                text="La reverificación final se ejecuta también al generar el informe.",
                text_color=COLORS["warning"],
            )

    def _require_evidence(self) -> bool:
        if not self._require_case():
            return False
        if self.evidence:
            return True
        messagebox.showinfo(
            "Sin evidencia",
            "Agregue archivos o escanee una carpeta en la Etapa 2.",
            parent=self,
        )
        self._show_stage(1)
        return False

    def _require_baselines(self) -> bool:
        if not self._require_evidence():
            return False
        missing = [
            item.get("file_name")
            for item in self.evidence
            if not item.get("baseline_sha256")
        ]
        if not missing:
            return True
        preview = ", ".join(str(name) for name in missing[:6])
        if len(missing) > 6:
            preview += f" y {len(missing) - 6} más"
        messagebox.showwarning(
            "Línea base incompleta",
            "Toda la evidencia debe tener línea base antes del procesamiento forense.\n\n"
            f"Pendientes: {preview}\n\nEjecute «Calcular línea base» en la Etapa 3.",
            parent=self,
        )
        self._show_stage(2)
        return False

    def _compute_baselines(self) -> None:
        if not self._require_evidence() or self._task_active:
            return
        if not self.current_case:
            return
        case_id = int(self.current_case["id"])
        evidence = [dict(item) for item in self.evidence]

        def progress(index: int, total: int, name: str, fraction: float) -> None:
            overall = (index + max(0.0, min(1.0, fraction))) / max(1, total)
            self._stage_progress(
                f"Línea base {min(index + 1, total)}/{total}: {name} · {int(fraction * 100)} %",
                overall,
            )

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            return self.integrity_service.compute_baselines(
                case_id,
                evidence=evidence,
                progress_callback=progress,
                cancel_event=cancel_event,
            )

        def done(result: dict[str, Any]) -> None:
            self._refresh_all()
            self._show_stage(2)
            message = (
                f"Líneas base registradas: {result['created']} · "
                f"Ya existentes: {result['skipped']} · Errores: {result['errors']}."
            )
            self._set_status(message, COLORS["success"] if not result["errors"] else COLORS["warning"])
            if result["errors"]:
                failures = "\n".join(
                    f"- {item['file_name']}: {item['message']}"
                    for item in result["results"]
                    if item["status"] == "ERROR"
                )
                DetailDialog(
                    self,
                    "Errores al calcular la línea base",
                    rows=[("Resumen", message)],
                    body=failures,
                    width=820,
                    height=520,
                )
            else:
                messagebox.showinfo(
                    "Integridad registrada",
                    message + "\n\nYa puede ejecutar el análisis de metadatos en la Etapa 4.",
                    parent=self,
                )

        self._run_task("Calculando línea base de integridad", worker, done)

    def _verify_case_integrity(self) -> None:
        if not self._require_baselines() or self._task_active:
            return
        case_id = int(self.current_case["id"])
        evidence = [dict(item) for item in self.evidence]

        def progress(index: int, total: int, name: str, fraction: float) -> None:
            overall = (index + max(0.0, min(1.0, fraction))) / max(1, total)
            self._stage_progress(
                f"Verificando {min(index + 1, total)}/{total}: {name} · {int(fraction * 100)} %",
                overall,
            )

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            return self.integrity_service.verify_case(
                case_id,
                evidence=evidence,
                progress_callback=progress,
                cancel_event=cancel_event,
            )

        def done(result: dict[str, Any]) -> None:
            self._refresh_all()
            self._show_stage(2)
            message = (
                f"Íntegros: {result['intact']} · Alterados: {result['altered']} · "
                f"No encontrados: {result['missing']} · Errores: {result['errors']}."
            )
            if result["altered"] or result["missing"] or result["errors"]:
                self._set_status("Reverificación con incidencias: " + message, COLORS["danger"])
                messagebox.showwarning("Reverificación con incidencias", message, parent=self)
            else:
                self._set_status("Reverificación finalizada: " + message, COLORS["success"])
                messagebox.showinfo("Integridad verificada", message, parent=self)

        self._run_task("Reverificando integridad del caso", worker, done)

    def _verify_selected_integrity(self) -> None:
        if not self._require_baselines() or self._task_active:
            return
        row = self.integrity_table.selected_row()
        if not row:
            messagebox.showinfo("Seleccione evidencia", "Elija una fila de la tabla.", parent=self)
            return
        try:
            evidence_id = int(row["_iid"])
        except (KeyError, TypeError, ValueError):
            return
        item = next((entry for entry in self.evidence if int(entry["id"]) == evidence_id), None)
        if not item:
            return
        if not item.get("baseline_sha256"):
            messagebox.showwarning("Sin línea base", "Esta evidencia aún no tiene línea base.", parent=self)
            return

        def progress(done_bytes: int, total_bytes: int) -> None:
            fraction = (done_bytes / total_bytes) if total_bytes else 1.0
            self._stage_progress(
                f"Verificando {item.get('file_name')} · {int(fraction * 100)} %",
                fraction,
            )

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            return self.integrity_service.verify_evidence(
                item,
                progress_callback=progress,
                cancel_event=cancel_event,
            )

        def done(result: dict[str, Any]) -> None:
            self._refresh_all()
            status = result.get("status", "")
            color = COLORS["success"] if status == STATUS_INTACT else COLORS["danger"]
            self._set_status(f"{item.get('file_name')}: {status}", color)
            if status == STATUS_INTACT:
                messagebox.showinfo("Evidencia íntegra", result.get("message", status), parent=self)
            else:
                messagebox.showwarning("Discrepancia de integridad", result.get("message", status), parent=self)

        self._run_task(f"Verificando {item.get('file_name')}", worker, done)

    def _export_integrity_csv(self) -> None:
        if not self._require_evidence():
            return
        default_name = f"integridad_{self.current_case.get('case_number', 'caso')}.csv"
        destination = filedialog.asksaveasfilename(
            title="Exportar tabla de integridad",
            defaultextension=".csv",
            initialfile=default_name,
            initialdir=self.last_directory,
            filetypes=[("CSV", "*.csv")],
            parent=self,
        )
        if not destination:
            return
        try:
            path = self.case_manager.export_integrity_csv(int(self.current_case["id"]), destination)
        except Exception as exc:
            messagebox.showerror("Exportación fallida", str(exc), parent=self)
            return
        self.last_directory = str(Path(destination).parent)
        self._set_status(f"CSV de integridad exportado en {path}", COLORS["success"])
        messagebox.showinfo("CSV generado", f"Archivo creado:\n{path}", parent=self)

    # ------------------------------------------------------------------
    # Etapa 4 · Metadatos y detección de manipulación
    # ------------------------------------------------------------------
    def _build_stage_metadata(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(3, weight=1)
        PageHeader(
            parent,
            "ETAPA 04",
            "Metadatos y detección de manipulación",
            "Extracción ExifTool (EXIF, XMP, IPTC, MakerNotes y QuickTime), ELA al 90 %, miniatura "
            "incrustada, hashes perceptuales, duplicados y datos anexados después del EOF.",
        ).grid(row=0, column=0, sticky="ew", padx=26, pady=(22, 8))

        engine = ctk.CTkFrame(parent, fg_color=COLORS["card_alt"], corner_radius=9)
        engine.grid(row=1, column=0, sticky="ew", padx=20, pady=(0, 6))
        engine.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(
            engine,
            text="MOTOR",
            font=font(8, "bold"),
            text_color=COLORS["dim"],
        ).grid(row=0, column=0, padx=(12, 10), pady=7)
        self.exiftool_engine_label = ctk.CTkLabel(
            engine,
            text="Verificando disponibilidad de ExifTool…",
            font=font(9),
            text_color=COLORS["muted"],
            anchor="w",
        )
        self.exiftool_engine_label.grid(row=0, column=1, sticky="ew", pady=7)
        ctk.CTkButton(
            engine,
            text="Seleccionar exiftool.exe",
            width=148,
            height=27,
            font=font(8),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._choose_exiftool,
        ).grid(row=0, column=2, padx=5, pady=5)
        ctk.CTkButton(
            engine,
            text="Volver a buscar",
            width=112,
            height=27,
            font=font(8),
            fg_color="transparent",
            border_width=1,
            border_color=COLORS["border"],
            hover_color=COLORS["card_hover"],
            command=self._search_exiftool_again,
        ).grid(row=0, column=3, padx=(0, 8), pady=5)

        stats = ctk.CTkFrame(parent, fg_color="transparent")
        stats.grid(row=2, column=0, sticky="ew", padx=20)
        for index in range(4):
            stats.grid_columnconfigure(index, weight=1, uniform="metastat")
        self.metadata_stats: dict[str, StatCard] = {}
        definitions = (
            ("analyzed", "Analizados", COLORS["accent"]),
            ("exiftool", "Con ExifTool", COLORS["success"]),
            ("ela", "ELA alta", COLORS["danger"]),
            ("duplicates", "Grupos duplicados", COLORS["purple"]),
        )
        for index, (key, label, color) in enumerate(definitions):
            card = StatCard(stats, label, "0", color)
            card.grid(row=0, column=index, sticky="ew", padx=(0 if index == 0 else 5, 0 if index == 3 else 5))
            self.metadata_stats[key] = card

        body = ctk.CTkFrame(parent, fg_color="transparent")
        body.grid(row=3, column=0, sticky="nsew", padx=20, pady=(6, 16))
        body.grid_columnconfigure(0, weight=2)
        body.grid_columnconfigure(1, weight=3)
        body.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(body, fg_color="transparent")
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        left.grid_rowconfigure(1, weight=1)
        left.grid_columnconfigure(0, weight=1)
        actions = ctk.CTkFrame(left, fg_color="transparent")
        actions.grid(row=0, column=0, sticky="ew", pady=(0, 5))
        self._action_button(actions, "Analizar lote completo", self._analyze_batch, primary=True, width=166).pack(
            side="left", padx=(0, 5)
        )
        self._action_button(actions, "Analizar seleccionada", self._analyze_selected, width=152).pack(
            side="left", padx=5
        )
        self._action_button(actions, "Abrir artefactos", self._open_artifacts, width=124).pack(side="right")

        self.analysis_table = DataTable(
            left,
            [
                {"key": "index", "label": "#", "width": 40, "stretch": False, "anchor": "center"},
                {"key": "file_name", "label": "Archivo", "width": 190},
                {"key": "kind", "label": "Tipo", "width": 64, "stretch": False},
                {"key": "method", "label": "Método", "width": 90, "stretch": False},
                {"key": "tags", "label": "Etiquetas", "width": 68, "stretch": False, "anchor": "center"},
                {"key": "ela", "label": "ELA", "width": 68, "stretch": False, "anchor": "center"},
                {"key": "thumb", "label": "Miniatura", "width": 96, "stretch": False},
            ],
            height=10,
            on_select=self._select_analysis,
            on_double_click=lambda _iid: self._analyze_selected(),
        )
        self.analysis_table.grid(row=1, column=0, sticky="nsew")

        right = Card(body, title="Resultado del análisis", subtitle="Metadatos normalizados y originales, comparación visual y detalle técnico.")
        right.grid(row=0, column=1, sticky="nsew")
        right.body.grid_rowconfigure(0, weight=1)
        right.body.grid_columnconfigure(0, weight=1)
        self.analysis_tabs = ctk.CTkTabview(
            right.body,
            fg_color=COLORS["card_alt"],
            segmented_button_selected_color=COLORS["accent_dark"],
            segmented_button_selected_hover_color=COLORS["accent"],
            segmented_button_unselected_color=COLORS["card"],
            segmented_button_unselected_hover_color=COLORS["card_hover"],
            text_color=COLORS["text"],
        )
        self.analysis_tabs.grid(row=0, column=0, sticky="nsew")
        tab_meta = self.analysis_tabs.add("Metadatos")
        tab_raw = self.analysis_tabs.add("ExifTool original")
        tab_compare = self.analysis_tabs.add("Comparación visual")
        tab_tech = self.analysis_tabs.add("Detalle técnico")
        for tab in (tab_meta, tab_raw, tab_compare, tab_tech):
            tab.grid_rowconfigure(0, weight=1)
            tab.grid_columnconfigure(0, weight=1)

        self.metadata_viewer = MetadataViewer(tab_meta)
        self.metadata_viewer.grid(row=0, column=0, sticky="nsew")
        self.raw_metadata_viewer = MetadataViewer(tab_raw)
        self.raw_metadata_viewer.grid(row=0, column=0, sticky="nsew")

        compare_frame = ctk.CTkFrame(tab_compare, fg_color="transparent")
        compare_frame.grid(row=0, column=0, sticky="nsew")
        compare_frame.grid_rowconfigure(0, weight=1)
        compare_frame.grid_columnconfigure(0, weight=1)
        self.comparison_viewer = ComparableViewer(compare_frame)
        self.comparison_viewer.grid(row=0, column=0, sticky="nsew")
        self.comparison_note = ctk.CTkLabel(
            compare_frame,
            text="Seleccione una evidencia analizada.",
            font=font(8),
            text_color=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=700,
        )
        self.comparison_note.grid(row=1, column=0, sticky="ew", pady=(5, 0))

        tech_frame = ctk.CTkFrame(tab_tech, fg_color="transparent")
        tech_frame.grid(row=0, column=0, sticky="nsew")
        tech_frame.grid_rowconfigure(1, weight=1)
        tech_frame.grid_columnconfigure(0, weight=1)
        tech_toolbar = ctk.CTkFrame(tech_frame, fg_color="transparent")
        tech_toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 5))
        ctk.CTkLabel(
            tech_toolbar,
            text="PHash, EOF, miniaturas, video y advertencias del motor.",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="w",
        ).pack(side="left")
        ctk.CTkButton(
            tech_toolbar,
            text="Ver carpeta de artefactos",
            width=146,
            height=25,
            font=font(8),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._open_artifacts,
        ).pack(side="right")
        self.technical_box = ctk.CTkTextbox(
            tech_frame,
            fg_color=COLORS["card_alt"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text"],
            font=ctk.CTkFont(family="Consolas", size=9),
            wrap="word",
        )
        self.technical_box.grid(row=1, column=0, sticky="nsew")
        self.technical_box.insert("1.0", "Sin análisis seleccionado.")
        self.technical_box.configure(state="disabled")
        self._refresh_stage4()

    def _refresh_stage4(self) -> None:
        if not hasattr(self, "analysis_table"):
            return
        rows: list[dict[str, Any]] = []
        exiftool_count = 0
        ela_alerts = 0
        for index, item in enumerate(self.evidence, start=1):
            analysis = self.analyses.get(int(item["id"]))
            if analysis:
                method = analysis.get("method") or "—"
                if method == "ExifTool":
                    exiftool_count += 1
                tags = int((analysis.get("metadata") or {}).get("tag_count") or 0)
                ela = analysis.get("ela") or {}
                ela_level = ela.get("level") or "NO APLICA"
                if ela_level == "ALTA":
                    ela_alerts += 1
                thumbnail = analysis.get("thumbnail") or {}
                thumb_level = (
                    (thumbnail.get("comparison") or {}).get("level")
                    if thumbnail.get("found")
                    else "NO INCRUSTADA"
                ) or "NO COMPARABLE"
            else:
                method = "Pendiente"
                tags = 0
                ela_level = "—"
                thumb_level = "—"
            rows.append(
                {
                    "_iid": str(item["id"]),
                    "_tags": [] if analysis else ["warn"],
                    "index": index,
                    "file_name": item.get("file_name", ""),
                    "kind": KIND_LABELS.get(item.get("media_kind") or "other", "Otro"),
                    "method": method,
                    "tags": tags,
                    "ela": ela_level,
                    "thumb": thumb_level,
                }
            )
        self.analysis_table.set_rows(rows)
        groups = len(self.duplicates.get("exact", [])) + len(self.duplicates.get("visual", []))
        self.metadata_stats["analyzed"].set_value(len(self.analyses), f"de {len(self.evidence)}")
        self.metadata_stats["exiftool"].set_value(exiftool_count)
        self.metadata_stats["ela"].set_value(ela_alerts)
        self.metadata_stats["duplicates"].set_value(groups)
        if not self.current_case:
            self.exiftool_engine_label.configure(
                text="Sin caso activo. ExifTool se detecta al iniciar la aplicación.",
                text_color=COLORS["muted"],
            )

    def _selected_analysis_evidence(self) -> dict[str, Any] | None:
        row = self.analysis_table.selected_row()
        if not row:
            return None
        try:
            evidence_id = int(row["_iid"])
        except (KeyError, TypeError, ValueError):
            return None
        return next((item for item in self.evidence if int(item["id"]) == evidence_id), None)

    def _select_analysis(self, iid: str) -> None:
        try:
            evidence_id = int(iid)
        except (TypeError, ValueError):
            return
        item = next((entry for entry in self.evidence if int(entry["id"]) == evidence_id), None)
        if not item:
            return
        analysis = self.analyses.get(evidence_id)
        if not analysis:
            self.metadata_viewer.set_data(
                {
                    "Archivo": item.get("file_name", ""),
                    "Estado": "Sin análisis técnico",
                    "Acción": "Ejecute «Analizar seleccionada» o «Analizar lote completo».",
                }
            )
            self.raw_metadata_viewer.set_data({})
            self.comparison_viewer.update_comparison(
                item.get("file_path"),
                None,
                None,
                "Aún no se ha extraído la miniatura EXIF ni generado el mapa ELA.",
            )
            self._set_technical_text("Sin análisis técnico para esta evidencia.")
            return
        metadata = dict(analysis.get("metadata") or {})
        metadata["método_extracción"] = analysis.get("method", "")
        metadata["versión_exiftool"] = analysis.get("exiftool_version", "")
        metadata["fecha_análisis"] = analysis.get("analyzed_at", "")
        self.metadata_viewer.set_data(metadata)
        self.raw_metadata_viewer.set_data(analysis.get("metadata_raw") or {})
        ela = analysis.get("ela") or {}
        thumbnail = analysis.get("thumbnail") or {}
        comparison = thumbnail.get("comparison") or {}
        ela_note = (
            f"ELA {ela.get('level', 'N/A')} · puntuación {ela.get('score', 0)}"
            if ela.get("applicable")
            else f"ELA no aplica: {ela.get('reason', 'solo JPEG')}"
        )
        thumb_path = thumbnail.get("path") if thumbnail.get("found") else None
        note = (
            f"{ela_note} · Miniatura EXIF: {comparison.get('level', 'no disponible')}"
            f" (distancia pHash {comparison.get('phash_distance', '—')}). "
            f"{comparison.get('note', '')}"
        )
        self.comparison_viewer.update_comparison(
            item.get("file_path"),
            thumb_path,
            ela.get("path") if ela.get("applicable") else None,
            note,
        )
        self._set_technical_text(self._technical_payload(analysis))

    def _technical_payload(self, analysis: dict[str, Any]) -> str:
        thumbnail = dict(analysis.get("thumbnail") or {})
        thumbnail.pop("comparison", None)
        payload = {
            "evidence_id": analysis.get("evidence_id"),
            "file_name": analysis.get("file_name"),
            "file_path": analysis.get("file_path"),
            "media_kind": analysis.get("media_kind"),
            "extension": analysis.get("extension"),
            "method": analysis.get("method"),
            "exiftool_version": analysis.get("exiftool_version"),
            "analyzed_at": analysis.get("analyzed_at"),
            "ela": analysis.get("ela"),
            "thumbnail": thumbnail,
            "thumbnail_comparison": (analysis.get("thumbnail") or {}).get("comparison"),
            "phash": analysis.get("phash"),
            "eof": analysis.get("eof"),
            "video": analysis.get("video"),
            "metadata_warnings": analysis.get("metadata_warnings"),
            "exiftool_error": analysis.get("exiftool_error"),
            "errors": analysis.get("errors"),
        }
        return json.dumps(payload, ensure_ascii=False, indent=2, default=str)

    def _set_technical_text(self, text: str) -> None:
        self.technical_box.configure(state="normal")
        self.technical_box.delete("1.0", "end")
        self.technical_box.insert("1.0", text)
        self.technical_box.configure(state="disabled")

    def _analyze_selected(self) -> None:
        if not self._require_evidence() or self._task_active:
            return
        item = self._selected_analysis_evidence()
        if not item:
            messagebox.showinfo("Seleccione evidencia", "Elija una fila de la tabla.", parent=self)
            return
        if not item.get("baseline_sha256"):
            messagebox.showwarning(
                "Línea base requerida",
                "Registre la línea base de esta evidencia antes de analizarla (Etapa 3).",
                parent=self,
            )
            self._show_stage(2)
            return
        if not self.current_case:
            return
        case_id = int(self.current_case["id"])
        evidence_id = int(item["id"])
        name = item.get("file_name", "")

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            evidence_item = self.case_manager.get_evidence_item(evidence_id)
            if not evidence_item.get("baseline_sha256"):
                raise RuntimeError("La evidencia no tiene línea base de integridad.")
            workspace = self.case_manager.ensure_workspace(case_id)
            self._stage_progress(f"{name}: extrayendo metadatos con ExifTool…", 0.05)
            metadata_result = self.metadata_engine.extract(evidence_item["file_path"])
            if cancel_event.is_set():
                raise MetadataCancelled("Análisis cancelado por el usuario.")

            def progress(stage: str, fraction: float) -> None:
                self._stage_progress(
                    f"{name}: {stage} · {int(fraction * 100)} %",
                    0.12 + 0.82 * max(0.0, min(1.0, fraction)),
                )

            analysis = self.tamper_detector.analyze(
                evidence_item,
                workspace,
                metadata_result=metadata_result,
                progress_callback=progress,
                cancel_event=cancel_event,
            )
            self.case_manager.save_analysis(evidence_id, analysis, sync=False)
            self.case_manager.sync_case_json(case_id)
            evidence_items = self.case_manager.get_evidence(case_id)
            analyses = self.case_manager.get_analyses(case_id)
            duplicates = find_duplicates(evidence_items, analyses)
            return {
                "evidence_id": evidence_id,
                "analysis": analysis,
                "duplicates": duplicates,
            }

        def done(result: dict[str, Any]) -> None:
            self._refresh_all()
            self._show_stage(3)
            self._select_row_by_evidence(result["evidence_id"])
            analysis = result.get("analysis") or {}
            errors = list(analysis.get("errors") or [])
            self._set_status(
                f"Análisis completado para {analysis.get('file_name', name)}.",
                COLORS["success"] if not errors else COLORS["warning"],
            )
            if errors:
                DetailDialog(
                    self,
                    "Análisis completado con advertencias",
                    rows=[("Archivo", name), ("Advertencias", len(errors))],
                    body="\n".join(f"- {error}" for error in errors),
                    width=820,
                    height=500,
                )

        self._run_task(f"Analizando {name}", worker, done)

    def _analyze_batch(self) -> None:
        if not self._require_baselines() or self._task_active:
            return
        if not self.current_case:
            return
        case_id = int(self.current_case["id"])

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            items = self.case_manager.get_evidence(case_id)
            total = len(items)
            workspace = self.case_manager.ensure_workspace(case_id)
            missing = [item.get("file_name") for item in items if not item.get("baseline_sha256")]
            if missing:
                raise RuntimeError(
                    "Hay evidencia sin línea base: " + ", ".join(str(name) for name in missing[:8])
                )
            errors: list[str] = []
            analyzed = 0
            analyses: dict[int, dict[str, Any]] = {}
            for index, evidence_item in enumerate(items, start=1):
                if cancel_event.is_set():
                    raise MetadataCancelled("Análisis por lote cancelado por el usuario.")
                name = evidence_item.get("file_name", "")
                self._stage_progress(
                    f"[{index}/{total}] {name}: extrayendo metadatos…",
                    (index - 1) / max(1, total),
                )
                try:
                    metadata_result = self.metadata_engine.extract(evidence_item["file_path"])
                except Exception as exc:
                    metadata_result = {
                        "metadata": {},
                        "metadata_raw": {},
                        "method": "No disponible",
                        "exiftool_version": "",
                        "warnings": [str(exc)],
                        "exiftool_error": str(exc),
                    }
                if cancel_event.is_set():
                    raise MetadataCancelled("Análisis por lote cancelado por el usuario.")

                def progress(stage: str, fraction: float, idx: int = index, item_name: str = name) -> None:
                    overall = ((idx - 1) + max(0.0, min(1.0, fraction))) / max(1, total)
                    self._stage_progress(
                        f"[{idx}/{total}] {item_name}: {stage} · {int(fraction * 100)} %",
                        overall,
                    )

                analysis = self.tamper_detector.analyze(
                    evidence_item,
                    workspace,
                    metadata_result=metadata_result,
                    progress_callback=progress,
                    cancel_event=cancel_event,
                )
                analyses[int(evidence_item["id"])] = analysis
                self.case_manager.save_analysis(int(evidence_item["id"]), analysis, sync=False)
                analyzed += 1
                for error in analysis.get("errors") or []:
                    errors.append(f"{name}: {error}")
            self.case_manager.sync_case_json(case_id)
            all_analyses = self.case_manager.get_analyses(case_id)
            duplicates = find_duplicates(items, all_analyses)
            return {
                "analyzed": analyzed,
                "errors": errors,
                "duplicates": duplicates,
                "total": total,
            }

        def done(result: dict[str, Any]) -> None:
            self._refresh_all()
            self._show_stage(3)
            message = (
                f"Análisis completado: {result['analyzed']}/{result['total']} archivo(s). "
                f"Advertencias: {len(result['errors'])}."
            )
            self._set_status(message, COLORS["success"] if not result["errors"] else COLORS["warning"])
            if result["errors"]:
                DetailDialog(
                    self,
                    "Análisis completado con advertencias",
                    rows=[("Resumen", message)],
                    body="\n".join(f"- {error}" for error in result["errors"]),
                    width=900,
                    height=560,
                )
            else:
                messagebox.showinfo(
                    "Análisis técnico completado",
                    message + "\n\nContinúe con la Etapa 5 para generar hallazgos, gráficos y mapa.",
                    parent=self,
                )

        self._run_task("Analizando lote completo", worker, done)

    def _select_row_by_evidence(self, evidence_id: int) -> None:
        table = getattr(self, "analysis_table", None)
        if table is None:
            return
        try:
            table.select(str(evidence_id))
        except Exception:
            traceback.print_exc()
        try:
            self._select_analysis(str(evidence_id))
        except Exception:
            traceback.print_exc()

    def _open_artifacts(self) -> None:
        if not self.current_case:
            messagebox.showinfo("Sin caso", "Cargue un caso primero.", parent=self)
            return
        item = self._selected_analysis_evidence()
        workspace = self.case_manager.ensure_workspace(int(self.current_case["id"]))
        folder = workspace
        if item:
            candidate = workspace / "ela" / str(item["id"])
            if candidate.is_dir():
                folder = candidate
        open_path(folder)

    def _choose_exiftool(self) -> None:
        if self._task_active:
            return
        path = filedialog.askopenfilename(
            title="Seleccionar ejecutable de ExifTool",
            filetypes=[("ExifTool", "exiftool*.exe"), ("Ejecutables", "*.exe"), ("Todos los archivos", "*.*")],
            parent=self,
        )
        if not path:
            return

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            status = self.exiftool_locator.set_manual_path(path)
            self.metadata_engine.exiftool_path = self.exiftool_locator.path
            self.metadata_engine._version = self.exiftool_locator.version
            return status

        def done(status: dict[str, Any]) -> None:
            self._apply_exiftool_status(status)
            messagebox.showinfo(
                "ExifTool configurado",
                f"Ruta guardada:\n{status.get('path')}\n\nVersión: {status.get('version')}",
                parent=self,
            )

        self._run_task("Validando ExifTool", worker, done)

    def _search_exiftool_again(self) -> None:
        if self._task_active:
            return

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            status = self.metadata_engine.locator.status(force=True)
            path = status.get("path")
            self.metadata_engine.exiftool_path = Path(path) if path else None
            self.metadata_engine._version = status.get("version", "")
            return status

        def done(status: dict[str, Any]) -> None:
            self._apply_exiftool_status(status)
            if status.get("available"):
                self._set_status(f"ExifTool localizado: versión {status.get('version')}.", COLORS["success"])
            else:
                self._set_status("ExifTool no fue localizado; se usará el respaldo limitado con Pillow.", COLORS["warning"])

        self._run_task("Buscando ExifTool", worker, done)

    def _apply_exiftool_status(self, status: dict[str, Any]) -> None:
        available = bool(status.get("available"))
        path = status.get("path", "")
        version = status.get("version", "")
        source = status.get("source", "")
        if available:
            short = f"ExifTool {version}" if version else "ExifTool disponible"
            self.exiftool_status_label.configure(
                text=f"{short}\n{source}", text_color=COLORS["success"]
            )
            self.exiftool_engine_label.configure(
                text=f"{short} · {path} · Origen: {source}",
                text_color=COLORS["success"],
            )
        else:
            error = status.get("error") or "No se encontró el ejecutable."
            self.exiftool_status_label.configure(
                text="ExifTool no localizado\nRespaldo Pillow limitado",
                text_color=COLORS["warning"],
            )
            self.exiftool_engine_label.configure(
                text=f"ExifTool no localizado. {error} Seleccione la ruta manual para habilitar EXIF/XMP/IPTC completo.",
                text_color=COLORS["warning"],
            )

    # ------------------------------------------------------------------
    # Etapa 5 · Hallazgos, dashboard y geolocalización
    # ------------------------------------------------------------------
    def _load_dashboard_cache(self) -> None:
        """Recupera el dashboard persistido por la última generación de hallazgos."""
        self.dashboard = None
        self.gps_points = []
        if not self.current_case:
            return
        try:
            workspace = Path(
                self.current_case.get("workspace_dir")
                or self.case_manager.ensure_workspace(int(self.current_case["id"]))
            )
            dashboard_path = workspace / "dashboard.json"
            if not dashboard_path.is_file():
                return
            payload = read_json(dashboard_path, {})
            if not isinstance(payload, dict):
                return
            self.dashboard = payload
            stats = payload.get("stats") or {}
            self.gps_points = list(stats.get("gps_points") or [])
        except Exception:
            self.dashboard = None
            self.gps_points = []

    def _build_stage_findings(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(3, weight=1)
        PageHeader(
            parent,
            "ETAPA 05",
            "Hallazgos y dashboard forense",
            "Evaluación automática de reglas CRÍTICA/ALTA/MEDIA/INFO, mapa de geolocalización, "
            "gráficos de severidad, dispositivos y cronología, duplicados y conclusiones dinámicas.",
        ).grid(row=0, column=0, sticky="ew", padx=26, pady=(22, 8))

        stats = ctk.CTkFrame(parent, fg_color="transparent")
        stats.grid(row=1, column=0, sticky="ew", padx=20)
        for index in range(5):
            stats.grid_columnconfigure(index, weight=1, uniform="findstat")
        self.findings_stats: dict[str, StatCard] = {}
        definitions = (
            ("total", "Hallazgos", COLORS["accent"]),
            ("critical", "Críticos", COLORS["critical"]),
            ("high", "Alta severidad", COLORS["high"]),
            ("affected", "Archivos afectados", COLORS["purple"]),
            ("gps", "Puntos GPS", COLORS["info"]),
        )
        for index, (key, label, color) in enumerate(definitions):
            card = StatCard(stats, label, "0", color)
            card.grid(
                row=0,
                column=index,
                sticky="ew",
                padx=(0 if index == 0 else 5, 0 if index == 4 else 5),
            )
            self.findings_stats[key] = card

        toolbar = ctk.CTkFrame(parent, fg_color="transparent")
        toolbar.grid(row=2, column=0, sticky="ew", padx=20, pady=(9, 6))
        self.generate_findings_button = self._action_button(
            toolbar,
            "Generar hallazgos y dashboard",
            self._generate_findings,
            primary=True,
            width=210,
        )
        self.generate_findings_button.pack(side="left", padx=(0, 5))
        self.finding_detail_button = self._action_button(
            toolbar, "Ver detalle", self._show_finding_detail, width=104
        )
        self.finding_detail_button.pack(side="left", padx=5)
        self.open_map_button = self._action_button(
            toolbar, "Abrir mapa GPS", self._open_gps_map, width=124
        )
        self.open_map_button.pack(side="left", padx=5)
        self._action_button(toolbar, "Exportar CSV", self._export_findings, width=110).pack(
            side="left", padx=5
        )
        self._action_button(toolbar, "Abrir gráficos", self._open_charts_folder, width=118).pack(
            side="left", padx=5
        )
        self.map_status_label = ctk.CTkLabel(
            toolbar,
            text="Mapa GPS no generado.",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="e",
        )
        self.map_status_label.pack(side="right", padx=(8, 0))

        body = ctk.CTkFrame(parent, fg_color="transparent")
        body.grid(row=3, column=0, sticky="nsew", padx=20, pady=(0, 16))
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)

        left = Card(
            body,
            title="Hallazgos automatizados",
            subtitle="Doble clic sobre una fila para revisar descripción, detalle técnico y recomendación.",
        )
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        left.body.grid_rowconfigure(0, weight=1)
        left.body.grid_columnconfigure(0, weight=1)
        self.findings_table = DataTable(
            left.body,
            [
                {"key": "severity", "label": "Severidad", "width": 86, "stretch": False, "anchor": "center"},
                {"key": "code", "label": "Código", "width": 100, "stretch": False},
                {"key": "category", "label": "Categoría", "width": 128, "stretch": False},
                {"key": "title", "label": "Hallazgo", "width": 310},
                {"key": "file_name", "label": "Evidencia", "width": 190},
            ],
            height=10,
            on_select=self._select_finding,
            on_double_click=lambda _iid: self._show_finding_detail(),
        )
        self.findings_table.grid(row=0, column=0, sticky="nsew")

        right = ctk.CTkFrame(body, fg_color="transparent")
        right.grid(row=0, column=1, sticky="nsew")
        right.grid_rowconfigure(0, weight=1)
        right.grid_columnconfigure(0, weight=1)
        self.findings_tabs = ctk.CTkTabview(
            right,
            fg_color=COLORS["card_alt"],
            segmented_button_selected_color=COLORS["accent_dark"],
            segmented_button_selected_hover_color=COLORS["accent"],
            segmented_button_unselected_color=COLORS["card"],
            segmented_button_unselected_hover_color=COLORS["card_hover"],
            text_color=COLORS["text"],
        )
        self.findings_tabs.grid(row=0, column=0, sticky="nsew")
        tab_dashboard = self.findings_tabs.add("Dashboard")
        tab_conclusions = self.findings_tabs.add("Conclusiones")
        tab_duplicates = self.findings_tabs.add("Duplicados")
        for tab in (tab_dashboard, tab_conclusions, tab_duplicates):
            tab.grid_rowconfigure(0, weight=1)
            tab.grid_columnconfigure(0, weight=1)

        self.chart_images: dict[str, ctk.CTkImage] = {}
        self.chart_sources: dict[str, Image.Image] = {}
        self.chart_jobs: dict[str, str] = {}
        self.chart_paths: dict[str, str] = {}
        self.chart_labels: dict[str, ctk.CTkLabel] = {}
        self.charts_frame = ctk.CTkScrollableFrame(
            tab_dashboard,
            fg_color="transparent",
            scrollbar_button_color=COLORS["border"],
        )
        self.charts_frame.grid(row=0, column=0, sticky="nsew")
        chart_definitions = (
            ("severity", "Distribución por severidad"),
            ("devices", "Dispositivos identificados"),
            ("timeline", "Línea de tiempo de captura"),
            ("integrity", "Estado de integridad"),
        )
        for key, title in chart_definitions:
            block = ctk.CTkFrame(
                self.charts_frame,
                fg_color=COLORS["card"],
                corner_radius=9,
                border_width=1,
                border_color=COLORS["border"],
            )
            block.pack(fill="x", padx=2, pady=(0, 8))
            block.grid_columnconfigure(0, weight=1)
            heading = ctk.CTkLabel(
                block,
                text=title,
                font=font(10, "bold"),
                text_color=COLORS["text"],
                anchor="w",
            )
            heading.grid(row=0, column=0, sticky="w", padx=(10, 5), pady=(7, 2))
            heading.bind("<Button-1>", lambda _event, chart_key=key: self._open_chart(chart_key))
            ctk.CTkButton(
                block,
                text="Abrir",
                width=58,
                height=23,
                font=font(8),
                fg_color=COLORS["card_hover"],
                hover_color=COLORS["border"],
                command=lambda chart_key=key: self._open_chart(chart_key),
            ).grid(row=0, column=1, sticky="e", padx=(0, 7), pady=(5, 0))
            image_label = ctk.CTkLabel(
                block,
                text="Genere los hallazgos para construir este gráfico.",
                font=font(9),
                text_color=COLORS["dim"],
                height=176,
            )
            image_label.grid(row=1, column=0, columnspan=2, sticky="ew", padx=9, pady=(0, 8))
            image_label.bind("<Button-1>", lambda _event, chart_key=key: self._open_chart(chart_key))
            image_label.bind("<Configure>", lambda _event, chart_key=key: self._schedule_chart_render(chart_key))
            self.chart_labels[key] = image_label

        self.conclusions_frame = ctk.CTkScrollableFrame(
            tab_conclusions,
            fg_color="transparent",
            scrollbar_button_color=COLORS["border"],
        )
        self.conclusions_frame.grid(row=0, column=0, sticky="nsew")

        self.duplicates_box = ctk.CTkTextbox(
            tab_duplicates,
            fg_color=COLORS["card"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text"],
            font=ctk.CTkFont(family="Consolas", size=9),
            wrap="word",
        )
        self.duplicates_box.grid(row=0, column=0, sticky="nsew", padx=2, pady=2)
        self.duplicates_box.insert("1.0", "Genere los hallazgos para evaluar duplicados exactos y visuales.")
        self.duplicates_box.configure(state="disabled")

        self._refresh_stage5()

    def _dashboard_stats(self) -> dict[str, Any]:
        if not self.current_case:
            return {}
        try:
            return compute_stats(
                self.evidence,
                self.analyses,
                self.findings,
                self.integrity_records,
                self.duplicates,
            )
        except Exception:
            if isinstance(self.dashboard, dict):
                return dict(self.dashboard.get("stats") or {})
            return {}

    def _chart_paths_from_disk(self) -> dict[str, str]:
        charts: dict[str, str] = {}
        if isinstance(self.dashboard, dict):
            cached = self.dashboard.get("charts")
            if isinstance(cached, dict):
                charts.update({str(key): str(value) for key, value in cached.items() if value})
        if self.current_case:
            try:
                workspace = Path(
                    self.current_case.get("workspace_dir")
                    or self.case_manager.ensure_workspace(int(self.current_case["id"]))
                )
                names = {
                    "severity": "distribucion_severidad.png",
                    "devices": "dispositivos_identificados.png",
                    "timeline": "linea_tiempo_captura.png",
                    "integrity": "estado_integridad.png",
                }
                for key, name in names.items():
                    candidate = workspace / "charts" / name
                    if candidate.is_file():
                        charts[key] = str(candidate)
            except Exception:
                traceback.print_exc()
        return charts

    def _gps_map_path(self) -> str:
        if isinstance(self.dashboard, dict):
            gps_map = self.dashboard.get("gps_map")
            if isinstance(gps_map, dict):
                candidate = str(gps_map.get("path") or "")
                if candidate and Path(candidate).is_file():
                    return candidate
        if self.current_case:
            try:
                workspace = Path(
                    self.current_case.get("workspace_dir")
                    or self.case_manager.ensure_workspace(int(self.current_case["id"]))
                )
                candidates = sorted(
                    (workspace / "maps").glob("*.html"),
                    key=lambda item: item.stat().st_mtime,
                    reverse=True,
                )
                if candidates:
                    return str(candidates[0])
            except (OSError, CaseManagerError):
                return ""
        return ""

    def _refresh_stage5(self) -> None:
        if not hasattr(self, "findings_table"):
            return
        rows: list[dict[str, Any]] = []
        for index, finding in enumerate(self.findings, start=1):
            severity = _severity_tag(str(finding.get("severity") or "INFO"))
            rows.append(
                {
                    "_iid": str(finding.get("id") or index),
                    "_tags": [severity],
                    "index": index,
                    "severity": severity,
                    "code": finding.get("code", ""),
                    "category": finding.get("category", ""),
                    "title": _short(finding.get("title", ""), 110),
                    "file_name": _short(finding.get("evidence_name", ""), 80),
                }
            )
        self.findings_table.set_rows(rows)
        if not rows and hasattr(self, "finding_detail_button"):
            self.finding_detail_button.configure(state="disabled")

        stats = self._dashboard_stats()
        counts = stats.get("severity_counts") or {}
        gps_points = stats.get("gps_points") or self.gps_points or []
        self.findings_stats["total"].set_value(
            stats.get("findings_total", len(self.findings)),
            f"{len(self.evidence)} archivo(s) en el caso",
        )
        self.findings_stats["critical"].set_value(int(counts.get("CRÍTICA", 0)))
        self.findings_stats["high"].set_value(int(counts.get("ALTA", 0)))
        self.findings_stats["affected"].set_value(int(stats.get("files_affected", 0)))
        self.findings_stats["gps"].set_value(len(gps_points))

        chart_paths = self._chart_paths_from_disk()
        self.chart_paths = dict(chart_paths)
        for key, label in self.chart_labels.items():
            self._set_chart_image(key, chart_paths.get(key, ""))

        map_path = self._gps_map_path()
        if map_path:
            self.chart_paths["map"] = map_path
            self.map_status_label.configure(
                text=f"Mapa GPS: {Path(map_path).name}",
                text_color=COLORS["success"],
            )
            self.open_map_button.configure(state="normal")
        else:
            self.map_status_label.configure(
                text="Mapa GPS no generado." if not gps_points else "Puntos GPS sin mapa; regenere hallazgos.",
                text_color=COLORS["dim"] if not gps_points else COLORS["warning"],
            )
            self.open_map_button.configure(state="disabled")

        self._render_conclusions()
        self._render_duplicates()

    def _set_chart_image(self, key: str, path: str) -> None:
        label = self.chart_labels.get(key)
        if label is None:
            return
        if not path or not Path(path).is_file():
            self.chart_images.pop(key, None)
            self.chart_sources.pop(key, None)
            label.configure(image=None, text="Genere los hallazgos para construir este gráfico.")
            return
        try:
            with Image.open(path) as image:
                image.load()
                source = image.convert("RGB")
        except Exception:
            self.chart_images.pop(key, None)
            self.chart_sources.pop(key, None)
            label.configure(image=None, text=f"No fue posible cargar el gráfico:\n{Path(path).name}")
            return
        self.chart_sources[key] = source
        self._render_chart(key)

    def _schedule_chart_render(self, key: str) -> None:
        """Reescala el gráfico cuando cambia el ancho disponible del panel."""
        job = self.chart_jobs.get(key)
        if job is not None:
            try:
                self.after_cancel(job)
            except Exception:
                self.chart_jobs.pop(key, None)
        self.chart_jobs[key] = self.after(120, lambda chart_key=key: self._render_chart(chart_key))

    def _render_chart(self, key: str) -> None:
        label = self.chart_labels.get(key)
        source = self.chart_sources.get(key)
        if label is None or source is None:
            return
        self.chart_jobs.pop(key, None)
        try:
            scaling = float(ctk.ScalingTracker.get_widget_scaling(label)) or 1.0
        except Exception:
            scaling = 1.0
        available = label.winfo_width() - 6
        if available < 120:
            available = int(340 * scaling)
        logical_width = max(120.0, available / scaling)
        ratio = source.height / max(1, source.width)
        logical_height = logical_width * ratio
        rendered = source.copy()
        rendered.thumbnail(
            (max(1, int(logical_width)), max(1, int(logical_height))),
            Image.Resampling.LANCZOS,
        )
        size = (rendered.width, rendered.height)
        current = self.chart_images.get(key)
        if current is not None and tuple(current.cget("size")) == size:
            return
        ctk_image = ctk.CTkImage(
            light_image=rendered,
            dark_image=rendered,
            size=size,
        )
        self.chart_images[key] = ctk_image
        label.configure(image=ctk_image, text="")

    def _render_conclusions(self) -> None:
        if not hasattr(self, "conclusions_frame"):
            return
        for child in self.conclusions_frame.winfo_children():
            child.destroy()
        conclusions = []
        if isinstance(self.dashboard, dict):
            conclusions = list(self.dashboard.get("conclusions") or [])
        if not conclusions:
            ctk.CTkLabel(
                self.conclusions_frame,
                text=(
                    "Aún no existen conclusiones. Genere los hallazgos para que Asher redacte "
                    "las conclusiones dinámicas del caso."
                ),
                font=font(10),
                text_color=COLORS["dim"],
                wraplength=560,
                justify="left",
                anchor="w",
            ).pack(fill="x", padx=8, pady=12)
            return
        for item in conclusions:
            card = ctk.CTkFrame(
                self.conclusions_frame,
                fg_color=COLORS["card"],
                corner_radius=9,
                border_width=1,
                border_color=COLORS["border"],
            )
            card.pack(fill="x", padx=3, pady=(0, 8))
            ctk.CTkLabel(
                card,
                text=str(item.get("title") or "Conclusión"),
                font=font(10, "bold"),
                text_color=COLORS["accent"],
                anchor="w",
            ).pack(fill="x", padx=10, pady=(8, 2))
            ctk.CTkLabel(
                card,
                text=str(item.get("text") or ""),
                font=font(9),
                text_color=COLORS["muted"],
                anchor="w",
                justify="left",
                wraplength=540,
            ).pack(fill="x", padx=10, pady=(0, 9))

    def _render_duplicates(self) -> None:
        if not hasattr(self, "duplicates_box"):
            return
        duplicates = self.duplicates or {}
        exact = list(duplicates.get("exact") or [])
        visual = list(duplicates.get("visual") or [])
        threshold = duplicates.get("threshold", HAMMING_THRESHOLD)
        lines = [
            "DUPLICADOS EXACTOS (SHA-256)",
            f"Grupos: {len(exact)} · Archivos implicados: {duplicates.get('exact_count', 0)}",
            "",
        ]
        if exact:
            for index, group in enumerate(exact, start=1):
                lines.append(
                    f"[{index}] {group.get('count', 0)} archivo(s) · SHA-256 {group.get('sha256', '')}"
                )
                for member in group.get("files") or []:
                    lines.append(f"    - {member.get('name', '')}")
                lines.append("")
        else:
            lines.extend(["Sin duplicados exactos detectados.", ""])
        lines.extend(
            [
                "DUPLICADOS VISUALES (pHash)",
                f"Umbral: distancia de Hamming ≤ {threshold}",
                f"Grupos: {len(visual)} · Archivos implicados: {duplicates.get('visual_count', 0)}",
                "",
            ]
        )
        if visual:
            for index, group in enumerate(visual, start=1):
                lines.append(
                    f"[{index}] {group.get('count', 0)} archivo(s) · distancia "
                    f"{group.get('min_distance', 0)}-{group.get('max_distance', 0)}"
                )
                for member in group.get("files") or []:
                    lines.append(f"    - {member.get('name', '')} · pHash {member.get('phash', '')}")
                lines.append("")
        else:
            lines.append("Sin duplicados visuales detectados.")
        self.duplicates_box.configure(state="normal")
        self.duplicates_box.delete("1.0", "end")
        self.duplicates_box.insert("1.0", "\n".join(lines))
        self.duplicates_box.configure(state="disabled")

    def _select_finding(self, iid: str) -> None:
        if hasattr(self, "finding_detail_button"):
            self.finding_detail_button.configure(state="normal")
        try:
            int(iid)
        except (TypeError, ValueError):
            return

    def _selected_finding(self) -> dict[str, Any] | None:
        row = self.findings_table.selected_row()
        if not row:
            return None
        try:
            finding_id = int(row["_iid"])
        except (KeyError, TypeError, ValueError):
            return None
        return next((item for item in self.findings if int(item.get("id") or 0) == finding_id), None)

    def _show_finding_detail(self) -> None:
        finding = self._selected_finding()
        if not finding:
            messagebox.showinfo("Seleccione un hallazgo", "Elija una fila de la tabla de hallazgos.", parent=self)
            return
        body = (
            "DETALLE TÉCNICO\n"
            + (finding.get("technical_detail") or "No disponible")
            + "\n\nRECOMENDACIÓN\n"
            + (finding.get("recommendation") or "No disponible")
        )
        DetailDialog(
            self,
            f"Hallazgo {finding.get('code', '')}",
            rows=[
                ("Severidad", finding.get("severity", "")),
                ("Categoría", finding.get("category", "")),
                ("Título", finding.get("title", "")),
                ("Evidencia", finding.get("evidence_name", "") or "Hallazgo general del caso"),
                ("Descripción", finding.get("description", "")),
                ("Registrado", _display_date(finding.get("created_at"))),
            ],
            body=body,
            width=940,
            height=680,
        )

    def _generate_findings(self) -> None:
        if not self.current_case or self._task_active:
            return
        if not self._require_evidence() or not self._require_baselines():
            return
        if not self.analyses:
            messagebox.showwarning(
                "Análisis requerido",
                "Ejecute el análisis de metadatos y manipulación (Etapa 4) antes de generar hallazgos.",
                parent=self,
            )
            return
        if not self.integrity_records:
            messagebox.showwarning(
                "Integridad requerida",
                "Registre la línea base de integridad (Etapa 3) antes de generar hallazgos.",
                parent=self,
            )
            return
        case_id = int(self.current_case["id"])
        analyzed = len(self.analyses)
        if analyzed < len(self.evidence):
            proceed = messagebox.askyesno(
                "Análisis parcial",
                f"Se analizaron {analyzed} de {len(self.evidence)} archivo(s).\n\n"
                "Los archivos sin análisis se evaluarán con la información disponible. "
                "¿Desea continuar?",
                parent=self,
            )
            if not proceed:
                return

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            case = self.case_manager.get_case(case_id)
            evidence = self.case_manager.get_evidence(case_id)
            analyses = self.case_manager.get_analyses(case_id)
            integrity = self.case_manager.get_integrity(case_id)
            workspace = self.case_manager.ensure_workspace(case_id)
            duplicates = find_duplicates(evidence, analyses)
            if cancel_event.is_set():
                raise IntegrityCancelled("Generación de hallazgos cancelada por el usuario.")

            def progress(stage: str, fraction: float) -> None:
                if cancel_event.is_set():
                    raise IntegrityCancelled("Generación de hallazgos cancelada por el usuario.")
                self._stage_progress(f"Hallazgos: {stage}", fraction)

            result = generate_findings_bundle(
                case,
                evidence,
                analyses,
                integrity,
                workspace,
                duplicates=duplicates,
                progress_callback=progress,
            )
            if cancel_event.is_set():
                raise IntegrityCancelled("Generación de hallazgos cancelada por el usuario.")
            persisted = self.case_manager.replace_findings(
                case_id, result.get("findings") or [], sync=False
            )
            self.case_manager.sync_case_json(case_id)
            result["findings"] = persisted
            return result

        def done(result: dict[str, Any]) -> None:
            self.dashboard = result
            self.gps_points = list(result.get("gps_points") or [])
            self._refresh_all()
            self._show_stage(4)
            counts = (result.get("stats") or {}).get("severity_counts") or {}
            critical = int(counts.get("CRÍTICA", 0))
            high = int(counts.get("ALTA", 0))
            gps_map = result.get("gps_map") or {}
            self._set_status(
                f"Hallazgos generados: {len(self.findings)} · Críticos: {critical} · Altos: {high}.",
                COLORS["danger"] if critical else (COLORS["warning"] if high else COLORS["success"]),
            )
            message = (
                f"Se generaron {len(self.findings)} hallazgo(s) para el caso.\n\n"
                f"CRÍTICA: {critical} · ALTA: {high} · "
                f"MEDIA: {int(counts.get('MEDIA', 0))} · INFO: {int(counts.get('INFO', 0))}\n"
                f"Archivos afectados: {(result.get('stats') or {}).get('files_affected', 0)}\n"
                f"Puntos GPS: {len(result.get('gps_points') or [])}"
            )
            if isinstance(gps_map, dict) and gps_map.get("path"):
                message += f"\nMapa: {gps_map['path']}"
            messagebox.showinfo("Hallazgos generados", message, parent=self)

        self._run_task("Generando hallazgos, dashboard y mapa", worker, done)

    def _open_chart(self, key: str) -> None:
        path = self.chart_paths.get(key, "")
        if not path or not Path(path).is_file():
            messagebox.showinfo(
                "Gráfico no disponible",
                "Genere los hallazgos para construir los gráficos del dashboard.",
                parent=self,
            )
            return
        open_path(path)

    def _open_charts_folder(self) -> None:
        if not self.current_case:
            messagebox.showinfo("Sin caso", "No hay un caso activo.", parent=self)
            return
        try:
            workspace = self.case_manager.ensure_workspace(int(self.current_case["id"]))
        except Exception as exc:
            messagebox.showerror("Carpeta no disponible", str(exc), parent=self)
            return
        folder = workspace / "charts"
        if not folder.is_dir():
            messagebox.showinfo(
                "Sin gráficos",
                "Aún no se han generado gráficos. Ejecute «Generar hallazgos y dashboard».",
                parent=self,
            )
            return
        open_path(folder)

    def _open_gps_map(self) -> None:
        path = self._gps_map_path()
        if not path:
            messagebox.showinfo(
                "Mapa no disponible",
                "El caso no tiene puntos GPS o el mapa aún no se ha generado.",
                parent=self,
            )
            return
        open_path(path)

    def _export_findings(self) -> None:
        if not self.current_case:
            messagebox.showinfo("Sin caso", "No hay un caso activo.", parent=self)
            return
        if not self.findings:
            messagebox.showinfo(
                "Sin hallazgos",
                "Genere los hallazgos antes de exportar la tabla CSV.",
                parent=self,
            )
            return
        default_name = f"hallazgos_{self.current_case.get('case_number', 'caso')}.csv"
        destination = filedialog.asksaveasfilename(
            title="Exportar hallazgos",
            defaultextension=".csv",
            initialfile=default_name,
            initialdir=self.last_directory,
            filetypes=[("CSV", "*.csv")],
            parent=self,
        )
        if not destination:
            return
        try:
            path = export_findings_csv(self.findings, destination)
        except Exception as exc:
            messagebox.showerror("Exportación fallida", str(exc), parent=self)
            return
        self.last_directory = str(Path(destination).parent)
        self._set_status(f"Hallazgos exportados en {path}", COLORS["success"])
        messagebox.showinfo("CSV generado", f"Archivo creado:\n{path}", parent=self)

    # ------------------------------------------------------------------
    # Etapa 6 · Informe pericial
    # ------------------------------------------------------------------
    def _default_report_dir(self) -> Path:
        if self.current_case:
            try:
                return self.case_manager.ensure_workspace(int(self.current_case["id"])) / "reports"
            except Exception:
                return Path.home() / "Documents" / "Asher_Informes"
        return Path.home() / "Documents" / "Asher_Informes"

    def _build_stage_report(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(2, weight=1)
        PageHeader(
            parent,
            "ETAPA 06",
            "Informe pericial HTML y PDF",
            "Reverificación final de integridad y generación del informe con diez secciones, "
            "evidencia gráfica, dashboard, mapa, hallazgos y conclusiones dinámicas.",
        ).grid(row=0, column=0, sticky="ew", padx=26, pady=(22, 8))

        stats = ctk.CTkFrame(parent, fg_color="transparent")
        stats.grid(row=1, column=0, sticky="ew", padx=20)
        for index in range(4):
            stats.grid_columnconfigure(index, weight=1, uniform="reptstat")
        self.report_stats: dict[str, StatCard] = {}
        definitions = (
            ("reports", "Informes generados", COLORS["accent"]),
            ("last", "Último informe", COLORS["success"]),
            ("integrity", "Integridad final", COLORS["purple"]),
            ("engine", "Motor PDF", COLORS["info"]),
        )
        for index, (key, label, color) in enumerate(definitions):
            card = StatCard(stats, label, "0", color)
            card.grid(
                row=0,
                column=index,
                sticky="ew",
                padx=(0 if index == 0 else 5, 0 if index == 3 else 5),
            )
            self.report_stats[key] = card

        body = ctk.CTkFrame(parent, fg_color="transparent")
        body.grid(row=2, column=0, sticky="nsew", padx=20, pady=(9, 16))
        body.grid_columnconfigure(0, weight=2)
        body.grid_columnconfigure(1, weight=3)
        body.grid_rowconfigure(0, weight=1)

        options = Card(
            body,
            title="Configuración del informe",
            subtitle="La reverificación de integridad se ejecuta automáticamente antes de emitir el documento.",
            scrollable=True,
        )
        options.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        options.body.grid_columnconfigure(0, weight=1)
        form = options.body

        ctk.CTkLabel(
            form,
            text="Carpeta de salida",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w", pady=(0, 3))
        folder_row = ctk.CTkFrame(form, fg_color="transparent")
        folder_row.grid(row=1, column=0, sticky="ew")
        folder_row.grid_columnconfigure(0, weight=1)
        self.report_output_var = ctk.StringVar(value=str(self._default_report_dir()))
        self._report_default_dir = self.report_output_var.get()
        ctk.CTkEntry(
            folder_row,
            textvariable=self.report_output_var,
            height=32,
            fg_color=COLORS["card_alt"],
            border_color=COLORS["border"],
            text_color=COLORS["text"],
        ).grid(row=0, column=0, sticky="ew", padx=(0, 6))
        ctk.CTkButton(
            folder_row,
            text="Examinar",
            width=84,
            height=32,
            font=font(9),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._browse_report_folder,
        ).grid(row=0, column=1)

        self.report_visual_var = ctk.BooleanVar(value=True)
        self.report_autoopen_var = ctk.BooleanVar(value=False)
        ctk.CTkSwitch(
            form,
            text="Incluir evidencia gráfica (original, miniatura EXIF y ELA)",
            variable=self.report_visual_var,
            font=font(9),
            progress_color=COLORS["accent"],
            text_color=COLORS["text"],
            button_color=COLORS["accent"],
            button_hover_color=COLORS["accent_hover"],
        ).grid(row=2, column=0, sticky="w", pady=(13, 6))

        ctk.CTkLabel(
            form,
            text="Motor de generación PDF",
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=3, column=0, sticky="w", pady=(7, 3))
        self.report_engine_var = ctk.StringVar(value="auto")
        ctk.CTkComboBox(
            form,
            values=["auto", "xhtml2pdf", "reportlab"],
            variable=self.report_engine_var,
            height=32,
            fg_color=COLORS["card_alt"],
            border_color=COLORS["border"],
            button_color=COLORS["card_hover"],
            button_hover_color=COLORS["border"],
            dropdown_fg_color=COLORS["card"],
            dropdown_hover_color=COLORS["card_hover"],
            text_color=COLORS["text"],
        ).grid(row=4, column=0, sticky="ew")

        ctk.CTkSwitch(
            form,
            text="Abrir el PDF automáticamente al finalizar",
            variable=self.report_autoopen_var,
            font=font(9),
            progress_color=COLORS["accent"],
            text_color=COLORS["text"],
            button_color=COLORS["accent"],
            button_hover_color=COLORS["accent_hover"],
        ).grid(row=5, column=0, sticky="w", pady=(13, 6))

        ctk.CTkLabel(
            form,
            text=(
                "El informe incluye las diez secciones obligatorias: caso, evidencia, integridad, "
                "metodología, herramientas, resultados, hallazgos, evidencia visual, conclusiones y anexos. "
                "El HTML es autocontenido y el PDF conserva la misma estructura."
            ),
            font=font(8),
            text_color=COLORS["dim"],
            anchor="w",
            justify="left",
            wraplength=450,
        ).grid(row=6, column=0, sticky="ew", pady=(8, 6))
        self.generate_report_button = self._action_button(
            form,
            "Reverificar y generar informe",
            self._generate_report,
            primary=True,
            width=232,
        )
        self.generate_report_button.grid(row=7, column=0, sticky="w", pady=(8, 6))
        self.report_result_label = ctk.CTkLabel(
            form,
            text="Aún no se ha generado un informe en esta sesión.",
            font=font(8),
            text_color=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=450,
        )
        self.report_result_label.grid(row=8, column=0, sticky="ew", pady=(4, 0))

        history = Card(
            body,
            title="Historial de informes",
            subtitle="Los informes quedan registrados en la base del caso con su manifiesto y hashes.",
        )
        history.grid(row=0, column=1, sticky="nsew")
        history.body.grid_rowconfigure(1, weight=1)
        history.body.grid_columnconfigure(0, weight=1)

        actions = ctk.CTkFrame(history.body, fg_color="transparent")
        actions.grid(row=0, column=0, sticky="ew", pady=(0, 5))
        self.report_action_buttons: list[ctk.CTkButton] = []
        for text, kind in (
            ("Abrir HTML", "html"),
            ("Abrir PDF", "pdf"),
            ("Manifiesto", "manifest"),
            ("Carpeta", "folder"),
        ):
            button = ctk.CTkButton(
                actions,
                text=text,
                width=96,
                height=28,
                font=font(8, "bold"),
                fg_color=COLORS["card_hover"],
                hover_color=COLORS["border"],
                command=lambda report_kind=kind: self._open_selected_report(report_kind),
            )
            button.pack(side="left", padx=(0, 5))
            button.configure(state="disabled")
            self.report_action_buttons.append(button)

        self.report_table = DataTable(
            history.body,
            [
                {"key": "index", "label": "#", "width": 38, "stretch": False, "anchor": "center"},
                {"key": "created_at", "label": "Fecha", "width": 138, "stretch": False},
                {"key": "engine", "label": "Motor", "width": 92, "stretch": False},
                {"key": "html_size", "label": "HTML", "width": 82, "stretch": False, "anchor": "e"},
                {"key": "pdf_size", "label": "PDF", "width": 82, "stretch": False, "anchor": "e"},
                {"key": "status", "label": "Estado", "width": 150},
            ],
            height=10,
            on_select=self._select_report,
            on_double_click=lambda _iid: self._open_selected_report("pdf"),
        )
        self.report_table.grid(row=1, column=0, sticky="nsew")
        self.report_detail_label = ctk.CTkLabel(
            history.body,
            text="Seleccione un informe del historial para abrir sus archivos.",
            font=font(8),
            text_color=COLORS["dim"],
            anchor="w",
            justify="left",
            wraplength=650,
        )
        self.report_detail_label.grid(row=2, column=0, sticky="ew", pady=(7, 0))

        self._refresh_stage6()

    def _refresh_stage6(self) -> None:
        if not hasattr(self, "report_table"):
            return
        default_dir = str(self._default_report_dir())
        current_output = self.report_output_var.get().strip()
        if not current_output or current_output == getattr(self, "_report_default_dir", ""):
            self.report_output_var.set(default_dir)
        self._report_default_dir = default_dir

        rows: list[dict[str, Any]] = []
        for index, report in enumerate(self.reports, start=1):
            html_path = Path(str(report.get("html_path") or ""))
            pdf_path = Path(str(report.get("pdf_path") or ""))
            manifest_path = Path(str(report.get("manifest_path") or ""))
            engine = "—"
            if manifest_path.is_file():
                try:
                    manifest = read_json(manifest_path, {}) or {}
                    engine = str(manifest.get("pdf_engine") or "—")
                except Exception:
                    engine = "—"
            status = "COMPLETO" if html_path.is_file() and pdf_path.is_file() else "ARCHIVOS FALTANTES"
            rows.append(
                {
                    "_iid": str(report["id"]),
                    "_tags": ["ok"] if status == "COMPLETO" else ["bad"],
                    "index": index,
                    "created_at": _display_date(report.get("created_at")),
                    "engine": engine,
                    "html_size": human_size(html_path.stat().st_size) if html_path.is_file() else "—",
                    "pdf_size": human_size(pdf_path.stat().st_size) if pdf_path.is_file() else "—",
                    "status": status,
                }
            )
        self.report_table.set_rows(rows)
        self._update_report_action_state()

        latest = self.reports[0] if self.reports else None
        latest_engine = "—"
        if latest:
            manifest_path = Path(str(latest.get("manifest_path") or ""))
            if manifest_path.is_file():
                try:
                    latest_engine = str((read_json(manifest_path, {}) or {}).get("pdf_engine") or "—")
                except Exception:
                    latest_engine = "—"
        intact = sum(1 for item in self.integrity_records if item.get("verification_status") == STATUS_INTACT)
        altered = sum(1 for item in self.integrity_records if item.get("verification_status") == STATUS_ALTERED)
        self.report_stats["reports"].set_value(len(self.reports))
        self.report_stats["last"].set_value(
            _display_date(latest.get("created_at"))[:10] if latest else "—",
            (latest.get("report_id") or "") if latest else "Sin informes emitidos",
        )
        self.report_stats["integrity"].set_value(
            f"{intact}/{len(self.integrity_records)}" if self.integrity_records else "—",
            f"{altered} alterado(s)" if altered else "Sin discrepancias",
        )
        self.report_stats["engine"].set_value(latest_engine)

    def _report_by_id(self, report_id: int) -> dict[str, Any] | None:
        return next((item for item in self.reports if int(item.get("id") or 0) == report_id), None)

    def _selected_report(self) -> dict[str, Any] | None:
        row = self.report_table.selected_row()
        if not row:
            return None
        try:
            report_id = int(row["_iid"])
        except (KeyError, TypeError, ValueError):
            return None
        return self._report_by_id(report_id)

    def _select_report(self, iid: str) -> None:
        try:
            report_id = int(iid)
        except (TypeError, ValueError):
            return
        report = self._report_by_id(report_id)
        if not report:
            return
        html_path = Path(str(report.get("html_path") or ""))
        pdf_path = Path(str(report.get("pdf_path") or ""))
        manifest_path = Path(str(report.get("manifest_path") or ""))
        details = [
            f"HTML: {html_path.name if html_path.name else 'no disponible'}",
            f"PDF: {pdf_path.name if pdf_path.name else 'no disponible'}",
            f"Manifiesto: {manifest_path.name if manifest_path.name else 'no disponible'}",
        ]
        self.report_detail_label.configure(
            text=" · ".join(details),
            text_color=COLORS["muted"],
        )
        for button in self.report_action_buttons:
            button.configure(state="normal")

    def _update_report_action_state(self) -> None:
        has_selection = self.report_table.selected_row() is not None and bool(self.reports)
        state = "normal" if has_selection else "disabled"
        for button in getattr(self, "report_action_buttons", []):
            button.configure(state=state)
        if has_selection:
            row = self.report_table.selected_row()
            if row:
                self._select_report(str(row.get("_iid", "")))
        else:
            self.report_detail_label.configure(
                text="Seleccione un informe del historial para abrir sus archivos.",
                text_color=COLORS["dim"],
            )

    def _browse_report_folder(self) -> None:
        initial = self.report_output_var.get().strip() or str(Path.home())
        directory = filedialog.askdirectory(
            title="Seleccionar carpeta de salida del informe",
            initialdir=initial if Path(initial).is_dir() else str(Path.home()),
            parent=self,
        )
        if directory:
            self.report_output_var.set(directory)

    def _generate_report(self) -> None:
        if not self.current_case or self._task_active:
            return
        if not self._require_evidence():
            return
        if not self.analyses:
            messagebox.showwarning(
                "Análisis requerido",
                "Ejecute el análisis de metadatos y manipulación (Etapa 4) antes de generar el informe.",
                parent=self,
            )
            return
        if not self.integrity_records:
            messagebox.showwarning(
                "Integridad requerida",
                "Registre la línea base de integridad (Etapa 3) antes de generar el informe.",
                parent=self,
            )
            return
        output_text = self.report_output_var.get().strip()
        if not output_text:
            messagebox.showwarning(
                "Carpeta requerida",
                "Indique la carpeta donde se guardarán el HTML, el PDF y el manifiesto.",
                parent=self,
            )
            return
        output_dir = Path(output_text).expanduser()
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("Carpeta no válida", f"No fue posible crear la carpeta:\n{exc}", parent=self)
            return
        case_id = int(self.current_case["id"])
        include_visuals = bool(self.report_visual_var.get())
        pdf_engine = (self.report_engine_var.get() or "auto").strip().lower()
        auto_open = bool(self.report_autoopen_var.get())
        self.last_directory = str(output_dir)

        def worker(cancel_event: threading.Event) -> dict[str, Any]:
            def verify_progress(index: int, total: int, name: str, fraction: float) -> None:
                if cancel_event.is_set():
                    raise IntegrityCancelled("Generación del informe cancelada por el usuario.")
                overall = 0.18 * (
                    (index + max(0.0, min(1.0, fraction))) / max(1, total)
                )
                self._stage_progress(
                    f"Reverificando {min(index + 1, total)}/{total}: {name} · {int(fraction * 100)} %",
                    overall,
                )

            verification = self.integrity_service.verify_case(
                case_id,
                progress_callback=verify_progress,
                cancel_event=cancel_event,
            )
            if cancel_event.is_set():
                raise IntegrityCancelled("Generación del informe cancelada por el usuario.")

            def report_progress(stage: str, fraction: float) -> None:
                if cancel_event.is_set():
                    raise IntegrityCancelled("Generación del informe cancelada por el usuario.")
                self._stage_progress(f"Informe: {stage}", 0.18 + 0.82 * max(0.0, min(1.0, fraction)))

            result = self.report_builder.build(
                case_id,
                output_dir,
                include_visuals=include_visuals,
                progress_callback=report_progress,
                pdf_engine=pdf_engine,
            )
            saved = self.case_manager.save_report(case_id, result, sync=False)
            self.case_manager.sync_case_json(case_id)
            return {"report": result, "saved": saved, "verification": verification}

        def done(result: dict[str, Any]) -> None:
            report = result.get("report") or {}
            verification = result.get("verification") or {}
            self.last_report = report
            self._refresh_all()
            self._show_stage(5)
            saved = result.get("saved") or {}
            if saved.get("id"):
                try:
                    self.report_table.select(str(saved["id"]))
                    self._select_report(str(saved["id"]))
                except Exception:
                    traceback.print_exc()
            manifest = report.get("manifest") or {}
            engine = manifest.get("pdf_engine") or pdf_engine
            self.report_result_label.configure(
                text=(
                    f"Informe {report.get('report_id', '')} generado con {engine}.\n"
                    f"HTML: {report.get('html_path', '')}\nPDF: {report.get('pdf_path', '')}"
                ),
                text_color=COLORS["success"],
            )
            self._set_status(
                f"Informe generado con {engine}: {Path(str(report.get('pdf_path', ''))).name}",
                COLORS["success"],
            )
            summary = (
                f"Informe: {report.get('report_id', '')}\n"
                f"Motor PDF: {engine}\n"
                f"Evidencia gráfica incluida: {report.get('visual_items', 0)} elemento(s)\n\n"
                f"Integridad final: {verification.get('intact', 0)} íntegro(s) · "
                f"{verification.get('altered', 0)} alterado(s) · "
                f"{verification.get('missing', 0)} no encontrado(s)\n\n"
                f"HTML:\n{report.get('html_path', '')}\n\nPDF:\n{report.get('pdf_path', '')}\n\n"
                f"Manifiesto:\n{report.get('manifest_path', '')}"
            )
            if verification.get("altered") or verification.get("missing") or verification.get("errors"):
                messagebox.showwarning(
                    "Informe generado con incidencias de integridad",
                    summary,
                    parent=self,
                )
            else:
                messagebox.showinfo("Informe pericial generado", summary, parent=self)
            if auto_open:
                target = Path(str(report.get("pdf_path") or report.get("html_path") or ""))
                if target.is_file():
                    open_path(target)

        self._run_task("Reverificando integridad y generando informe", worker, done)

    def _open_selected_report(self, kind: str) -> None:
        report = self._selected_report()
        if not report:
            messagebox.showinfo("Seleccione un informe", "Elija una fila del historial de informes.", parent=self)
            return
        if kind == "folder":
            candidates = [
                Path(str(report.get("pdf_path") or "")),
                Path(str(report.get("html_path") or "")),
                Path(str(report.get("manifest_path") or "")),
            ]
            target = next((path for path in candidates if path.is_file()), None)
            if target is None:
                messagebox.showerror(
                    "Archivos no encontrados",
                    "Los archivos del informe seleccionado ya no existen en la ruta registrada.",
                    parent=self,
                )
                return
            open_path(target.parent)
            return
        mapping = {
            "html": report.get("html_path"),
            "pdf": report.get("pdf_path"),
            "manifest": report.get("manifest_path"),
        }
        label = {"html": "HTML", "pdf": "PDF", "manifest": "manifiesto"}.get(kind, "archivo")
        path = Path(str(mapping.get(kind) or ""))
        if not path.is_file():
            messagebox.showerror(
                f"{label.capitalize()} no encontrado",
                f"El {label} del informe seleccionado no existe en la ruta registrada:\n{path}",
                parent=self,
            )
            return
        open_path(path)

    # ------------------------------------------------------------------
    # Arranque y cierre
    # ------------------------------------------------------------------
    def _startup_checks(self) -> None:
        if not hasattr(self, "exiftool_status_label"):
            return

        def runner() -> None:
            try:
                status = self.metadata_engine.locator.status(force=True)
            except Exception as exc:
                status = {
                    "available": False,
                    "path": "",
                    "version": "",
                    "source": "",
                    "error": str(exc),
                }
            self._post(self._apply_startup_exiftool, status)

        threading.Thread(target=runner, name="asher-startup", daemon=True).start()

    def _apply_startup_exiftool(self, status: dict[str, Any]) -> None:
        path = status.get("path")
        self.metadata_engine.exiftool_path = Path(path) if path else None
        self.metadata_engine._version = status.get("version", "")
        self._apply_exiftool_status(status)
        if self._task_active:
            return
        if status.get("available"):
            self._set_status(
                f"ExifTool {status.get('version', '')} disponible desde {status.get('source', '')}.",
                COLORS["success"],
            )
        else:
            self._set_status(
                "ExifTool no localizado; se usará el respaldo limitado de Pillow hasta configurar la ruta manual.",
                COLORS["warning"],
            )

    def _on_close(self) -> None:
        if self._task_active:
            proceed = messagebox.askyesno(
                "Procesamiento en curso",
                "Hay una tarea activa. Si cierra ahora, el procesamiento se interrumpirá.\n\n"
                "¿Desea salir de todos modos?",
                parent=self,
            )
            if not proceed:
                return
            self._cancel_event.set()
        try:
            self.destroy()
        except Exception:
            traceback.print_exc()


def main() -> None:
    """Punto de entrada de la aplicación de escritorio."""
    app = AsherApp()
    app.mainloop()


if __name__ == "__main__":
    main()



