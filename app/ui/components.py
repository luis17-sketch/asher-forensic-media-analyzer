"""Componentes reutilizables de la interfaz de Asher.

Incluye tablas oscuras, tarjetas, visor comparativo Original / Miniatura EXIF /
ELA, visor de imágenes con zoom y visores de metadatos.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk
from typing import Any, Callable, Iterable, Mapping, Sequence

import customtkinter as ctk
from PIL import Image, ImageTk

from ..core import LOGGER, human_size

# ----------------------------------------------------------------------
# Paleta visual
# ----------------------------------------------------------------------
COLORS = {
    "bg": "#070d18",
    "sidebar": "#0b1424",
    "card": "#101d31",
    "card_alt": "#0c1728",
    "card_hover": "#14243c",
    "border": "#1e3350",
    "text": "#e8eef8",
    "muted": "#8fa3bf",
    "dim": "#60748f",
    "accent": "#22d3ee",
    "accent_hover": "#06b6d4",
    "accent_dark": "#0e7490",
    "success": "#34d399",
    "warning": "#fbbf24",
    "danger": "#fb7185",
    "critical": "#fb7185",
    "high": "#fb923c",
    "medium": "#fbbf24",
    "info": "#38bdf8",
    "purple": "#a78bfa",
    "green": "#34d399",
}

SEVERITY_COLORS = {
    "CRÍTICA": COLORS["critical"],
    "ALTA": COLORS["high"],
    "MEDIA": COLORS["medium"],
    "INFO": COLORS["info"],
}

TAG_COLORS = {
    "CRÍTICA": "#4c1020",
    "ALTA": "#4a2410",
    "MEDIA": "#3f300f",
    "INFO": "#0c3448",
    "ok": "#0d3327",
    "bad": "#451420",
    "warn": "#3b2a0c",
    "muted": "#18263a",
}


def font(size: int = 12, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family="Segoe UI", size=size, weight=weight)


def configure_ttk_style(root: tk.Misc) -> None:
    """Aplica un tema oscuro y legible a las tablas ttk."""
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        LOGGER.debug("No se pudo aplicar el tema ttk", exc_info=True)
    style.configure(
        "Asher.Treeview",
        background=COLORS["card_alt"],
        fieldbackground=COLORS["card_alt"],
        foreground=COLORS["text"],
        bordercolor=COLORS["border"],
        borderwidth=0,
        rowheight=27,
        font=("Segoe UI", 9),
    )
    style.configure(
        "Asher.Treeview.Heading",
        background="#0a1322",
        foreground=COLORS["muted"],
        relief="flat",
        borderwidth=0,
        padding=(7, 6),
        font=("Segoe UI", 9, "bold"),
    )
    style.map(
        "Asher.Treeview",
        background=[("selected", COLORS["accent_dark"])],
        foreground=[("selected", "#ffffff")],
    )
    style.map(
        "Asher.Treeview.Heading",
        background=[("active", COLORS["card_hover"])],
        foreground=[("active", COLORS["text"])],
    )
    style.configure(
        "Asher.Vertical.TScrollbar",
        background=COLORS["card_hover"],
        troughcolor=COLORS["card_alt"],
        bordercolor=COLORS["card_alt"],
        arrowcolor=COLORS["muted"],
        width=13,
    )
    style.configure(
        "Asher.Horizontal.TScrollbar",
        background=COLORS["card_hover"],
        troughcolor=COLORS["card_alt"],
        bordercolor=COLORS["card_alt"],
        arrowcolor=COLORS["muted"],
        width=13,
    )


def open_path(path: str | Path) -> None:
    """Abre un archivo o carpeta con la aplicación predeterminada del sistema."""
    target = str(Path(path).expanduser())
    try:
        if sys.platform.startswith("win"):
            os.startfile(target)  # type: ignore[attr-defined]
        elif sys.platform == "darwin":
            subprocess.Popen(["open", target])
        else:
            subprocess.Popen(["xdg-open", target])
    except Exception:
        import webbrowser

        webbrowser.open(Path(target).as_uri())


def reveal_path(path: str | Path) -> None:
    target = Path(path).expanduser().resolve()
    try:
        if sys.platform.startswith("win"):
            subprocess.Popen(["explorer", "/select,", str(target)])
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-R", str(target)])
        else:
            subprocess.Popen(["xdg-open", str(target.parent)])
    except Exception:
        open_path(target.parent)


class PageHeader(ctk.CTkFrame):
    """Encabezado de etapa con número, título y descripción."""

    def __init__(
        self,
        master: Any,
        eyebrow: str,
        title: str,
        subtitle: str,
        **kwargs: Any,
    ) -> None:
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(1, weight=1)
        badge = ctk.CTkLabel(
            self,
            text=eyebrow,
            font=font(12, "bold"),
            text_color=COLORS["accent"],
            fg_color="#0e2a3d",
            corner_radius=7,
            width=54,
            height=30,
        )
        badge.grid(row=0, column=0, rowspan=2, padx=(0, 14), sticky="n")
        ctk.CTkLabel(
            self, text=title, font=font(25, "bold"), text_color=COLORS["text"], anchor="w"
        ).grid(row=0, column=1, sticky="ew")
        ctk.CTkLabel(
            self,
            text=subtitle,
            font=font(12),
            text_color=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=1050,
        ).grid(row=1, column=1, sticky="ew", pady=(3, 0))


class Card(ctk.CTkFrame):
    """Contenedor tipo tarjeta con cabecera opcional."""

    def __init__(
        self,
        master: Any,
        title: str | None = None,
        subtitle: str | None = None,
        scrollable: bool = False,
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("fg_color", COLORS["card"])
        kwargs.setdefault("corner_radius", 12)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", COLORS["border"])
        super().__init__(master, **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.body = self
        row = 0
        if title:
            header = ctk.CTkFrame(self, fg_color="transparent")
            header.grid(row=0, column=0, sticky="ew", padx=16, pady=(13, 0))
            header.grid_columnconfigure(0, weight=1)
            ctk.CTkLabel(
                header,
                text=title,
                font=font(14, "bold"),
                text_color=COLORS["text"],
                anchor="w",
            ).grid(row=0, column=0, sticky="w")
            self.header_actions = ctk.CTkFrame(header, fg_color="transparent", width=1, height=1)
            self.header_actions.grid(row=0, column=1, sticky="e")
            if subtitle:
                ctk.CTkLabel(
                    self,
                    text=subtitle,
                    font=font(10),
                    text_color=COLORS["muted"],
                    anchor="w",
                    justify="left",
                ).grid(row=1, column=0, sticky="ew", padx=16, pady=(2, 0))
                row = 2
            self.body = self._make_body(scrollable)
            self.body.grid(row=row, column=0, sticky="nsew", padx=12, pady=(8, 12))
            self.body.grid_columnconfigure(0, weight=1)
            self.grid_rowconfigure(row, weight=1)
        else:
            self.body = self._make_body(scrollable)
            self.body.grid(row=0, column=0, sticky="nsew", padx=12, pady=12)
            self.body.grid_columnconfigure(0, weight=1)
            self.grid_rowconfigure(0, weight=1)

    def _make_body(self, scrollable: bool) -> ctk.CTkFrame:
        """Crea el contenedor interior, opcionalmente con desplazamiento vertical."""
        if scrollable:
            return ctk.CTkScrollableFrame(
                self,
                fg_color="transparent",
                corner_radius=0,
                scrollbar_button_color=COLORS["border"],
                scrollbar_button_hover_color=COLORS["card_hover"],
            )
        return ctk.CTkFrame(self, fg_color="transparent")


class StatCard(ctk.CTkFrame):
    """Indicador numérico compacto para dashboards."""

    def __init__(
        self,
        master: Any,
        label: str,
        value: str | int = "0",
        accent: str = COLORS["accent"],
        helper: str = "",
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("fg_color", COLORS["card"])
        kwargs.setdefault("corner_radius", 11)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", COLORS["border"])
        super().__init__(master, **kwargs)
        self.accent = accent
        # El contenedor y la franja llevan alto explícito para que la tarjeta no
        # herede los 200 px por defecto de CustomTkinter y deforme el dashboard.
        stripe = ctk.CTkFrame(self, fg_color=accent, width=4, height=52, corner_radius=2)
        stripe.pack(side="left", fill="y", padx=(0, 10), pady=9)
        content = ctk.CTkFrame(self, fg_color="transparent", height=52)
        content.pack(side="left", fill="both", expand=True, pady=9, padx=(0, 10))
        self.value_label = ctk.CTkLabel(
            content, text=str(value), font=font(25, "bold"), text_color=accent, anchor="w"
        )
        self.value_label.pack(anchor="w")
        ctk.CTkLabel(
            content, text=label.upper(), font=font(9, "bold"), text_color=COLORS["muted"], anchor="w"
        ).pack(anchor="w", pady=(0, 1))
        self.helper = ctk.CTkLabel(
            content, text=helper, font=font(9), text_color=COLORS["dim"], anchor="w"
        )
        if helper:
            self.helper.pack(anchor="w")

    def set_value(self, value: str | int, helper: str | None = None) -> None:
        self.value_label.configure(text=str(value))
        if helper is not None:
            self.helper.configure(text=helper)


class Pill(ctk.CTkLabel):
    def __init__(self, master: Any, text: str, color: str = COLORS["accent"], **kwargs: Any) -> None:
        kwargs.setdefault("fg_color", color)
        kwargs.setdefault("text_color", "#04121d")
        kwargs.setdefault("corner_radius", 8)
        kwargs.setdefault("font", font(9, "bold"))
        kwargs.setdefault("padx", 8)
        kwargs.setdefault("height", 21)
        super().__init__(master, text=text, **kwargs)


class DataTable(ctk.CTkFrame):
    """Tabla ttk con desplazamiento, selección y orden por columna."""

    def __init__(
        self,
        master: Any,
        columns: Sequence[Mapping[str, Any]],
        height: int = 12,
        on_select: Callable[[str], None] | None = None,
        on_double_click: Callable[[str], None] | None = None,
        show_vertical: bool = True,
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("fg_color", COLORS["card_alt"])
        kwargs.setdefault("corner_radius", 9)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", COLORS["border"])
        super().__init__(master, **kwargs)
        self.columns = list(columns)
        self.on_select = on_select
        self.on_double_click = on_double_click
        self._rows: dict[str, dict[str, Any]] = {}
        self._sort_key: str | None = None
        self._sort_reverse = False
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        keys = [column["key"] for column in self.columns]
        self.tree = ttk.Treeview(
            self,
            columns=keys,
            show="headings",
            style="Asher.Treeview",
            height=height,
            selectmode="browse",
        )
        for column in self.columns:
            self.tree.heading(
                column["key"],
                text=column.get("label", column["key"]),
                command=lambda key=column["key"]: self._sort_by(key),
            )
            self.tree.column(
                column["key"],
                width=int(column.get("width", 120)),
                minwidth=int(column.get("minwidth", 50)),
                anchor=column.get("anchor", "w"),
                stretch=bool(column.get("stretch", True)),
            )
        self.tree.grid(row=0, column=0, sticky="nsew", padx=1, pady=1)
        self.vscroll = ttk.Scrollbar(
            self,
            orient="vertical",
            command=self.tree.yview,
            style="Asher.Vertical.TScrollbar",
        )
        if show_vertical:
            self.vscroll.grid(row=0, column=1, sticky="ns", padx=(0, 1), pady=1)
            self.tree.configure(yscrollcommand=self.vscroll.set)
        self.hscroll = ttk.Scrollbar(
            self,
            orient="horizontal",
            command=self.tree.xview,
            style="Asher.Horizontal.TScrollbar",
        )
        self.hscroll.grid(row=1, column=0, sticky="ew", padx=1, pady=(0, 1))
        self.tree.configure(xscrollcommand=self.hscroll.set)
        self.tree.tag_configure("odd", background=COLORS["card_alt"])
        self.tree.tag_configure("even", background="#0f1c30")
        for tag, color in TAG_COLORS.items():
            self.tree.tag_configure(tag, background=color)
        self.tree.bind("<<TreeviewSelect>>", self._selected)
        if on_double_click is not None:
            self.tree.bind("<Double-1>", self._double_click)

    def set_rows(self, rows: Sequence[Mapping[str, Any]]) -> None:
        selected = self.selected_id()
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()
        for index, row in enumerate(rows):
            item_id = str(row.get("_iid", index))
            tags: list[str] = [row.get("_tag") or ("even" if index % 2 else "odd")]
            if row.get("_tags"):
                tags = list(row["_tags"])
            values = [str(row.get(column["key"], "")) for column in self.columns]
            self.tree.insert("", "end", iid=item_id, values=values, tags=tuple(tags))
            self._rows[item_id] = dict(row)
        if selected and selected in self._rows:
            self.tree.selection_set(selected)
        elif rows:
            children = self.tree.get_children()
            if children:
                self.tree.selection_set(children[0])

    def selected_id(self) -> str | None:
        selection = self.tree.selection()
        return selection[0] if selection else None

    def selected_row(self) -> dict[str, Any] | None:
        item_id = self.selected_id()
        return dict(self._rows[item_id]) if item_id else None

    def select(self, item_id: str) -> None:
        if item_id in self._rows:
            self.tree.selection_set(item_id)
            self.tree.focus(item_id)

    def clear(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self._rows.clear()

    def _selected(self, _event: Any = None) -> None:
        if self.on_select is not None:
            item_id = self.selected_id()
            if item_id:
                self.on_select(item_id)

    def _double_click(self, _event: Any = None) -> None:
        if self.on_double_click is not None:
            item_id = self.selected_id()
            if item_id:
                self.on_double_click(item_id)

    def _sort_by(self, key: str) -> None:
        if key not in self._rows and not self._rows:
            return
        reverse = self._sort_reverse if self._sort_key == key else False
        if self._sort_key == key:
            reverse = not reverse
        else:
            reverse = False
        self._sort_key = key
        self._sort_reverse = reverse

        def sort_value(item: tuple[str, dict[str, Any]]) -> Any:
            value = item[1].get(key, "")
            if isinstance(value, (int, float)):
                return (0, value)
            text = str(value).lower()
            try:
                return (1, float(text.replace(",", "")))
            except ValueError:
                return (2, text)

        ordered = sorted(self._rows.items(), key=sort_value, reverse=reverse)
        for index, (item_id, row) in enumerate(ordered):
            self.tree.move(item_id, "", index)


class ImagePanel(ctk.CTkFrame):
    """Panel de imagen que se ajusta al espacio disponible."""

    def __init__(
        self,
        master: Any,
        title: str,
        placeholder: str = "Sin imagen",
        min_height: int = 230,
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("fg_color", COLORS["card_alt"])
        kwargs.setdefault("corner_radius", 9)
        kwargs.setdefault("border_width", 1)
        kwargs.setdefault("border_color", COLORS["border"])
        super().__init__(master, **kwargs)
        self.title = title
        self.placeholder = placeholder
        self._pil_image: Image.Image | None = None
        self._ctk_image: ctk.CTkImage | None = None
        self._path: str = ""
        self._render_job: str | None = None
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.label = ctk.CTkLabel(
            self,
            text=placeholder,
            font=font(10),
            text_color=COLORS["dim"],
            width=220,
            height=min_height - 38,
            justify="center",
            wraplength=260,
        )
        self.label.grid(row=0, column=0, sticky="nsew", padx=8, pady=(8, 4))
        ctk.CTkLabel(
            self,
            text=title.upper(),
            font=font(9, "bold"),
            text_color=COLORS["muted"],
            anchor="center",
        ).grid(row=1, column=0, sticky="ew", padx=8, pady=(0, 7))
        for widget in (self, self.label):
            widget.bind("<Button-1>", self._open_viewer)
        self.bind("<Configure>", self._on_configure)
        try:
            self._canvas.configure(cursor="hand2")  # type: ignore[attr-defined]
        except Exception:
            LOGGER.debug("No se pudo aplicar el cursor de zoom", exc_info=True)

    def set_image(self, path: str | Path | None) -> None:
        self._path = str(path) if path else ""
        if not path or not Path(path).is_file():
            self._pil_image = None
            self._ctk_image = None
            self.label.configure(image=None, text=self.placeholder)
            return
        try:
            with Image.open(path) as image:
                image.load()
                self._pil_image = image.convert("RGB")
            self._render()
        except Exception as exc:
            self._pil_image = None
            self.label.configure(image=None, text=f"No fue posible abrir la imagen:\n{exc}")

    def _on_configure(self, _event: Any = None) -> None:
        if self._pil_image is None:
            return
        if self._render_job is not None:
            try:
                self.after_cancel(self._render_job)
            except Exception:
                LOGGER.debug("No se pudo cancelar el render pendiente", exc_info=True)
        self._render_job = self.after(120, self._render)

    def _render(self) -> None:
        if self._pil_image is None:
            return
        width = max(140, self.winfo_width() - 18)
        height = max(120, self.winfo_height() - 40)
        image = self._pil_image.copy()
        image.thumbnail((width, height), Image.Resampling.LANCZOS)
        self._ctk_image = ctk.CTkImage(
            light_image=image, dark_image=image, size=(image.width, image.height)
        )
        self.label.configure(image=self._ctk_image, text="")

    def _open_viewer(self, _event: Any = None) -> None:
        if self._path:
            ImageViewerWindow(self.winfo_toplevel(), self._path, self.title)


class ComparableViewer(ctk.CTkFrame):
    """Visor lado a lado Original / Miniatura EXIF / Mapa ELA."""

    def __init__(self, master: Any, **kwargs: Any) -> None:
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)
        for column in range(3):
            self.grid_columnconfigure(column, weight=1, uniform="comparison")
        self.original = ImagePanel(self, "Original", "Seleccione una evidencia analizada")
        self.original.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        self.thumbnail = ImagePanel(
            self, "Miniatura EXIF", "Sin miniatura incrustada"
        )
        self.thumbnail.grid(row=0, column=1, sticky="nsew", padx=5)
        self.ela = ImagePanel(self, "Mapa ELA", "ELA no aplica (solo JPEG)")
        self.ela.grid(row=0, column=2, sticky="nsew", padx=(5, 0))
        self.note = ctk.CTkLabel(
            self,
            text="",
            font=font(9),
            text_color=COLORS["muted"],
            anchor="w",
            justify="left",
            wraplength=1000,
        )
        self.note.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(7, 0))

    def update_comparison(
        self,
        original: str | None,
        thumbnail: str | None,
        ela: str | None,
        note: str = "",
    ) -> None:
        self.original.set_image(original)
        self.thumbnail.set_image(thumbnail)
        self.ela.set_image(ela)
        self.note.configure(text=note)


class MetadataViewer(ctk.CTkFrame):
    """Tabla con búsqueda para metadatos y valores clave."""

    def __init__(self, master: Any, **kwargs: Any) -> None:
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        toolbar = ctk.CTkFrame(self, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        toolbar.grid_columnconfigure(0, weight=1)
        self.search = ctk.CTkEntry(
            toolbar,
            placeholder_text="Filtrar etiquetas o valores...",
            height=30,
            fg_color=COLORS["card_alt"],
            border_color=COLORS["border"],
            text_color=COLORS["text"],
        )
        self.search.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.search.bind("<KeyRelease>", lambda _event: self._apply_filter())
        ctk.CTkButton(
            toolbar,
            text="Copiar JSON",
            width=100,
            height=30,
            font=font(10),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self._copy,
        ).grid(row=0, column=1)
        self.table = DataTable(
            self,
            [
                {"key": "key", "label": "Etiqueta", "width": 320, "stretch": False},
                {"key": "value", "label": "Valor", "width": 700, "stretch": True},
            ],
            height=9,
        )
        self.table.grid(row=1, column=0, sticky="nsew")
        self._data: list[dict[str, Any]] = []
        self._filtered: list[dict[str, Any]] = []

    def set_data(self, mapping: Mapping[str, Any] | None) -> None:
        data: list[dict[str, Any]] = []
        if mapping:
            for key in sorted(mapping.keys(), key=lambda item: str(item).lower()):
                value = mapping[key]
                if isinstance(value, (dict, list, tuple)):
                    try:
                        text = json.dumps(value, ensure_ascii=False, default=str)
                    except (TypeError, ValueError):
                        text = str(value)
                elif isinstance(value, bytes):
                    text = value.hex().upper()
                else:
                    text = str(value)
                data.append({"key": str(key), "value": text, "_iid": str(len(data))})
        self._data = data
        self._filtered = list(data)
        self.table.set_rows(self._filtered)

    def _apply_filter(self) -> None:
        term = self.search.get().strip().lower()
        if not term:
            self._filtered = list(self._data)
        else:
            self._filtered = [
                row
                for row in self._data
                if term in row["key"].lower() or term in row["value"].lower()
            ]
        self.table.set_rows(self._filtered)

    def _copy(self) -> None:
        payload = {row["key"]: row["value"] for row in self._data}
        try:
            self.clipboard_clear()
            self.clipboard_append(json.dumps(payload, ensure_ascii=False, indent=2))
        except tk.TclError:
            LOGGER.debug("No se pudo copiar el JSON al portapapeles", exc_info=True)


class ImageViewerWindow(ctk.CTkToplevel):
    """Visor de imagen con zoom, ajuste y desplazamiento."""

    def __init__(self, master: Any, path: str | Path, title: str = "Imagen") -> None:
        super().__init__(master)
        self.title(f"Asher · {title}")
        self.geometry("1040x780")
        self.minsize(640, 480)
        self.configure(fg_color=COLORS["bg"])
        self._path = str(path)
        self._source: Image.Image | None = None
        self._photo: ImageTk.PhotoImage | None = None
        self._scale = 1.0
        self._fit_mode = True
        try:
            with Image.open(self._path) as image:
                image.load()
                self._source = image.convert("RGB")
        except Exception as exc:
            ctk.CTkLabel(self, text=f"No fue posible abrir la imagen:\n{exc}").pack(pady=40)
            return
        toolbar = ctk.CTkFrame(self, fg_color=COLORS["card"], corner_radius=0, height=46)
        toolbar.pack(fill="x")
        ctk.CTkLabel(
            toolbar,
            text=Path(self._path).name,
            font=font(11, "bold"),
            text_color=COLORS["text"],
        ).pack(side="left", padx=14, pady=12)
        for label, command in (
            ("−", lambda: self._zoom(0.8)),
            ("+", lambda: self._zoom(1.25)),
            ("100 %", lambda: self._set_scale(1.0)),
            ("Ajustar", self._fit),
        ):
            ctk.CTkButton(
                toolbar,
                text=label,
                width=62,
                height=30,
                font=font(10),
                fg_color=COLORS["card_hover"],
                hover_color=COLORS["border"],
                command=command,
            ).pack(side="right", padx=4, pady=8)
        self.scale_label = ctk.CTkLabel(
            toolbar, text="", font=font(10), text_color=COLORS["muted"], width=70
        )
        self.scale_label.pack(side="right", padx=4)
        body = tk.Frame(self, bg="#050a12")
        body.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(body, bg="#050a12", highlightthickness=0)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        vbar = ttk.Scrollbar(body, orient="vertical", command=self.canvas.yview, style="Asher.Vertical.TScrollbar")
        vbar.grid(row=0, column=1, sticky="ns")
        hbar = ttk.Scrollbar(body, orient="horizontal", command=self.canvas.xview, style="Asher.Horizontal.TScrollbar")
        hbar.grid(row=1, column=0, sticky="ew")
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)
        self.canvas.configure(yscrollcommand=vbar.set, xscrollcommand=hbar.set)
        self.canvas.bind("<Configure>", self._on_configure)
        self.canvas.bind("<Control-MouseWheel>", self._on_wheel)
        for sequence in ("<Button-4>", "<Button-5>"):
            self.canvas.bind(sequence, self._on_wheel)
        self.after(80, self._fit)

    def _on_configure(self, _event: Any = None) -> None:
        if self._fit_mode:
            self._fit()

    def _fit(self) -> None:
        if self._source is None:
            return
        self.update_idletasks()
        width = max(200, self.canvas.winfo_width() - 20)
        height = max(200, self.canvas.winfo_height() - 20)
        self._scale = min(width / self._source.width, height / self._source.height, 1.0)
        self._fit_mode = True
        self._render()

    def _set_scale(self, scale: float) -> None:
        self._fit_mode = False
        self._scale = max(0.05, min(scale, 12.0))
        self._render()

    def _zoom(self, factor: float) -> None:
        self._set_scale(self._scale * factor)

    def _on_wheel(self, event: Any) -> None:
        delta = 1.1 if getattr(event, "delta", 0) > 0 or getattr(event, "num", 0) == 4 else 1 / 1.1
        self._zoom(delta)

    def _render(self) -> None:
        if self._source is None:
            return
        width = max(1, int(self._source.width * self._scale))
        height = max(1, int(self._source.height * self._scale))
        image = self._source.resize((width, height), Image.Resampling.LANCZOS)
        self._photo = ImageTk.PhotoImage(image)
        self.canvas.delete("all")
        canvas_width = max(self.canvas.winfo_width(), width)
        canvas_height = max(self.canvas.winfo_height(), height)
        self.canvas.configure(scrollregion=(0, 0, canvas_width, canvas_height))
        x = (canvas_width - width) // 2
        y = (canvas_height - height) // 2
        self.canvas.create_image(x, y, anchor="nw", image=self._photo)
        self.scale_label.configure(text=f"{self._scale * 100:.0f} %")


class DetailDialog(ctk.CTkToplevel):
    """Diálogo genérico de detalle con secciones y copia al portapapeles."""

    def __init__(
        self,
        master: Any,
        title: str,
        rows: Sequence[tuple[str, Any]] | None = None,
        body: str | None = None,
        width: int = 760,
        height: int = 620,
    ) -> None:
        super().__init__(master)
        self.title(f"Asher · {title}")
        self.geometry(f"{width}x{height}")
        self.minsize(520, 420)
        self.configure(fg_color=COLORS["bg"])
        self.transient(master.winfo_toplevel())
        header = ctk.CTkFrame(self, fg_color=COLORS["card"], corner_radius=0)
        header.pack(fill="x")
        ctk.CTkLabel(
            header, text=title, font=font(17, "bold"), text_color=COLORS["text"], anchor="w"
        ).pack(side="left", padx=18, pady=14)
        ctk.CTkButton(
            header,
            text="Cerrar",
            width=80,
            height=30,
            font=font(10),
            fg_color=COLORS["card_hover"],
            hover_color=COLORS["border"],
            command=self.destroy,
        ).pack(side="right", padx=14, pady=12)
        container = ctk.CTkScrollableFrame(
            self, fg_color="transparent", scrollbar_button_color=COLORS["border"]
        )
        container.pack(fill="both", expand=True, padx=16, pady=14)
        if rows:
            for index, (label, value) in enumerate(rows):
                frame = ctk.CTkFrame(container, fg_color=COLORS["card_alt"], corner_radius=8)
                frame.pack(fill="x", pady=3)
                frame.grid_columnconfigure(1, weight=1)
                ctk.CTkLabel(
                    frame,
                    text=str(label),
                    font=font(10, "bold"),
                    text_color=COLORS["muted"],
                    width=200,
                    anchor="w",
                ).grid(row=0, column=0, sticky="nw", padx=10, pady=8)
                ctk.CTkLabel(
                    frame,
                    text=str(value) if value not in (None, "") else "No disponible",
                    font=font(10),
                    text_color=COLORS["text"],
                    anchor="w",
                    justify="left",
                    wraplength=480,
                ).grid(row=0, column=1, sticky="ew", padx=(0, 10), pady=8)
        if body:
            box = ctk.CTkTextbox(
                container,
                font=ctk.CTkFont(family="Consolas", size=10),
                fg_color=COLORS["card_alt"],
                text_color=COLORS["text"],
                border_color=COLORS["border"],
                border_width=1,
                wrap="word",
                height=240,
            )
            box.pack(fill="both", expand=True, pady=(8, 0))
            box.insert("1.0", body)
            box.configure(state="disabled")
        self.after(80, self.lift)


class EmptyState(ctk.CTkFrame):
    def __init__(
        self,
        master: Any,
        title: str,
        description: str,
        icon: str = "◇",
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("fg_color", "transparent")
        super().__init__(master, **kwargs)
        ctk.CTkLabel(
            self, text=icon, font=font(36), text_color=COLORS["border"]
        ).pack(pady=(20, 4))
        ctk.CTkLabel(
            self, text=title, font=font(15, "bold"), text_color=COLORS["muted"]
        ).pack()
        ctk.CTkLabel(
            self,
            text=description,
            font=font(11),
            text_color=COLORS["dim"],
            wraplength=520,
            justify="center",
        ).pack(pady=(4, 20))


def labeled(
    master: Any,
    label: str,
    hint: str = "",
    row: int = 0,
    column: int = 0,
    columnspan: int = 1,
    sticky: str = "ew",
) -> tuple[ctk.CTkLabel, ctk.CTkFrame]:
    frame = ctk.CTkFrame(master, fg_color="transparent")
    frame.grid(row=row, column=column, columnspan=columnspan, sticky=sticky, pady=(0, 8))
    frame.grid_columnconfigure(0, weight=1)
    ctk.CTkLabel(
        frame, text=label, font=font(10, "bold"), text_color=COLORS["muted"], anchor="w"
    ).grid(row=0, column=0, sticky="w")
    if hint:
        ctk.CTkLabel(
            frame, text=hint, font=font(9), text_color=COLORS["dim"], anchor="w"
        ).grid(row=1, column=0, sticky="w")
    return frame, frame


__all__ = [
    "COLORS",
    "SEVERITY_COLORS",
    "TAG_COLORS",
    "font",
    "configure_ttk_style",
    "PageHeader",
    "Card",
    "StatCard",
    "Pill",
    "DataTable",
    "ImagePanel",
    "ComparableViewer",
    "MetadataViewer",
    "ImageViewerWindow",
    "DetailDialog",
    "EmptyState",
    "open_path",
    "reveal_path",
    "labeled",
    "human_size",
]
