"""
main_window.py — the tcl-fw desktop window.

Flow: pick / detect a curef -> Load (populates the partition table) -> tick the
parts you want -> Pull. All backend work is delegated to workers.py; this file
is only widgets, layout, and signal wiring.
"""

from __future__ import annotations

import os
from typing import Optional

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QDesktopServices, QFont
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QFileDialog, QHBoxLayout,
    QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit,
    QProgressBar, QPushButton, QSpinBox, QStackedWidget, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

from tcl_fw import __version__, devices, fota, puller, reporting, sharing, templates
from tcl_fw.crypto import key_hex
from tcl_fw.fota import DownloadInfo, FileEntry
from tcl_fw.puller import PartResult, PullPlan

from .workers import (DbFetchWorker, DetectWorker, LoadWorker, NameProbeWorker,
                      PackWorker, PullWorker, VerifyWorker)

CREDIT = "Mode-4 header decryption by Littlenine Ennea · github.com/LittlenineEnnea"


def _human_size(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "—"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"

# Column indices for the partition table.
C_SEL, C_NAME, C_ID, C_SIZE, C_SRC, C_PROG = range(6)


def human_size(n: int) -> str:
    if n <= 0:
        return "—"
    f = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if f < 1024 or unit == "GB":
            return f"{f:.0f} {unit}" if unit == "B" else f"{f:.1f} {unit}"
        f /= 1024
    return f"{f:.0f} B"


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"tcl-fw {__version__} — TCL FOTA firmware")
        self.resize(940, 680)

        self._info: Optional[DownloadInfo] = None
        self._plan: Optional[PullPlan] = None
        self._row_of: dict[str, int] = {}     # file_id -> table row
        self._entry_of: dict[str, FileEntry] = {}
        self._load_worker: Optional[LoadWorker] = None
        # fv (firmware version) from the last auto-detect, kept with its curef so
        # OTA (mode 2) can use the device's real current version. Only trusted
        # when the curef in the box still matches what we detected.
        self._detected_curef: Optional[str] = None
        self._detected_fv: Optional[str] = None
        # The last Output value we filled in automatically. Lets us refresh it to
        # match a newly-loaded device while leaving a path the user typed alone.
        self._auto_outdir: str = ""
        self._detect_worker: Optional[DetectWorker] = None
        self._pull_worker: Optional[PullWorker] = None
        self._name_worker: Optional[NameProbeWorker] = None
        self._pack_worker: Optional[PackWorker] = None

        self._build_ui()

    # ── UI construction ───────────────────────────────────────────────────
    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(10)

        # Title + credit
        title = QLabel("tcl-fw")
        tf = QFont()
        tf.setPointSize(18)
        tf.setBold(True)
        title.setFont(tf)
        credit = QLabel(CREDIT)
        credit.setObjectName("credit")
        head = QVBoxLayout()
        head.setSpacing(0)
        head.addWidget(title)
        head.addWidget(credit)
        outer.addLayout(head)

        # Device row
        drow = QHBoxLayout()
        drow.addWidget(QLabel("Device:"))
        self.curef_box = QComboBox()
        self.curef_box.setEditable(True)
        self.curef_box.setMinimumWidth(320)
        self.curef_box.setInsertPolicy(QComboBox.NoInsert)
        # Validated templates first (with a NEW tag on recent builds), then any
        # remaining catalog devices. _tpl_mode lets us preselect the right FOTA
        # mode when the user picks one.
        self._tpl_mode: dict[str, int] = {}
        seen: set[str] = set()
        for t in sorted(templates.load(), key=lambda t: (t.name or t.curef).lower()):
            r = t.latest()
            tag = "   ·   NEW" if (r and r.is_new()) else ""
            nm = devices.friendly_name(t.curef, t.name)
            label = f"{t.curef}   ·   {nm}{tag}" if nm else f"{t.curef}{tag}"
            self.curef_box.addItem(label, t.curef)
            self._tpl_mode[t.curef] = t.mode
            seen.add(t.curef)
        for d in devices.catalog().values():
            if d.curef in seen:
                continue
            label = f"{d.curef}   ·   {d.name}" if d.name else d.curef
            self.curef_box.addItem(label, d.curef)
        self.curef_box.setCurrentIndex(-1)
        self.curef_box.currentIndexChanged.connect(self._on_curef_picked)
        self.curef_box.setEditText("")
        self.curef_box.lineEdit().setPlaceholderText(
            "curef (e.g. T704SP-EAUHUS12-V) or pick a known device")
        drow.addWidget(self.curef_box, 1)

        self.mode_box = QComboBox()
        self.mode_box.addItem("mode 4", 4)
        self.mode_box.addItem("mode 2", 2)
        self.mode_box.setToolTip("FOTA mode. 4 = full image (default); "
                                 "try 2 if a device serves nothing on 4.")
        drow.addWidget(self.mode_box)

        self.fv_edit = QLineEdit()
        self.fv_edit.setPlaceholderText("FV (OTA only)")
        self.fv_edit.setToolTip(
            "Current firmware version. Only needed for OTA (mode 2). Auto-filled "
            "by Detect when a phone is plugged in; otherwise type it "
            "(getprop ro.tct.sys.ver, rearranged — the phone's About screen shows it).")
        self.fv_edit.setMaximumWidth(150)
        drow.addWidget(self.fv_edit)

        self.detect_btn = QPushButton("Detect phone")
        self.detect_btn.clicked.connect(self.on_detect)
        drow.addWidget(self.detect_btn)

        self.load_btn = QPushButton("Load ▸")
        self.load_btn.setObjectName("primary")
        self.load_btn.clicked.connect(self.on_load)
        drow.addWidget(self.load_btn)
        outer.addLayout(drow)

        self.info_lbl = QLabel("")
        self.info_lbl.setObjectName("info")
        outer.addWidget(self.info_lbl)

        # Table toolbar
        trow = QHBoxLayout()
        self.small_only = QCheckBox("Small parts only (lk / preloader / …)")
        self.small_only.stateChanged.connect(self._apply_filter)
        trow.addWidget(self.small_only)
        trow.addStretch(1)
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText("filter by name…")
        self.filter_edit.setMaximumWidth(200)
        self.filter_edit.textChanged.connect(self._apply_filter)
        trow.addWidget(self.filter_edit)
        self.all_btn = QPushButton("Select all")
        self.all_btn.clicked.connect(lambda: self._check_visible(True))
        self.none_btn = QPushButton("None")
        self.none_btn.clicked.connect(lambda: self._check_visible(False))
        trow.addWidget(self.all_btn)
        trow.addWidget(self.none_btn)
        outer.addLayout(trow)

        # Table
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["", "Partition", "FILE_ID", "Size", "Source", "Progress"])
        self.table.horizontalHeaderItem(3).setToolTip(
            "Before pulling: the body size only. A large image is the body plus a "
            "4 MiB footer from the encrypted header; the final size shows after the pull.")
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.NoSelection)
        self.table.setAlternatingRowColors(True)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(C_SEL, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(C_NAME, QHeaderView.Stretch)
        hh.setSectionResizeMode(C_ID, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(C_SIZE, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(C_SRC, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(C_PROG, QHeaderView.Fixed)
        self.table.setColumnWidth(C_PROG, 170)

        # Community firmware database view (toggled in via the Firmware button).
        self.db_table = QTableWidget(0, 6)
        self.db_table.setHorizontalHeaderLabels(
            ["CUREF / MODEL", "Version", "Date", "Size", "Mode", "SW ver"])
        self.db_table.verticalHeader().setVisible(False)
        self.db_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.db_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.db_table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.db_table.setAlternatingRowColors(True)
        self.db_table.setSortingEnabled(True)
        dh = self.db_table.horizontalHeader()
        dh.setSectionResizeMode(0, QHeaderView.Stretch)
        for i in range(1, 6):
            dh.setSectionResizeMode(i, QHeaderView.ResizeToContents)
        self.db_table.itemDoubleClicked.connect(self._on_db_row_activated)

        # Stack: page 0 = partition list, page 1 = firmware database.
        self.center_stack = QStackedWidget()
        self.center_stack.addWidget(self.table)
        self.center_stack.addWidget(self.db_table)
        outer.addWidget(self.center_stack, 1)

        # Output row
        orow = QHBoxLayout()
        orow.addWidget(QLabel("Output:"))
        self.out_edit = QLineEdit()
        self.out_edit.setPlaceholderText("pkg_<curef>  (chosen automatically)")
        orow.addWidget(self.out_edit, 1)
        self.browse_btn = QPushButton("Browse…")
        self.browse_btn.clicked.connect(self.on_browse)
        orow.addWidget(self.browse_btn)
        orow.addWidget(QLabel("Parallel:"))
        self.parallel_spin = QSpinBox()
        self.parallel_spin.setRange(1, 8)
        self.parallel_spin.setValue(3)
        self.parallel_spin.setToolTip("How many partitions to download at once.")
        orow.addWidget(self.parallel_spin)
        self.verify_chk = QCheckBox("Verify SHA-1")
        self.verify_chk.setChecked(True)
        orow.addWidget(self.verify_chk)
        outer.addLayout(orow)

        # Action row
        arow = QHBoxLayout()
        self.pull_btn = QPushButton("Pull selected ▾")
        self.pull_btn.setObjectName("primary")
        self.pull_btn.clicked.connect(self.on_pull)
        self.pull_btn.setEnabled(False)
        arow.addWidget(self.pull_btn)
        self.cancel_btn = QPushButton("Cancel")
        self.cancel_btn.clicked.connect(self.on_cancel)
        self.cancel_btn.setEnabled(False)
        arow.addWidget(self.cancel_btn)
        self.pack_btn = QPushButton("⚡ Make flashable")
        self.pack_btn.setToolTip("Rename to real partition names + write an "
                                 "SP Flash Tool scatter.txt.")
        self.pack_btn.clicked.connect(self.on_pack)
        self.pack_btn.setEnabled(False)
        arow.addWidget(self.pack_btn)
        self.open_btn = QPushButton("Open folder")
        self.open_btn.clicked.connect(self.on_open_folder)
        self.open_btn.setEnabled(False)
        arow.addWidget(self.open_btn)
        self.db_btn = QPushButton("🔥 Firmware (Auto-updated)")
        self.db_btn.setToolTip("Browse the community firmware database — every "
                               "device/build the tool has learned about. Grows on its own.")
        self.db_btn.setCheckable(True)
        self.db_btn.toggled.connect(self._toggle_database)
        arow.addWidget(self.db_btn)
        self.verify_btn = QPushButton("🔒 Verify…")
        self.verify_btn.setToolTip("Check an APK / signed package's signature, or "
                                   "inspect the signing certificates in a firmware "
                                   "blob. Proves authenticity — it cannot sign anything.")
        self.verify_btn.clicked.connect(self.on_verify)
        arow.addWidget(self.verify_btn)
        arow.addStretch(1)
        self.overall = QProgressBar()
        self.overall.setMaximumWidth(240)
        self.overall.setTextVisible(True)
        self.overall.setFormat("%v / %m")
        arow.addWidget(self.overall)
        outer.addLayout(arow)

        # Status + log
        self.status_lbl = QLabel("Ready.")
        self.status_lbl.setObjectName("status")
        outer.addWidget(self.status_lbl)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumHeight(150)
        self.log.setObjectName("log")
        outer.addWidget(self.log)

        # Community sharing (opt-out) footer
        frow = QHBoxLayout()
        self.share_chk = QCheckBox("Share anonymous device IDs and error reports (public) to improve tcl-fw")
        self.share_chk.setChecked(sharing.is_enabled())
        self.share_chk.setToolTip("Opt-out. Shares only device/firmware identifiers — "
                                  "no IMEI, no IP, no account.")
        self.share_chk.toggled.connect(self._on_share_toggled)
        frow.addWidget(self.share_chk)
        about = QLabel('<a href="#">what\'s shared?</a>')
        about.linkActivated.connect(
            lambda: QDesktopServices.openUrl(QUrl(sharing.server_url() + "/about")))
        frow.addWidget(about)
        frow.addStretch()
        outer.addLayout(frow)

        self._log(f"tcl-fw {__version__} · universal header key {key_hex()}")
        self._log(CREDIT)

        # First-run disclosure, shown once after the window is up.
        QTimer.singleShot(0, self._maybe_show_sharing_notice)
        # Grow the device list from the community server (background, throttled).
        templates.autosync_if_due()

    # ── helpers ───────────────────────────────────────────────────────────
    def _log(self, msg: str) -> None:
        self.log.appendPlainText(msg)

    def _status(self, msg: str) -> None:
        self.status_lbl.setText(msg)

    def _on_share_toggled(self, checked: bool) -> None:
        sharing.set_enabled(checked)
        self._log(f"Community device sharing turned {'ON' if checked else 'OFF'}.")

    def _maybe_show_sharing_notice(self) -> None:
        """Show the opt-out disclosure once, letting the user turn it off here."""
        if not sharing.notice_pending():
            return
        box = QMessageBox(self)
        box.setWindowTitle("Community sharing")
        box.setTextFormat(Qt.RichText)
        box.setText(
            "<b>tcl-fw shares two things with a public community registry</b>, so the "
            "tool gets better for everyone:<br><br>"
            "<b>1. Device IDs it looks up</b> — curef, firmware version, mode, resolved "
            "build, the device model name (a read-only build property, the same on "
            "every unit of that model), and the tcl-fw version. This grows the "
            "built-in device list automatically.<br><br>"
            "<b>2. New: anonymous error reports</b> — when a pull fails, a checksum "
            "doesn't match, or the app crashes: an error code, the error type, where "
            "in tcl-fw it happened (module:function:line), the tcl-fw / Python / OS "
            "version, and the device IDs above. <b>Never</b> the error message, file "
            "paths, folder names or your username. This lets bugs get fixed between "
            "the maintainer's occasional working sessions instead of lingering.<br><br>"
            "<b>Not shared:</b> no IMEI or serial, no IP, no account, no location — "
            "nothing that identifies you or your phone. Everything recorded is public "
            "(<i>/api/curefs</i> and <i>/api/errors</i> on the registry).<br><br>"
            "It's on by default. You can turn it off now or any time from the "
            "checkbox at the bottom of the window."
        )
        keep = box.addButton("Keep sharing on", QMessageBox.AcceptRole)
        off = box.addButton("Turn it off", QMessageBox.RejectRole)
        box.setDefaultButton(keep)
        box.exec()
        if box.clickedButton() is off:
            self.share_chk.setChecked(False)   # triggers _on_share_toggled -> saves OFF
        else:
            sharing.set_enabled(True)
        sharing.mark_notice_shown()

    # ── firmware database view ────────────────────────────────────────────
    def _toggle_database(self, on: bool) -> None:
        self.center_stack.setCurrentIndex(1 if on else 0)
        self.db_btn.setText("← Back to partitions" if on else "🔥 Firmware (Auto-updated)")
        if on:
            self._load_database()

    def _load_database(self) -> None:
        self.db_table.setRowCount(0)
        self._status("Loading the community firmware database…")
        self._db_worker = DbFetchWorker()
        self._db_worker.loaded.connect(self._fill_db_table)
        self._db_worker.start()

    def _fill_db_table(self, rows: list) -> None:
        names = {}
        try:
            for t in templates.load():
                nm = devices.friendly_name(t.curef, t.name)
                if nm:
                    names[t.curef] = nm
            for cu, d in devices.catalog().items():
                names.setdefault(cu, d.name)
        except Exception:
            pass
        self.db_table.setSortingEnabled(False)
        self.db_table.setRowCount(len(rows))
        for i, r in enumerate(rows):
            # Local curated/synced name first, then whatever the server knows,
            # then friendly_name's fallback (sibling variant, else model code) —
            # so the database view never shows a bare curef while the CLI does.
            nm = devices.friendly_name(
                r["curef"], names.get(r["curef"]) or r.get("name") or "")
            label = f"{r['curef']}   ·   {nm}" if nm else r["curef"]
            mode_raw = str(r.get("mode") or "")
            mode_txt = {"2": "OTA (2)", "4": "FULL (4)"}.get(mode_raw, mode_raw or "—")
            cells = [label, r.get("tv") or "—", r.get("date") or "—",
                     _human_size(r.get("size")), mode_txt,
                     r.get("svn") or "—"]
            for c, v in enumerate(cells):
                item = QTableWidgetItem(v)
                if c == 0:  # stash the raw curef + mode for row activation
                    item.setData(Qt.UserRole, (r["curef"], mode_raw))
                self.db_table.setItem(i, c, item)
        self.db_table.setSortingEnabled(True)
        self._status(f"Firmware database: {len(rows)} build(s) known. "
                     "Double-click a row to load that device.")

    def _on_db_row_activated(self, item) -> None:
        first = self.db_table.item(item.row(), 0)
        data = first.data(Qt.UserRole) if first else None
        if not data:
            return
        curef, mode_raw = data
        self.curef_box.setEditText(curef)
        if mode_raw in ("2", "4"):
            idx = self.mode_box.findData(int(mode_raw))
            if idx >= 0:
                self.mode_box.setCurrentIndex(idx)
        self.db_btn.setChecked(False)   # flip back to the partition view
        self.on_load()

    def _on_curef_picked(self, index: int) -> None:
        """When a validated template is chosen, preselect the mode it serves."""
        mode = self._tpl_mode.get(self.curef_box.itemData(index))
        if mode is not None:
            i = self.mode_box.findData(mode)
            if i >= 0:
                self.mode_box.setCurrentIndex(i)

    def _current_curef(self) -> str:
        idx = self.curef_box.currentIndex()
        text = self.curef_box.currentText().strip()
        # If the user picked a catalog entry, its data holds the bare curef.
        if idx >= 0 and self.curef_box.itemText(idx) == text:
            return self.curef_box.itemData(idx) or text
        # Editable text may be "CUREF   ·   Name"; keep the leading token.
        return text.split("·")[0].strip().split()[0] if text else ""

    def _set_busy(self, busy: bool) -> None:
        self.load_btn.setEnabled(not busy)
        self.detect_btn.setEnabled(not busy)
        self.pull_btn.setEnabled(not busy and self._plan is not None)

    # ── detect ────────────────────────────────────────────────────────────
    def on_detect(self) -> None:
        self._status("Probing for a connected phone…")
        self._set_busy(True)
        self._detect_worker = DetectWorker()
        self._detect_worker.found.connect(self._on_detected)
        self._detect_worker.failed.connect(self._on_detect_failed)
        self._detect_worker.finished.connect(lambda: self._set_busy(False))
        self._detect_worker.start()

    def _on_detected(self, dev) -> None:
        self.curef_box.setEditText(dev.curef)
        self._detected_curef = dev.curef
        self._detected_fv = dev.fv
        if dev.fv:
            self.fv_edit.setText(dev.fv)
        fv_note = f", fv {dev.fv}" if dev.fv else ""
        self._log(f"Detected {dev.name or dev.model or dev.serial} → curef {dev.curef}{fv_note}")
        self._status(f"Detected {dev.curef} — click Load.")

    def _on_detect_failed(self, msg: str) -> None:
        self._log(f"detect: {msg}")
        self._status("No phone detected.")

    # ── load ──────────────────────────────────────────────────────────────
    def on_load(self) -> None:
        curef = self._current_curef()
        if not curef:
            QMessageBox.warning(self, "No device", "Enter or pick a curef first.")
            return
        if self._name_worker:
            self._name_worker.cancel()
        self.table.setRowCount(0)
        self._row_of.clear()
        self._entry_of.clear()
        self._info = self._plan = None
        self.pull_btn.setEnabled(False)
        self.open_btn.setEnabled(False)
        self._set_busy(True)
        self._status("Loading…")
        self._log(f"Loading {curef} …")

        # fv for OTA (mode 2): a value typed into the FV box wins; otherwise the
        # auto-detected fv, but only if it still belongs to the curef shown.
        typed_fv = self.fv_edit.text().strip()
        if typed_fv:
            fv = typed_fv
        elif curef == self._detected_curef and self._detected_fv:
            fv = self._detected_fv
        else:
            fv = "000000"
        self._load_worker = LoadWorker(curef, mode=self.mode_box.currentData(), fv=fv)
        self._load_worker.status.connect(self._status)
        self._load_worker.loaded.connect(self._on_loaded)
        self._load_worker.failed.connect(self._on_load_failed)
        self._load_worker.finished.connect(lambda: self._set_busy(False))
        self._load_worker.start()

    def _on_load_failed(self, msg: str) -> None:
        self._log(f"load failed: {msg}")
        self._status("Load failed.")
        QMessageBox.critical(self, "Load failed", msg)

    def _on_loaded(self, curef: str, info: DownloadInfo, plan: PullPlan) -> None:
        self._info = info
        self._plan = plan
        known = devices.lookup(curef)
        small = sum(1 for f in info.files if plan.sizes.get(f.file_id, -1) == 0)
        self.info_lbl.setText(
            f"{curef}   tv={info.tv}  fw_id={info.fw_id}   ·   "
            f"{len(info.files)} parts ({small} small / {len(info.files)-small} body)"
            + (f"   ·   {known.name}" if known and known.name else ""))
        # Keep Output pointed at the device being loaded. Refresh it when it's
        # empty or still holds a name we chose — but never clobber a path the
        # user typed themselves. (Without this, loading a second device left the
        # first device's folder in the box, so its files landed in the wrong pkg.)
        cur = self.out_edit.text().strip()
        if not cur or cur == self._auto_outdir:
            auto = f"pkg_{curef.replace('/', '_')}"
            self.out_edit.setText(auto)
            self._auto_outdir = auto

        # Populate, largest body first (small parts sink to the bottom).
        ordered = sorted(info.files, key=lambda x: -(plan.sizes.get(x.file_id, -1)))
        self.table.setRowCount(len(ordered))
        for row, f in enumerate(ordered):
            bs = plan.sizes.get(f.file_id, -1)
            is_small = bs == 0                     # bs < 0 == the probe failed
            name = plan.names.get(f.file_id) or plan.guessed.get(f.file_id) or (
                "«in encrypted header»" if is_small
                else "«gone from TCL's CDN»" if bs == fota.BODY_GONE
                else "«probe failed»" if bs < 0 else f"‹{f.file_id}›")

            sel = QTableWidgetItem()
            sel.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled)
            sel.setCheckState(Qt.Checked)
            self.table.setItem(row, C_SEL, sel)

            self.table.setItem(row, C_NAME, QTableWidgetItem(name))
            self.table.setItem(row, C_ID, QTableWidgetItem(f.file_id))
            size_item = QTableWidgetItem(human_size(bs))
            size_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self.table.setItem(row, C_SIZE, size_item)
            src = QTableWidgetItem("header ⭑" if is_small
                                   else "?" if bs < 0 else "body")
            self.table.setItem(row, C_SRC, src)

            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(0)
            bar.setTextVisible(True)
            bar.setFormat("")
            self.table.setCellWidget(row, C_PROG, bar)

            self._row_of[f.file_id] = row
            self._entry_of[f.file_id] = f

        self.pull_btn.setEnabled(True)
        self._status(f"Loaded {len(ordered)} parts. Tick what you want, then Pull.")
        self._log(f"Loaded {len(ordered)} parts for {curef} (tv={info.tv} fw_id={info.fw_id}).")
        self._apply_filter()

        # Fill real names for unnamed body parts in the background (non-blocking).
        unnamed = [f for f in ordered
                   if plan.sizes.get(f.file_id, -1) > 0 and not plan.names.get(f.file_id)]
        if unnamed:
            self._name_worker = NameProbeWorker(plan, unnamed)
            self._name_worker.name_resolved.connect(self._on_name_resolved)
            self._name_worker.start()

    def _on_name_resolved(self, file_id: str, name: str) -> None:
        # Cache on the plan so pull_one reuses it (no second probe), and show
        # it. This goes in `guessed`, NOT `names`: `names` means "the server
        # told us", and once a guess lands there nothing can tell them apart.
        if self._plan:
            self._plan.guessed[file_id] = name
        row = self._row_of.get(file_id)
        if row is not None:
            self.table.item(row, C_NAME).setText(name)

    # ── table filtering / selection ───────────────────────────────────────
    def _apply_filter(self, *_: object) -> None:
        needle = self.filter_edit.text().strip().lower()
        small_only = self.small_only.isChecked()
        for fid, row in self._row_of.items():
            is_small = self._plan.sizes.get(fid, -1) == 0 if self._plan else False
            name = self.table.item(row, C_NAME).text().lower()
            # bool(): with an empty filter `needle and ...` is "", which recent
            # PySide6 rejects - and the exception aborted _on_loaded before the
            # background name probe started.
            hide = bool((small_only and not is_small) or (needle and needle not in name))
            self.table.setRowHidden(row, hide)

    def _check_visible(self, checked: bool) -> None:
        state = Qt.Checked if checked else Qt.Unchecked
        for row in self._row_of.values():
            if not self.table.isRowHidden(row):
                self.table.item(row, C_SEL).setCheckState(state)

    def _selected_entries(self) -> list[FileEntry]:
        out = []
        for fid, row in self._row_of.items():
            if self.table.isRowHidden(row):
                continue
            if self.table.item(row, C_SEL).checkState() == Qt.Checked:
                out.append(self._entry_of[fid])
        return out

    # ── pull ──────────────────────────────────────────────────────────────
    def on_pull(self) -> None:
        if not self._plan:
            return
        files = self._selected_entries()
        if not files:
            QMessageBox.information(self, "Nothing selected",
                                    "Tick at least one partition to pull.")
            return
        outdir = self.out_edit.text().strip() or f"pkg_{self._info.curef.replace('/', '_')}"
        self.out_edit.setText(outdir)
        self._last_outdir = os.path.abspath(outdir)
        try:
            os.makedirs(outdir, exist_ok=True)
        except OSError:
            pass                              # PullWorker explains this one
        low = puller.space_warning(self._plan, files, outdir)
        if low and QMessageBox.question(
                self, "Not enough disk space",
                low + "\n\nFiles that don't fit will fail. Pull anyway?") != QMessageBox.Yes:
            return

        self.overall.setRange(0, len(files))
        self.overall.setValue(0)
        self._done_count = 0
        for f in files:                       # reset visible bars
            bar = self.table.cellWidget(self._row_of[f.file_id], C_PROG)
            if bar:
                bar.setValue(0)
                bar.setFormat("")
        self._set_busy(True)
        self.pull_btn.setEnabled(False)
        self.cancel_btn.setEnabled(True)
        self.open_btn.setEnabled(False)
        conc = self.parallel_spin.value()
        self._status(f"Pulling {len(files)} parts → {outdir}/  ({conc} at a time)…")
        self._log(f"Pull started: {len(files)} parts → {outdir}/  (parallel={conc})")

        self._pull_worker = PullWorker(
            self._plan, files, outdir, verify=self.verify_chk.isChecked(),
            concurrency=conc)
        self._pull_worker.file_started.connect(self._on_file_started)
        self._pull_worker.file_progress.connect(self._on_file_progress)
        self._pull_worker.file_done.connect(self._on_file_done)
        self._pull_worker.finished_all.connect(self._on_pull_finished)
        self._pull_worker.failed.connect(self._on_pull_failed)
        self._pull_worker.start()

    def _on_file_started(self, fid: str, name: str, total: int) -> None:
        row = self._row_of.get(fid)
        if row is None:
            return
        self.table.item(row, C_NAME).setText(name)
        bar = self.table.cellWidget(row, C_PROG)
        if bar:
            if total > 0:
                bar.setRange(0, 100)
                bar.setFormat("%p%")
            else:
                bar.setRange(0, 0)           # busy/indeterminate for headers
                bar.setFormat("decrypt…")

    def _on_file_progress(self, fid: str, got: int, total: int) -> None:
        row = self._row_of.get(fid)
        if row is None or total <= 0:
            return
        bar = self.table.cellWidget(row, C_PROG)
        if bar:
            if bar.maximum() == 0:
                bar.setRange(0, 100)
            bar.setValue(int(got * 100 / total))

    def _on_file_done(self, res: PartResult) -> None:
        row = self._row_of.get(res.file_id)
        self._done_count += 1
        self.overall.setValue(self._done_count)
        if row is not None:
            self.table.item(row, C_NAME).setText(res.name)
            self.table.item(row, C_SIZE).setText(human_size(res.size))
            bar = self.table.cellWidget(row, C_PROG)
            if bar:
                bar.setRange(0, 100)
                if res.error:
                    bar.setValue(0)
                    bar.setFormat("error")
                else:
                    bar.setValue(100)
                    # verified=None means nothing proved the bytes: say so.
                    bar.setFormat("done ✓" if res.verified else "done · unverified")
        tag = "DEC " if res.kind == "header" else "BODY"
        if res.error:
            self._log(f"  ✗ {res.name}: {res.error}")
        else:
            v = " ✓" if res.verified else "  (unverified)"
            self._log(f"  {tag} {res.name}  {res.size:,} B{v}")

    def _on_pull_finished(self, results: list, mpath: str) -> None:
        self._set_busy(False)
        self.cancel_btn.setEnabled(False)
        self.pull_btn.setEnabled(True)
        self.open_btn.setEnabled(True)
        self.pack_btn.setEnabled(True)
        ok = sum(1 for r in results if not r.error)
        dec = sum(1 for r in results if r.kind == "header" and not r.error)
        self._status(f"Done — {ok}/{len(results)} parts written ({dec} decrypted). "
                     f"manifest.json saved.")
        self._log(f"Finished: {ok}/{len(results)} OK, {dec} decrypted. Manifest: {mpath}")
        # One anonymous report per pull if anything went wrong (codes + counts
        # only; nothing is sent when every file verified cleanly).
        if self._info:
            reporting.report_pull(results, self._info.curef, self._info.tv,
                                  self._info.fw_id)
        # Never let a failure, a name clash, or an unproven image pass quietly.
        good = [r for r in results if not r.error]
        unver = [r for r in good if r.verified is None]
        bad = [r for r in results if r.error]
        clash = [r for r in results if getattr(r, "collided", False)]
        if good and not unver:
            self._log(f"  All {len(good)} images verified byte-for-byte against TCL's checksums.")
        notes = []
        if bad:
            notes.append(f"{len(bad)} part(s) failed or were rejected - the package is "
                         "incomplete:\n  " + "\n  ".join(f"{r.name}: {r.error}" for r in bad))
        if unver:
            notes.append(f"{len(unver)} image(s) could not be verified against the "
                         "server's checksums:\n  " + "\n  ".join(r.name for r in unver)
                         + "\nThey may be correct, but nothing proved it.")
        if clash:
            notes.append(f"{len(clash)} file(s) resolved to a name another file already "
                         "claimed and were suffixed with their FILE_ID:\n  "
                         + "\n  ".join(r.name for r in clash)
                         + "\nAt most one of each pair is really that partition.")
        if notes:
            for n in notes:
                self._log("  ! " + n.replace("\n", "\n    "))
            QMessageBox.warning(self, "Check before flashing", "\n\n".join(notes))

    def _on_pull_failed(self, msg: str) -> None:
        self._set_busy(False)
        self.cancel_btn.setEnabled(False)
        self.pull_btn.setEnabled(True)
        self._log(f"pull failed: {msg}")
        self._status("Pull failed.")
        QMessageBox.critical(self, "Pull failed", msg)

    def on_cancel(self) -> None:
        if self._pull_worker:
            self._pull_worker.cancel()
            self._status("Cancelling after the current part…")
            self._log("Cancel requested.")

    # ── misc actions ──────────────────────────────────────────────────────
    def on_browse(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Choose output folder")
        if d:
            self.out_edit.setText(d)

    def on_verify(self) -> None:
        from tcl_fw import signing
        if not signing.AVAILABLE:
            QMessageBox.information(self, "Verify", signing.MISSING_MSG)
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Verify a package or inspect its certificates", "",
            "Packages & certs (*.apk *.zip *.pem *.der *.x509 *.crt);;All files (*)")
        if not path:
            return
        self.verify_btn.setEnabled(False)
        self._status(f"Verifying {os.path.basename(path)} …")
        self._verify_worker = VerifyWorker(path)
        self._verify_worker.done.connect(self._on_verify_done)
        self._verify_worker.finished.connect(lambda: self.verify_btn.setEnabled(True))
        self._verify_worker.start()

    def _on_verify_done(self, report: str, ok: bool) -> None:
        self._log(report)
        self._status("Verified." if ok else "Verification failed / see log.")
        box = QMessageBox(self)
        box.setWindowTitle("Signature verification")
        box.setIcon(QMessageBox.Information if ok else QMessageBox.Warning)
        box.setText(report)
        box.exec()

    def on_pack(self) -> None:
        outdir = getattr(self, "_last_outdir", None) or self.out_edit.text().strip()
        if not outdir or not os.path.isdir(outdir):
            QMessageBox.information(self, "No folder",
                                    "Pull a package first (or set the output folder).")
            return
        self.pack_btn.setEnabled(False)
        self._status("Making flashable — mapping partitions + writing scatter…")
        self._log(f"Pack: {outdir}")
        self._pack_worker = PackWorker(outdir)
        self._pack_worker.done.connect(self._on_packed)
        self._pack_worker.failed.connect(self._on_pack_failed)
        self._pack_worker.finished.connect(lambda: self.pack_btn.setEnabled(True))
        self._pack_worker.start()

    def _on_packed(self, result) -> None:
        conf = [m for m in result.matches if m.part and m.confidence >= 0.7]
        low = [m for m in result.matches if m.part and m.confidence < 0.7]
        for m in sorted(conf, key=lambda x: -x.probe.size):
            self._log(f"  {m.probe.fname}  →  {m.new_name}  [{m.confidence:.2f} {m.how}]")
        if low:
            self._log(f"  {len(low)} low-confidence left as-is (verify): "
                      + ", ".join(f"{m.probe.fname}~{m.part.file_name}" for m in low))
        scat = os.path.basename(result.scatter_path or "scatter.txt")
        moved = sum(1 for m in conf if m.new_name and m.new_name != m.probe.fname)
        self._status(f"Flashable: {len(conf)} partitions mapped ({moved} renamed), "
                     f"wrote {scat}. Load it in SP Flash Tool / mtkclient (newer "
                     f"devices also need a signed DA, which TCL doesn't serve).")
        self._log(f"  scatter → {scat}")

    def _on_pack_failed(self, msg: str) -> None:
        self._log(f"pack: {msg}")
        self._status("Make flashable failed.")
        QMessageBox.warning(self, "Make flashable", msg)

    def on_open_folder(self) -> None:
        path = getattr(self, "_last_outdir", None) or self.out_edit.text().strip()
        if path and os.path.isdir(path):
            QDesktopServices.openUrl(QUrl.fromLocalFile(os.path.abspath(path)))

    def closeEvent(self, event) -> None:
        """Cancel and let running workers unwind so Qt doesn't kill live threads."""
        for w in (self._name_worker, self._pull_worker, self._pack_worker):
            if w and w.isRunning():
                if hasattr(w, "cancel"):
                    w.cancel()
                w.wait(3000)
        super().closeEvent(event)
