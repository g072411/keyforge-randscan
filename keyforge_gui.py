#!/usr/bin/env python3
"""keyforge 桌面客户端（PySide6 / Qt Widgets 原生窗口，无浏览器、无本地端口）。

    python keyforge_gui.py

三个页签：
  1) 密钥搜索  —— 区间扫描 / 公钥 BSGS / 脑钱包 / 模板，四种模式共用一套任务引擎
  2) 地址派生  —— 私钥 → 公钥 → 各链地址（只读展示，可复制/保存）
  3) 难度估算  —— 2^bits 在不同算力下的线性扫描与 BSGS 耗时

所有计算在本机进程内完成，不联网、不查余额、不连节点。
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtCore import Qt, QTimer, QSize
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QFileDialog, QFormLayout,
    QFrame, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSpinBox,
    QSplitter, QStackedWidget, QTabWidget, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget, QScrollArea,
)

from keyforge import api

ACCENT = "#2563eb"
MONO = "Consolas"

_QSS_BASE = """
QWidget { font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif; font-size: 13px; color: #1f2937; }
QMainWindow, #Root { background: #f4f6fa; }
#Header { background: #ffffff; border-bottom: 1px solid #e5e7eb; }
#Title { font-size: 19px; font-weight: 600; color: #0f172a; }
#Subtitle { color: #6b7280; font-size: 12px; }
#InfoChip { color: #475569; background: #eef2f7; border: 1px solid #e2e8f0;
            border-radius: 10px; padding: 2px 10px; font-size: 12px; }
QGroupBox { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 10px;
            margin-top: 12px; padding: 12px 12px 12px 12px; font-weight: 600; }
QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left;
                   left: 12px; padding: 0 5px; color: #334155; }
QLineEdit, QPlainTextEdit, QSpinBox, QComboBox {
    background: #ffffff; border: 1px solid #d5dbe3; border-radius: 7px; padding: 5px 8px;
    selection-background-color: #bfdbfe; selection-color: #0f172a; }
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border: 1px solid #2563eb; }
QLineEdit:disabled, QPlainTextEdit:disabled, QSpinBox:disabled, QComboBox:disabled {
    background: #f8fafc; color: #94a3b8; }
QComboBox::drop-down { subcontrol-origin: padding; subcontrol-position: center right;
    border: none; width: 18px; }
QComboBox::down-arrow { image: url("@ARROW_DOWN@"); width: 10px; height: 6px; margin-right: 6px; }
QSpinBox::up-button { subcontrol-origin: border; subcontrol-position: top right;
    width: 16px; border: none; border-left: 1px solid #e8edf3; background: #f8fafc;
    border-top-right-radius: 6px; }
QSpinBox::down-button { subcontrol-origin: border; subcontrol-position: bottom right;
    width: 16px; border: none; border-left: 1px solid #e8edf3; background: #f8fafc;
    border-bottom-right-radius: 6px; }
QSpinBox::up-button:hover, QSpinBox::down-button:hover { background: #eef2f7; }
QSpinBox::up-arrow { image: url("@ARROW_UP@"); width: 9px; height: 5px; }
QSpinBox::down-arrow { image: url("@ARROW_DOWN@"); width: 9px; height: 5px; }
QComboBox QAbstractItemView { background: #ffffff; border: 1px solid #d5dbe3;
    selection-background-color: #eff6ff; selection-color: #1d4ed8; outline: none; }
QPushButton { background: #ffffff; border: 1px solid #d5dbe3; border-radius: 7px;
              padding: 6px 14px; color: #334155; }
QPushButton:hover { background: #f1f5f9; }
QPushButton:pressed { background: #e2e8f0; }
QPushButton:disabled { color: #a8b3c2; background: #f8fafc; border-color: #e8edf3; }
QPushButton#Primary { background: #2563eb; border-color: #2563eb; color: #ffffff; font-weight: 600; }
QPushButton#Primary:hover { background: #1d4ed8; border-color: #1d4ed8; }
QPushButton#Primary:pressed { background: #1e40af; }
QPushButton#Primary:disabled { background: #a9c6f8; border-color: #a9c6f8; color: #f8fbff; }
QPushButton#Danger { color: #b91c1c; border-color: #f3b4b4; }
QPushButton#Danger:hover { background: #fef2f2; }
QProgressBar { background: #e6eaf1; border: none; border-radius: 8px; min-height: 20px;
               max-height: 20px; text-align: center; color: #1e3a8a; font-size: 11px; }
QProgressBar::chunk { background: #2563eb; border-radius: 6px; }
QTableWidget { background: #ffffff; border: 1px solid #e5e7eb; border-radius: 10px;
               gridline-color: #f1f5f9; alternate-background-color: #fbfcfe; }
QTableWidget::item { padding: 4px 6px; }
QTableWidget::item:selected { background: #e0ecff; color: #0f172a; }
QHeaderView::section { background: #f8fafc; border: none; border-bottom: 1px solid #e5e7eb;
                       padding: 5px 6px; font-weight: 600; color: #475569; }
QTabWidget::pane { border: none; background: transparent; }
QTabBar::tab { background: transparent; padding: 9px 20px; color: #64748b;
               border-bottom: 2px solid transparent; margin-right: 2px; }
QTabBar::tab:hover { color: #1d4ed8; }
QTabBar::tab:selected { color: #2563eb; border-bottom: 2px solid #2563eb; font-weight: 600; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: #cbd5e1; border-radius: 5px; min-height: 24px; }
QScrollBar::handle:vertical:hover { background: #94a3b8; }
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: #cbd5e1; border-radius: 5px; min-width: 24px; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
QStatusBar { background: #ffffff; border-top: 1px solid #e5e7eb; color: #64748b; }
QToolTip { background: #111827; color: #f9fafb; border: none; padding: 4px 7px; border-radius: 4px; }
QSplitter::handle { background: transparent; }
"""

_ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")


def _asset(name: str) -> str:
    return os.path.join(_ASSETS, name).replace("\\", "/")


QSS = (_QSS_BASE.replace("@ARROW_DOWN@", _asset("arrow_down.svg"))
                .replace("@ARROW_UP@", _asset("arrow_up.svg")))


# ----------------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------------
def mono_font(size: int = 10) -> QFont:
    f = QFont(MONO)
    f.setStyleHint(QFont.Monospace)
    f.setPointSize(size)
    return f


def fmt_count(n: float) -> str:
    n = float(n)
    for unit, div in (("G", 1e9), ("M", 1e6), ("k", 1e3)):
        if abs(n) >= div:
            return f"{n / div:.2f}{unit}"
    return f"{n:.0f}"


def make_icon() -> QIcon:
    pm = QPixmap(64, 64)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    p.setBrush(QColor(ACCENT))
    p.setPen(Qt.NoPen)
    p.drawRoundedRect(0, 0, 64, 64, 14, 14)
    p.setPen(QColor("#ffffff"))
    f = QFont("Segoe UI", 26, QFont.Bold)
    p.setFont(f)
    p.drawText(pm.rect(), Qt.AlignCenter, "KF")
    p.end()
    return QIcon(pm)


def hint(text: str) -> QLabel:
    lb = QLabel(text)
    lb.setWordWrap(True)
    lb.setStyleSheet("color:#6b7280;font-size:12px;font-weight:400;")
    return lb


# ----------------------------------------------------------------------------
# Page 1: search
# ----------------------------------------------------------------------------
class SearchPage(QWidget):
    MODES = [("scan", "区间扫描（地址 / 哈希目标）"),
             ("bsgs", "公钥 BSGS（裸公钥，√N）"),
             ("brain", "脑钱包（口令 → 私钥）"),
             ("template", "模板（部分已知私钥）"),
             ("randscan", "随机窗口扫描（裸公钥 · 不重复）")]
    PHASES = {"starting": "准备中", "scan": "线性扫描", "baby": "构建 baby 表",
              "giant": "Giant 步进", "brain": "脑钱包候选", "template": "模板候选",
              "window": "随机窗口"}

    def __init__(self, info: dict, parent=None):
        super().__init__(parent)
        self.cpus = int(info.get("cpus") or os.cpu_count() or 1)
        self.rules = info.get("rules") or ["sha256"]
        self.job_id = None
        self.shown = 0
        self.last_log = 0

        self.timer = QTimer(self)
        self.timer.setInterval(120)
        self.timer.timeout.connect(self._tick)

        self._build()
        self._apply_mode(0)
        self._demo = None

    # -- layout -------------------------------------------------------------
    def _build(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 12)
        root.setSpacing(14)

        split = QSplitter(Qt.Horizontal)
        split.setChildrenCollapsible(False)
        root.addWidget(split)

        # ---------------- left: form ----------------
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(2, 4, 10, 4)
        lv.setSpacing(8)

        # mode + targets
        gb_target = QGroupBox("目标")
        tv = QVBoxLayout(gb_target)
        tv.setSpacing(8)

        mrow = QHBoxLayout()
        mrow.addWidget(QLabel("模式"))
        self.mode_combo = QComboBox()
        for _, label in self.MODES:
            self.mode_combo.addItem(label)
        self.mode_combo.currentIndexChanged.connect(self._apply_mode)
        mrow.addWidget(self.mode_combo, 1)
        tv.addLayout(mrow)

        self.targets = QPlainTextEdit()
        self.targets.setPlaceholderText(
            "每行一个目标，# 后为注释\n"
            "地址：BTC/ETH/TRON/LTC/DOGE/BCH\n"
            "裸公钥 hex 仅用于 BSGS 模式")
        self.targets.setFixedHeight(98)
        self.targets.setFont(mono_font(9))
        self.targets.textChanged.connect(self._schedule_parse)
        tv.addWidget(self.targets)

        self.parse_timer = QTimer(self)
        self.parse_timer.setSingleShot(True)
        self.parse_timer.setInterval(350)
        self.parse_timer.timeout.connect(self._parse_now)

        self.summary = QLabel("尚未填写目标")
        self.summary.setStyleSheet("color:#64748b;font-size:12px;font-weight:400;")
        self.summary.setWordWrap(True)
        tv.addWidget(self.summary)

        trow = QHBoxLayout()
        trow.addStretch(1)
        b_load = QPushButton("从文件载入")
        b_load.clicked.connect(self._load_file)
        b_demo = QPushButton("填入示例")
        b_demo.clicked.connect(self._fill_demo)
        trow.addWidget(b_load)
        trow.addWidget(b_demo)
        tv.addLayout(trow)
        lv.addWidget(gb_target)

        # range
        self.gb_range = QGroupBox("搜索范围")
        rf = QFormLayout(self.gb_range)
        rf.setLabelAlignment(Qt.AlignRight)
        rf.setSpacing(8)
        self.start = QLineEdit()
        self.start.setPlaceholderText("0x8000000000 / 2**39 / 549755813888")
        self.end = QLineEdit()
        self.end.setPlaceholderText("2**40 / 0x10000000000 / 2**256 = 扫到底")
        rf.addRow("起始", self.start)
        rf.addRow("结束", self.end)
        self.start.textChanged.connect(self._schedule_parse)
        self.end.textChanged.connect(self._schedule_parse)
        self.puzzle = QSpinBox()
        self.puzzle.setRange(0, 255)
        self.puzzle.setSpecialValueText("不使用（用上面的起止值）")
        self.puzzle.setToolTip("比特币谜题 #n 的区间为 [2^(n-1), 2^n)")
        rf.addRow("谜题 #", self.puzzle)
        lv.addWidget(self.gb_range)

        # mode-specific params
        self.params = QStackedWidget()
        self.params.setSizePolicy(self.params.sizePolicy())

        # scan
        p_scan = QGroupBox("扫描参数")
        sf = QFormLayout(p_scan)
        sf.setLabelAlignment(Qt.AlignRight)
        sf.setSpacing(8)
        self.chunk_bits = QSpinBox()
        self.chunk_bits.setRange(8, 22)
        self.chunk_bits.setValue(16)
        self.chunk_bits.setToolTip("每个子任务分到的键数 = 2^n；越大进程间通信越少，进度刷新越粗")
        sf.addRow("分块 2^n", self.chunk_bits)
        sf.addRow(hint("线性扫描复杂度 O(N)，是地址（哈希）目标唯一可行的方法。"))
        self.params.addWidget(p_scan)

        # bsgs
        p_bsgs = QGroupBox("BSGS 参数")
        bf = QFormLayout(p_bsgs)
        bf.setLabelAlignment(Qt.AlignRight)
        bf.setSpacing(8)
        self.m_bits = QSpinBox()
        self.m_bits.setRange(0, 26)
        self.m_bits.setSpecialValueText("自动")
        self.m_bits.setToolTip("baby 表大小 = 2^n；越大 giant step 越少，但建表越慢/越占内存")
        bf.addRow("baby 表 2^n", self.m_bits)
        bf.addRow(hint("只对裸公钥有效：P = kG 的离散对数，√N 复杂度，约 2^(bits/2) 步。"))
        self.params.addWidget(p_bsgs)

        # brain
        p_brain = QGroupBox("脑钱包参数")
        brv = QVBoxLayout(p_brain)
        brv.setSpacing(8)
        self.phrases = QPlainTextEdit()
        self.phrases.setFixedHeight(64)
        self.phrases.setFont(mono_font(9))
        self.phrases.setPlaceholderText("口令列表，每行一条（优先使用；留空则用下面的词表组合）")
        brv.addWidget(QLabel("口令列表"))
        brv.addWidget(self.phrases)
        self.words = QPlainTextEdit()
        self.words.setFixedHeight(64)
        self.words.setFont(mono_font(9))
        self.words.setPlaceholderText("词表，每行一个词（会按词数范围做排列组合）")
        brv.addWidget(QLabel("词表"))
        brv.addWidget(self.words)
        grid = QGridLayout()
        grid.setSpacing(8)
        grid.addWidget(QLabel("哈希规则"), 0, 0)
        self.rule = QComboBox()
        self.rule.addItems(self.rules)
        if "sha256" in self.rules:
            self.rule.setCurrentText("sha256")
        grid.addWidget(self.rule, 0, 1)
        grid.addWidget(QLabel("最少词数"), 1, 0)
        self.min_words = QSpinBox()
        self.min_words.setRange(1, 12)
        grid.addWidget(self.min_words, 1, 1)
        grid.addWidget(QLabel("最多词数"), 2, 0)
        self.max_words = QSpinBox()
        self.max_words.setRange(1, 12)
        self.max_words.setValue(3)
        grid.addWidget(self.max_words, 2, 1)
        grid.addWidget(QLabel("连接符"), 3, 0)
        self.sep = QLineEdit(" ")
        grid.addWidget(self.sep, 3, 1)
        brv.addLayout(grid)
        self.params.addWidget(p_brain)

        # template
        p_tpl = QGroupBox("模板参数")
        tf = QFormLayout(p_tpl)
        tf.setLabelAlignment(Qt.AlignRight)
        tf.setSpacing(8)
        self.pattern = QLineEdit()
        self.pattern.setFont(mono_font(9))
        self.pattern.setPlaceholderText("每个 ? 代表 1 个十六进制位，例如 0000...001234ab??")
        tf.addRow("模板", self.pattern)
        tf.addRow(hint("用于「部分私钥已知」场景：高位固定、低位不确定，? 最多 20 个。"))
        self.params.addWidget(p_tpl)

        # randscan
        p_win = QGroupBox("随机窗口参数")
        wf = QFormLayout(p_win)
        wf.setLabelAlignment(Qt.AlignRight)
        wf.setSpacing(8)
        self.window_size = QLineEdit("20万亿")
        self.window_size.setPlaceholderText("20万亿 / 2e13 / 20000000000000")
        self.window_size.setToolTip("每轮随机取出的连续密钥数量")
        self.window_size.textChanged.connect(self._schedule_parse)
        wf.addRow("窗口大小", self.window_size)
        self.win_rounds = QSpinBox()
        self.win_rounds.setRange(0, 1000000)
        self.win_rounds.setSpecialValueText("不限（扫到没得扫）")
        self.win_rounds.setToolTip("跑几轮；0 = 一直跑到区间内没有未扫过的空隙")
        wf.addRow("轮数", self.win_rounds)
        self.log_mode = QCheckBox("按位分层抽样（跨度远超窗口时必开）")
        self.log_mode.setChecked(True)
        self.log_mode.setToolTip(
            "均匀随机在超大跨度上只会抽到最高几位。\n"
            "开启后每个 2 的幂位段被选中的概率相同，2^47~n 这种范围才能真正铺开。")
        wf.addRow("", self.log_mode)
        self.ledger = QLabel("—")
        self.ledger.setStyleSheet("color:#475569;font-size:12px;font-weight:400;")
        self.ledger.setMinimumWidth(150)
        lrow = QHBoxLayout()
        lrow.setSpacing(6)
        lrow.addWidget(self.ledger, 1)
        b_clear = QPushButton("清空")
        b_clear.setFixedWidth(52)
        b_clear.setToolTip("清空该公钥的已排除记录（重新开始抽窗口）")
        b_clear.clicked.connect(self._clear_ledger)
        lrow.addWidget(b_clear)
        wf.addRow("账本", lrow)
        wf.addRow(hint("每轮随机取一段连续密钥做 BSGS；扫过的段记账，重启也不会再抽到。"))
        self.params.addWidget(p_win)

        lv.addWidget(self.params)

        # execution
        gb_run = QGroupBox("执行")
        ev = QFormLayout(gb_run)
        ev.setLabelAlignment(Qt.AlignRight)
        ev.setSpacing(8)
        self.workers = QSpinBox()
        self.workers.setRange(1, max(1, self.cpus))
        self.workers.setValue(self.cpus)
        ev.addRow("进程数", self.workers)
        self.backend = QComboBox()
        self.backend.addItems(["auto", "coincurve", "pure"])
        ev.addRow("后端", self.backend)
        self.compressed_only = QCheckBox("只匹配压缩公钥（速度约 3x）")
        self.compressed_only.setChecked(False)
        ev.addRow("", self.compressed_only)
        orow = QHBoxLayout()
        self.out = QLineEdit()
        self.out.setPlaceholderText("命中后追加写入的文件（可选）")
        b_out = QPushButton("…")
        b_out.setFixedWidth(34)
        b_out.clicked.connect(self._pick_out)
        orow.addWidget(self.out, 1)
        orow.addWidget(b_out)
        ev.addRow("输出文件", orow)
        lv.addWidget(gb_run)

        lv.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidget(left)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        # fixed footer: action buttons never scroll out of view
        holder = QWidget()
        hv = QVBoxLayout(holder)
        hv.setContentsMargins(0, 0, 0, 0)
        hv.setSpacing(8)
        hv.addWidget(scroll, 1)

        brow = QHBoxLayout()
        self.b_start = QPushButton("开始搜索")
        self.b_start.setObjectName("Primary")
        self.b_start.setMinimumHeight(36)
        self.b_start.clicked.connect(self._start)
        self.b_start.setShortcut("Ctrl+Return")
        self.b_start.setToolTip("Ctrl+Enter")
        self.b_stop = QPushButton("停止")
        self.b_stop.setObjectName("Danger")
        self.b_stop.setMinimumHeight(36)
        self.b_stop.setEnabled(False)
        self.b_stop.clicked.connect(self._stop)
        brow.addWidget(self.b_start, 2)
        brow.addWidget(self.b_stop, 1)
        hv.addLayout(brow)

        holder.setMinimumWidth(368)
        holder.setMaximumWidth(430)
        split.addWidget(holder)

        # ---------------- right: progress / results / log ----------------
        right = QWidget()
        rv = QVBoxLayout(right)
        rv.setContentsMargins(0, 0, 0, 0)
        rv.setSpacing(10)

        gb_prog = QGroupBox("进度")
        pv = QVBoxLayout(gb_prog)
        pv.setSpacing(8)
        prow = QHBoxLayout()
        prow.setSpacing(10)
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        self.pct = QLabel("0%")
        self.pct.setFixedWidth(44)
        self.pct.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.pct.setStyleSheet("color:#2563eb;font-size:12px;font-weight:600;")
        prow.addWidget(self.bar, 1)
        prow.addWidget(self.pct)
        pv.addLayout(prow)

        grid = QGridLayout()
        grid.setHorizontalSpacing(18)
        grid.setVerticalSpacing(6)
        for c in range(3):
            grid.setColumnStretch(c, 1)
        self.st_phase = self._stat(grid, 0, 0, "阶段", "空闲")
        self.st_done = self._stat(grid, 0, 1, "已处理", "0 / 0")
        self.st_rate = self._stat(grid, 0, 2, "速度", "—")
        self.st_time = self._stat(grid, 1, 0, "已用时", "—")
        self.st_eta = self._stat(grid, 1, 1, "预计剩余", "—")
        self.st_found = self._stat(grid, 1, 2, "命中", "0")
        pv.addLayout(grid)
        rv.addWidget(gb_prog)

        gb_res = QGroupBox("命中结果")
        resv = QVBoxLayout(gb_res)
        resv.setSpacing(8)
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["私钥 (hex)", "十进制", "WIF (压缩)", "匹配目标"])
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Interactive)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.horizontalHeader().setMinimumSectionSize(70)
        self.table.setColumnWidth(0, 214)
        self.table.setColumnWidth(1, 92)
        self.table.setColumnWidth(2, 172)
        self.table.setFont(mono_font(9))
        self.table.doubleClicked.connect(self._copy_row)
        resv.addWidget(self.table, 1)

        rrow = QHBoxLayout()
        self.res_hint = QLabel("双击一行复制私钥；命中即已可导入钱包")
        self.res_hint.setStyleSheet("color:#64748b;font-size:12px;font-weight:400;")
        rrow.addWidget(self.res_hint, 1)
        b_copy = QPushButton("复制所选")
        b_copy.clicked.connect(self._copy_selected)
        b_save = QPushButton("导出结果")
        b_save.clicked.connect(self._save_results)
        rrow.addWidget(b_copy)
        rrow.addWidget(b_save)
        resv.addLayout(rrow)
        rv.addWidget(gb_res, 3)

        gb_log = QGroupBox("运行日志")
        logv = QVBoxLayout(gb_log)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setFont(mono_font(9))
        self.log.setMaximumBlockCount(api.MAX_LOG)
        logv.addWidget(self.log)
        rv.addWidget(gb_log, 1)

        split.addWidget(right)
        split.setStretchFactor(0, 0)
        split.setStretchFactor(1, 1)
        split.setSizes([400, 760])

    def _stat(self, grid: QGridLayout, r: int, c: int, title: str, value: str) -> QLabel:
        box = QWidget()
        v = QVBoxLayout(box)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(1)
        t = QLabel(title)
        t.setStyleSheet("color:#94a3b8;font-size:11px;font-weight:400;")
        val = QLabel(value)
        val.setStyleSheet("color:#0f172a;font-size:14px;font-weight:600;")
        v.addWidget(t)
        v.addWidget(val)
        grid.addWidget(box, r, c)
        return val

    # -- mode switching -----------------------------------------------------
    def _apply_mode(self, idx: int) -> None:
        mode = self.MODES[idx][0]
        self.params.setCurrentIndex(idx)
        self.gb_range.setVisible(mode in ("scan", "bsgs", "randscan"))
        self.compressed_only.setEnabled(mode in ("scan", "brain", "template"))
        self._update_ledger()

    # -- target parsing -----------------------------------------------------
    def _schedule_parse(self) -> None:
        self.parse_timer.start()

    def _parse_now(self) -> None:
        res = api.parse_targets_text(self.targets.toPlainText())
        n = len(res["targets"])
        if n == 0:
            self.summary.setText("尚未识别到有效目标")
            self._update_ledger()
            return
        chains = {}
        for t in res["targets"]:
            chains[t["chain"]] = chains.get(t["chain"], 0) + 1
        parts = "  ".join(f"{k}×{v}" for k, v in sorted(chains.items()))
        extra = ""
        if res["problems"]:
            extra = f"  ·  {len(res['problems'])} 行无法识别"
        self.summary.setText(f"已识别 {n} 个目标：{parts}{extra}")
        self._update_ledger()

    def _update_ledger(self) -> None:
        """Show how much of the range the random-window ledger already excludes."""
        if self.MODES[self.mode_combo.currentIndex()][0] != "randscan":
            return
        info = api.coverage_info(self.targets.toPlainText(), self.start.text().strip(),
                                 self.end.text().strip(), self.window_size.text())
        if not info.get("ok"):
            self.ledger.setText(info.get("message") or "—")
            self.ledger.setStyleSheet("color:#b45309;font-size:12px;font-weight:400;")
            return
        self.ledger.setStyleSheet("color:#475569;font-size:12px;font-weight:400;")
        if info.get("span"):
            self.ledger.setText(f"已排除 {info['pct']:.2f}% · 剩 {fmt_count(info['free'])}")
            self.ledger.setToolTip(
                f"已排除 {info['covered']:,} / {info['span']:,} 把钥匙\n"
                f"剩余 {info['free']:,}，还能抽 {info['windows_left']:,} 个窗口\n"
                f"账本里累计 {info['rounds']} 段\n文件：{info['store']}")
        else:
            self.ledger.setText(f"已记录 {info['rounds']} 段")
            self.ledger.setToolTip("填好起止区间后显示剩余量")

    def _clear_ledger(self) -> None:
        try:
            r = api.clear_coverage(self.targets.toPlainText())
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "无法清空", str(exc))
            return
        self._append_log(f"已清空 {r['cleared']} 条已排除记录，该公钥将从头开始抽窗口")
        self._update_ledger()

    def _load_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "载入目标文件", "", "文本 (*.txt);;所有文件 (*)")
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                self.targets.setPlainText(fh.read())
        except OSError as exc:
            QMessageBox.warning(self, "读取失败", str(exc))

    def _addr_of(self, k: int) -> str:
        """BTC legacy address of a scalar, so demo targets always really hit."""
        return api.derive(f"0x{k:x}")["addresses"]["BTC"][0][1]

    def _fill_demo(self) -> None:
        if self._demo is None:
            self._demo = api.demo()
        d = self._demo
        mode = self.MODES[self.mode_combo.currentIndex()][0]
        if mode == "scan":
            self.targets.setPlainText(d["targets"])
            self.start.setText(d["start"])
            self.end.setText(d["end"])
            self.puzzle.setValue(0)
        elif mode == "bsgs":
            self.targets.setPlainText(d["pubkey"] + "   # 压缩公钥 (0x1234abcd)")
            self.start.setText(d["bsgs_start"])
            self.end.setText(d["bsgs_end"])
            self.puzzle.setValue(0)
        elif mode == "brain":
            rule = self.rule.currentText()
            phrase = d["brain_phrases"].splitlines()[0]
            try:
                raw = api.generators.RULES[rule](phrase.encode("utf-8"))
                k = int.from_bytes(raw, "big")
                addr = self._addr_of(k)
            except Exception:  # noqa: BLE001
                addr = d["brain_targets"]
            self.targets.setPlainText(f"{addr}   # {rule}({phrase!r}) 的 BTC 地址")
            self.phrases.setPlainText(d["brain_phrases"])
            self.words.clear()
        elif mode == "randscan":
            self.targets.setPlainText(d["pubkey"] + "   # 压缩公钥 (0x1234abcd)")
            self.start.setText(d["window_demo_start"])
            self.end.setText(d["window_demo_end"])
            self.puzzle.setValue(0)
            self.window_size.setText(d["window_demo_size"])
            self.win_rounds.setValue(0)
            self.log_mode.setChecked(True)
            try:                       # make the demo reproducible
                api.clear_coverage(self.targets.toPlainText())
            except Exception:          # noqa: BLE001
                pass
            self._update_ledger()
        else:
            k = 0x1234AB07
            try:
                addr = self._addr_of(k)
            except Exception:  # noqa: BLE001
                addr = d["brain_targets"]
            self.targets.setPlainText(f"{addr}   # 私钥 0x1234ab07 的 BTC 地址")
            self.pattern.setText(d["template"])

    def _pick_out(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "命中写入文件", "found.txt", "文本 (*.txt)")
        if path:
            self.out.setText(path)

    # -- run control --------------------------------------------------------
    def _params(self) -> dict:
        mode = self.MODES[self.mode_combo.currentIndex()][0]
        return {
            "mode": mode,
            "targets": self.targets.toPlainText(),
            "start": self.start.text().strip(),
            "end": self.end.text().strip(),
            "puzzle": self.puzzle.value() or None,
            "workers": self.workers.value(),
            "backend": self.backend.currentText(),
            "compressed_only": self.compressed_only.isChecked(),
            "chunk_bits": self.chunk_bits.value(),
            "m_bits": self.m_bits.value(),
            "phrases": self.phrases.toPlainText(),
            "words": self.words.toPlainText(),
            "rule": self.rule.currentText(),
            "min_words": self.min_words.value(),
            "max_words": self.max_words.value(),
            "sep": self.sep.text(),
            "pattern": self.pattern.text(),
            "window": self.window_size.text().strip(),
            "rounds": self.win_rounds.value(),
            "log_mode": self.log_mode.isChecked(),
            "out": self.out.text().strip(),
        }

    def _start(self) -> None:
        params = self._params()
        if params["mode"] in ("scan", "bsgs", "randscan"):
            try:                                  # fail fast, before the spinner starts
                api.resolve_range(params["start"], params["end"], params["puzzle"])
                if params["mode"] == "randscan":
                    api.parse_window(params["window"])
            except Exception as exc:              # noqa: BLE001
                QMessageBox.warning(self, "参数填写有误", str(exc))
                return
        try:
            res = api.start_job(params)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "无法开始", str(exc))
            return
        self.job_id = res["id"]
        self.shown = 0
        self.last_log = 0
        self.table.setRowCount(0)
        self.log.clear()
        self.bar.setValue(0)
        self.pct.setText("0%")
        for lb in (self.st_phase, self.st_done, self.st_rate, self.st_time, self.st_eta, self.st_found):
            lb.setText("—")
        self.st_phase.setText("准备中")
        self.st_found.setText("0")
        self.b_start.setEnabled(False)
        self.b_stop.setEnabled(True)
        self.timer.start()

    def _stop(self) -> None:
        res = api.stop_job()
        if not res.get("ok"):
            self._append_log(res.get("message", ""))
        self.b_stop.setEnabled(False)

    def _job(self):
        with api.LOCK:
            return api.JOBS.get(self.job_id) if self.job_id else None

    def _tick(self) -> None:
        job = self._job()
        if job is None:
            self.timer.stop()
            return
        snap = job.snapshot()

        total, done = snap["total"], snap["done"]
        if total:
            self.bar.setValue(int(min(1000, done * 1000 / total)))
            self.pct.setText(f"{min(100, done * 100 / total):.0f}%")
        else:
            self.bar.setValue(0)
            self.pct.setText("0%")
        self.st_phase.setText(self.PHASES.get(snap["phase"], snap["phase"]))
        self.st_done.setText(f"{fmt_count(done)} / {fmt_count(total)}" if total else "—")
        self.st_rate.setText(f"{fmt_count(snap['rate'])} key/s" if snap["rate"] else "—")
        self.st_time.setText(api.human_time(snap["elapsed"]) if snap["elapsed"] else "—")
        self.st_eta.setText(api.human_time(snap["eta"]) if snap["eta"] else "—")
        self.st_found.setText(str(snap["found"]))

        # 命中提醒：一旦出现新的命中就闪窗口 + 弹窗，别让人只盯着数字变
        found_now = int(snap["found"] or 0)
        if found_now > getattr(self, "_hit_seen", 0):
            self._hit_seen = found_now
            self._alert_hit(found_now)

        results = snap["results"]
        if len(results) > self.shown:
            self.table.setUpdatesEnabled(False)
            for r in results[self.shown:]:
                self._add_row(r)
            self.table.setUpdatesEnabled(True)
            self.shown = len(results)

        log = snap["log"]
        if len(log) > self.last_log:
            for line in log[self.last_log:]:
                self._append_log(line)
            self.last_log = len(log)

        if snap["status"] != "running":
            self.timer.stop()
            self.b_start.setEnabled(True)
            self.b_stop.setEnabled(False)
            self._update_ledger()
            status = snap["status"]
            if status == "done":
                self.bar.setValue(1000)
                self.pct.setText("100%")
                self.st_phase.setText("已完成")
                self._append_log(f"完成：{snap['found']} 个命中，用时 {api.human_time(snap['elapsed'])}")
            elif status == "cancelled":
                self.st_phase.setText("已停止")
                self._append_log(f"已停止：{snap['found']} 个命中，用时 {api.human_time(snap['elapsed'])}")
            elif status == "error":
                self._append_log(f"出错：{snap['error']}")
                self.st_phase.setText("出错")
                QMessageBox.warning(self, "任务出错", snap["error"])

    def _alert_hit(self, count: int) -> None:
        """命中时的醒目提醒：标题栏 + 系统任务栏闪烁 + 不阻塞的弹窗。"""
        base = self.windowTitle().split("  ★")[0]
        self.setWindowTitle("%s  ★ 命中 %d 个，私钥见结果表" % (base, count))
        QApplication.alert(self, 0)
        self.raise_()
        self.activateWindow()
        self._append_log("=" * 56)
        self._append_log("★★★  命中 %d 个密钥 —— 双击结果表任意一行即可复制私钥  ★★★" % count)
        self._append_log("=" * 56)
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Information)
        box.setWindowTitle("找到私钥了")
        box.setText("命中 %d 个密钥。" % count)
        box.setInformativeText("私钥已写入结果表，双击某一行即可复制。\n"
                               "请立刻导入钱包并转移资产，然后停止所有扫描批次。")
        box.setStandardButtons(QMessageBox.Ok)
        box.setAttribute(Qt.WA_DeleteOnClose, True)
        box.show()

    def _add_row(self, r: dict) -> None:
        row = self.table.rowCount()
        self.table.insertRow(row)
        hits = r["matches"]
        if len(hits) == 1:
            text = f"{hits[0]['target']}  [{hits[0]['chain']}]"
        else:
            chains = ",".join(sorted({m["chain"] for m in hits}))
            text = f"{len(hits)} 个匹配 · {chains}"
        for col, val in enumerate([r["private_key"], r["decimal"], r["wif_compressed"], text]):
            item = QTableWidgetItem(val)
            item.setToolTip(val)
            if col == 3:
                item.setToolTip("\n".join(f"{m['target']}  [{m['chain']}] via {m['variant']}" for m in hits))
            self.table.setItem(row, col, item)
        self.table.scrollToBottom()

    def _append_log(self, line: str) -> None:
        if not line:
            return
        self.log.appendPlainText(line)

    # -- results ------------------------------------------------------------
    def _copy_row(self, index) -> None:
        item = self.table.item(index.row(), 0)
        if item:
            QApplication.clipboard().setText(item.text())
            self.res_hint.setText("已复制私钥：" + item.text()[:16] + "…")

    def _copy_selected(self) -> None:
        rows = sorted({i.row() for i in self.table.selectedIndexes()})
        if not rows:
            rows = list(range(self.table.rowCount()))
        if not rows:
            return
        lines = [self.table.item(r, 0).text() for r in rows if self.table.item(r, 0)]
        QApplication.clipboard().setText("\n".join(lines))
        self.res_hint.setText(f"已复制 {len(lines)} 个私钥")

    def _save_results(self) -> None:
        job = self._job()
        results = job.snapshot()["results"] if job else []
        if not results:
            QMessageBox.information(self, "无结果", "当前还没有命中结果。")
            return
        path, _ = QFileDialog.getSaveFileName(self, "导出命中结果", "keyforge_found.txt", "文本 (*.txt)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(api.results_text(results))
        except OSError as exc:
            QMessageBox.warning(self, "写入失败", str(exc))
            return
        self.res_hint.setText(f"已导出 {len(results)} 条 → {path}")

    def shutdown(self) -> None:
        if self.job_id:
            api.stop_job()


# ----------------------------------------------------------------------------
# Page 2: derive
# ----------------------------------------------------------------------------
class DerivePage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        v = QVBoxLayout(self)
        v.setContentsMargins(16, 14, 16, 12)
        v.setSpacing(10)

        gb = QGroupBox("输入私钥")
        gv = QVBoxLayout(gb)
        row = QHBoxLayout()
        self.key = QLineEdit()
        self.key.setFont(mono_font(10))
        self.key.setPlaceholderText("十六进制（可带 0x）/ 十进制 / WIF，例如 0x1234abcd")
        self.key.returnPressed.connect(self._run)
        b = QPushButton("派生地址")
        b.setObjectName("Primary")
        b.clicked.connect(self._run)
        row.addWidget(self.key, 1)
        row.addWidget(b)
        gv.addLayout(row)
        gv.addWidget(hint("本地计算：secp256k1 公钥 → 各链地址编码。不联网、不查询余额。"))
        v.addWidget(gb)

        gb2 = QGroupBox("派生结果")
        gv2 = QVBoxLayout(gb2)
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setFont(mono_font(10))
        self.out.setPlaceholderText("结果会显示在这里")
        gv2.addWidget(self.out)
        row2 = QHBoxLayout()
        row2.addStretch(1)
        b_copy = QPushButton("复制全部")
        b_copy.clicked.connect(self._copy)
        b_save = QPushButton("保存为 txt")
        b_save.clicked.connect(self._save)
        row2.addWidget(b_copy)
        row2.addWidget(b_save)
        gv2.addLayout(row2)
        v.addWidget(gb2, 1)

    def _run(self) -> None:
        text = self.key.text().strip()
        if not text:
            return
        try:
            d = api.derive(text)
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "无法派生", str(exc))
            return
        lines = [
            f"私钥 (hex)   : {d['private_key']}",
            f"十进制       : {d['decimal']}",
            f"WIF (压缩)   : {d['wif_compressed']}",
            f"WIF (非压缩) : {d['wif_uncompressed']}",
            f"公钥 (压缩)  : {d['pubkey_compressed']}",
            f"公钥 (非压缩): {d['pubkey_uncompressed']}",
            "",
            "地址",
            "-" * 78,
        ]
        for chain_name, rows in d["addresses"].items():
            for variant, addr in rows:
                lines.append(f"{chain_name:<13}{variant:<14} {addr}")
        self.out.setPlainText("\n".join(lines))

    def _copy(self) -> None:
        QApplication.clipboard().setText(self.out.toPlainText())

    def _save(self) -> None:
        if not self.out.toPlainText().strip():
            return
        path, _ = QFileDialog.getSaveFileName(self, "保存派生结果", "keyforge_derive.txt", "文本 (*.txt)")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.out.toPlainText() + "\n")
        except OSError as exc:
            QMessageBox.warning(self, "写入失败", str(exc))


# ----------------------------------------------------------------------------
# Page 3: estimate
# ----------------------------------------------------------------------------
class EstimatePage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        v = QVBoxLayout(self)
        v.setContentsMargins(16, 14, 16, 12)
        v.setSpacing(10)

        gb = QGroupBox("密钥空间")
        gv = QVBoxLayout(gb)
        row = QHBoxLayout()
        row.addWidget(QLabel("私钥位数 bits"))
        self.bits = QSpinBox()
        self.bits.setRange(1, 256)
        self.bits.setValue(66)
        self.bits.setSuffix(" bit")
        row.addWidget(self.bits)
        b = QPushButton("估算")
        b.setObjectName("Primary")
        b.clicked.connect(self._run)
        row.addWidget(b)
        row.addStretch(1)
        self.keys = QLabel("")
        self.keys.setStyleSheet("color:#475569;font-weight:400;")
        row.addWidget(self.keys)
        gv.addLayout(row)
        gv.addWidget(hint("线性扫描是地址目标的唯一方式；BSGS 只适用于裸公钥，复杂度约 2^(bits/2)。"))
        v.addWidget(gb)

        gb2 = QGroupBox("耗时对比")
        gv2 = QVBoxLayout(gb2)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["算力档位", "线性扫描 O(N)", "BSGS O(√N)"])
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.setAlternatingRowColors(True)
        gv2.addWidget(self.table, 1)
        v.addWidget(gb2, 1)
        self._run()

    def _run(self) -> None:
        d = api.estimate(self.bits.value())
        self.keys.setText(f"2^{d['bits']} = {d['keys']} 把钥匙")
        self.table.setRowCount(0)
        for r in d["rows"]:
            row = self.table.rowCount()
            self.table.insertRow(row)
            for col, val in enumerate([r["name"], r["linear"], r["bsgs"]]):
                item = QTableWidgetItem(val)
                if col:
                    item.setTextAlignment(Qt.AlignCenter)
                self.table.setItem(row, col, item)
        self.table.resizeRowsToContents()


# ----------------------------------------------------------------------------
# Main window
# ----------------------------------------------------------------------------
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.info = api.info()
        self.setWindowTitle("keyforge — 加密货币密钥搜索")
        self.setWindowIcon(make_icon())
        self.setMinimumSize(1024, 680)
        scr = QApplication.primaryScreen().availableGeometry()
        w = max(1024, min(1290, int(scr.width() * 0.94)))
        h = max(680, min(830, int(scr.height() * 0.94)))
        self.resize(w, h)
        self.move(scr.center() - self.rect().center())

        root = QWidget()
        root.setObjectName("Root")
        v = QVBoxLayout(root)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)

        header = QWidget()
        header.setObjectName("Header")
        h = QHBoxLayout(header)
        h.setContentsMargins(18, 12, 18, 12)
        h.setSpacing(12)
        icon = QLabel()
        icon.setPixmap(make_icon().pixmap(QSize(30, 30)))
        h.addWidget(icon)
        tbox = QVBoxLayout()
        tbox.setSpacing(0)
        title = QLabel("keyforge")
        title.setObjectName("Title")
        sub = QLabel("secp256k1 密钥搜索 · 地址派生 · 难度估算　—　本地离线运行")
        sub.setObjectName("Subtitle")
        tbox.addWidget(title)
        tbox.addWidget(sub)
        h.addLayout(tbox)
        h.addStretch(1)
        for text in (f"后端 {self.info['backend']}", f"{self.info['cpus']} 核",
                     f"RIPEMD {self.info['ripemd160']}", f"Keccak {self.info['keccak256']}"):
            chip = QLabel(text)
            chip.setObjectName("InfoChip")
            h.addWidget(chip)
        v.addWidget(header)

        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.search = SearchPage(self.info)
        self.derive = DerivePage()
        self.estimate = EstimatePage()
        self.tabs.addTab(self.search, "密钥搜索")
        self.tabs.addTab(self.derive, "地址派生")
        self.tabs.addTab(self.estimate, "难度估算")
        v.addWidget(self.tabs, 1)

        self.setCentralWidget(root)
        self.statusBar().showMessage(
            "就绪 · 目标行支持 # 注释 · Ctrl+Enter 开始 · 全部计算在本机进程内完成")

    def closeEvent(self, event):  # noqa: N802
        with api.LOCK:
            running = api.CURRENT is not None and api.CURRENT.status == "running"
        if running:
            ans = QMessageBox.question(self, "任务进行中", "还有搜索任务在运行，停止并退出？",
                                       QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if ans != QMessageBox.Yes:
                event.ignore()
                return
            self.search.shutdown()
        event.accept()


def main(argv=None) -> int:
    argv = list(sys.argv if argv is None else argv)
    app = QApplication(argv)
    app.setApplicationName("keyforge")
    app.setApplicationDisplayName("keyforge")
    app.setStyle("Fusion")
    app.setStyleSheet(QSS)
    f = QFont("Microsoft YaHei UI")
    f.setPointSize(9)
    app.setFont(f)
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
