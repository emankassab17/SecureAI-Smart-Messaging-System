import json
from core.qr_manager import generate_qr, read_qr
from datetime import datetime

from PySide6.QtCore import (
    QByteArray,
    QEasingCurve,
    QPropertyAnimation,
    QRectF,
    QSize,
    Qt,
    QThread,
    QTimer,
    QVariantAnimation,
    Signal,
)
from PySide6.QtGui import (
    QColor,
    QIcon,
    QKeySequence,
    QPainter,
    QPen,
    QPixmap,
    QShortcut,
    QTextCharFormat,
    QTextCursor,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QGraphicsDropShadowEffect,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ai.security_scanner import scan_security
from ai.spam_model import MODEL_PATH
from core.protector import IntegrityError, open_envelope, protect
from core.risk import PLANS, analyze
from core.storage import Storage
from crypto.classical import (
    caesar_decrypt,
    caesar_encrypt,
    hill_decrypt,
    hill_encrypt,
    vigenere_decrypt,
    vigenere_encrypt,
)
from crypto.hashing import sha256_hex, verify_integrity
from crypto.modern import (
    aes_decrypt,
    aes_encrypt,
    generate_rsa_keypair,
    rsa_decrypt,
    rsa_encrypt,
)

try:  # icons need QtSvg (ships with the normal PySide6 install)
    from PySide6.QtSvg import QSvgRenderer
except ImportError:  # pragma: no cover
    QSvgRenderer = None


# ---------------------------------------------------------------- palette
BG     = "#0A0A12"
PANEL  = "#0F0F1A"
BORDER = "#1E1E35"
BORDER2= "#2A2A4A"
TEXT   = "#E2E8F0"
MUTED  = "#64748B"
MUTED2 = "#94A3B8"
PURPLE = "#A78BFA"
PURPLE2= "#7C3AED"
INDIGO = "#818CF8"
ACCENT = "#A78BFA"   # alias kept for existing code
SAFE   = "#34D399"
WARN   = "#FBBF24"
DANGER = "#F87171"
CYAN   = "#67E8F9"

STYLE = f"""
QMainWindow {{ background-color: {BG}; }}
QWidget {{
    color: {TEXT};
    font-family: 'Segoe UI', 'Inter', 'Helvetica Neue', Arial;
    font-size: 14px;
}}

QFrame#Sidebar {{
    background-color: {PANEL};
    border-right: 1px solid {BORDER};
}}

QLabel#Logo {{
    color: {PURPLE};
    font-size: 22px;
    font-weight: bold;
    padding-left: 6px;
    letter-spacing: 1px;
}}
QLabel#Tagline {{
    color: #334155;
    font-size: 9px;
    letter-spacing: 2px;
    padding-left: 14px;
}}

QLabel#PageTitle  {{ color: white; font-size: 24px; font-weight: bold; }}
QLabel#PageSubtitle, QLabel#Description {{ color: {MUTED2}; font-size: 13px; }}
QLabel#SectionTitle {{ color: white; font-size: 16px; font-weight: bold; }}
QLabel#Footer {{ color: #334155; font-size: 11px; padding: 6px 12px; }}

/* navigation */
QPushButton#Nav {{
    background-color: transparent;
    color: {MUTED};
    border: none;
    border-left: 2px solid transparent;
    border-radius: 8px;
    padding: 11px 14px;
    text-align: left;
}}
QPushButton#Nav:hover {{ background-color: #14142A; color: {TEXT}; }}
QPushButton#Nav:checked {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #1E1040,stop:1 #14142A);
    color: {PURPLE};
    font-weight: bold;
    border-left: 2px solid {PURPLE};
}}

/* cards */
QFrame#Card {{
    background-color: {PANEL};
    border: 1px solid {BORDER};
    border-radius: 14px;
}}
QLabel#CardTitle  {{ color: {MUTED}; font-size: 12px; }}
QLabel#CardValue  {{ color: white; font-size: 28px; font-weight: bold; }}

QPushButton#ActionCard {{
    background-color: {PANEL};
    border: 1px solid {BORDER2};
    border-radius: 12px;
    padding: 16px;
    text-align: left;
    color: white;
    font-weight: bold;
}}
QPushButton#ActionCard:hover {{
    border: 1px solid {PURPLE};
    background-color: #14142A;
}}

/* inputs */
QTextEdit#MessageInput {{
    background-color: #0C0C18;
    border: 1px solid {BORDER2};
    border-radius: 12px;
    padding: 12px;
    color: white;
    selection-background-color: #3B1F7A;
}}
QTextEdit#MessageInput:focus {{ border: 1px solid {PURPLE}; }}
QTextEdit#Output {{
    background-color: #0C0C18;
    border: 1px solid {BORDER2};
    border-radius: 12px;
    padding: 12px;
    color: {INDIGO};
    font-family: Consolas, 'Courier New', monospace;
}}

QPushButton#Primary {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 {PURPLE2},stop:1 {INDIGO});
    color: white;
    font-weight: bold;
    border: none;
    border-radius: 10px;
    padding: 12px;
}}
QPushButton#Primary:hover {{
    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #6D28D9,stop:1 #6366F1);
}}
QPushButton#Primary:disabled {{ background: #1E1E35; color: {MUTED}; }}

QPushButton#Secondary {{
    background-color: transparent;
    color: {MUTED};
    border: 1px solid {BORDER2};
    border-radius: 10px;
    padding: 12px 18px;
}}
QPushButton#Secondary:hover {{ color: white; border-color: {MUTED2}; }}

/* fields */
QLineEdit#Field, QComboBox {{
    background-color: #0C0C18;
    border: 1px solid {BORDER2};
    border-radius: 10px;
    padding: 9px 12px;
    color: white;
    min-height: 20px;
}}
QLineEdit#Field:focus, QComboBox:focus {{ border: 1px solid {PURPLE}; }}
QComboBox::drop-down {{ border: none; width: 28px; }}
QComboBox QAbstractItemView {{
    background-color: {PANEL};
    color: white;
    border: 1px solid {BORDER2};
    selection-background-color: #2D1B6B;
}}

/* table */
QTableWidget {{
    background-color: {PANEL};
    border: 1px solid {BORDER};
    border-radius: 12px;
    gridline-color: transparent;
    selection-background-color: #1E1040;
    alternate-background-color: #0C0C18;
}}
QHeaderView::section {{
    background-color: {BG};
    color: {MUTED};
    border: none;
    border-bottom: 1px solid {BORDER};
    padding: 10px;
    font-weight: bold;
    letter-spacing: .5px;
}}

QProgressBar {{
    background-color: {BG};
    border: none;
    border-radius: 5px;
    max-height: 10px;
    min-height: 10px;
    color: transparent;
}}

QScrollBar:vertical {{ background: transparent; width: 10px; }}
QScrollBar::handle:vertical {{ background: {BORDER2}; border-radius: 5px; min-height: 30px; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
"""


ICONS = {
    "home": '<path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
    "activity": '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    "inbox": '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/><path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>',
    "message": '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
    "search": '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>',
    "hash": '<line x1="4" y1="9" x2="20" y2="9"/><line x1="4" y1="15" x2="20" y2="15"/><line x1="10" y1="3" x2="8" y2="21"/><line x1="16" y1="3" x2="14" y2="21"/>',
    "key": '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
}


def _svg_pixmap(name, color, size=22):
    """Render a line icon to a crisp (2x) pixmap. Returns None if QtSvg is missing."""
    if QSvgRenderer is None:
        return None
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
        f'stroke="{color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
        f"{ICONS[name]}</svg>"
    )
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    pixmap = QPixmap(size * 2, size * 2)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    renderer.render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(2)
    return pixmap


def make_icon(name, normal=MUTED, active=ACCENT):
    icon = QIcon()
    off, on = _svg_pixmap(name, normal), _svg_pixmap(name, active)
    if off is not None:
        icon.addPixmap(off, QIcon.Mode.Normal, QIcon.State.Off)
        icon.addPixmap(on, QIcon.Mode.Normal, QIcon.State.On)
    return icon


def add_shadow(widget, blur=28, alpha=90, dy=6):
    effect = QGraphicsDropShadowEffect(widget)
    effect.setBlurRadius(blur)
    effect.setOffset(0, dy)
    effect.setColor(QColor(0, 0, 0, alpha))
    widget.setGraphicsEffect(effect)


class Toast(QLabel):
    """Small notification that fades in at the bottom-right and fades out."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setWordWrap(True)
        self.setFixedWidth(380)
        self.hide()

        self._effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._effect)
        self._anim = QPropertyAnimation(self._effect, b"opacity", self)
        self._anim.setDuration(250)
        self._anim.finished.connect(self._after_anim)
        self._fading_out = False

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._fade_out)

    def show_message(self, text, color):
        self.setStyleSheet(
            f"background-color: {PANEL}; color: {TEXT}; border: 1px solid {BORDER};"
            f" border-left: 4px solid {color}; border-radius: 10px; padding: 12px 16px;"
        )
        self.setText(text)
        self.resize(380, max(self.heightForWidth(380), 46))
        self.reposition()

        self._fading_out = False
        self.show()
        self.raise_()
        self._anim.stop()
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.start()
        self._timer.start(3500)

    def reposition(self):
        parent = self.parentWidget()
        if parent is not None:
            self.move(parent.width() - self.width() - 28, parent.height() - self.height() - 28)

    def _fade_out(self):
        self._fading_out = True
        self._anim.stop()
        self._anim.setStartValue(1.0)
        self._anim.setEndValue(0.0)
        self._anim.start()

    def _after_anim(self):
        if self._fading_out:
            self.hide()


class AnimatedCountLabel(QLabel):
    """QLabel that animates its integer value."""
    def __init__(self, start=0, parent=None):
        super().__init__(str(start), parent)
        self._value = float(start)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(600)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._tick)
    def _tick(self, v):
        self._value = float(v)
        self.setText(str(int(round(self._value))))
    def set_count(self, value):
        self._anim.stop()
        self._anim.setStartValue(self._value)
        self._anim.setEndValue(float(value))
        self._anim.start()


class FadeWidget(QWidget):
    """Wraps any widget so it fades in when shown."""
    def __init__(self, child, duration=220):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(child)
        self._effect = QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self._effect)
        self._effect.setOpacity(1.0)
        self._anim = QPropertyAnimation(self._effect, b"opacity", self)
        self._anim.setDuration(duration)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
    def fade_in(self):
        self._anim.stop()
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.start()


class PulseButton(QPushButton):
    """QPushButton with a brief squeeze animation on click."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._anim = QVariantAnimation(self)
        self._anim.setDuration(130)
        self._anim.setEasingCurve(QEasingCurve.Type.OutQuad)
        self._anim.valueChanged.connect(self._on_tick)
    def mousePressEvent(self, event):
        self._anim.stop()
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.start()
        super().mousePressEvent(event)
    def _on_tick(self, t):
        d = int(round(2 * (1 - abs(2 * t - 1))))
        self.setContentsMargins(d, d, d, d)


LEVEL_COLORS = {"Low": SAFE, "Medium": WARN, "High": DANGER}


class RiskGauge(QWidget):
    """Semicircle gauge (0-100) with smooth animation.
    Draws the number and label INSIDE the arc so they never overlap the badge."""

    def __init__(self, compact=False):
        super().__init__()
        self._value = 0.0
        self._color = QColor(MUTED)
        self._label = "Risk Score"
        self._compact = compact
        # compact variant used in the dashboard side-card (narrower)
        if compact:
            self.setMinimumSize(140, 90)
            self.setMaximumHeight(110)
        else:
            self.setMinimumSize(220, 140)

        self._anim = QVariantAnimation(self)
        self._anim.setDuration(450)
        self._anim.valueChanged.connect(self._on_anim)

    def set_value(self, value, color, label):
        self._color = QColor(color)
        self._label = label
        self._anim.stop()
        self._anim.setStartValue(float(self._value))
        self._anim.setEndValue(float(value))
        self._anim.start()

    def _on_anim(self, value):
        self._value = float(value)
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        w, h = self.width(), self.height()
        pen_w = 10 if self._compact else 14

        # arc diameter: fit inside widget with margin for pen
        margin = pen_w + 4
        diam = min(w - margin * 2, (h - margin) * 2)
        left = (w - diam) / 2
        # place arc so its flat edge sits near the bottom of the widget
        top = h - diam / 2 - margin
        rect = QRectF(left, top, diam, diam)

        # track
        track = QPen(QColor(BORDER2), pen_w)
        track.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(track)
        painter.drawArc(rect, 180 * 16, -180 * 16)

        # filled arc
        arc = QPen(self._color, pen_w)
        arc.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(arc)
        painter.drawArc(rect, 180 * 16, int(-180 * 16 * self._value / 100))

        # number — centred in the upper half of the circle
        num_y = top + diam * 0.18          # a bit below the top of the arc
        num_h = diam * 0.46
        painter.setPen(QColor("white"))
        font = painter.font()
        font.setPointSize(26 if self._compact else 30)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(
            QRectF(0, num_y, w, num_h),
            Qt.AlignmentFlag.AlignCenter,
            str(int(round(self._value)))
        )

        # label — just below the number, well above the arc baseline
        lbl_y = num_y + num_h - 4
        painter.setPen(QColor(MUTED))
        font.setPointSize(9 if self._compact else 11)
        font.setBold(False)
        painter.setFont(font)
        painter.drawText(
            QRectF(0, lbl_y, w, 20),
            Qt.AlignmentFlag.AlignCenter,
            self._label
        )
        painter.end()


class ScanWorker(QThread):
    """Runs the AI scan off the UI thread so the window never freezes."""

    done = Signal(dict)
    failed = Signal(str)

    def __init__(self, message):
        super().__init__()
        self.message = message

    def run(self):
        try:
            self.done.emit(scan_security(self.message))
        except Exception as error:
            self.failed.emit(str(error))


class SecureAI(QMainWindow):

    PAGES = [
        ("home", "Dashboard"),
        ("activity", "Adaptive Protection"),
        ("inbox", "Open Envelope"),
        ("message", "Secure Messaging"),
        ("shield", "AI Security Scanner"),
        ("hash", "Integrity Checker"),
        ("key", "Key Management"),
        ("clock", "Security History"),
    ]

    def __init__(self):
        super().__init__()

        self.setWindowTitle("SecureAI - Smart Secure Messaging")
        self.setMinimumSize(1100, 700)
        self.setStyleSheet(STYLE)
        window_icon = make_icon("shield", ACCENT, ACCENT)
        self.setWindowIcon(window_icon)

        # persistent storage (history + keys) and dashboard statistics
        self.db = Storage()
        self.stats = {"scans": 0, "phishing": 0, "sensitive": 0, "encryption": 0}
        self.stat_labels = {}
        self.worker = None

        central = QWidget()
        self.setCentralWidget(central)

        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        root.addWidget(self.build_sidebar())
        root.addWidget(self.build_content(), 1)

        self.toast = Toast(central)

        self.refresh_stats()
        self.refresh_keys()
        self.show_page(0)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "toast"):
            self.toast.reposition()

    # ------------------------------------------------------------ layout
    def build_sidebar(self):
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(240)

        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(14, 24, 14, 16)
        layout.setSpacing(4)

        header = QHBoxLayout()
        header.setSpacing(2)
        logo_icon = QLabel()
        icon_pixmap = _svg_pixmap("shield", ACCENT, 28)
        if icon_pixmap is not None:
            logo_icon.setPixmap(icon_pixmap)
        logo_icon.setContentsMargins(10, 0, 0, 0)
        logo = QLabel("SECUREAI")
        logo.setObjectName("Logo")
        logo.setStyleSheet("padding-left: 6px;")
        header.addWidget(logo_icon)
        header.addWidget(logo, 1)
        layout.addLayout(header)

        tagline = QLabel("SMART SECURITY SYSTEM")
        tagline.setObjectName("Tagline")
        layout.addWidget(tagline)

        layout.addSpacing(28)

        self.nav_buttons = []
        for index, (icon, name) in enumerate(self.PAGES):
            button = QPushButton("  " + name)
            button.setIcon(make_icon(icon))
            button.setIconSize(QSize(20, 20))
            button.setObjectName("Nav")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda checked=False, i=index: self.show_page(i))
            layout.addWidget(button)
            self.nav_buttons.append(button)

        layout.addStretch()

        ml_active = MODEL_PATH.exists()
        engine = QLabel("●  ML model active" if ml_active else "●  Rule-based mode")
        engine.setStyleSheet(
            f"color: {SAFE if ml_active else WARN}; font-size: 11px; padding: 2px 12px;"
        )
        layout.addWidget(engine)

        footer = QLabel("SecureAI v1.0")
        footer.setObjectName("Footer")
        layout.addWidget(footer)

        return sidebar

    def build_content(self):
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(36, 30, 36, 28)
        layout.setSpacing(6)

        self.page_title = QLabel("Dashboard")
        self.page_title.setObjectName("PageTitle")

        self.page_subtitle = QLabel("")
        self.page_subtitle.setObjectName("PageSubtitle")

        layout.addWidget(self.page_title)
        layout.addWidget(self.page_subtitle)
        layout.addSpacing(16)

        self._page_fades = []
        self.pages = QStackedWidget()
        builders = {
            "Dashboard": self.create_dashboard,
            "Adaptive Protection": self.create_protect_page,
            "Open Envelope": self.create_open_page,
            "Secure Messaging": self.create_messaging_page,
            "AI Security Scanner": self.create_scanner_page,
            "Integrity Checker": self.create_integrity_page,
            "Key Management": self.create_keys_page,
            "Security History": self.create_history_page,
        }
        for index, (icon, name) in enumerate(self.PAGES):
            builder = builders.get(name)
            page = builder() if builder else self.create_placeholder(icon, name)
            fw = FadeWidget(page)
            self._page_fades.append(fw)
            self.pages.addWidget(fw)

        layout.addWidget(self.pages, 1)
        return content

    # ------------------------------------------------------------- pages
    SUBTITLES = [
        "Overview of your protection activity.",
        "The AI measures the risk of your message and picks the protection for you.",
        "Verify and decrypt an envelope you received.",
        "Encrypt and decrypt messages with an algorithm of your choice.",
        "Analyze messages for phishing and sensitive information.",
        "Verify that your messages were not tampered with.",
        "Create and manage your encryption keys.",
        "Every scan, encryption and key operation, saved on this computer.",
    ]

    def page_of(self, name):
        return [n for _, n in self.PAGES].index(name)

    def create_placeholder(self, icon, name):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(10)

        big_icon = QLabel()
        big_pixmap = _svg_pixmap(icon, ACCENT, 64)
        if big_pixmap is not None:
            big_icon.setPixmap(big_pixmap)
        big_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)

        title = QLabel(name)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet(f"font-size: 24px; font-weight: bold; color: {ACCENT};")

        description = QLabel("This section will be developed soon.")
        description.setObjectName("Description")
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)

        layout.addWidget(big_icon)
        layout.addWidget(title)
        layout.addWidget(description)
        return page

    def create_dashboard(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(14)

        # ── header banner
        banner = QFrame()
        banner.setObjectName("Card")
        banner.setStyleSheet(
            f"QFrame#Card {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1,"
            f"stop:0 #130D2E,stop:1 {PANEL}); border: 1px solid {BORDER};"
            f" border-radius: 14px; }}"
        )
        b_layout = QHBoxLayout(banner)
        b_layout.setContentsMargins(24, 18, 24, 18)

        b_text = QVBoxLayout()
        b_text.setSpacing(4)
        b_title = QLabel("Welcome to SecureAI")
        b_title.setStyleSheet(
            f"font-size: 22px; font-weight: bold;"
            f" color: white;"
        )
        b_sub = QLabel("Adaptive AI + cryptography — your messages stay yours.")
        b_sub.setObjectName("Description")
        b_text.addWidget(b_title)
        b_text.addWidget(b_sub)

        self.status_badge = QLabel("● SYSTEM SECURE")
        self.status_badge.setStyleSheet(
            f"background: rgba(52,211,153,.12); border: 1px solid rgba(52,211,153,.3);"
            f" color: {SAFE}; font-size: 11px; font-weight: bold; letter-spacing: 1px;"
            f" padding: 4px 14px; border-radius: 20px;"
        )
        self.status_badge.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        b_layout.addLayout(b_text, 1)
        b_layout.addWidget(self.status_badge)
        layout.addWidget(banner)

        # ── stat cards
        cards_row = QHBoxLayout()
        cards_row.setSpacing(10)
        statistics = [
            ("scans",      "Total Scans",             PURPLE, "🔍"),
            ("phishing",   "Phishing Detected",        DANGER, "🚨"),
            ("sensitive",  "Sensitive Data Found",     WARN,   "⚠️"),
            ("encryption", "Encryption Operations",    SAFE,   "🔒"),
        ]
        for key, title, color, icon in statistics:
            card = QFrame()
            card.setObjectName("Card")
            card.setStyleSheet(
                f"QFrame#Card {{ background-color: {PANEL}; border: 1px solid {BORDER};"
                f" border-top: 2px solid {color}; border-radius: 12px; }}"
            )
            cl = QVBoxLayout(card)
            cl.setContentsMargins(16, 14, 16, 14)
            cl.setSpacing(6)

            icon_lbl = QLabel(icon)
            icon_lbl.setStyleSheet("font-size: 20px;")
            val_lbl = QLabel("0")
            val_lbl.setObjectName("CardValue")
            val_lbl.setStyleSheet(f"color: {color}; font-size: 26px;")
            ttl_lbl = QLabel(title)
            ttl_lbl.setObjectName("CardTitle")

            cl.addWidget(icon_lbl)
            cl.addWidget(val_lbl)
            cl.addWidget(ttl_lbl)
            cards_row.addWidget(card)
            self.stat_labels[key] = val_lbl
        layout.addLayout(cards_row)

        # ── mid row: live feed + session gauge
        mid = QHBoxLayout()
        mid.setSpacing(14)

        # feed card
        feed_card = QFrame()
        feed_card.setObjectName("Card")
        feed_layout = QVBoxLayout(feed_card)
        feed_layout.setContentsMargins(18, 16, 18, 16)
        feed_layout.setSpacing(0)

        feed_header = QHBoxLayout()
        feed_dot = QLabel("●")
        feed_dot.setStyleSheet(f"color: {PURPLE}; font-size: 10px;")
        feed_hdr_lbl = QLabel("LIVE SECURITY FEED")
        feed_hdr_lbl.setStyleSheet(
            f"color: {PURPLE}; font-size: 11px; font-weight: bold; letter-spacing: 1px;"
        )
        feed_header.addWidget(feed_dot)
        feed_header.addWidget(feed_hdr_lbl, 1)
        feed_layout.addLayout(feed_header)
        feed_layout.addSpacing(10)

        self.feed_items_layout = QVBoxLayout()
        self.feed_items_layout.setSpacing(0)
        feed_layout.addLayout(self.feed_items_layout)
        feed_layout.addStretch()
        mid.addWidget(feed_card, 1)

        # session risk gauge card
        gauge_card = QFrame()
        gauge_card.setObjectName("Card")
        gauge_card.setFixedWidth(210)
        gauge_layout = QVBoxLayout(gauge_card)
        gauge_layout.setContentsMargins(16, 14, 16, 14)
        gauge_layout.setSpacing(6)
        gauge_layout.setAlignment(Qt.AlignmentFlag.AlignTop)

        gauge_hdr = QLabel("SESSION RISK")
        gauge_hdr.setStyleSheet(
            f"color: {PURPLE}; font-size: 11px; font-weight: bold; letter-spacing: 1px;"
        )
        gauge_layout.addWidget(gauge_hdr)

        # compact=True → smaller minSize, fits in narrower card
        self.session_gauge = RiskGauge(compact=True)
        gauge_layout.addWidget(self.session_gauge)

        self.session_level_badge = QLabel("No data yet")
        self.session_level_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.session_level_badge.setStyleSheet(
            f"color: {MUTED}; border: 1px solid {BORDER2}; border-radius: 8px;"
            f" padding: 3px 10px; font-size: 11px;"
        )
        gauge_layout.addWidget(self.session_level_badge)

        self.high_risk_lbl = QLabel("")
        self.high_risk_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.high_risk_lbl.setStyleSheet(f"color: {MUTED}; font-size: 11px;")
        self.high_risk_lbl.setWordWrap(True)
        gauge_layout.addWidget(self.high_risk_lbl)
        gauge_layout.addStretch()
        mid.addWidget(gauge_card)
        layout.addLayout(mid, 1)

        # ── quick actions
        actions_title = QLabel("Quick Actions")
        actions_title.setObjectName("SectionTitle")
        layout.addWidget(actions_title)

        actions_row = QHBoxLayout()
        actions_row.setSpacing(10)
        quick = [
            (self.page_of("Adaptive Protection"), "🧬", "Adaptive Protection",
             "AI-powered message shield"),
            (self.page_of("AI Security Scanner"), "🛡️", "AI Scanner",
             "Detect threats & sensitive data"),
            (self.page_of("Open Envelope"), "📬", "Open Envelope",
             "Verify & decrypt received messages"),
        ]
        for page_index, icon, label, hint in quick:
            btn = QPushButton()
            btn.setObjectName("ActionCard")
            btn.setMinimumHeight(72)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda checked=False, i=page_index: self.show_page(i))

            btn_layout = QHBoxLayout(btn)
            btn_layout.setContentsMargins(14, 10, 14, 10)

            icon_wrap = QLabel(icon)
            icon_wrap.setStyleSheet(
                f"font-size: 22px; background: rgba(124,58,237,.18);"
                f" border: 1px solid rgba(167,139,250,.2); border-radius: 9px;"
                f" padding: 6px 8px;"
            )
            icon_wrap.setFixedSize(44, 44)
            icon_wrap.setAlignment(Qt.AlignmentFlag.AlignCenter)

            text_col = QVBoxLayout()
            text_col.setSpacing(2)
            lbl_w = QLabel(label)
            lbl_w.setStyleSheet("font-size: 13px; font-weight: bold; color: white;")
            hint_w = QLabel(hint)
            hint_w.setStyleSheet(f"font-size: 11px; color: {MUTED};")
            text_col.addWidget(lbl_w)
            text_col.addWidget(hint_w)

            arrow = QLabel("›")
            arrow.setStyleSheet(f"color: {MUTED}; font-size: 20px;")

            btn_layout.addWidget(icon_wrap)
            btn_layout.addLayout(text_col, 1)
            btn_layout.addWidget(arrow)
            actions_row.addWidget(btn)
        layout.addLayout(actions_row)

        return page

    def create_scanner_page(self):
        page = QWidget()
        layout = QHBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(24)

        # ---- left: input
        left = QVBoxLayout()
        left.setSpacing(12)

        input_title = QLabel("Your Message")
        input_title.setObjectName("SectionTitle")
        left.addWidget(input_title)

        self.message_input = QTextEdit()
        self.message_input.setObjectName("MessageInput")
        self.message_input.setPlaceholderText("Paste your email or message here...")
        self.message_input.setAcceptRichText(False)
        self.message_input.textChanged.connect(self.update_char_count)
        left.addWidget(self.message_input, 1)

        self.char_count = QLabel("0 characters")
        self.char_count.setStyleSheet(f"color: {MUTED}; font-size: 12px;")
        left.addWidget(self.char_count)

        buttons = QHBoxLayout()
        buttons.setSpacing(10)

        self.scan_button = QPushButton("Scan Message   (Ctrl+Enter)")
        self.scan_button.setObjectName("Primary")
        self.scan_button.setMinimumHeight(46)
        self.scan_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_button.clicked.connect(self.run_security_scan)

        clear_button = QPushButton("Clear")
        clear_button.setObjectName("Secondary")
        clear_button.setMinimumHeight(46)
        clear_button.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_button.clicked.connect(self.clear_scanner)

        buttons.addWidget(self.scan_button, 1)
        buttons.addWidget(clear_button)
        left.addLayout(buttons)

        self.scan_status = QLabel("")
        self.scan_status.setWordWrap(True)
        self.scan_status.setStyleSheet(f"color: {MUTED};")
        left.addWidget(self.scan_status)

        QShortcut(QKeySequence("Ctrl+Return"), self.message_input, self.run_security_scan)

        # ---- right: results
        results = QFrame()
        results.setObjectName("Card")
        results.setFixedWidth(380)
        results_layout = QVBoxLayout(results)
        results_layout.setContentsMargins(22, 20, 22, 20)
        results_layout.setSpacing(12)

        results_title = QLabel("Scan Results")
        results_title.setObjectName("SectionTitle")
        results_layout.addWidget(results_title)

        self.verdict_badge = QLabel("Waiting for scan...")
        self.verdict_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.verdict_badge.setMinimumHeight(44)
        self.set_badge(MUTED, "Waiting for scan...")
        results_layout.addWidget(self.verdict_badge)

        self.confidence_label = QLabel("Phishing Probability: -")
        self.confidence_label.setStyleSheet(f"color: {MUTED};")
        results_layout.addWidget(self.confidence_label)

        self.confidence_bar = QProgressBar()
        self.confidence_bar.setRange(0, 100)
        self.confidence_bar.setValue(0)
        results_layout.addWidget(self.confidence_bar)

        results_layout.addSpacing(8)

        sensitive_title = QLabel("Sensitive Information")
        sensitive_title.setStyleSheet("font-weight: bold; color: white;")
        results_layout.addWidget(sensitive_title)

        self.sensitive_result = QLabel("Waiting for scan...")
        self.sensitive_result.setWordWrap(True)
        self.sensitive_result.setTextFormat(Qt.TextFormat.RichText)
        self.sensitive_result.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.sensitive_result.setStyleSheet(f"color: {MUTED};")
        results_layout.addWidget(self.sensitive_result, 1)

        layout.addLayout(left, 1)
        layout.addWidget(results)
        return page

    def create_history_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)

        self.history_table = QTableWidget(0, 3)
        self.history_table.setHorizontalHeaderLabels(["Time", "Operation", "Details"])
        self.history_table.setAlternatingRowColors(True)
        self.history_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.history_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.history_table.setShowGrid(False)
        self.history_table.verticalHeader().setVisible(False)
        self.history_table.verticalHeader().setDefaultSectionSize(40)

        header = self.history_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)

        layout.addWidget(self.history_table)
        return page

    # ----------------------------------------------------------- helpers
    def show_page(self, index):
        self.pages.setCurrentIndex(index)
        if hasattr(self,'_page_fades') and 0 <= index < len(self._page_fades):
            self._page_fades[index].fade_in()
        self.page_title.setText(self.PAGES[index][1])
        self.page_subtitle.setText(self.SUBTITLES[index])

        for i, button in enumerate(self.nav_buttons):
            button.setChecked(i == index)

        name = self.PAGES[index][1]
        if name == "Dashboard":
            self.refresh_stats()
        elif name in ("Adaptive Protection", "Open Envelope", "Secure Messaging", "Key Management"):
            self.refresh_keys()
        elif name == "Security History":
            self.refresh_history()

    def update_char_count(self):
        count = len(self.message_input.toPlainText())
        self.char_count.setText(f"{count:,} characters")

    def clear_scanner(self):
        self.message_input.clear()
        self.scan_status.setText("")
        self.set_badge(MUTED, "Waiting for scan...")
        self.confidence_label.setText("Phishing Probability: -")
        self.set_bar(0, MUTED)
        self.sensitive_result.setText("Waiting for scan...")

    def set_badge(self, color, text):
        self.verdict_badge.setText(text)
        self.verdict_badge.setStyleSheet(
            f"background-color: {BG}; color: {color}; border: 1px solid {color};"
            f" border-radius: 10px; font-size: 15px; font-weight: bold;"
        )

    def set_bar(self, value, color):
        self.confidence_bar.setValue(int(value))
        self.confidence_bar.setStyleSheet(
            f"QProgressBar::chunk {{ background-color: {color}; border-radius: 5px; }}"
        )

    @staticmethod
    def mask(value):
        """Show only the edges of a sensitive value, e.g. 12••••••89."""
        value = str(value)
        if len(value) <= 4:
            return "•" * len(value)
        return value[:2] + "•" * (len(value) - 4) + value[-2:]

    def refresh_stats(self):
        self.stats = {
            "scans":      self.db.count("Scan"),
            "phishing":   self.db.count("Phishing Detected"),
            "sensitive":  self.db.count("Sensitive Data Found"),
            "encryption": self.db.count("Encrypt"),
        }
        for key, label in self.stat_labels.items():
            label.setText(str(self.stats[key]))
        self._refresh_feed()
        self._refresh_session_gauge()

    # ---- dashboard feed & gauge helpers
    _FEED_COLORS = {
        "Phishing Detected": (DANGER, "PHISHING"),
        "Sensitive Data Found": (WARN,   "SENSITIVE"),
        "Integrity Check":    (CYAN,    "INTEGRITY"),
        "Key Management":     (PURPLE,  "KEY MGMT"),
    }

    def _refresh_feed(self):
        if not hasattr(self, "feed_items_layout"):
            return
        while self.feed_items_layout.count():
            item = self.feed_items_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        rows = self.db.get_history(6)
        if not rows:
            empty = QLabel("No activity yet.")
            empty.setStyleSheet(f"color: {TEXT}; font-size: 13px; padding: 8px 0;")
            self.feed_items_layout.addWidget(empty)
            return

        for entry in rows:
            op    = entry["operation"]
            detail = entry["details"] or ""
            ts    = entry["ts"].split(" ")[-1][:5]

            # badge
            badge_color, badge_text = PURPLE, "ACTION"
            for key, (col, lbl) in self._FEED_COLORS.items():
                if op.startswith(key):
                    badge_color, badge_text = col, lbl
                    break
            if op.startswith("Encrypt"):
                badge_color, badge_text = SAFE,   "ENCRYPTED"
            elif op.startswith("Decrypt"):
                badge_color, badge_text = INDIGO,  "DECRYPTED"

            row_w = QWidget()
            row_w.setStyleSheet("QWidget { border-bottom: 1px solid #1E1E35; }")
            row_layout = QHBoxLayout(row_w)
            row_layout.setContentsMargins(2, 7, 2, 7)
            row_layout.setSpacing(10)

            # badge: transparent bg, colored border + text only
            badge_lbl = QLabel(badge_text)
            badge_lbl.setFixedWidth(76)
            badge_lbl.setFixedHeight(20)
            badge_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            badge_lbl.setStyleSheet(
                f"background: transparent;"
                f" border: 1px solid {badge_color};"
                f" color: {badge_color};"
                f" font-size: 9px; font-weight: bold;"
                f" border-radius: 4px;"
            )

            # text: op name + detail on one line, truncated
            op_short    = op.split("(")[0].strip()
            detail_short = detail[:40] + ("…" if len(detail) > 40 else "")
            line = op_short + (f"  —  {detail_short}" if detail_short else "")

            text_lbl = QLabel(line)
            text_lbl.setStyleSheet(
                f"color: {TEXT}; font-size: 12px; background: transparent;"
            )
            text_lbl.setSizePolicy(
                text_lbl.sizePolicy().horizontalPolicy(),
                text_lbl.sizePolicy().verticalPolicy()
            )

            time_lbl = QLabel(ts)
            time_lbl.setFixedWidth(38)
            time_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            time_lbl.setStyleSheet(
                f"color: {MUTED}; font-size: 10px;"
                f" font-family: monospace; background: transparent;"
            )

            row_layout.addWidget(badge_lbl)
            row_layout.addWidget(text_lbl, 1)
            row_layout.addWidget(time_lbl)
            self.feed_items_layout.addWidget(row_w)

    def _refresh_session_gauge(self):
        import re as _re
        if not hasattr(self, "session_gauge"):
            return
        rows = self.db.get_history(50)
        scores = []
        for r in rows:
            if r["operation"].startswith("Encrypt (Envelope"):
                m = _re.search(r"Risk (\d+)/100", r["details"] or "")
                if m:
                    scores.append(int(m.group(1)))

        if not scores:
            self.session_gauge.set_value(0, PURPLE, "No data")
            self.session_level_badge.setText("Run Adaptive Protection")
            self.session_level_badge.setStyleSheet(
                f"color: {MUTED2}; border: 1px solid {BORDER2};"
                f" border-radius: 8px; padding: 3px 10px; font-size: 11px;"
            )
            self.high_risk_lbl.setText("")
            return

        avg = round(sum(scores) / len(scores))
        high_count = sum(1 for sc in scores if sc >= 55)
        if avg < 20:
            color, level = SAFE, "Low Risk"
        elif avg < 55:
            color, level = WARN, "Medium Risk"
        else:
            color, level = DANGER, "High Risk"

        self.session_gauge.set_value(avg, color, "avg score")
        self.session_level_badge.setText(level)
        self.session_level_badge.setStyleSheet(
            f"background: rgba(0,0,0,0); border: 1px solid {color};"
            f" color: {color}; border-radius: 8px; padding: 4px 10px; font-size: 12px;"
        )
        if high_count:
            self.high_risk_lbl.setText(
                f"{high_count} high-risk message{'s' if high_count > 1 else ''}\nin this session"
            )
        else:
            self.high_risk_lbl.setText("No high-risk messages")

    # ------------------------------------------------------------- scan
    def run_security_scan(self):
        message = self.message_input.toPlainText().strip()

        if not message:
            self.scan_status.setStyleSheet(f"color: {WARN};")
            self.scan_status.setText("! Please enter a message before scanning.")
            return

        if self.worker is not None and self.worker.isRunning():
            return

        self.scan_button.setEnabled(False)
        self.scan_button.setText("Scanning...")
        self.scan_status.setStyleSheet(f"color: {MUTED};")
        self.scan_status.setText("Analyzing message...")

        self.worker = ScanWorker(message)
        self.worker.done.connect(lambda results: self.on_scan_done(message, results))
        self.worker.failed.connect(self.on_scan_failed)
        self.worker.finished.connect(self.on_scan_finished)
        self.worker.start()

    def on_scan_finished(self):
        self.scan_button.setEnabled(True)
        self.scan_button.setText("Scan Message   (Ctrl+Enter)")

    def on_scan_failed(self, error):
        self.scan_status.setStyleSheet(f"color: {DANGER};")
        self.scan_status.setText(f"✕ Scan Error: {error}")

    def on_scan_done(self, message, results):
        phishing = results["phishing"]
        sensitive = results["sensitive_info"]

        prediction = str(phishing["prediction"])
        try:
            confidence = float(phishing["confidence"])
        except (TypeError, ValueError):
            confidence = 0.0

        is_phishing = any(
            word in prediction.lower() for word in ("phish", "spam", "malicious")
        ) and "not" not in prediction.lower() and "legit" not in prediction.lower()
        has_sensitive = bool(sensitive["is_sensitive"])

        # ---- verdict
        if is_phishing:
            color, verdict = DANGER, f"✕ {prediction}"
        elif has_sensitive:
            color, verdict = WARN, f"! {prediction} (sensitive data)"
        else:
            color, verdict = SAFE, f"✓  {prediction}"

        self.set_badge(color, verdict)
        self.confidence_label.setText(f"Phishing Probability: {confidence:g}%")
        self.set_bar(confidence, color)

        # ---- sensitive findings
        if has_sensitive:
            rows = "".join(
                f"<li style='margin-bottom:6px;'><b style='color:{WARN};'>{item['type']}</b>"
                f"<br><span style='color:{TEXT};'>{self.mask(item['value'])}</span></li>"
                for item in sensitive["findings"]
            )
            self.sensitive_result.setText(
                f"<p style='color:{WARN};'><b>{sensitive['count']} item(s) found</b></p>"
                f"<ul style='margin-left:-18px;'>{rows}</ul>"
            )
        else:
            self.sensitive_result.setText(
                f"<span style='color:{SAFE};'>No sensitive information detected.</span>"
            )

        self.scan_status.setStyleSheet(f"color: {SAFE};")
        self.scan_status.setText("✓  Security scan completed.")

        # ---- history (the message itself is never stored) + stats
        self.db.log("Scan", f"{prediction} ({confidence:g}%)")
        if is_phishing:
            self.db.log("Phishing Detected", f"Probability {confidence:g}%")
        if has_sensitive:
            kinds = ", ".join(sorted({f["type"] for f in sensitive["findings"]}))
            self.db.log("Sensitive Data Found", f"{sensitive['count']} item(s): {kinds}")
        self.refresh_stats()

    # ======================================================== shared helpers
    def style_badge(self, label, color, text):
        label.setText(text)
        label.setStyleSheet(
            f"background-color: {BG}; color: {color}; border: 1px solid {color};"
            f" border-radius: 10px; font-size: 15px; font-weight: bold; padding: 8px;"
        )

    def set_status(self, label, text, color):
        """Feedback is shown as a toast; the inline label stays empty."""
        label.setText("")
        self.toast.show_message(text, color)

    @staticmethod
    def copy_to_clipboard(text):
        if text:
            QApplication.clipboard().setText(text)

    # ======================================================= secure messaging
    KEY_HINTS = {
        "Caesar": "Shift number (e.g. 3)",
        "Vigenère": "Keyword, letters only (e.g. LEMON)",
        "Hill": "4 letters = 2x2 matrix (e.g. DDCF)",
        "AES-256": "Password",
    }

    def create_messaging_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        controls = QHBoxLayout()
        controls.setSpacing(12)

        self.algo_combo = QComboBox()
        self.algo_combo.addItems(["Caesar", "Vigenère", "Hill", "AES-256", "RSA-2048"])
        self.algo_combo.setMinimumWidth(180)

        self.key_input = QLineEdit()
        self.key_input.setObjectName("Field")

        self.rsa_key_combo = QComboBox()
        self.rsa_key_combo.setMinimumWidth(260)

        controls.addWidget(QLabel("Algorithm"))
        controls.addWidget(self.algo_combo)
        controls.addSpacing(10)
        controls.addWidget(QLabel("Key"))
        controls.addWidget(self.key_input, 1)
        controls.addWidget(self.rsa_key_combo, 1)
        layout.addLayout(controls)

        panels = QHBoxLayout()
        panels.setSpacing(16)

        left = QVBoxLayout()
        left_title = QLabel("Message")
        left_title.setObjectName("SectionTitle")
        self.msg_input = QTextEdit()
        self.msg_input.setObjectName("MessageInput")
        self.msg_input.setAcceptRichText(False)
        self.msg_input.setPlaceholderText("Type the message to encrypt, or paste a ciphertext to decrypt...")
        left.addWidget(left_title)
        left.addWidget(self.msg_input, 1)

        right = QVBoxLayout()
        right_title = QLabel("Result")
        right_title.setObjectName("SectionTitle")
        self.msg_output = QTextEdit()
        self.msg_output.setObjectName("Output")
        self.msg_output.setReadOnly(True)
        right.addWidget(right_title)
        right.addWidget(self.msg_output, 1)

        panels.addLayout(left, 1)
        panels.addLayout(right, 1)
        layout.addLayout(panels, 1)

        buttons = QHBoxLayout()
        buttons.setSpacing(10)

        encrypt_btn = QPushButton("Encrypt")
        encrypt_btn.setObjectName("Primary")
        decrypt_btn = QPushButton("Decrypt")
        decrypt_btn.setObjectName("Primary")
        copy_btn = QPushButton("Copy Result")
        copy_btn.setObjectName("Secondary")
        reuse_btn = QPushButton("Use Result as Message")
        reuse_btn.setObjectName("Secondary")
        for b in (encrypt_btn, decrypt_btn, copy_btn, reuse_btn):
            b.setMinimumHeight(44)
            b.setCursor(Qt.CursorShape.PointingHandCursor)

        encrypt_btn.clicked.connect(lambda: self.run_crypto("encrypt"))
        decrypt_btn.clicked.connect(lambda: self.run_crypto("decrypt"))
        copy_btn.clicked.connect(lambda: self.copy_to_clipboard(self.msg_output.toPlainText()))
        reuse_btn.clicked.connect(self.reuse_output)

        buttons.addWidget(encrypt_btn, 1)
        buttons.addWidget(decrypt_btn, 1)
        buttons.addWidget(copy_btn)
        buttons.addWidget(reuse_btn)
        layout.addLayout(buttons)

        self.msg_status = QLabel("")
        self.msg_status.setWordWrap(True)
        layout.addWidget(self.msg_status)

        self.algo_combo.currentTextChanged.connect(self.on_algo_changed)
        self.on_algo_changed(self.algo_combo.currentText())
        return page

    def on_algo_changed(self, algo):
        is_rsa = algo == "RSA-2048"
        self.rsa_key_combo.setVisible(is_rsa)
        self.key_input.setVisible(not is_rsa)
        self.key_input.setPlaceholderText(self.KEY_HINTS.get(algo, ""))
        self.key_input.setEchoMode(
            QLineEdit.EchoMode.Password if algo == "AES-256" else QLineEdit.EchoMode.Normal
        )

    def reuse_output(self):
        text = self.msg_output.toPlainText()
        if text:
            self.msg_input.setPlainText(text)
            self.msg_output.clear()

    def run_crypto(self, mode):
        algo = self.algo_combo.currentText()
        text = self.msg_input.toPlainText()

        try:
            if not text.strip():
                raise ValueError("Please enter a message first.")
            encrypt = mode == "encrypt"
            data = text if encrypt else text.strip()

            if algo == "RSA-2048":
                name = self.rsa_key_combo.currentText()
                key = self.db.get_key(name) if name else None
                if key is None:
                    raise ValueError("No RSA key available. Generate one in Key Management first.")
                if encrypt:
                    result = rsa_encrypt(data, key["public_key"])
                else:
                    if not key["private_key"]:
                        raise ValueError("This key has no private part, so it cannot decrypt.")
                    result = rsa_decrypt(data, key["private_key"])
            else:
                key = self.key_input.text()
                if not key:
                    raise ValueError("Please enter a key.")
                if algo == "Caesar":
                    try:
                        shift = int(key)
                    except ValueError:
                        raise ValueError("Caesar key must be a whole number.")
                    result = (caesar_encrypt if encrypt else caesar_decrypt)(data, shift)
                elif algo == "Vigenère":
                    result = (vigenere_encrypt if encrypt else vigenere_decrypt)(data, key)
                elif algo == "Hill":
                    result = (hill_encrypt if encrypt else hill_decrypt)(data, key)
                else:
                    result = (aes_encrypt if encrypt else aes_decrypt)(data, key)

            self.msg_output.setPlainText(result)
            verb = "Encrypt" if encrypt else "Decrypt"
            self.db.log(f"{verb} ({algo})", f"{len(data)} characters")
            self.refresh_stats()
            self.set_status(self.msg_status, f"✓  {verb}ed successfully with {algo}.", SAFE)

        except ValueError as error:
            self.set_status(self.msg_status, f"! {error}", WARN)
        except Exception as error:
            self.set_status(self.msg_status, f"✕ Unexpected error: {error}", DANGER)

    # ======================================================= integrity checker
    def create_integrity_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        title = QLabel("Message")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        self.integrity_input = QTextEdit()
        self.integrity_input.setObjectName("MessageInput")
        self.integrity_input.setAcceptRichText(False)
        self.integrity_input.setPlaceholderText("Paste the message you want to hash or verify...")
        layout.addWidget(self.integrity_input, 1)

        compute_btn = QPushButton("Compute SHA-256")
        compute_btn.setObjectName("Primary")
        compute_btn.setMinimumHeight(44)
        compute_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        compute_btn.clicked.connect(self.compute_hash)
        layout.addWidget(compute_btn)

        hash_row = QHBoxLayout()
        self.hash_output = QLineEdit()
        self.hash_output.setObjectName("Field")
        self.hash_output.setReadOnly(True)
        self.hash_output.setPlaceholderText("SHA-256 hash will appear here")
        copy_btn = QPushButton("Copy")
        copy_btn.setObjectName("Secondary")
        copy_btn.clicked.connect(lambda: self.copy_to_clipboard(self.hash_output.text()))
        hash_row.addWidget(self.hash_output, 1)
        hash_row.addWidget(copy_btn)
        layout.addLayout(hash_row)

        verify_title = QLabel("Verify Integrity")
        verify_title.setObjectName("SectionTitle")
        layout.addSpacing(8)
        layout.addWidget(verify_title)

        verify_hint = QLabel("Paste the hash you received with the message and check that it matches.")
        verify_hint.setObjectName("Description")
        layout.addWidget(verify_hint)

        verify_row = QHBoxLayout()
        self.expected_hash = QLineEdit()
        self.expected_hash.setObjectName("Field")
        self.expected_hash.setPlaceholderText("Expected SHA-256 hash")
        verify_btn = QPushButton("Verify")
        verify_btn.setObjectName("Primary")
        verify_btn.setMinimumHeight(44)
        verify_btn.clicked.connect(self.verify_hash)
        verify_row.addWidget(self.expected_hash, 1)
        verify_row.addWidget(verify_btn)
        layout.addLayout(verify_row)

        self.integrity_badge = QLabel("")
        self.integrity_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.integrity_badge.setMinimumHeight(44)
        layout.addWidget(self.integrity_badge)
        return page

    def compute_hash(self):
        text = self.integrity_input.toPlainText()
        if not text:
            self.style_badge(self.integrity_badge, WARN, "! Please enter a message first.")
            return
        self.hash_output.setText(sha256_hex(text))
        self.db.log("Integrity Hash", f"SHA-256 of {len(text)} characters")

    def verify_hash(self):
        text = self.integrity_input.toPlainText()
        expected = self.expected_hash.text().strip()
        if not text or not expected:
            self.style_badge(self.integrity_badge, WARN, "! Enter both the message and the expected hash.")
            return
        if verify_integrity(text, expected):
            self.style_badge(self.integrity_badge, SAFE, "✓  Message is intact: hashes match.")
            self.db.log("Integrity Check", "Match")
        else:
            self.style_badge(self.integrity_badge, DANGER, "✕ Hashes do NOT match: the message was modified.")
            self.db.log("Integrity Check", "Mismatch")

    # ======================================================== key management
    def create_keys_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        generate_row = QHBoxLayout()
        generate_row.setSpacing(10)
        self.key_name_input = QLineEdit()
        self.key_name_input.setObjectName("Field")
        self.key_name_input.setPlaceholderText("Key name (e.g. my-rsa-key)")
        generate_btn = QPushButton("Generate RSA-2048 Key Pair")
        generate_btn.setObjectName("Primary")
        generate_btn.setMinimumHeight(44)
        generate_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        generate_btn.clicked.connect(self.generate_key)
        generate_row.addWidget(self.key_name_input, 1)
        generate_row.addWidget(generate_btn)
        layout.addLayout(generate_row)

        self.keys_table = QTableWidget(0, 3)
        self.keys_table.setHorizontalHeaderLabels(["Name", "Type", "Created"])
        self.keys_table.setAlternatingRowColors(True)
        self.keys_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.keys_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.keys_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.keys_table.setShowGrid(False)
        self.keys_table.verticalHeader().setVisible(False)
        self.keys_table.verticalHeader().setDefaultSectionSize(38)
        header = self.keys_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.keys_table.itemSelectionChanged.connect(self.on_key_selected)
        layout.addWidget(self.keys_table, 1)

        pub_title = QLabel("Public Key (safe to share)")
        pub_title.setObjectName("SectionTitle")
        layout.addWidget(pub_title)

        self.key_public_view = QTextEdit()
        self.key_public_view.setObjectName("Output")
        self.key_public_view.setReadOnly(True)
        self.key_public_view.setMaximumHeight(130)
        layout.addWidget(self.key_public_view)

        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        copy_btn = QPushButton("Copy Public Key")
        export_btn = QPushButton("Export Private Key…")
        delete_btn = QPushButton("Delete Key")
        for b in (copy_btn, export_btn, delete_btn):
            b.setObjectName("Secondary")
            b.setMinimumHeight(42)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            buttons.addWidget(b)
        copy_btn.clicked.connect(lambda: self.copy_to_clipboard(self.key_public_view.toPlainText()))
        export_btn.clicked.connect(self.export_private_key)
        delete_btn.clicked.connect(self.delete_key)
        layout.addLayout(buttons)

        self.keys_status = QLabel("")
        self.keys_status.setWordWrap(True)
        layout.addWidget(self.keys_status)
        return page

    def refresh_keys(self):
        keys = self.db.list_keys()

        self.keys_table.setRowCount(0)
        for row, key in enumerate(keys):
            self.keys_table.insertRow(row)
            for column, value in enumerate((key["name"], key["kind"], key["created"])):
                self.keys_table.setItem(row, column, QTableWidgetItem(value))
        self.key_public_view.clear()

        for combo in (self.rsa_key_combo, self.protect_key_combo, self.open_key_combo):
            current = combo.currentText()
            combo.clear()
            combo.addItems([k["name"] for k in keys])
            if current:
                index = combo.findText(current)
                if index >= 0:
                    combo.setCurrentIndex(index)

    def selected_key_name(self):
        row = self.keys_table.currentRow()
        if row < 0:
            return None
        item = self.keys_table.item(row, 0)
        return item.text() if item else None

    def on_key_selected(self):
        name = self.selected_key_name()
        key = self.db.get_key(name) if name else None
        self.key_public_view.setPlainText(key["public_key"] if key else "")

    def generate_key(self):
        name = self.key_name_input.text().strip()
        if not name:
            self.set_status(self.keys_status, "! Please enter a name for the key.", WARN)
            return
        if self.db.get_key(name):
            self.set_status(self.keys_status, f"! A key named '{name}' already exists.", WARN)
            return

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            private_pem, public_pem = generate_rsa_keypair()
            self.db.save_key(name, "RSA-2048", public_pem, private_pem)
        finally:
            QApplication.restoreOverrideCursor()

        self.key_name_input.clear()
        self.refresh_keys()
        self.set_status(self.keys_status, f"✓  Key '{name}' generated and saved.", SAFE)

    def export_private_key(self):
        name = self.selected_key_name()
        key = self.db.get_key(name) if name else None
        if not key or not key["private_key"]:
            self.set_status(self.keys_status, "! Select a key first.", WARN)
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export private key", f"{name}_private.pem", "PEM files (*.pem)"
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(key["private_key"])
        self.db.log("Key Management", f"Exported private key '{name}'")
        self.set_status(self.keys_status, "✓  Private key exported. Keep that file secret!", SAFE)

    def delete_key(self):
        name = self.selected_key_name()
        if not name:
            self.set_status(self.keys_status, "! Select a key first.", WARN)
            return
        answer = QMessageBox.question(
            self, "Delete key",
            f"Delete key '{name}'? Messages encrypted with it can no longer be decrypted.",
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        self.db.delete_key(name)
        self.refresh_keys()
        self.set_status(self.keys_status, f"Key '{name}' deleted.", MUTED)

    # ================================================================ history
    OP_COLORS = {
        "Phishing Detected": DANGER,
        "Sensitive Data Found": WARN,
        "Scan": ACCENT,
        "Integrity Check": ACCENT,
    }

    def refresh_history(self):
        rows = self.db.get_history(300)
        self.history_table.setRowCount(0)
        for row, entry in enumerate(rows):
            self.history_table.insertRow(row)
            operation = entry["operation"]
            if operation in self.OP_COLORS:
                color = self.OP_COLORS[operation]
            elif operation.startswith(("Encrypt", "Decrypt")):
                color = SAFE
            else:
                color = TEXT
            for column, value in enumerate((entry["ts"], operation, entry["details"] or "")):
                item = QTableWidgetItem(value)
                if column == 1:
                    item.setForeground(QColor(color))
                self.history_table.setItem(row, column, item)

    # ====================================================== adaptive protection
    def create_protect_page(self):
        page = QWidget()
        layout = QHBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(20)

        # ---- left column
        left = QVBoxLayout()
        left.setSpacing(10)

        title = QLabel("Your Message")
        title.setObjectName("SectionTitle")
        left.addWidget(title)

        self.protect_input = QTextEdit()
        self.protect_input.setObjectName("MessageInput")
        self.protect_input.setAcceptRichText(False)
        self.protect_input.setPlaceholderText("Type your message. It is analysed live while you type...")
        self.protect_input.setMinimumHeight(140)
        self.protect_input.textChanged.connect(self.schedule_analysis)
        left.addWidget(self.protect_input, 2)

        legend = QLabel(
            f"<span style='color:{DANGER};'>■</span> sensitive data"
            f" &nbsp;&nbsp; <span style='color:{WARN};'>■</span> suspicious wording"
        )
        legend.setTextFormat(Qt.TextFormat.RichText)
        legend.setStyleSheet(f"color: {MUTED}; font-size: 12px;")
        left.addWidget(legend)

        fields = QHBoxLayout()
        fields.setSpacing(10)
        self.protect_password = QLineEdit()
        self.protect_password.setObjectName("Field")
        self.protect_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.protect_password.setPlaceholderText("Password")
        self.protect_key_combo = QComboBox()
        self.protect_key_combo.setMinimumWidth(200)
        fields.addWidget(self.protect_password, 1)
        fields.addWidget(QLabel("Recipient key"))
        fields.addWidget(self.protect_key_combo, 1)
        left.addLayout(fields)

        protect_btn = QPushButton("Protect Message")
        protect_btn.setObjectName("Primary")
        protect_btn.setMinimumHeight(46)
        protect_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        protect_btn.clicked.connect(self.protect_message)
        left.addWidget(protect_btn)

        self.protect_status = QLabel("")
        self.protect_status.setWordWrap(True)
        left.addWidget(self.protect_status)

        env_title = QLabel("Secure Envelope")
        env_title.setObjectName("SectionTitle")
        left.addWidget(env_title)

        self.envelope_output = QTextEdit()
        self.envelope_output.setObjectName("Output")
        self.envelope_output.setReadOnly(True)
        self.envelope_output.setPlaceholderText("The protected envelope will appear here")
        left.addWidget(self.envelope_output, 2)

        env_buttons = QHBoxLayout()

        copy_btn = QPushButton("Copy Envelope")
        save_btn = QPushButton("Save as .json…")
        qr_btn = QPushButton("Generate QR")

        for b in (copy_btn, save_btn, qr_btn):
            b.setObjectName("Secondary")
            b.setMinimumHeight(40)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            env_buttons.addWidget(b)

        copy_btn.clicked.connect(
            lambda: self.copy_to_clipboard(self.envelope_output.toPlainText())
        )
        save_btn.clicked.connect(self.save_envelope)
        qr_btn.clicked.connect(self.generate_qr_action)

        left.addLayout(env_buttons)
        for b in (copy_btn, save_btn):
            b.setObjectName("Secondary")
            b.setMinimumHeight(40)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            env_buttons.addWidget(b)
            copy_btn.clicked.connect(lambda: self.copy_to_clipboard(self.envelope_output.toPlainText()))
            save_btn.clicked.connect(self.save_envelope)
            left.addLayout(env_buttons)

        # ---- right column: live risk analysis
        card = QFrame()
        card.setObjectName("Card")
        card.setFixedWidth(330)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(20, 18, 20, 18)
        card_layout.setSpacing(10)

        card_title = QLabel("Live Risk Analysis")
        card_title.setObjectName("SectionTitle")
        card_layout.addWidget(card_title)

        self.gauge = RiskGauge()
        card_layout.addWidget(self.gauge)

        self.level_badge = QLabel("")
        self.level_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.style_badge(self.level_badge, MUTED, "Waiting for message...")
        card_layout.addWidget(self.level_badge)

        plan_title = QLabel("Protection plan")
        plan_title.setStyleSheet("font-weight: bold; color: white;")
        card_layout.addWidget(plan_title)

        self.plan_label = QLabel("")
        self.plan_label.setWordWrap(True)
        self.plan_label.setTextFormat(Qt.TextFormat.RichText)
        card_layout.addWidget(self.plan_label)

        why_title = QLabel("Why this score?")
        why_title.setStyleSheet("font-weight: bold; color: white;")
        card_layout.addWidget(why_title)

        self.reasons_label = QLabel("")
        self.reasons_label.setWordWrap(True)
        self.reasons_label.setTextFormat(Qt.TextFormat.RichText)
        self.reasons_label.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.reasons_label.setStyleSheet(f"color: {MUTED};")
        card_layout.addWidget(self.reasons_label, 1)

        layout.addLayout(left, 1)
        layout.addWidget(card)

        # live analysis with a short delay so we don't scan on every keystroke
        self.analysis_timer = QTimer(self)
        self.analysis_timer.setSingleShot(True)
        self.analysis_timer.setInterval(350)
        self.analysis_timer.timeout.connect(self.update_analysis)
        return page

    def schedule_analysis(self):
        self.analysis_timer.start()

    def update_analysis(self):
        text = self.protect_input.toPlainText()

        if not text.strip():
            self.gauge.set_value(0, MUTED, "Risk Score")
            self.style_badge(self.level_badge, MUTED, "Waiting for message...")
            self.plan_label.setText("")
            self.reasons_label.setText("")
            self.protect_input.setExtraSelections([])
            return

        analysis = analyze(text)
        level = analysis["level"]
        color = LEVEL_COLORS[level]
        plan = PLANS[level]

        self.gauge.set_value(analysis["score"], color, "Risk Score")
        self.style_badge(self.level_badge, color, f"{level} Risk")
        self.plan_label.setText(
            f"<b style='color:white;'>{plan['scheme']}</b><br>"
            f"<span style='color:{MUTED};'>Requires {plan['needs']}</span>"
        )
        self.reasons_label.setText("<br>".join(f"• {r}" for r in analysis["reasons"]))
        self.apply_highlights(text, analysis["highlights"])

    @staticmethod
    def _u16(text, index):
        """Qt documents count UTF-16 units, Python counts code points."""
        return len(text[:index].encode("utf-16-le")) // 2

    def apply_highlights(self, text, highlights):
        selections = []
        for start, end, kind in highlights:
            color = QColor(DANGER if kind == "sensitive" else WARN)
            color.setAlpha(90)
            fmt = QTextCharFormat()
            fmt.setBackground(color)

            cursor = QTextCursor(self.protect_input.document())
            cursor.setPosition(self._u16(text, start))
            cursor.setPosition(self._u16(text, end), QTextCursor.MoveMode.KeepAnchor)

            selection = QTextEdit.ExtraSelection()
            selection.cursor = cursor
            selection.format = fmt
            selections.append(selection)
        self.protect_input.setExtraSelections(selections)

    def protect_message(self):
        text = self.protect_input.toPlainText()
        try:
            analysis = analyze(text)
            name = self.protect_key_combo.currentText()
            key = self.db.get_key(name) if name else None
            envelope = protect(
                text,
                password=self.protect_password.text() or None,
                public_pem=key["public_key"] if key else None,
                analysis=analysis,
            )
            self.envelope_output.setPlainText(json.dumps(envelope, indent=2, ensure_ascii=False))

            level, score = analysis["level"], analysis["score"]
            self.db.log(f"Encrypt (Envelope {level})", f"Risk {score}/100, {envelope['scheme']}")
            self.refresh_stats()
            self.set_status(
                self.protect_status,
                f"✓  Protected with {envelope['scheme']} (risk {score}/100, {level}).",
                SAFE,
            )
        except ValueError as error:
            self.set_status(self.protect_status, f"! {error}", WARN)
        except Exception as error:
            self.set_status(self.protect_status, f"✕ Unexpected error: {error}", DANGER)

    def save_envelope(self):
        content = self.envelope_output.toPlainText()
        if not content:
            self.set_status(self.protect_status, "! Protect a message first.", WARN)
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save envelope", "secure_envelope.json", "JSON files (*.json)"
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            self.set_status(self.protect_status, "✓  Envelope saved.", SAFE)

    def generate_qr_action(self):
        content = self.envelope_output.toPlainText().strip()

        try:
            if not content:
             raise ValueError("Protect a message first.")

            envelope = json.loads(content)

            path, _ = QFileDialog.getSaveFileName(
                self,
                "Save SecureAI QR",
                "secureai_qr.png",
                "PNG Images (*.png)"
            )

            if not path:
                return

            if not path.lower().endswith(".png"):
                path += ".png"

            generate_qr(envelope, path)

            self.set_status(
                self.protect_status,
                "✓ QR code generated and saved successfully.",
                SAFE
            )

            self.db.log("QR Generated", "Secure Envelope exported as QR image")
            self.refresh_stats()

        except ValueError as error:
            self.set_status(self.protect_status, f"! {error}", WARN)

        except Exception as error:
            self.set_status(self.protect_status, f"✕ QR generation failed: {error}", DANGER)
    # ============================================================ open envelope
    
    def create_open_page(self):
        page = QWidget()
        layout = QHBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(20)

        left = QVBoxLayout()
        left.setSpacing(10)
        title = QLabel("Received Envelope")
        title.setObjectName("SectionTitle")
        left.addWidget(title)

        self.open_input = QTextEdit()
        self.open_input.setObjectName("Output")
        self.open_input.setAcceptRichText(False)
        self.open_input.setPlaceholderText("Paste the envelope JSON here, or load it from a file...")
        left.addWidget(self.open_input, 1)

        load_btn = QPushButton("Load from file…")
        qr_import_btn = QPushButton("Import QR Image")

        for btn in (load_btn, qr_import_btn):
            btn.setObjectName("Secondary")
            btn.setMinimumHeight(40)

        load_btn.clicked.connect(self.load_envelope_file)
        qr_import_btn.clicked.connect(self.import_qr_action)

        left.addWidget(load_btn)
        left.addWidget(qr_import_btn)

        fields = QHBoxLayout()
        fields.setSpacing(10)
        self.open_password = QLineEdit()
        self.open_password.setObjectName("Field")
        self.open_password.setEchoMode(QLineEdit.EchoMode.Password)
        self.open_password.setPlaceholderText("Password (if required)")
        self.open_key_combo = QComboBox()
        self.open_key_combo.setMinimumWidth(200)
        fields.addWidget(self.open_password, 1)
        fields.addWidget(QLabel("My key"))
        fields.addWidget(self.open_key_combo, 1)
        left.addLayout(fields)

        open_btn = PulseButton("Open Envelope")
        open_btn.setObjectName("Primary")
        open_btn.setMinimumHeight(46)
        open_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        open_btn.clicked.connect(self.open_envelope_action)
        left.addWidget(open_btn)

        self.open_status = QLabel("")
        self.open_status.setWordWrap(True)
        left.addWidget(self.open_status)

        right = QVBoxLayout()
        right.setSpacing(10)
        result_title = QLabel("Result")
        result_title.setObjectName("SectionTitle")
        right.addWidget(result_title)

        self.open_integrity_badge = QLabel("")
        self.open_integrity_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.open_integrity_badge.setMinimumHeight(44)
        self.style_badge(self.open_integrity_badge, MUTED, "Integrity: not checked yet")
        right.addWidget(self.open_integrity_badge)

        self.open_risk_badge = QLabel("")
        self.open_risk_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.open_risk_badge.setMinimumHeight(44)
        self.style_badge(self.open_risk_badge, MUTED, "Risk level: unknown")
        right.addWidget(self.open_risk_badge)

        self.open_output = QTextEdit()
        self.open_output.setObjectName("MessageInput")
        self.open_output.setReadOnly(True)
        self.open_output.setPlaceholderText("The decrypted message will appear here")
        right.addWidget(self.open_output, 1)

        layout.addLayout(left, 1)
        layout.addLayout(right, 1)
        return page

    def load_envelope_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open envelope", "", "JSON files (*.json);;All files (*)")
        if path:
            with open(path, "r", encoding="utf-8") as f:
                self.open_input.setPlainText(f.read())

    def import_qr_action(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Import SecureAI QR",
            "",
            "Images (*.png *.jpg *.jpeg *.bmp)"
        )

        if not path:
            return

        try:
            envelope = read_qr(path)

            self.open_input.setPlainText(
                json.dumps(envelope, indent=2, ensure_ascii=False)
            )

            self.set_status(
                self.open_status,
                "✓ QR imported successfully. Enter your password or select your private key, then open the envelope.",
                SAFE
            )

            self.db.log("QR Imported", "Secure Envelope imported from QR image")
            self.refresh_stats()

        except ValueError as error:
            self.set_status(
                self.open_status,
                f"! QR import failed: {error}",
                WARN
            )

        except Exception as error:
            self.set_status(
                self.open_status,
                f"✕ Unexpected error: {error}",
                DANGER
            )

    def open_envelope_action(self):
        raw = self.open_input.toPlainText().strip()
        self.open_output.clear()
        try:
            if not raw:
                raise ValueError("Paste an envelope first.")
            name = self.open_key_combo.currentText()
            key = self.db.get_key(name) if name else None
            result = open_envelope(
                raw,
                password=self.open_password.text() or None,
                private_pem=key["private_key"] if key else None,
            )
            level, score = result["risk"]["level"], result["risk"]["score"]
            self.open_output.setPlainText(result["text"])
            self.style_badge(self.open_integrity_badge, SAFE, "✓  Integrity verified: not modified")
            self.style_badge(self.open_risk_badge, LEVEL_COLORS.get(level, MUTED), f"Risk {score}/100 · {level}")
            self.db.log("Decrypt (Envelope)", f"{level} risk envelope opened")
            self.set_status(self.open_status, "✓  Envelope opened successfully.", SAFE)
        except IntegrityError as error:
            self.style_badge(self.open_integrity_badge, DANGER, "✕ Integrity FAILED: envelope was modified")
            self.db.log("Integrity Check", "Envelope tampering detected")
            self.set_status(self.open_status, f"✕ {error}", DANGER)
        except ValueError as error:
            self.set_status(self.open_status, f"! {error}", WARN)
        except Exception as error:
            self.set_status(self.open_status, f"✕ Unexpected error: {error}", DANGER)