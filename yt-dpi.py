#!/usr/bin/env python3
"""
YT-DPI 3.0.2 — Python Edition
Кроссплатформенная версия (Windows/Linux/macOS)

Author: github.com/Vini37
Original idea: github.com/Shiperoid

Описание:
    Диагностическая утилита для выявления проблем с подключением к YouTube,
    вызванных DPI (Deep Packet Inspection) или блокировкой на уровне IP.

Основные возможности:
    - Сканирование 25+ доменов YouTube/Google
    - TLS 1.2/1.3 handshake тесты для определения DPI по SNI
    - DNS диагностика (системный DNS vs DoH)
    - QUIC тест (UDP:443, HTTP/3)
    - TCP16 тест (обнаружение обрыва на 16-20KB — паттерн ТСПУ)
    - IP vs SNI тест (определение типа блокировки)
    - Поддержка HTTP и SOCKS5 прокси с автоопределением типа
    - Интерактивный TUI и headless batch режим
"""

import argparse
import concurrent.futures
import json
import os
import platform
import random
import re
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Optional, Dict, List, Tuple, Any

# ══════════════════════════════════════════════════════════════════════════════
# ПЛАТФОРМА И ИНИЦИАЛИЗАЦИЯ
# ══════════════════════════════════════════════════════════════════════════════
# Определяем ОС для платформо-специфичного кода:
# - Windows: msvcrt для клавиатуры, PowerShell для DNS
# - Linux/macOS: termios для клавиатуры, /etc/resolv.conf для DNS

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
IS_MACOS = platform.system() == "Darwin"

# Импорты для raw terminal input — мгновенное чтение клавиш без Enter.
# Это критично для TUI: пользователь нажимает 'S' и сразу попадает в настройки,
# без необходимости нажимать Enter после каждой команды.
if IS_WINDOWS:
    import msvcrt  # Windows-специфичный модуль для неблокирующего ввода
else:
    import tty      # Управление режимами терминала (raw/cbreak)
    import termios  # Низкоуровневый доступ к атрибутам терминала
    import select   # Мультиплексирование I/O — проверка готовности stdin

# Включаем ANSI escape codes на Windows.
# По умолчанию Windows Console не понимает \033[31m и т.д.
# ENABLE_VIRTUAL_TERMINAL_PROCESSING (0x0004) включает их обработку.
# Без этого цвета и позиционирование курсора не работают в cmd.exe.
if IS_WINDOWS:
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        # -11 = STD_OUTPUT_HANDLE
        # 7 = ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass  # Если не получилось — продолжаем без цветов (graceful degradation)

VERSION = "3.0.2"
SCRIPT_DIR = Path(__file__).resolve().parent

# Пути к конфигурации различаются по платформам:
# - Windows: %LOCALAPPDATA%\YT-DPI\config.json (стандарт Windows)
# - Linux/macOS: ~/.config/yt-dpi/config.json (XDG Base Directory)
if IS_WINDOWS:
    CONFIG_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local")) / "YT-DPI"
else:
    CONFIG_DIR = Path.home() / ".config" / "yt-dpi"

CONFIG_FILE = CONFIG_DIR / "config.json"
DEBUG_LOG = SCRIPT_DIR / "YT-DPI_Debug.log"
TARGETS_FILE = SCRIPT_DIR / "targets.txt"

# Таймауты в миллисекундах.
# 2000ms для HTTP — как в оригинальном PS1 скрипте.
# Меньший таймаут даёт заниженную latency, больший — замедляет сканирование.
TIMEOUT_MS = 2000
PROXY_TIMEOUT_MS = 3000  # Прокси добавляет задержку, даём больше времени

# ══════════════════════════════════════════════════════════════════════════════
# ЦВЕТА ANSI
# ══════════════════════════════════════════════════════════════════════════════
# ANSI escape codes для цветного вывода в терминале.
# Формат: \033[<код>m ... \033[0m
# \033 = ESC (escape character)
# [0m = reset всех атрибутов

class C:
    """ANSI цвета и атрибуты для терминала."""
    RESET = "\033[0m"   # Сброс всех атрибутов — обязателен после каждого цвета
    BOLD = "\033[1m"    # Жирный текст
    DIM = "\033[2m"     # Приглушённый (для второстепенной информации)
    
    # Основные цвета текста (30-37)
    BLACK = "\033[30m"
    RED = "\033[31m"      # Ошибки, блокировки
    GREEN = "\033[32m"    # Успех, доступность
    YELLOW = "\033[33m"   # Предупреждения, частичные блокировки
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"  # ISP/локация
    CYAN = "\033[36m"     # DNS, latency
    WHITE = "\033[37m"
    GRAY = "\033[90m"     # Неактивные элементы, второстепенный текст
    
    # Яркие варианты (90-97) — лучше видны на тёмном фоне
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_CYAN = "\033[96m"
    
    # Цвета фона (40-47) — для статус-бара
    BG_BLACK = "\033[40m"
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"   # Статус OK
    BG_YELLOW = "\033[43m"  # Статус WARNING
    BG_BLUE = "\033[44m"
    BG_MAGENTA = "\033[45m"
    BG_CYAN = "\033[46m"    # Статус IN PROGRESS
    BG_WHITE = "\033[47m"

# ══════════════════════════════════════════════════════════════════════════════
# СТРУКТУРЫ ДАННЫХ
# ══════════════════════════════════════════════════════════════════════════════
# Используем dataclasses для чистого, самодокументируемого кода.
# Enum для вердиктов — предотвращает опечатки в строках.

class Verdict(Enum):
    """
    Вердикты сканирования.
    
    Логика определения:
    - AVAILABLE: HTTP OK + TLS 1.2 OK + TLS 1.3 OK
    - THROTTLED: HTTP OK + один TLS OK + другой TLS FAIL
    - DPI_RESET: RST во время ClientHello (классическая инъекция DPI)
    - DPI_BLOCK: Таймаут/обрыв на TLS (DPI дропает пакеты)
    - IP_BLOCK: HTTP FAIL (полная блокировка IP)
    """
    IDLE = "IDLE"               # Начальное состояние до сканирования
    AVAILABLE = "AVAILABLE"     # Всё работает
    THROTTLED = "THROTTLED"     # Частичная блокировка (один TLS OK, другой нет)
    DPI_RESET = "DPI RESET"     # RST от DPI во время TLS handshake
    DPI_BLOCK = "DPI BLOCK"     # Обрыв/таймаут на TLS
    IP_BLOCK = "IP BLOCK"       # Полная блокировка IP (HTTP не работает)
    TIMEOUT = "TIMEOUT"         # Таймаут соединения
    UNKNOWN = "UNKNOWN"         # Неизвестная ошибка
    SCAN_ABORTED = "SCAN ABORTED"  # Сканирование прервано пользователем

@dataclass
class ProxyConfig:
    """
    Конфигурация прокси-сервера.
    
    Поддерживаемые форматы:
    - HTTP CONNECT: http://host:port или host:port
    - SOCKS5: socks5://host:port
    - С аутентификацией: user:pass@host:port
    
    type может быть:
    - "HTTP" — HTTP CONNECT прокси
    - "SOCKS5" — SOCKS5 прокси
    - "AUTO" — автоопределение (пробуем оба)
    """
    enabled: bool = False       # Включён ли прокси
    type: str = "AUTO"          # HTTP / SOCKS5 / AUTO
    host: str = ""              # Адрес прокси
    port: int = 0               # Порт прокси
    user: str = ""              # Логин (опционально)
    password: str = ""          # Пароль (опционально)

@dataclass
class NetInfo:
    """
    Сетевая информация о текущем подключении.
    
    ВАЖНО: ISP и external_ip НЕ кэшируются — они могут меняться при смене
    провайдера (multi-WAN, failover, VPN). Как показывает issue #2280 в
    speedtest-tracker, кэширование ISP приводит к устаревшим данным.
    Кэшируются только DNS и CDN — они меняются редко.
    """
    dns: str = "UNKNOWN"                        # Системный DNS сервер
    cdn: str = "manifest.googlevideo.com"       # CDN узел (fallback)
    isp: str = "Loading..."                     # Провайдер (от GeoIP API)
    loc: str = "Unknown"                        # Локация (город, страна)
    external_ip: str = ""                       # Внешний IP адрес
    has_ipv6: bool = False                      # Доступен ли IPv6
    timestamp: float = 0                        # Время последнего обновления

@dataclass
class ScanResult:
    """
    Результат сканирования одного домена.
    
    lat_ms хранится отдельно от lat (строка) для использования в графике —
    числовое значение нужно для вычисления количества блоков.
    """
    number: int = 0                     # Порядковый номер в таблице
    target: str = ""                    # Домен (например, youtube.com)
    ip: str = "---"                     # Resolved IP адрес
    http: str = "---"                   # HTTP тест: OK / ERR
    t12: str = "---"                    # TLS 1.2 тест: OK / RST / DRP / N/A
    t13: str = "---"                    # TLS 1.3 тест: OK / RST / DRP / N/A
    lat: str = "---"                    # Latency как строка (для отображения)
    lat_ms: int = 0                     # Latency как число (для графика)
    verdict: Verdict = Verdict.IDLE     # Итоговый вердикт
    rst_phase12: Optional[str] = None   # Фаза RST для TLS 1.2 (RST_CH = ClientHello)
    rst_phase13: Optional[str] = None   # Фаза RST для TLS 1.3

@dataclass
class ExtraDiag:
    """
    Результаты расширенной диагностики.
    
    Заполняется после основного сканирования для глубокого анализа:
    - DNS: сравнение системного DNS и DoH (DNS over HTTPS)
    - QUIC: проверка UDP:443 (HTTP/3)
    - TCP16: обнаружение обрыва на 16-20KB (паттерн ТСПУ)
    - IP vs SNI: определение типа блокировки (по IP или по имени)
    """
    dns: List[Dict] = field(default_factory=list)
    quic: Optional[Dict] = None
    tcp16: Optional[Dict] = None
    ip_vs_sni: Optional[Dict] = None
    rst_stats: Dict[str, int] = field(default_factory=lambda: {"rst_ch": 0, "rst_post": 0})
    recommendations: List[str] = field(default_factory=list)

@dataclass
class Config:
    """
    Конфигурация приложения.
    
    Сохраняется в JSON и загружается при старте.
    Позволяет не вводить настройки заново при каждом запуске.
    
    ВАЖНО: net_cache содержит только DNS и CDN — ISP и IP не кэшируются,
    т.к. они могут меняться при смене провайдера.
    """
    run_count: int = 0                              # Счётчик запусков
    ip_preference: str = "IPv6"                     # Приоритет IPv6 или IPv4
    tls_mode: str = "Auto"                          # Auto / TLS12 / TLS13
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    proxy_history: List[str] = field(default_factory=list)  # Последние 5 прокси
    net_cache: Optional[Dict] = None                # Кэш DNS и CDN (НЕ ISP/IP!)
    dns_cache: Dict[str, str] = field(default_factory=dict) # Кэш DNS резолвов
    debug_log_enabled: bool = False                 # Запись отладочного лога
    use_custom_targets: bool = False                # Использовать targets.txt
    ui_show_lat_bars: bool = True                   # Показывать график latency
    graph_charset: str = "Blocks"                   # Blocks / Ascii
    path_max_hops: int = 15                         # Максимум хопов для traceroute
    path_samples: int = 3                           # Количество проб на хоп

# ══════════════════════════════════════════════════════════════════════════════
# ГЛОБАЛЬНОЕ СОСТОЯНИЕ
# ══════════════════════════════════════════════════════════════════════════════
# Глобальные переменные используются осознанно:
# - config, net_info: разделяются между всеми функциями
# - targets, last_scan_results: обновляются после сканирования
# - dns_cache: thread-safe через dns_lock

config = Config()
net_info = NetInfo()
targets: List[str] = []
last_scan_results: List[ScanResult] = []
extra_diag = ExtraDiag()
dns_cache: Dict[str, str] = {}
dns_lock = threading.Lock()  # Защита dns_cache от race condition

# Debug режим включается через переменную окружения или настройки
debug_enabled = os.environ.get("YT_DPI_DEBUG", "").lower() in ("1", "true", "yes", "on")

# User-Agent для HTTP запросов — маскируемся под Chrome
user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

# ══════════════════════════════════════════════════════════════════════════════
# ТЕРМИНАЛ: RAW INPUT И КУРСОР
# ══════════════════════════════════════════════════════════════════════════════
# Raw mode позволяет читать клавиши мгновенно без Enter.
# Это критично для TUI — иначе пользователю пришлось бы нажимать Enter
# после каждой команды (S, P, D и т.д.), что ломает UX.

_original_termios = None  # Сохранённые настройки терминала для восстановления

def hide_cursor():
    """
    Скрыть курсор терминала.
    
    ANSI escape: \033[?25l
    Курсор мешает при перерисовке TUI — он "прыгает" по экрану.
    """
    sys.stdout.write("\033[?25l")
    sys.stdout.flush()

def show_cursor():
    """
    Показать курсор терминала.
    
    ANSI escape: \033[?25h
    Обязательно вызывать перед выходом, иначе курсор останется скрытым.
    """
    sys.stdout.write("\033[?25h")
    sys.stdout.flush()

def enable_raw_mode():
    """
    Включить raw mode для мгновенного чтения клавиш (Unix).
    
    В нормальном режиме терминал буферизует ввод до Enter.
    В raw mode (cbreak) каждое нажатие сразу доступно для чтения.
    
    Сохраняем оригинальные настройки в _original_termios для восстановления.
    """
    global _original_termios
    if not IS_WINDOWS:
        try:
            _original_termios = termios.tcgetattr(sys.stdin.fileno())
            tty.setcbreak(sys.stdin.fileno())  # cbreak = raw, но с обработкой Ctrl+C
        except Exception:
            pass  # Если не получилось — продолжаем в обычном режиме

def disable_raw_mode():
    """
    Восстановить нормальный режим терминала (Unix).
    
    КРИТИЧНО: без этого терминал останется в raw mode после выхода,
    и пользователь не сможет нормально работать в shell.
    Вызывается в finally блоке для гарантированного выполнения.
    """
    global _original_termios
    if not IS_WINDOWS and _original_termios:
        try:
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, _original_termios)
            _original_termios = None
        except Exception:
            pass

def get_key() -> str:
    """
    Прочитать одну клавишу мгновенно (без Enter).
    
    Возвращает:
        - Символ в нижнем регистре ('s', 'p', 'd', ...)
        - Специальное имя ('enter', 'escape', 'up', 'down', ...)
        - Пустую строку если нет ввода
    
    Реализация различается для Windows и Unix:
    - Windows: msvcrt.kbhit() + msvcrt.getwch()
    - Unix: select.select() + sys.stdin.read(1)
    """
    if IS_WINDOWS:
        # Windows: msvcrt предоставляет неблокирующее чтение клавиш
        if msvcrt.kbhit():
            ch = msvcrt.getwch()
            # Специальные клавиши приходят как \x00 или \xe0 + код
            if ch in ('\x00', '\xe0'):
                ch2 = msvcrt.getwch()
                special = {
                    'H': 'up', 'P': 'down', 'K': 'left', 'M': 'right',
                    'G': 'home', 'O': 'end', 'I': 'pageup', 'Q': 'pagedown',
                }
                return special.get(ch2, f'special_{ord(ch2)}')
            elif ch == '\r':
                return 'enter'
            elif ch == '\x1b':
                return 'escape'
            elif ch == '\x08':
                return 'backspace'
            elif ch == '\x03':
                return 'ctrl_c'
            return ch.lower()
        return ''
    else:
        # Unix: select проверяет готовность stdin без блокировки
        if select.select([sys.stdin], [], [], 0)[0]:
            ch = sys.stdin.read(1)
            if ch == '\x1b':
                # Escape-последовательность (стрелки, Home, End, ...)
                # Формат: ESC [ X где X — код клавиши
                if select.select([sys.stdin], [], [], 0.01)[0]:
                    ch2 = sys.stdin.read(1)
                    if ch2 == '[':
                        if select.select([sys.stdin], [], [], 0.01)[0]:
                            ch3 = sys.stdin.read(1)
                            special = {
                                'A': 'up', 'B': 'down', 'C': 'right', 'D': 'left',
                                'H': 'home', 'F': 'end',
                            }
                            if ch3 in special:
                                return special[ch3]
                            elif ch3 == '5':
                                sys.stdin.read(1)  # Пропускаем '~'
                                return 'pageup'
                            elif ch3 == '6':
                                sys.stdin.read(1)
                                return 'pagedown'
                    return 'escape'
                return 'escape'
            elif ch == '\n' or ch == '\r':
                return 'enter'
            elif ch == '\x7f':
                return 'backspace'
            elif ch == '\x03':
                return 'ctrl_c'
            return ch.lower()
        return ''

def wait_for_key(timeout: float = None) -> str:
    """
    Ждать нажатия клавиши с опциональным таймаутом.
    
    Args:
        timeout: Максимальное время ожидания в секундах (None = бесконечно)
    
    Returns:
        Нажатая клавиша или пустая строка при таймауте
    
    Polling с интервалом 20ms (50 Hz) — баланс между отзывчивостью и CPU.
    """
    start = time.time()
    while True:
        key = get_key()
        if key:
            return key
        if timeout is not None and (time.time() - start) >= timeout:
            return ''
        time.sleep(0.02)

def read_line(prompt: str = "") -> str:
    """
    Прочитать строку с поддержкой backspace.
    
    Используется для ввода прокси и других строковых значений.
    В raw mode input() не работает корректно, поэтому реализуем сами.
    
    Args:
        prompt: Текст приглашения (например, "Адрес: ")
    
    Returns:
        Введённая строка (пустая при Escape)
    """
    if prompt:
        sys.stdout.write(prompt)
        sys.stdout.flush()
    
    show_cursor()  # Курсор нужен для визуальной обратной связи при вводе
    value = ""
    
    while True:
        key = get_key()
        if not key:
            time.sleep(0.02)
            continue
        
        if key == 'enter':
            sys.stdout.write('\n')
            sys.stdout.flush()
            hide_cursor()
            return value
        elif key == 'escape':
            sys.stdout.write('\n')
            sys.stdout.flush()
            hide_cursor()
            return ''
        elif key == 'backspace':
            if value:
                value = value[:-1]
                # \b = backspace, ' ' = затереть символ, \b = вернуть курсор
                sys.stdout.write('\b \b')
                sys.stdout.flush()
        elif key == 'ctrl_c':
            show_cursor()
            raise KeyboardInterrupt
        elif len(key) == 1 and key.isprintable():
            value += key
            sys.stdout.write(key)
            sys.stdout.flush()

# ══════════════════════════════════════════════════════════════════════════════
# ЛОГИРОВАНИЕ
# ══════════════════════════════════════════════════════════════════════════════
# Отладочный лог пишется в файл только если включён debug режим.
# Это позволяет диагностировать проблемы без замедления обычной работы.

def write_debug(msg: str, level: str = "DEBUG"):
    """
    Записать сообщение в отладочный лог.
    
    Args:
        msg: Текст сообщения
        level: Уровень (DEBUG, INFO, WARN, ERROR)
    
    Лог пишется только если:
    - Установлена переменная окружения YT_DPI_DEBUG=1
    - Или включён debug_log_enabled в конфиге
    """
    if not debug_enabled and not config.debug_log_enabled:
        return
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]  # Миллисекунды
    line = f"[{timestamp}] [{level}] {msg}\n"
    try:
        with open(DEBUG_LOG, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass  # Игнорируем ошибки записи — лог не критичен

def write_debug_header():
    """Записать заголовок сессии в отладочный лог."""
    if not debug_enabled and not config.debug_log_enabled:
        return
    write_debug("=" * 60, "INFO")
    write_debug(f"YT-DPI SESSION START v{VERSION} (Python)", "INFO")
    write_debug(f"OS: {platform.system()} {platform.release()}", "INFO")
    write_debug(f"Python: {sys.version.split()[0]} | PID: {os.getpid()}", "INFO")
    write_debug("=" * 60, "INFO")

# ══════════════════════════════════════════════════════════════════════════════
# КОНФИГУРАЦИЯ
# ══════════════════════════════════════════════════════════════════════════════
# Конфигурация сохраняется в JSON для персистентности между запусками.
# Пользователь не должен вводить настройки заново каждый раз.

def load_config() -> Config:
    """
    Загрузить конфигурацию из JSON файла.
    
    Returns:
        Config объект с настройками (или дефолтными если файл не найден)
    
    Graceful degradation: при любой ошибке возвращаем дефолтный Config.
    """
    global config
    if not CONFIG_FILE.exists():
        return Config()
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        cfg = Config()
        cfg.run_count = data.get("run_count", 0)
        cfg.ip_preference = data.get("ip_preference", "IPv6")
        cfg.tls_mode = data.get("tls_mode", "Auto")
        cfg.proxy_history = data.get("proxy_history", [])
        cfg.net_cache = data.get("net_cache")
        cfg.dns_cache = data.get("dns_cache", {})
        cfg.debug_log_enabled = data.get("debug_log_enabled", False)
        cfg.use_custom_targets = data.get("use_custom_targets", TARGETS_FILE.exists())
        cfg.ui_show_lat_bars = data.get("ui_show_lat_bars", True)
        cfg.graph_charset = data.get("graph_charset", "Blocks")
        cfg.path_max_hops = data.get("path_max_hops", 15)
        cfg.path_samples = data.get("path_samples", 3)
        # Прокси загружаем отдельно — вложенный объект
        if "proxy" in data:
            p = data["proxy"]
            cfg.proxy = ProxyConfig(
                enabled=p.get("enabled", False),
                type=p.get("type", "AUTO"),
                host=p.get("host", ""),
                port=p.get("port", 0),
                user=p.get("user", ""),
                password=p.get("pass", "")
            )
        config = cfg
        return cfg
    except Exception as e:
        write_debug(f"Config load error: {e}", "WARN")
        return Config()

def save_config():
    """
    Сохранить конфигурацию в JSON файл.
    
    Создаёт директорию если не существует.
    Игнорирует ошибки записи — конфиг не критичен для работы.
    
    ВАЖНО: net_cache содержит только DNS и CDN — ISP и IP НЕ кэшируются,
    т.к. они могут меняться при смене провайдера (multi-WAN, failover, VPN).
    """
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    data = {
        "run_count": config.run_count,
        "ip_preference": config.ip_preference,
        "tls_mode": config.tls_mode,
        "proxy": {
            "enabled": config.proxy.enabled,
            "type": config.proxy.type,
            "host": config.proxy.host,
            "port": config.proxy.port,
            "user": config.proxy.user,
            "pass": config.proxy.password
        },
        "proxy_history": config.proxy_history,
        "net_cache": config.net_cache,
        "dns_cache": dns_cache,
        "debug_log_enabled": config.debug_log_enabled,
        "use_custom_targets": config.use_custom_targets,
        "ui_show_lat_bars": config.ui_show_lat_bars,
        "graph_charset": config.graph_charset,
        "path_max_hops": config.path_max_hops,
        "path_samples": config.path_samples
    }
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        write_debug(f"Config save error: {e}", "ERROR")

# ══════════════════════════════════════════════════════════════════════════════
# СЕТЕВЫЕ УТИЛИТЫ
# ══════════════════════════════════════════════════════════════════════════════

def get_system_dns() -> str:
    """
    Получить первичный DNS сервер системы.
    
    Returns:
        IP адрес DNS сервера (например, "192.168.1.1")
    
    Реализация различается по платформам:
    - Windows: PowerShell Get-DnsClientServerAddress или ipconfig /all
    - Linux/macOS: парсинг /etc/resolv.conf
    
    Fallback: 8.8.8.8 (Google DNS) если не удалось определить.
    """
    if IS_WINDOWS:
        # Метод 1: PowerShell (точнее, но медленнее)
        try:
            import subprocess
            result = subprocess.run(
                ["powershell", "-Command", 
                 "(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses} | Select-Object -First 1).ServerAddresses[0]"],
                capture_output=True, text=True, timeout=5
            )
            dns = result.stdout.strip()
            if dns and re.match(r'^\d+\.\d+\.\d+\.\d+$', dns):
                return dns
        except Exception:
            pass
        # Метод 2: ipconfig (fallback)
        try:
            result = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=5)
            match = re.search(r'DNS Servers[^:]*:\s*(\d+\.\d+\.\d+\.\d+)', result.stdout)
            if match:
                return match.group(1)
        except Exception:
            pass
    else:
        # Linux/macOS: читаем /etc/resolv.conf
        try:
            with open("/etc/resolv.conf", "r") as f:
                for line in f:
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) > 1:
                            return parts[1]
        except Exception:
            pass
    return "8.8.8.8"  # Fallback на Google DNS

def test_internet() -> bool:
    """
    Быстрая проверка доступности интернета.
    
    Returns:
        True если есть соединение, False иначе
    
    Пробуем подключиться к Google DNS (8.8.8.8:53) по IPv4,
    затем к Google DNS IPv6 (2001:4860:4860::8888:53).
    Таймаут 1 секунда — достаточно для проверки, не замедляет старт.
    """
    # Пробуем IPv4
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        sock.connect(("8.8.8.8", 53))
        sock.close()
        return True
    except Exception:
        pass
    # Пробуем IPv6
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(1)
        sock.connect(("2001:4860:4860::8888", 53))
        sock.close()
        return True
    except Exception:
        return False

def test_ipv6() -> bool:
    """
    Проверка доступности IPv6.
    
    Returns:
        True если IPv6 работает, False иначе
    
    Нужно для определения, стоит ли предпочитать IPv6 адреса при резолве.
    """
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.settimeout(1)
        sock.connect(("ipv6.google.com", 80))
        sock.close()
        return True
    except Exception:
        return False

def resolve_host(hostname: str, prefer_ipv6: bool = True) -> Optional[str]:
    """
    DNS резолв с кэшированием.
    
    Args:
        hostname: Домен для резолва (например, "youtube.com")
        prefer_ipv6: Предпочитать IPv6 если доступен
    
    Returns:
        IP адрес или None при ошибке
    
    Кэширование критично для производительности:
    без него каждый из 26 доменов резолвился бы заново при каждом сканировании.
    Thread-safe через dns_lock.
    """
    with dns_lock:
        if hostname in dns_cache:
            return dns_cache[hostname]
    
    try:
        # getaddrinfo возвращает все адреса (IPv4 и IPv6)
        results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ipv4 = None
        ipv6 = None
        for family, _, _, _, sockaddr in results:
            if family == socket.AF_INET and not ipv4:
                ipv4 = sockaddr[0]
            elif family == socket.AF_INET6 and not ipv6:
                ipv6 = sockaddr[0]
        
        # Выбираем адрес в зависимости от предпочтений и доступности IPv6
        if prefer_ipv6 and ipv6 and net_info.has_ipv6:
            ip = ipv6
        else:
            ip = ipv4 or ipv6
        
        if ip:
            with dns_lock:
                dns_cache[hostname] = ip
        return ip
    except socket.gaierror:
        return None  # DNS не смог резолвить

def get_cdn_from_redirector() -> str:
    """
    Получить CDN узел от Google Video Redirector.
    
    Returns:
        Домен CDN узла (например, "r1.fra16s12.googlevideo.com")
    
    Google Video Redirector — специальный эндпоинт, который возвращает
    ближайший edge-сервер YouTube для текущего пользователя.
    
    Формат ответа: "=> r1.fra16s12" или "=> r1.fra16s12.googlevideo.com"
    
    Это важно для диагностики: провайдеры часто блокируют именно CDN,
    а не главные домены YouTube.
    """
    try:
        # nocache параметр предотвращает кэширование ответа
        url = f"http://redirector.googlevideo.com/report_mapping?di=no&nocache={random.randint(10000000, 99999999)}"
        req = urllib.request.Request(url, headers={"User-Agent": user_agent})
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = resp.read().decode("utf-8", errors="ignore")
            
            # Пробуем короткую форму: "=> fra16s12"
            match = re.search(r'=>\s+([\w-]+)', data)
            if match:
                short = match.group(1)
                if short != "r1":
                    return f"r1.{short}.googlevideo.com"
            
            # Пробуем полную форму: "=> r1.fra16s12.googlevideo.com"
            match = re.search(r'=>\s*([a-zA-Z0-9.\-]+\.googlevideo\.com)', data)
            if match:
                return match.group(1)
                
    except Exception as e:
        write_debug(f"CDN redirector error: {e}", "WARN")
    
    # Fallback если redirector недоступен
    return "manifest.googlevideo.com"

def get_external_ip() -> str:
    """
    Получить внешний IP адрес.
    
    Returns:
        IP адрес (например, "203.0.113.42") или пустая строка
    
    Используем несколько сервисов для надёжности.
    Как показывает home-ip-monitor, api.ipify.org — надёжный выбор.
    """
    services = [
        "https://api.ipify.org?format=json",
        "https://api.ip.sb/ip",
        "https://ifconfig.me/ip",
    ]
    
    for url in services:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": user_agent})
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = resp.read().decode("utf-8", errors="ignore").strip()
                # Если JSON — извлекаем поле ip
                if data.startswith("{"):
                    try:
                        return json.loads(data).get("ip", "")
                    except:
                        pass
                # Иначе это plain text IP
                if re.match(r'^\d+\.\d+\.\d+\.\d+$', data):
                    return data
        except Exception:
            continue
    return ""

def get_geo_info() -> Tuple[str, str, str]:
    """
    Получить ISP, локацию и внешний IP через GeoIP API.
    
    Returns:
        Tuple (ISP, Location, ExternalIP)
        Например: ("Deutsche Telekom", "Frankfurt, DE", "203.0.113.42")
    
    Пробуем несколько провайдеров по очереди для надёжности:
    1. api.ip.sb — быстрый, без регистрации, возвращает IP
    2. ipwhois.app — fallback
    3. ipinfo.io — последний fallback
    
    Очищаем ISP от юридических суффиксов (LLC, Inc, ...) для читаемости.
    
    ВАЖНО: Эта функция НЕ кэшируется — ISP и IP могут меняться
    при смене провайдера (multi-WAN, failover, VPN).
    """
    # Провайдеры с извлечением IP
    providers = [
        # api.ip.sb возвращает ip, isp, city, country_code
        ("https://api.ip.sb/geoip", 
         lambda j: (j.get("isp", ""), f"{j.get('city', '')}, {j.get('country_code', '')}", j.get("ip", ""))),
        # ipwhois.app возвращает ip, isp, city, country_code
        ("https://ipwhois.app/json/", 
         lambda j: (j.get("isp", ""), f"{j.get('city', '')}, {j.get('country_code', '')}", j.get("ip", "")) if j.get("success") else (None, None, None)),
        # ipinfo.io возвращает ip, org, city, country
        ("https://ipinfo.io/json", 
         lambda j: (j.get("org", ""), f"{j.get('city', '')}, {j.get('country', '')}", j.get("ip", "")) if j.get("org") else (None, None, None)),
    ]
    
    for url, parser in providers:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": user_agent})
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                isp, loc, ip = parser(data)
                if isp and loc:
                    # Убираем юридические суффиксы: "Deutsche Telekom AG" → "Deutsche Telekom"
                    isp = re.sub(r'(?i)\s*(LLC|Inc\.?|Ltd\.?|CJSC|OJSC|PJSC|PAO|ZAO|OOO|JSC)$', '', str(isp)).strip()
                    if isinstance(isp, list):
                        isp = " ".join(isp)
                    return isp[:30], loc[:30], ip or ""
        except Exception:
            continue
    
    # Если GeoIP не сработал — пробуем получить хотя бы IP
    ip = get_external_ip()
    return "Unknown", "Unknown", ip

def refresh_net_info():
    """
    Обновить сетевую информацию.
    
    Вызывается при старте и периодически для обновления кэша.
    
    ВАЖНО: ISP и external_ip НЕ кэшируются — они всегда запрашиваются заново.
    Это исправляет проблему устаревшего ISP при смене провайдера.
    Кэшируются только DNS и CDN — они меняются редко.
    
    Если CDN изменился — ЗАМЕНЯЕМ старый CDN в списке целей (не добавляем новый).
    """
    global net_info, targets
    
    old_cdn = net_info.cdn
    
    net_info.dns = get_system_dns()
    net_info.cdn = get_cdn_from_redirector()
    # ISP, loc, external_ip — всегда свежие, без кэша
    net_info.isp, net_info.loc, net_info.external_ip = get_geo_info()
    net_info.has_ipv6 = test_ipv6()
    net_info.timestamp = time.time()
    
    # Сохраняем в кэш конфига ТОЛЬКО DNS и CDN (не ISP/IP!)
    config.net_cache = {
        "dns": net_info.dns,
        "cdn": net_info.cdn,
        "has_ipv6": net_info.has_ipv6,
        "timestamp": net_info.timestamp
    }
    
    # Если CDN изменился — заменяем старый в списке целей
    if net_info.cdn != old_cdn and net_info.cdn != "manifest.googlevideo.com":
        if targets:
            # Удаляем старый CDN если он был добавлен динамически
            if old_cdn and old_cdn != "manifest.googlevideo.com" and old_cdn in targets:
                targets.remove(old_cdn)
                write_debug(f"Removed old CDN from targets: {old_cdn}", "DEBUG")
            
            # Добавляем новый CDN
            if net_info.cdn not in targets:
                targets.append(net_info.cdn)
                targets.sort(key=len)
                write_debug(f"Added new CDN to targets: {net_info.cdn}", "INFO")

# ══════════════════════════════════════════════════════════════════════════════
# ПРОКСИ — ПРОВЕРКА КАК В ОРИГИНАЛЕ
# ══════════════════════════════════════════════════════════════════════════════
# Поддержка HTTP CONNECT и SOCKS5 прокси.
# Прокси нужен для тестирования через альтернативный маршрут —
# если через прокси работает, а напрямую нет, значит блокировка на уровне провайдера.

def detect_proxy_type(host: str, port: int, timeout: float = 3) -> str:
    """
    Автоопределение типа прокси.
    
    Пробуем SOCKS5 handshake — если ответ начинается с 0x05, это SOCKS5.
    Иначе пробуем HTTP — если ответ похож на HTTP, это HTTP прокси.
    
    Args:
        host: Адрес прокси
        port: Порт прокси
        timeout: Таймаут в секундах
    
    Returns:
        "SOCKS5" / "HTTP" / "UNKNOWN"
    """
    # Пробуем SOCKS5
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.sendall(bytes([0x05, 0x01, 0x00]))  # SOCKS5 greeting
        resp = sock.recv(2)
        sock.close()
        if len(resp) >= 2 and resp[0] == 0x05:
            return "SOCKS5"
    except Exception:
        pass
    
    # Пробуем HTTP
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.sendall(b"CONNECT google.com:80 HTTP/1.1\r\nHost: google.com:80\r\n\r\n")
        resp = sock.recv(100)
        sock.close()
        if b"HTTP" in resp or b"200" in resp or b"407" in resp:
            return "HTTP"
    except Exception:
        pass
    
    return "UNKNOWN"

def test_proxy_full(host: str, port: int, proxy_type: str, user: str = "", password: str = "") -> List[Tuple[str, str, str]]:
    """
    Полная проверка прокси как в оригинале.
    
    Args:
        host: Адрес прокси
        port: Порт прокси
        proxy_type: "HTTP" или "SOCKS5"
        user: Логин (опционально)
        password: Пароль (опционально)
    
    Returns:
        Список результатов: [(status, test_name, details), ...]
        status: "OK" / "WARN" / "FAIL"
    
    Тесты:
    1. TCP до прокси — базовое подключение
    2. Туннель google.com:80 — HTTP трафик
    3. Туннель google.com:443 — HTTPS трафик
    4. HTTP через прокси — полный запрос
    """
    results = []
    
    # === Тест 1: TCP до прокси ===
    start = time.time()
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect((host, port))
        tcp_latency = int((time.time() - start) * 1000)
        sock.close()
        results.append(("OK", "TCP до прокси", f"{tcp_latency} мс"))
    except socket.timeout:
        results.append(("FAIL", "TCP до прокси", "таймаут"))
        return results
    except ConnectionRefusedError:
        results.append(("FAIL", "TCP до прокси", "отклонено"))
        return results
    except Exception as e:
        results.append(("FAIL", "TCP до прокси", str(e)))
        return results
    
    # === Тест 2: Туннель google.com:80 ===
    start = time.time()
    tunnel_80_ok = False
    try:
        if proxy_type == "SOCKS5":
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((host, port))
            
            # SOCKS5 handshake
            if user and password:
                sock.sendall(bytes([0x05, 0x02, 0x00, 0x02]))
            else:
                sock.sendall(bytes([0x05, 0x01, 0x00]))
            
            resp = sock.recv(2)
            if len(resp) >= 2 and resp[0] == 0x05:
                if resp[1] == 0x02:
                    u = user.encode()
                    p = password.encode()
                    auth = bytes([0x01, len(u)]) + u + bytes([len(p)]) + p
                    sock.sendall(auth)
                    auth_resp = sock.recv(2)
                    if len(auth_resp) >= 2 and auth_resp[1] == 0x00:
                        pass  # Auth OK
                    else:
                        raise Exception("Auth failed")
                
                # CONNECT request
                host_bytes = "google.com".encode()
                req = bytes([0x05, 0x01, 0x00, 0x03, len(host_bytes)]) + host_bytes + struct.pack(">H", 80)
                sock.sendall(req)
                resp = sock.recv(10)
                if len(resp) >= 2 and resp[1] == 0x00:
                    tunnel_80_ok = True
            sock.close()
        else:  # HTTP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((host, port))
            
            auth = ""
            if user and password:
                import base64
                creds = base64.b64encode(f"{user}:{password}".encode()).decode()
                auth = f"Proxy-Authorization: Basic {creds}\r\n"
            
            req = f"CONNECT google.com:80 HTTP/1.1\r\nHost: google.com:80\r\n{auth}\r\n"
            sock.sendall(req.encode())
            
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                resp += chunk
            
            if b"200" in resp.split(b"\r\n")[0]:
                tunnel_80_ok = True
            sock.close()
    except Exception:
        pass
    
    tunnel_80_latency = int((time.time() - start) * 1000)
    if tunnel_80_ok:
        results.append(("OK", "Туннель google.com:80", f"{tunnel_80_latency} мс"))
    else:
        results.append(("FAIL", "Туннель google.com:80", "ошибка"))
        return results
    
    # === Тест 3: Туннель google.com:443 ===
    start = time.time()
    tunnel_443_ok = False
    try:
        if proxy_type == "SOCKS5":
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((host, port))
            
            if user and password:
                sock.sendall(bytes([0x05, 0x02, 0x00, 0x02]))
            else:
                sock.sendall(bytes([0x05, 0x01, 0x00]))
            
            resp = sock.recv(2)
            if len(resp) >= 2 and resp[0] == 0x05:
                if resp[1] == 0x02:
                    u = user.encode()
                    p = password.encode()
                    auth = bytes([0x01, len(u)]) + u + bytes([len(p)]) + p
                    sock.sendall(auth)
                    sock.recv(2)
                
                host_bytes = "google.com".encode()
                req = bytes([0x05, 0x01, 0x00, 0x03, len(host_bytes)]) + host_bytes + struct.pack(">H", 443)
                sock.sendall(req)
                resp = sock.recv(10)
                if len(resp) >= 2 and resp[1] == 0x00:
                    tunnel_443_ok = True
            sock.close()
        else:  # HTTP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((host, port))
            
            auth = ""
            if user and password:
                import base64
                creds = base64.b64encode(f"{user}:{password}".encode()).decode()
                auth = f"Proxy-Authorization: Basic {creds}\r\n"
            
            req = f"CONNECT google.com:443 HTTP/1.1\r\nHost: google.com:443\r\n{auth}\r\n"
            sock.sendall(req.encode())
            
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                resp += chunk
            
            if b"200" in resp.split(b"\r\n")[0]:
                tunnel_443_ok = True
            sock.close()
    except Exception:
        pass
    
    tunnel_443_latency = int((time.time() - start) * 1000)
    if tunnel_443_ok:
        results.append(("OK", "Туннель google.com:443", f"{tunnel_443_latency} мс"))
    else:
        results.append(("FAIL", "Туннель google.com:443", "ошибка"))
        return results
    
    # === Тест 4: HTTP через прокси ===
    start = time.time()
    try:
        if proxy_type == "SOCKS5":
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(8)
            sock.connect((host, port))
            
            if user and password:
                sock.sendall(bytes([0x05, 0x02, 0x00, 0x02]))
            else:
                sock.sendall(bytes([0x05, 0x01, 0x00]))
            
            resp = sock.recv(2)
            if len(resp) >= 2 and resp[0] == 0x05:
                if resp[1] == 0x02:
                    u = user.encode()
                    p = password.encode()
                    auth = bytes([0x01, len(u)]) + u + bytes([len(p)]) + p
                    sock.sendall(auth)
                    sock.recv(2)
                
                host_bytes = "google.com".encode()
                req = bytes([0x05, 0x01, 0x00, 0x03, len(host_bytes)]) + host_bytes + struct.pack(">H", 80)
                sock.sendall(req)
                sock.recv(10)
                
                # HTTP GET через туннель
                http_req = "GET / HTTP/1.1\r\nHost: google.com\r\nConnection: close\r\n\r\n"
                sock.sendall(http_req.encode())
                resp = sock.recv(1024)
                sock.close()
        else:  # HTTP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(8)
            sock.connect((host, port))
            
            auth = ""
            if user and password:
                import base64
                creds = base64.b64encode(f"{user}:{password}".encode()).decode()
                auth = f"Proxy-Authorization: Basic {creds}\r\n"
            
            req = f"CONNECT google.com:80 HTTP/1.1\r\nHost: google.com:80\r\n{auth}\r\n"
            sock.sendall(req.encode())
            
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                resp += chunk
            
            # HTTP GET через туннель
            http_req = "GET / HTTP/1.1\r\nHost: google.com\r\nConnection: close\r\n\r\n"
            sock.sendall(http_req.encode())
            resp = sock.recv(1024)
            sock.close()
        
        http_latency = int((time.time() - start) * 1000)
        if http_latency > 3000:
            results.append(("WARN", "HTTP через прокси", f"очень долго ({http_latency} мс)"))
        elif http_latency > 1500:
            results.append(("WARN", "HTTP через прокси", f"медленно ({http_latency} мс)"))
        else:
            results.append(("OK", "HTTP через прокси", f"{http_latency} мс"))
    except socket.timeout:
        results.append(("WARN", "HTTP через прокси", "таймаут"))
    except Exception as e:
        results.append(("FAIL", "HTTP через прокси", str(e)))
    
    return results

def connect_through_proxy(target_host: str, target_port: int, timeout: float = 5) -> Optional[socket.socket]:
    """
    Создать TCP соединение через прокси.
    
    Args:
        target_host: Целевой хост (например, "youtube.com")
        target_port: Целевой порт (80 или 443)
        timeout: Таймаут в секундах
    
    Returns:
        Socket с установленным туннелем или None при ошибке
    
    HTTP CONNECT:
        1. Подключаемся к прокси
        2. Отправляем "CONNECT host:port HTTP/1.1"
        3. Прокси устанавливает туннель к цели
        4. Дальнейший трафик идёт через туннель
    
    SOCKS5:
        1. Подключаемся к прокси
        2. Handshake: версия, методы аутентификации
        3. Опционально: аутентификация user/pass
        4. Запрос CONNECT к цели
        5. Дальнейший трафик идёт через туннель
    
    ВАЖНО: Возвращает УЖЕ ПОДКЛЮЧЁННЫЙ socket — повторный connect() вызовет ошибку!
    """
    if not config.proxy.enabled:
        return None
    
    proxy = config.proxy
    proxy_type = proxy.type
    
    # Если AUTO — определяем тип
    if proxy_type == "AUTO":
        proxy_type = detect_proxy_type(proxy.host, proxy.port, timeout=3)
        if proxy_type == "UNKNOWN":
            write_debug(f"Could not detect proxy type for {proxy.host}:{proxy.port}", "WARN")
            return None
    
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((proxy.host, proxy.port))
        
        if proxy_type == "SOCKS5":
            # === SOCKS5 Handshake ===
            # Формат: [version, nmethods, methods...]
            # 0x05 = SOCKS5, 0x00 = no auth, 0x02 = user/pass auth
            if proxy.user and proxy.password:
                sock.sendall(bytes([0x05, 0x02, 0x00, 0x02]))  # Предлагаем оба метода
            else:
                sock.sendall(bytes([0x05, 0x01, 0x00]))  # Только no auth
            
            # Ответ: [version, method]
            resp = sock.recv(2)
            if len(resp) < 2 or resp[0] != 0x05:
                raise Exception("Invalid SOCKS5 response")
            
            # Если сервер выбрал user/pass auth (0x02)
            if resp[1] == 0x02:
                # Формат: [version, ulen, username, plen, password]
                u = proxy.user.encode()
                p = proxy.password.encode()
                auth = bytes([0x01, len(u)]) + u + bytes([len(p)]) + p
                sock.sendall(auth)
                auth_resp = sock.recv(2)
                if len(auth_resp) < 2 or auth_resp[1] != 0x00:
                    raise Exception("SOCKS5 auth failed")
            elif resp[1] != 0x00:
                raise Exception(f"SOCKS5 method rejected: {resp[1]}")
            
            # === SOCKS5 CONNECT Request ===
            # Формат: [version, cmd, rsv, atyp, addr, port]
            # cmd=0x01 (CONNECT), atyp=0x03 (domain name)
            host_bytes = target_host.encode()
            req = bytes([0x05, 0x01, 0x00, 0x03, len(host_bytes)]) + host_bytes + struct.pack(">H", target_port)
            sock.sendall(req)
            
            # Ответ: [version, rep, rsv, atyp, addr, port]
            # rep=0x00 означает успех
            resp = sock.recv(10)
            if len(resp) < 2 or resp[1] != 0x00:
                raise Exception(f"SOCKS5 connect failed: rep={resp[1] if len(resp) > 1 else 'no response'}")
            
            return sock
            
        else:  # HTTP CONNECT
            # === HTTP CONNECT Request ===
            # Формат: "CONNECT host:port HTTP/1.1\r\nHost: host:port\r\n\r\n"
            auth = ""
            if proxy.user and proxy.password:
                import base64
                creds = base64.b64encode(f"{proxy.user}:{proxy.password}".encode()).decode()
                auth = f"Proxy-Authorization: Basic {creds}\r\n"
            
            req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n{auth}\r\n"
            sock.sendall(req.encode())
            
            # Читаем ответ до "\r\n\r\n"
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                resp += chunk
            
            # Проверяем что ответ содержит "200"
            first_line = resp.split(b"\r\n")[0]
            if b"200" not in first_line:
                raise Exception(f"HTTP CONNECT failed: {first_line.decode('utf-8', errors='ignore')}")
            
            return sock
            
    except Exception as e:
        write_debug(f"Proxy connect error to {target_host}:{target_port}: {e}", "WARN")
        if sock:
            try:
                sock.close()
            except:
                pass
        return None

def test_proxy() -> Tuple[bool, str, int]:
    """
    Быстрый тест прокси (для совместимости).
    
    Returns:
        Tuple (success, message, latency_ms)
    """
    if not config.proxy.enabled:
        return False, "Proxy disabled", 0
    
    start = time.time()
    sock = connect_through_proxy("google.com", 80, timeout=5)
    if sock:
        latency = int((time.time() - start) * 1000)
        sock.close()
        return True, "OK", latency
    return False, "Connection failed", 0

# ══════════════════════════════════════════════════════════════════════════════
# TLS СКАНЕР
# ══════════════════════════════════════════════════════════════════════════════
# TLS тесты — основа DPI диагностики.
# DPI системы анализируют SNI (Server Name Indication) в ClientHello
# и могут сбросить соединение (RST) или дропнуть пакеты.

def build_tls13_client_hello(hostname: str) -> bytes:
    """
    Построить TLS 1.3 ClientHello пакет вручную.
    
    Args:
        hostname: SNI hostname (например, "youtube.com")
    
    Returns:
        Байты TLS record с ClientHello
    
    Зачем вручную?
    Python ssl модуль не позволяет точно контролировать содержимое ClientHello.
    Для DPI тестов важно отправить пакет, максимально похожий на Chrome.
    
    Структура TLS 1.3 ClientHello:
    - TLS Record Header (5 bytes): type=0x16 (handshake), version=0x0301, length
    - Handshake Header (4 bytes): type=0x01 (client_hello), length
    - ClientHello Body:
      - legacy_version (2 bytes): 0x0303 (TLS 1.2 для совместимости)
      - random (32 bytes)
      - session_id (1 + 32 bytes)
      - cipher_suites (2 + N bytes)
      - compression_methods (1 + 1 bytes)
      - extensions (2 + N bytes)
    """
    body = bytearray()
    
    # legacy_version = TLS 1.2 (0x0303)
    # TLS 1.3 использует 0x0303 для обратной совместимости с middleboxes
    body.extend([0x03, 0x03])
    
    # random (32 bytes) — криптографический рандом
    body.extend(os.urandom(32))
    
    # session_id (32 bytes для middlebox compatibility mode)
    body.append(0x20)  # length = 32
    body.extend(os.urandom(32))
    
    # cipher_suites: TLS 1.3 + TLS 1.2 fallback
    body.extend([0x00, 0x0a])  # length = 10 (5 suites * 2 bytes)
    body.extend([0x13, 0x01])  # TLS_AES_128_GCM_SHA256
    body.extend([0x13, 0x02])  # TLS_AES_256_GCM_SHA384
    body.extend([0x13, 0x03])  # TLS_CHACHA20_POLY1305_SHA256
    body.extend([0xc0, 0x2f])  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    body.extend([0xc0, 0x30])  # TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    
    # compression_methods = [null]
    body.extend([0x01, 0x00])
    
    # === Extensions ===
    exts = bytearray()
    
    # SNI (Server Name Indication) — КРИТИЧНО для DPI!
    # DPI системы анализируют это поле для определения целевого сайта
    host_bytes = hostname.encode()
    sni_data = bytes([0x00]) + struct.pack(">H", len(host_bytes)) + host_bytes
    sni_ext = struct.pack(">H", len(sni_data)) + sni_data
    exts.extend([0x00, 0x00])  # extension_type = server_name (0)
    exts.extend(struct.pack(">H", len(sni_ext)))
    exts.extend(sni_ext)
    
    # extended_master_secret (RFC 7627)
    exts.extend([0x00, 0x17, 0x00, 0x00])
    
    # supported_groups (x25519, secp256r1)
    exts.extend([0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17])
    
    # signature_algorithms
    exts.extend([0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c])
    exts.extend([0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01])
    
    # signature_algorithms_cert
    exts.extend([0x00, 0x32, 0x00, 0x0e, 0x00, 0x0c])
    exts.extend([0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01])
    
    # ALPN (Application-Layer Protocol Negotiation): h2, http/1.1
    alpn_h2 = b"h2"
    alpn_h1 = b"http/1.1"
    alpn_list = bytes([len(alpn_h2)]) + alpn_h2 + bytes([len(alpn_h1)]) + alpn_h1
    exts.extend([0x00, 0x10])  # extension_type = alpn (16)
    exts.extend(struct.pack(">H", len(alpn_list) + 2))
    exts.extend(struct.pack(">H", len(alpn_list)))
    exts.extend(alpn_list)
    
    # status_request (OCSP stapling)
    exts.extend([0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00])
    
    # supported_versions: TLS 1.3, TLS 1.2
    # Это поле отличает TLS 1.3 от TLS 1.2 ClientHello
    exts.extend([0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03])
    
    # key_share (x25519) — публичный ключ для ECDHE
    exts.extend([0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20])
    exts.extend(os.urandom(32))
    
    # Добавляем extensions в body
    body.extend(struct.pack(">H", len(exts)))
    body.extend(exts)
    
    # Handshake header: type=0x01 (client_hello), length (3 bytes)
    hs = bytes([0x01]) + len(body).to_bytes(3, "big") + bytes(body)
    
    # TLS record header: type=0x16 (handshake), version=0x0301, length
    record = bytes([0x16, 0x03, 0x01]) + struct.pack(">H", len(hs)) + hs
    
    return record

def test_tls13(target: str, hostname: str, timeout: float = 1.5) -> Tuple[str, Optional[str]]:
    """
    Тест TLS 1.3 handshake.
    
    Args:
        target: IP адрес (прямое подключение) или hostname (прокси)
        hostname: SNI hostname для TLS
        timeout: Таймаут в секундах
    
    Returns:
        Tuple (result, rst_phase):
        - result: "OK" / "RST" / "DRP" / "ALERT_*" / "PRX_ERR"
        - rst_phase: "RST_CH" если RST пришёл во время ClientHello, иначе None
    
    Логика определения DPI:
    - OK: Сервер ответил ServerHello (0x16) — handshake успешен
    - RST: Соединение сброшено (ConnectionResetError) — DPI инъекция
    - DRP: Таймаут или пустой ответ — DPI дропает пакеты
    - ALERT_*: TLS alert от сервера — не DPI, а реальная ошибка
    
    ВАЖНО: При прокси target должен быть hostname, т.к. прокси сам резолвит DNS.
    """
    sock = None
    try:
        if config.proxy.enabled:
            # Прокси: connect_through_proxy возвращает УЖЕ подключённый socket
            # Передаём hostname — прокси сам резолвит DNS
            sock = connect_through_proxy(hostname, 443, timeout)
            if not sock:
                return "PRX_ERR", None
        else:
            # Прямое подключение: target это IP адрес
            if ":" in target:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, 443))
        
        # Отправляем ClientHello с SNI = hostname
        hello = build_tls13_client_hello(hostname)
        sock.sendall(hello)
        
        # Читаем ответ (минимум 5 байт — TLS record header)
        header = b""
        while len(header) < 5:
            chunk = sock.recv(5 - len(header))
            if not chunk:
                return "DRP", None  # Сервер закрыл соединение без ответа
            header += chunk
        
        # Анализируем content_type (первый байт)
        content_type = header[0]
        
        if content_type == 0x16:  # Handshake (ServerHello)
            return "OK", None
        elif content_type == 0x15:  # Alert
            # Читаем alert description (2 байта: level + description)
            alert_data = sock.recv(2)
            if len(alert_data) >= 2:
                alert_code = alert_data[1]
                alert_names = {
                    0x28: "ALERT_HANDSHAKE",      # handshake_failure
                    0x2f: "ALERT_INAPPROPRIATE",  # inappropriate_fallback
                    0x46: "ALERT_PROTOCOL",       # protocol_version
                    0x70: "ALERT_NO_ALPN",        # no_application_protocol
                    0x78: "ALERT_NO_APP_PROTO"    # no_application_protocol
                }
                return alert_names.get(alert_code, f"ALERT_{alert_code:02X}"), None
            return "ALERT", None
        else:
            return "DRP", None  # Неожиданный content_type
            
    except socket.timeout:
        return "DRP", None
    except ConnectionResetError:
        # RST во время ClientHello — классический признак DPI
        return "RST", "RST_CH"
    except Exception as e:
        err_str = str(e).lower()
        if "reset" in err_str or "closed" in err_str:
            return "RST", "RST_CH"
        return "DRP", None
    finally:
        if sock:
            try:
                sock.close()
            except:
                pass

def test_tls12(target: str, hostname: str, timeout: float = 1.5) -> Tuple[str, Optional[str]]:
    """
    Тест TLS 1.2 handshake через ssl модуль.
    
    Args:
        target: IP адрес (прямое подключение) или hostname (прокси)
        hostname: SNI hostname для TLS
        timeout: Таймаут в секундах
    
    Returns:
        Tuple (result, rst_phase) — аналогично test_tls13
    
    Для TLS 1.2 используем стандартный ssl модуль Python —
    он корректно обрабатывает handshake и сертификаты.
    Ошибки сертификата считаем OK — нас интересует только факт соединения.
    """
    sock = None
    ssl_sock = None
    try:
        if config.proxy.enabled:
            # Прокси: передаём hostname
            sock = connect_through_proxy(hostname, 443, timeout)
            if not sock:
                return "PRX_ERR", None
        else:
            # Прямое подключение: target это IP
            if ":" in target:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((target, 443))
        
        # Создаём SSL контекст только для TLS 1.2
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = False  # Не проверяем hostname в сертификате
        ctx.verify_mode = ssl.CERT_NONE  # Не проверяем сертификат
        
        ssl_sock = ctx.wrap_socket(sock, server_hostname=hostname)
        
        if ssl_sock:
            return "OK", None
        return "DRP", None
        
    except socket.timeout:
        return "DRP", "DRP"
    except ConnectionResetError:
        return "RST", "RST_CH"
    except ssl.SSLError as e:
        err_str = str(e).lower()
        if "reset" in err_str:
            return "RST", "RST_CH"
        # Certificate errors = сервер ответил, handshake начался = OK для нас
        if "certificate" in err_str:
            return "OK", None
        return "DRP", None
    except Exception as e:
        err_str = str(e).lower()
        if "reset" in err_str or "closed" in err_str:
            return "RST", "RST_CH"
        return "DRP", None
    finally:
        if ssl_sock:
            try:
                ssl_sock.close()
            except:
                pass
        elif sock:
            try:
                sock.close()
            except:
                pass

# ══════════════════════════════════════════════════════════════════════════════
# СКАНИРОВАНИЕ
# ══════════════════════════════════════════════════════════════════════════════

def scan_target(target: str, index: int) -> ScanResult:
    """
    Сканировать один домен.
    
    Args:
        target: Домен для сканирования
        index: Порядковый номер (для отображения)
    
    Returns:
        ScanResult с результатами всех тестов
    
    Порядок тестов:
    1. DNS резолв (пропускается при прокси — резолв делает прокси-сервер)
    2. HTTP (порт 80) — полный запрос для точного latency
    3. TLS 1.3 (порт 443)
    4. TLS 1.2 (порт 443)
    5. Вычисление вердикта
    
    ВАЖНО: При использовании прокси connect_through_proxy() возвращает
    уже подключённый socket с установленным туннелем. Повторный connect()
    вызовет ошибку — поэтому логика разделена.
    """
    result = ScanResult(number=index + 1, target=target)
    
    timeout = PROXY_TIMEOUT_MS / 1000 if config.proxy.enabled else TIMEOUT_MS / 1000
    
    # === DNS резолв ===
    # При прокси DNS резолв выполняет прокси-сервер, поэтому показываем [ PROXIED ]
    if config.proxy.enabled:
        result.ip = "[ PROXIED ]"
    else:
        prefer_v6 = config.ip_preference == "IPv6"
        ip = resolve_host(target, prefer_v6)
        result.ip = ip if ip else "DNS_ERR"
    
    if result.ip == "DNS_ERR":
        result.verdict = Verdict.IP_BLOCK
        return result
    
    # === HTTP тест (порт 80) ===
    # Измеряем latency как время полного HTTP запроса
    http_start = time.time()
    sock = None
    
    try:
        if config.proxy.enabled:
            # Прокси: connect_through_proxy() возвращает УЖЕ подключённый socket
            # с установленным туннелем к target:80
            sock = connect_through_proxy(target, 80, timeout)
            if not sock:
                result.http = "ERR"
                result.verdict = Verdict.IP_BLOCK
                return result
        else:
            # Прямое подключение: создаём socket и подключаемся
            if ":" in result.ip:
                sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((result.ip, 80))
        
        # Отправляем HTTP GET запрос (одинаково для прокси и прямого подключения)
        http_request = f"GET / HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n"
        sock.sendall(http_request.encode())
        
        # Читаем ответ (хотя бы первые байты)
        # Ответ не обязателен — нам важно время до первого байта
        try:
            response = sock.recv(1024)
        except socket.timeout:
            pass  # Таймаут чтения — не критично для измерения latency
        
        latency_ms = int((time.time() - http_start) * 1000)
        result.lat = str(latency_ms)
        result.lat_ms = latency_ms
        result.http = "OK"
        
    except Exception as e:
        write_debug(f"HTTP test error for {target}: {e}", "DEBUG")
        result.http = "ERR"
    finally:
        if sock:
            try:
                sock.close()
            except:
                pass
    
    if result.http == "ERR":
        result.verdict = Verdict.IP_BLOCK
        return result
    
    # === TLS тесты ===
    tls_mode = config.tls_mode.lower()
    consider_13 = tls_mode != "tls12"
    consider_12 = tls_mode != "tls13"
    
    # TLS 1.3
    if consider_13:
        # При прокси передаём hostname (для SNI и DNS резолва на прокси)
        # При прямом подключении передаём IP
        tls_target = target if config.proxy.enabled else result.ip
        result.t13, result.rst_phase13 = test_tls13(tls_target, target, timeout)
        # Retry с удвоенным таймаутом при DRP (может быть временная проблема)
        if result.t13 == "DRP":
            result.t13, result.rst_phase13 = test_tls13(tls_target, target, timeout * 2)
    else:
        result.t13 = "N/A"
    
    # TLS 1.2
    if consider_12:
        tls_target = target if config.proxy.enabled else result.ip
        result.t12, result.rst_phase12 = test_tls12(tls_target, target, timeout)
        if result.t12 == "DRP":
            result.t12, result.rst_phase12 = test_tls12(tls_target, target, timeout * 2)
    else:
        result.t12 = "N/A"
    
    # === Вычисление вердикта ===
    result.verdict = calculate_verdict(result)
    
    return result

def calculate_verdict(r: ScanResult) -> Verdict:
    """
    Вычислить итоговый вердикт на основе результатов тестов.
    
    Args:
        r: ScanResult с результатами HTTP, TLS 1.2, TLS 1.3
    
    Returns:
        Verdict — итоговая оценка доступности
    
    Логика:
    1. RST во время ClientHello → DPI_RESET (классическая инъекция)
    2. Оба TLS OK → AVAILABLE
    3. Один TLS OK, другой FAIL → THROTTLED (частичная блокировка)
    4. Оба TLS RST → DPI_RESET
    5. Оба TLS DRP → DPI_BLOCK
    6. HTTP FAIL → IP_BLOCK
    """
    # RST во время ClientHello = классический DPI
    if r.rst_phase12 == "RST_CH" or r.rst_phase13 == "RST_CH":
        return Verdict.DPI_RESET
    
    t12_ok = r.t12 == "OK"
    t13_ok = r.t13 == "OK"
    t12_blocked = r.t12 in ("RST", "DRP")
    t13_blocked = r.t13 in ("RST", "DRP")
    
    # Оба TLS работают
    if t12_ok and t13_ok:
        return Verdict.AVAILABLE
    
    # Один TLS работает, другой нет
    if t12_ok or t13_ok:
        if t12_blocked or t13_blocked:
            return Verdict.THROTTLED
        return Verdict.AVAILABLE
    
    # Оба TLS заблокированы
    if r.t12 == "RST" or r.t13 == "RST":
        return Verdict.DPI_RESET
    
    if r.t12 == "DRP" or r.t13 == "DRP":
        return Verdict.DPI_BLOCK
    
    return Verdict.IP_BLOCK

def run_scan(target_list: List[str], max_workers: int = 16) -> List[ScanResult]:
    """
    Запустить параллельное сканирование всех целей.
    
    Args:
        target_list: Список доменов для сканирования
        max_workers: Максимальное количество потоков
    
    Returns:
        Список ScanResult в том же порядке, что и target_list
    
    ThreadPoolExecutor позволяет сканировать 26 доменов параллельно —
    это сокращает время с ~30 секунд до ~2-3 секунд.
    """
    global last_scan_results
    
    results = [ScanResult(number=i+1, target=t) for i, t in enumerate(target_list)]
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_idx = {executor.submit(scan_target, t, i): i for i, t in enumerate(target_list)}
        for future in concurrent.futures.as_completed(future_to_idx):
            idx = future_to_idx[future]
            try:
                results[idx] = future.result()
            except Exception as e:
                write_debug(f"Scan error for {target_list[idx]}: {e}", "ERROR")
                results[idx].verdict = Verdict.UNKNOWN
    
    last_scan_results = results
    return results

# ══════════════════════════════════════════════════════════════════════════════
# EXTRA ДИАГНОСТИКА
# ══════════════════════════════════════════════════════════════════════════════
# Дополнительные тесты для глубокого анализа блокировок.
# Запускаются после основного сканирования.

def probe_dns_doh() -> List[Dict]:
    """
    Сравнение системного DNS и DoH (DNS over HTTPS).
    
    Returns:
        Список результатов для каждого хоста
    
    Зачем:
    Провайдеры могут подменять DNS ответы (DNS spoofing).
    Сравнение системного DNS с DoH (Cloudflare, Google) выявляет подмену.
    
    Статусы:
    - OK: Системный DNS и DoH совпадают
    - MISMATCH: Разные IP — возможен DNS spoofing
    - SPOOF_SUSPECT: Системный DNS вернул приватный IP (10.x, 192.168.x)
    - DOH_BLOCK: DoH сервер недоступен
    - TIMEOUT: Системный DNS не ответил
    """
    hosts = ["youtube.com", "googlevideo.com", "i.ytimg.com"]
    if net_info.cdn and net_info.cdn != "manifest.googlevideo.com":
        hosts.append(net_info.cdn)
    
    results = []
    doh_servers = [
        ("https://cloudflare-dns.com/dns-query", "application/dns-json"),
        ("https://dns.google/resolve", "application/dns-json")
    ]
    
    for host in hosts:
        row = {"host": host, "system": [], "doh": [], "status": "OK"}
        
        # === Системный DNS ===
        try:
            addrs = socket.getaddrinfo(host, None, socket.AF_INET)
            row["system"] = list(set(a[4][0] for a in addrs))
            # Проверка на спуфинг: приватные IP в ответе
            private = [ip for ip in row["system"] if re.match(r'^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.0\.0\.0)', ip)]
            if private and len(private) == len(row["system"]):
                row["status"] = "SPOOF_SUSPECT"
        except Exception:
            row["status"] = "TIMEOUT"
        
        # === DoH ===
        for doh_url, accept in doh_servers:
            try:
                url = f"{doh_url}?name={host}&type=A"
                req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": user_agent})
                with urllib.request.urlopen(req, timeout=2) as resp:
                    data = json.loads(resp.read().decode())
                    if "Answer" in data:
                        row["doh"] = [a["data"] for a in data["Answer"] if a.get("type") == 1]
                    break
            except Exception:
                row["status"] = "DOH_BLOCK"
        
        # === Сравнение ===
        if row["system"] and row["doh"]:
            if not set(row["system"]) & set(row["doh"]):
                row["status"] = "MISMATCH"
        
        results.append(row)
    
    extra_diag.dns = results
    return results

def probe_quic() -> Dict:
    """
    Тест QUIC (UDP 443) — протокол HTTP/3.
    
    Returns:
        Dict с результатами для YouTube и контрольного хоста
    
    Зачем:
    Некоторые провайдеры блокируют QUIC (UDP:443), оставляя TCP:443 открытым.
    Это заставляет браузер fallback на TCP, что может быть медленнее.
    
    Статусы:
    - QUIC_OK: UDP:443 работает
    - QUIC_TIMEOUT: Нет ответа (возможна блокировка)
    - QUIC_BLOCK: YouTube заблокирован, контроль работает
    """
    result = {"summary": "QUIC_OK", "youtube": {}, "control": {}}
    
    def test_host(hostname: str) -> Dict:
        try:
            ip = resolve_host(hostname, False)
            if not ip:
                return {"status": "N/A", "detail": "no_ipv4"}
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.5)
            
            # Минимальный QUIC Initial пакет
            # Формат: Header Form (1) | Fixed Bit (1) | Type (00) | Reserved (00) | ...
            payload = bytearray(1250)
            payload[0] = 0xC0  # Long header, Initial packet
            payload[1:5] = bytes([0x00, 0x00, 0x00, 0x01])  # Version 1
            for i in range(5, 1250):
                payload[i] = random.randint(0, 255)
            
            sock.sendto(bytes(payload), (ip, 443))
            
            try:
                data, _ = sock.recvfrom(2048)
                sock.close()
                return {"status": "QUIC_OK", "ip": ip, "detail": "response"}
            except socket.timeout:
                sock.close()
                return {"status": "QUIC_TIMEOUT", "ip": ip, "detail": "no_reply"}
                
        except Exception as e:
            return {"status": "N/A", "detail": str(e)}
    
    yt_host = net_info.cdn if net_info.cdn != "manifest.googlevideo.com" else "youtube.com"
    result["youtube"] = test_host(yt_host)
    result["control"] = test_host("cloudflare.com")  # Контрольный хост
    
    # Анализ результатов
    if result["youtube"]["status"] == "QUIC_BLOCK":
        result["summary"] = "QUIC_BLOCK"
    elif result["youtube"]["status"] == "QUIC_TIMEOUT" and result["control"]["status"] == "QUIC_OK":
        result["summary"] = "QUIC_BLOCK"  # YouTube заблокирован, контроль работает
    elif result["youtube"]["status"] == "QUIC_TIMEOUT":
        result["summary"] = "QUIC_TIMEOUT"
    
    extra_diag.quic = result
    return result

def probe_tcp16() -> Dict:
    """
    Тест обрыва TCP на 16-20KB — паттерн ТСПУ.
    
    Returns:
        Dict с результатами теста
    
    Зачем:
    ТСПУ (Технические Средства Противодействия Угрозам) в России
    часто обрывают HTTPS соединения после передачи 16-20KB данных.
    Это характерный паттерн, который позволяет идентифицировать ТСПУ.
    
    Статусы:
    - TCP16_OK: Прочитали >= 32KB без обрыва
    - TCP16_DROP: Обрыв в диапазоне 12-24KB (паттерн ТСПУ)
    - TCP16_FAIL: Обрыв раньше или другая ошибка
    """
    host = net_info.cdn if net_info.cdn != "manifest.googlevideo.com" else "googlevideo.com"
    result = {"host": host, "status": "N/A", "bytes": 0, "detail": ""}
    
    try:
        ip = resolve_host(host, False)
        if not ip:
            result["detail"] = "no_ipv4"
            return result
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(4)
        sock.connect((ip, 443))
        
        # TLS handshake
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ssl_sock = ctx.wrap_socket(sock, server_hostname=host)
        
        # HTTP GET запрос
        req = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: YT-DPI/3.0\r\n\r\n"
        ssl_sock.sendall(req.encode())
        
        # Читаем данные до 32KB или обрыва
        total_read = 0
        target = 32768
        while total_read < target:
            data = ssl_sock.recv(4096)
            if not data:
                break
            total_read += len(data)
        
        ssl_sock.close()
        result["bytes"] = total_read
        
        # Анализ
        if total_read >= target:
            result["status"] = "TCP16_OK"
            result["detail"] = "full_read"
        elif 12288 <= total_read <= 24576:
            result["status"] = "TCP16_DROP"  # Паттерн ТСПУ!
            result["detail"] = "drop_window"
        elif total_read > 0:
            result["status"] = "TCP16_FAIL"
            result["detail"] = "early_close"
        else:
            result["status"] = "TCP16_FAIL"
            result["detail"] = "no_data"
            
    except ConnectionResetError:
        # RST в диапазоне 12-24KB = паттерн ТСПУ
        if 12288 <= result["bytes"] <= 24576:
            result["status"] = "TCP16_DROP"
            result["detail"] = "rst_in_window"
        else:
            result["status"] = "TCP16_FAIL"
            result["detail"] = "rst"
    except Exception as e:
        result["status"] = "TCP16_FAIL"
        result["detail"] = str(e)
    
    extra_diag.tcp16 = result
    return result

def probe_ip_vs_sni() -> Dict:
    """
    Тест блокировки по IP vs SNI.
    
    Returns:
        Dict с результатами теста
    
    Зачем:
    Определяет тип блокировки:
    - IP_BLOCK: Блокировка по IP адресу (SNI не важен)
    - SNI_BLOCK: Блокировка по SNI (DPI анализирует имя)
    - OK: Нет блокировки
    
    Метод:
    1. Резолвим YouTube CDN → получаем IP
    2. TLS handshake с SNI=www.youtube.com → ожидаем блокировку
    3. TLS handshake с SNI=ya.ru → если работает, значит блокировка по SNI
    """
    host = net_info.cdn if net_info.cdn != "manifest.googlevideo.com" else "www.youtube.com"
    result = {"ip": "", "youtube_sni": "www.youtube.com", "control_sni": "ya.ru", "status": "N/A"}
    
    try:
        ip = resolve_host(host, False)
        if not ip:
            result["status"] = "N/A"
            return result
        result["ip"] = ip
        
        # Тест с YouTube SNI
        yt_result, _ = test_tls13(ip, "www.youtube.com", 1.5)
        result["youtube_cell"] = yt_result
        
        # Тест с контрольным SNI (ya.ru)
        ctrl_result, _ = test_tls13(ip, "ya.ru", 1.5)
        result["control_cell"] = ctrl_result
        
        # Анализ
        yt_blocked = yt_result in ("RST", "DRP")
        ctrl_blocked = ctrl_result in ("RST", "DRP")
        
        if yt_blocked and ctrl_blocked:
            result["status"] = "IP_BLOCK"  # Оба заблокированы = блокировка по IP
        elif yt_blocked and not ctrl_blocked:
            result["status"] = "SNI_BLOCK"  # Только YouTube = блокировка по SNI
        elif not yt_blocked and ctrl_blocked:
            result["status"] = "MIXED"  # Странная ситуация
        elif not yt_blocked:
            result["status"] = "OK"
        else:
            result["status"] = "MIXED"
            
    except Exception as e:
        result["status"] = "N/A"
        result["detail"] = str(e)
    
    extra_diag.ip_vs_sni = result
    return result

def build_recommendations():
    """
    Построить рекомендации на основе результатов диагностики.
    
    Returns:
        Список строк с рекомендациями
    
    Анализирует все результаты и формирует actionable рекомендации:
    - RST_CH → DPI инъекция, нужен VPN/прокси
    - THROTTLED → частичная блокировка, попробовать TLS 1.2
    - DNS проблемы → сменить DNS или использовать DoH
    - QUIC блок → отключить HTTP/3 в браузере
    - TCP16_DROP → паттерн ТСПУ
    - IP_BLOCK → нужен другой маршрут
    - SNI_BLOCK → DPI по имени, ECH может помочь
    """
    recs = []
    
    # Анализ RST во время ClientHello
    rst_ch = sum(1 for r in last_scan_results if r.rst_phase12 == "RST_CH" or r.rst_phase13 == "RST_CH")
    if rst_ch > 0:
        recs.append(f"RST во время ClientHello на {rst_ch} хостах: классическая инъекция SNI/DPI.")
    
    # Анализ THROTTLED
    throttled = sum(1 for r in last_scan_results if r.verdict == Verdict.THROTTLED)
    if throttled > 0:
        recs.append("Строки THROTTLED: одна версия TLS работает, другая нет.")
    
    # Анализ DPI
    dpi = sum(1 for r in last_scan_results if r.verdict in (Verdict.DPI_RESET, Verdict.DPI_BLOCK))
    if dpi > 0:
        recs.append("DPI RESET/BLOCK на целях YouTube: фильтр провайдера смотрит SNI.")
    
    # Анализ DNS
    bad_dns = [d for d in extra_diag.dns if d["status"] != "OK"]
    if bad_dns:
        hosts = ", ".join(f"{d['host']}={d['status']}" for d in bad_dns)
        recs.append(f"Проблемы DNS ({hosts}): попробуйте DoH.")
    
    # Анализ QUIC
    if extra_diag.quic and extra_diag.quic.get("summary") == "QUIC_BLOCK":
        recs.append("QUIC/UDP:443 заблокирован: отключите HTTP/3 в браузере.")
    
    # Анализ TCP16
    if extra_diag.tcp16 and extra_diag.tcp16.get("status") == "TCP16_DROP":
        recs.append("Обрыв TCP на 16–20 КБ у CDN: типичный паттерн ТСПУ.")
    
    # Анализ IP vs SNI
    if extra_diag.ip_vs_sni:
        status = extra_diag.ip_vs_sni.get("status")
        if status == "IP_BLOCK":
            recs.append("Блокировка по IP CDN: нужен другой маршрут/прокси.")
        elif status == "SNI_BLOCK":
            recs.append("Блокировка по SNI: DPI по имени.")
    
    if not recs:
        recs.append("Крупных аномалий DPI/DNS/QUIC не обнаружено.")
    
    extra_diag.recommendations = recs
    return recs

def run_extra_diagnostics():
    """Запустить все дополнительные тесты."""
    probe_dns_doh()
    probe_quic()
    probe_tcp16()
    probe_ip_vs_sni()
    build_recommendations()

# ══════════════════════════════════════════════════════════════════════════════
# ЦЕЛИ СКАНИРОВАНИЯ
# ══════════════════════════════════════════════════════════════════════════════

# Дефолтный список доменов YouTube/Google
# Сортировка по длине для красивого отображения в таблице
DEFAULT_TARGETS = [
    "accounts.google.com", "clients6.google.com", "googlevideo.com",
    "googleapis.com", "i.ytimg.com", "m.youtube.com", "manifest.googlevideo.com",
    "music.youtube.com", "play.google.com", "redirector.googlevideo.com",
    "s.ytimg.com", "s.youtube.com", "signaler-pa.youtube.com", "studio.youtube.com",
    "tv.youtube.com", "video.google.com", "www.youtube-nocookie.com", "www.youtube.com",
    "yt3.ggpht.com", "yt4.ggpht.com", "youtu.be", "youtube.com",
    "youtubeembeddedplayer.googleapis.com", "youtubei.googleapis.com", "youtubekids.com"
]

def load_targets() -> List[str]:
    """
    Загрузить список целей для сканирования.
    
    Returns:
        Список доменов (25-26 штук)
    
    Логика:
    1. Если включён use_custom_targets и есть targets.txt — используем его
    2. Иначе используем DEFAULT_TARGETS
    3. Добавляем CDN узел если он отличается от fallback И ещё не в списке
    
    ВАЖНО: CDN добавляется только один раз — при первом вызове.
    При последующих обновлениях CDN заменяется в refresh_net_info().
    """
    global targets
    
    # Кастомные цели из targets.txt
    if config.use_custom_targets and TARGETS_FILE.exists():
        try:
            with open(TARGETS_FILE, "r", encoding="utf-8") as f:
                custom = [line.strip() for line in f if line.strip() and not line.startswith("#") and "." in line]
                if custom:
                    targets = sorted(set(custom), key=len)
                    write_debug(f"Loaded {len(targets)} custom targets", "INFO")
                    return targets
        except Exception as e:
            write_debug(f"Custom targets load error: {e}", "WARN")
    
    # Дефолтные цели
    targets = sorted(set(DEFAULT_TARGETS), key=len)
    
    # Добавляем CDN если он отличается от fallback
    # Проверяем что CDN ещё не в списке (защита от дублирования)
    if net_info.cdn and net_info.cdn != "manifest.googlevideo.com":
        if net_info.cdn not in targets:
            targets.append(net_info.cdn)
            targets = sorted(set(targets), key=len)
            write_debug(f"Added CDN to targets: {net_info.cdn}", "INFO")
    
    return targets

# ══════════════════════════════════════════════════════════════════════════════
# TUI (ТЕРМИНАЛЬНЫЙ ИНТЕРФЕЙС)
# ══════════════════════════════════════════════════════════════════════════════
# ANSI escape codes для управления терминалом:
# - \033[2J — очистка экрана
# - \033[H — курсор в начало
# - \033[{row};{col}H — курсор в позицию
# - \033[?25l — скрыть курсор
# - \033[?25h — показать курсор

def clear_screen():
    """Очистка экрана терминала."""
    sys.stdout.write("\033[2J\033[H")
    sys.stdout.flush()

def get_terminal_size() -> Tuple[int, int]:
    """
    Получить размер терминала.
    
    Returns:
        Tuple (columns, lines)
    
    Fallback: 120x30 если не удалось определить.
    """
    try:
        size = os.get_terminal_size()
        return size.columns, size.lines
    except Exception:
        return 120, 30

def print_logo():
    """
    ASCII логотип YT-DPI 3.0.
    
    Использует Unicode box-drawing characters для красивого отображения.
    Приписка [ Python ] отличает от оригинальной PowerShell версии.
    """
    logo_lines = [
        " ██╗   ██╗████████╗    ██████╗ ██████╗ ██╗",
        " ╚██╗ ██╔╝╚══██╔══╝    ██╔══██╗██╔══██╗██║",
        "  ╚████╔╝    ██║ █████╗██║  ██║██████╔╝██║",
        "   ╚██╔╝     ██║ ╚════╝██║  ██║██╔═══╝ ██║",
        "    ██║      ██║       ██████║ ██║     ██║",
        "    ╚═╝      ╚═╝       ╚═════╝ ╚═╝     ╚═╝"
    ]
    
    version_lines = [
        "██████╗     ██████╗ ",
        "╚════██╗   ██╔═══██╗",
        " █████╔╝   ██║   ██║",
        " ╚═══██╗   ██║   ██║",
        "██████╔╝██╗╚██████╔╝",
        "╚═════╝ ╚═╝ ╚═════╝ "
    ]
    
    print()
    for i, line in enumerate(logo_lines):
        print(f"{C.GREEN}{line}{C.RESET}", end="")
        if i < len(version_lines):
            print(f"  {C.GRAY}{version_lines[i]}{C.RESET}")
        else:
            print()
    
    # Приписка Python — минималистичная
    print(f"{C.CYAN}                         [ Python ]{C.RESET}")

def print_header():
    """
    Заголовок с информацией о сети.
    
    Отображается справа от логотипа (колонка 65).
    Использует ANSI позиционирование курсора.
    
    ISP отображается с внешним IP в скобках: "MegaFon (Moscow, RU) (203.0.113.42)"
    """
    proxy_status = f"{config.proxy.type} {config.proxy.host}:{config.proxy.port}" if config.proxy.enabled else "[ OFF ]"
    
    # Формируем строку ISP с IP в скобках
    isp_display = net_info.isp[:20]
    if net_info.external_ip:
        isp_display = f"{isp_display} ({net_info.external_ip})"
    
    info_lines = [
        f"{C.GREEN}> SYS STATUS: [ ONLINE ]{C.RESET}",
        f"{C.CYAN}> LOCAL DNS: {net_info.dns}{C.RESET}",
        f"{C.YELLOW}> CDN NODE: {net_info.cdn}{C.RESET}",
        f"{C.GREEN}> AUTHOR: github.com/Vini37{C.RESET}",
        f"{C.GRAY}> Original idea: github.com/Shiperoid{C.RESET}",
        f"{C.MAGENTA}> ISP / LOC: {isp_display} ({net_info.loc[:15]}){C.RESET}",
        f"{C.YELLOW}> PROXY: {proxy_status}{C.RESET}",
        f"{C.GREEN}> VERSION: {VERSION} (Python){C.RESET}"
    ]
    
    # Выводим в строках 2-9, начиная с колонки 65
    for i, line in enumerate(info_lines, start=2):
        sys.stdout.write(f"\033[{i};65H{line}")
    sys.stdout.flush()

def format_cell(text: str, width: int, align: str = "center") -> str:
    """
    Форматировать ячейку таблицы.
    
    Args:
        text: Текст ячейки
        width: Ширина ячейки
        align: Выравнивание ("center", "left", "right")
    
    Returns:
        Отформатированная строка фиксированной ширины
    
    Обрезает длинный текст с ".." в конце.
    """
    text = str(text)
    if len(text) > width:
        text = text[:width-2] + ".."
    if align == "center":
        return text.center(width)
    elif align == "left":
        return text.ljust(width)
    else:
        return text.rjust(width)

def get_verdict_color(v: Verdict) -> str:
    """
    Получить цвет для вердикта.
    
    Args:
        v: Verdict enum
    
    Returns:
        ANSI цветовой код
    """
    colors = {
        Verdict.AVAILABLE: C.GREEN,
        Verdict.THROTTLED: C.YELLOW,
        Verdict.DPI_RESET: C.RED,
        Verdict.DPI_BLOCK: C.RED,
        Verdict.IP_BLOCK: C.RED,
        Verdict.TIMEOUT: C.RED,
        Verdict.IDLE: C.GRAY,
        Verdict.UNKNOWN: C.GRAY,
        Verdict.SCAN_ABORTED: C.YELLOW
    }
    return colors.get(v, C.WHITE)

def get_latency_bar(latency_ms: int, max_width: int = 20) -> str:
    """
    Генерирует ASCII-график latency как в оригинале.
    
    Args:
        latency_ms: Latency в миллисекундах
        max_width: Максимальная ширина графика в блоках
    
    Returns:
        Строка с цветными блоками █
    
    Шкала:
    - 0-50ms = 1 блок (голубой)
    - 50-100ms = 2 блока (cyan)
    - 100-200ms = 3-4 блока (жёлтый)
    - 200+ms = 5+ блоков (красный)
    """
    if latency_ms <= 0:
        return ""
    
    # Шкала: каждые 50ms = 1 блок
    blocks = min(latency_ms // 50 + 1, max_width)
    
    # Цвет в зависимости от latency
    if latency_ms < 50:
        color = C.BRIGHT_CYAN
    elif latency_ms < 100:
        color = C.CYAN
    elif latency_ms < 200:
        color = C.YELLOW
    else:
        color = C.RED
    
    return f"{color}{'█' * blocks}{C.RESET}"

def print_table(results: List[ScanResult]):
    """
    Вывести таблицу результатов сканирования.
    
    Args:
        results: Список ScanResult
    
    Формат таблицы:
    | # | TARGET DOMAIN | IP ADDRESS | HTTP | TLS 1.2 | TLS 1.3 | LAT (ms) | [GRAPH] | RESULT |
    
    График latency отображается цветными блоками справа от числового значения.
    """
    w, h = get_terminal_size()
    
    # Вычисляем ширину IP колонки (динамически под самый длинный IP)
    ip_width = 16
    for r in results:
        if r.ip and r.ip != "[ PROXIED ]" and len(r.ip) > ip_width - 2:
            ip_width = min(len(r.ip) + 2, 45)
    
    # Заголовок таблицы
    print(f"{C.CYAN}{'═' * w}{C.RESET}")
    
    header = (
        f"{C.WHITE}{format_cell('#', 4)}"
        f"{format_cell('TARGET DOMAIN', 42, 'left')}"
        f"{format_cell('IP ADDRESS', ip_width, 'left')}"
        f"{format_cell('HTTP', 6)}"
        f"{format_cell('TLS 1.2', 8)}"
        f"{format_cell('TLS 1.3', 8)}"
        f"{format_cell('LAT (ms)', 8)}"
        f"{'':22}"  # Место для графика
        f"{format_cell('RESULT', 18)}{C.RESET}"
    )
    print(header)
    print(f"{C.CYAN}{'═' * w}{C.RESET}")
    
    # Строки данных (ограничиваем по высоте терминала)
    max_rows = h - 16
    visible = results[:max_rows]
    
    for r in visible:
        # Номер
        num_str = format_cell(r.number, 4)
        
        # Домен
        dom_str = format_cell(r.target, 42, 'left')
        
        # IP (обрезаем если слишком длинный)
        ip_display = r.ip[:ip_width-2] + ".." if len(r.ip) > ip_width else r.ip
        ip_str = format_cell(ip_display, ip_width, 'left')
        
        # HTTP
        http_color = C.GREEN if r.http == "OK" else (C.GRAY if r.http == "---" else C.RED)
        http_str = f"{http_color}{format_cell(r.http, 6)}{C.RESET}"
        
        # TLS 1.2 (RST* = RST во время ClientHello)
        t12_display = r.t12
        if r.t12 == "RST" and r.rst_phase12 == "RST_CH":
            t12_display = "RST*"
        t12_color = C.GREEN if r.t12 == "OK" else (C.GRAY if r.t12 in ("N/A", "---") else C.RED)
        t12_str = f"{t12_color}{format_cell(t12_display, 8)}{C.RESET}"
        
        # TLS 1.3
        t13_display = r.t13
        if r.t13 == "RST" and r.rst_phase13 == "RST_CH":
            t13_display = "RST*"
        t13_color = C.GREEN if r.t13 == "OK" else (C.GRAY if r.t13 in ("N/A", "---") else C.RED)
        t13_str = f"{t13_color}{format_cell(t13_display, 8)}{C.RESET}"
        
        # Latency
        lat_color = C.CYAN if r.lat != "---" else C.GRAY
        lat_str = f"{lat_color}{format_cell(r.lat, 8)}{C.RESET}"
        
        # График latency
        graph_str = get_latency_bar(r.lat_ms)
        # Вычисляем видимую длину графика (без ANSI кодов)
        graph_visible_len = min(r.lat_ms // 50 + 1, 20) if r.lat_ms > 0 else 0
        graph_padding = " " * (22 - graph_visible_len)
        
        # Verdict
        v_color = get_verdict_color(r.verdict)
        v_str = f"{v_color}{format_cell(r.verdict.value, 18)}{C.RESET}"
        
        # Собираем строку
        row = f"{C.CYAN}{num_str}{C.GRAY}{dom_str}{C.GRAY}{ip_str}{http_str}{t12_str}{t13_str}{lat_str}{graph_str}{graph_padding}{v_str}"
        print(row)
    
    # Нижняя граница
    print(f"{C.CYAN}{'═' * w}{C.RESET}")
    
    if len(results) > max_rows:
        print(f"{C.GRAY}... и ещё {len(results) - max_rows} строк{C.RESET}")

def print_status_bar(message: str = "", bg_color: str = C.BG_GREEN):
    """
    Строка статуса внизу экрана.
    
    Args:
        message: Кастомное сообщение (или автоматический статус)
        bg_color: Цвет фона
    
    Отображает:
    - Строку статуса (SCAN RESULT: OK / DPI DETECTED / ...)
    - Навигационную строку с горячими клавишами
    """
    w, h = get_terminal_size()
    
    nav = "[ENTER] SCAN | [S] SETTINGS | [P] PROXY | [D] DNS | [E] EXTRA | [R] REPORT | [H] HELP | [Q] QUIT"
    
    if message:
        status = message
    else:
        # Автоматический статус на основе результатов
        if not last_scan_results:
            status = "STATUS: ГОТОВ"
            bg_color = C.BG_GREEN
        else:
            available = sum(1 for r in last_scan_results if r.verdict == Verdict.AVAILABLE)
            if available == len(last_scan_results):
                status = f"SCAN RESULT: OK | {available} HOSTS AVAILABLE"
                bg_color = C.BG_GREEN
            else:
                problems = []
                for v in [Verdict.THROTTLED, Verdict.DPI_RESET, Verdict.DPI_BLOCK, Verdict.IP_BLOCK]:
                    count = sum(1 for r in last_scan_results if r.verdict == v)
                    if count > 0:
                        problems.append(f"{count} {v.value}")
                status = f"SCAN RESULT: DPI DETECTED | {' | '.join(problems)}"
                bg_color = C.BG_YELLOW
    
    # Центрируем
    status_x = max(0, (w - len(status) - 2) // 2)
    nav_x = max(0, (w - len(nav) - 2) // 2)
    
    # Очищаем строки и печатаем
    sys.stdout.write(f"\033[{h-1};0H{' ' * w}")
    sys.stdout.write(f"\033[{h};0H{' ' * w}")
    sys.stdout.write(f"\033[{h-1};{status_x}H{bg_color}{C.WHITE} {status} {C.RESET}")
    sys.stdout.write(f"\033[{h};{nav_x}H{C.BG_GREEN}{C.WHITE} {nav} {C.RESET}")
    sys.stdout.flush()

def print_full_ui(results: List[ScanResult] = None):
    """
    Полная перерисовка UI.
    
    Args:
        results: Результаты сканирования (или None для начального состояния)
    
    Вызывается при старте и после каждого сканирования.
    """
    hide_cursor()
    clear_screen()
    print_logo()
    print_header()
    print()
    if results:
        print_table(results)
    else:
        # Начальное состояние — пустая таблица
        print_table([ScanResult(number=i+1, target=t) for i, t in enumerate(targets)])
    print_status_bar()

# ══════════════════════════════════════════════════════════════════════════════
# МЕНЮ
# ══════════════════════════════════════════════════════════════════════════════

def show_settings_menu():
    """
    Меню настроек.
    
    Опции:
    1. Протокол IP (IPv6 приоритет / только IPv4)
    2. Сброс сетевого кэша
    3. Режим TLS (Auto / TLS12 / TLS13)
    4. Отладочный лог (вкл/выкл)
    5. Кастомный targets.txt (вкл/выкл)
    6. Экспорт целей в targets.txt
    0. Назад
    """
    while True:
        clear_screen()
        w, _ = get_terminal_size()
        w = min(w, 80)
        line = "═" * w
        
        print(f"\n{C.CYAN} {line}{C.RESET}")
        print(f"{C.YELLOW}{'SETTINGS / НАСТРОЙКИ':^{w}}{C.RESET}")
        print(f"{C.CYAN} {line}{C.RESET}")
        
        print(f"\n  1. Протокол IP : ", end="")
        if config.ip_preference == "IPv6":
            print(f"{C.GREEN}[ IPv6 ПРИОРИТЕТ ]{C.RESET}")
        else:
            print(f"{C.YELLOW}[ ТОЛЬКО IPv4 ]{C.RESET}")
        
        print(f"\n  2. Сброс сетевого кэша")
        
        print(f"\n  3. Режим TLS : {C.CYAN}[ {config.tls_mode} ]{C.RESET}")
        print(f"     {C.GRAY}Auto → TLS12 → TLS13 → Auto{C.RESET}")
        
        print(f"\n  4. Отладочный лог : ", end="")
        if config.debug_log_enabled:
            print(f"{C.GREEN}[ ВКЛ ]{C.RESET}")
        else:
            print(f"{C.GRAY}[ ВЫКЛ ]{C.RESET}")
        
        print(f"\n  5. Кастомный targets.txt : ", end="")
        if config.use_custom_targets:
            print(f"{C.GREEN}[ ВКЛ ]{C.RESET}")
        else:
            print(f"{C.GRAY}[ ВЫКЛ ]{C.RESET}")
        
        print(f"\n  6. Экспорт целей в targets.txt")
        
        print(f"\n  0. Назад")
        print(f"\n{C.CYAN} {line}{C.RESET}")
        print(f" {C.YELLOW}Выбор: {C.RESET}", end="", flush=True)
        
        key = wait_for_key()
        
        if key == "1":
            config.ip_preference = "IPv4" if config.ip_preference == "IPv6" else "IPv6"
            dns_cache.clear()
            save_config()
        elif key == "2":
            dns_cache.clear()
            config.net_cache = None
            save_config()
            print(f"\n  {C.GREEN}[OK] Кэш очищен{C.RESET}")
            time.sleep(1)
        elif key == "3":
            modes = ["Auto", "TLS12", "TLS13"]
            idx = modes.index(config.tls_mode) if config.tls_mode in modes else 0
            config.tls_mode = modes[(idx + 1) % 3]
            save_config()
        elif key == "4":
            config.debug_log_enabled = not config.debug_log_enabled
            save_config()
        elif key == "5":
            config.use_custom_targets = not config.use_custom_targets
            save_config()
            load_targets()
        elif key == "6":
            try:
                with open(TARGETS_FILE, "w", encoding="utf-8") as f:
                    f.write("\n".join(targets))
                config.use_custom_targets = True
                save_config()
                print(f"\n  {C.GREEN}[OK] Экспортировано {len(targets)} целей{C.RESET}")
            except Exception as e:
                print(f"\n  {C.RED}[ОШИБКА] {e}{C.RESET}")
            time.sleep(1)
        elif key == "0" or key == "escape":
            return

def show_proxy_test_results(host: str, port: int, proxy_type: str, user: str, password: str):
    """
    Показать результаты проверки прокси в формате оригинала.
    
    Формат как на скриншоте оригинала:
    ═ ПРОВЕРКА ПРОКСИ ═
    Тип: SOCKS5  Адрес: 172.16.13.1:1080  Логин: (нет)
    
    [OK] TCP до прокси: 19 мс
    [OK] Туннель google.com:80 — 89 мс
    [OK] Туннель google.com:443 — 44 мс
    [WARN] HTTP через прокси: очень долго (5059 мс)
    """
    clear_screen()
    w, _ = get_terminal_size()
    w = min(w, 80)
    line = "═" * w
    
    # Заголовок
    print(f"\n{C.CYAN} {line}{C.RESET}")
    print(f"{C.YELLOW}{'РЕЗУЛЬТАТ ТЕСТА ПРОКСИ':^{w}}{C.RESET}")
    print(f"{C.CYAN} {line}{C.RESET}")
    
    # Информация о прокси
    login_display = user if user else "(нет)"
    print(f"\n{C.WHITE} ═ ПРОВЕРКА ПРОКСИ ═{C.RESET}")
    print(f" Тип: {C.CYAN}{proxy_type}{C.RESET}  Адрес: {C.CYAN}{host}:{port}{C.RESET}  Логин: {C.CYAN}{login_display}{C.RESET}")
    print()
    
    # Выполняем тесты
    results = test_proxy_full(host, port, proxy_type, user, password)
    
    # Выводим результаты
    for status, test_name, details in results:
        if status == "OK":
            print(f" {C.GREEN}[OK]{C.RESET} {test_name}: {C.GREEN}{details}{C.RESET}")
        elif status == "WARN":
            print(f" {C.YELLOW}[WARN]{C.RESET} {test_name}: {C.YELLOW}{details}{C.RESET}")
        else:
            print(f" {C.RED}[FAIL]{C.RESET} {test_name}: {C.RED}{details}{C.RESET}")
    
    # Нижняя строка
    print(f"\n{C.CYAN} {line}{C.RESET}")
    print(f"{C.GRAY}{'Любая клавиша — назад':^{w}}{C.RESET}")
    
    wait_for_key()

def show_proxy_menu():
    """
    Меню настройки прокси.
    
    Опции:
    1. Проверить прокси — полная проверка с отображением результатов
    2. Выключить прокси
    3. Ввести новый адрес — с автоопределением типа
    4-8. Выбрать из истории
    0. Назад
    
    Поддерживаемые форматы:
    - host:port (тип определяется автоматически)
    - http://host:port (принудительно HTTP)
    - socks5://host:port (принудительно SOCKS5)
    - user:pass@host:port (с аутентификацией)
    """
    while True:
        clear_screen()
        w, _ = get_terminal_size()
        w = min(w, 100)
        line = "═" * w
        
        print(f"\n{C.CYAN} {line}{C.RESET}")
        print(f"{C.YELLOW}{'НАСТРОЙКА ПРОКСИ':^{w}}{C.RESET}")
        print(f"{C.CYAN} {line}{C.RESET}")
        
        if config.proxy.enabled:
            auth = f"{config.proxy.user}:*****@" if config.proxy.user else ""
            print(f"\n  ТЕКУЩИЙ: {C.GREEN}{config.proxy.type}://{auth}{config.proxy.host}:{config.proxy.port}{C.RESET}")
        else:
            print(f"\n  ТЕКУЩИЙ: {C.RED}ОТКЛЮЧЕН{C.RESET}")
        
        print(f"\n  1 — Проверить прокси")
        print(f"  2 — Выключить прокси")
        print(f"  3 — Ввести новый адрес")
        
        if config.proxy_history:
            print(f"\n  {C.CYAN}ИЗ ИСТОРИИ:{C.RESET}")
            for i, h in enumerate(config.proxy_history[:5]):
                print(f"  {4+i} — {h}")
        
        print(f"\n  {C.GRAY}Формат: host:port · user:pass@host:port · socks5://host:port{C.RESET}")
        print(f"  {C.GRAY}Тип определяется автоматически{C.RESET}")
        print(f"\n  0 — Назад")
        print(f"\n{C.CYAN} {line}{C.RESET}")
        print(f" {C.YELLOW}Выбор: {C.RESET}", end="", flush=True)
        
        key = wait_for_key()
        
        if key == "0" or key == "escape":
            return
        elif key == "1":
            if config.proxy.enabled:
                # Определяем тип если AUTO
                proxy_type = config.proxy.type
                if proxy_type == "AUTO":
                    print(f"\n\n  {C.YELLOW}Определение типа прокси...{C.RESET}")
                    proxy_type = detect_proxy_type(config.proxy.host, config.proxy.port)
                    if proxy_type == "UNKNOWN":
                        print(f"  {C.RED}Не удалось определить тип прокси{C.RESET}")
                        print(f"\n  Нажмите любую клавишу...")
                        wait_for_key()
                        continue
                    config.proxy.type = proxy_type
                    save_config()
                
                # Показываем результаты в формате оригинала
                show_proxy_test_results(
                    config.proxy.host,
                    config.proxy.port,
                    proxy_type,
                    config.proxy.user,
                    config.proxy.password
                )
            else:
                print(f"\n\n  {C.YELLOW}Сначала введите адрес прокси (пункт 3){C.RESET}")
                time.sleep(1)
        elif key == "2":
            config.proxy = ProxyConfig()
            save_config()
            print(f"\n\n  {C.GREEN}[OK] Прокси выключен{C.RESET}")
            time.sleep(1)
        elif key == "3":
            print(f"\n\n  Адрес: ", end="", flush=True)
            addr = read_line()
            
            if not addr:
                continue
            
            # Парсинг адреса прокси
            proxy_type = "AUTO"
            user = ""
            password = ""
            
            # Явное указание протокола
            if addr.lower().startswith("socks5://"):
                proxy_type = "SOCKS5"
                addr = addr[9:]
            elif addr.lower().startswith("http://"):
                proxy_type = "HTTP"
                addr = addr[7:]
            
            # Аутентификация
            if "@" in addr:
                auth, addr = addr.rsplit("@", 1)
                if ":" in auth:
                    user, password = auth.split(":", 1)
            
            # Хост и порт
            if ":" in addr:
                host, port_str = addr.rsplit(":", 1)
                try:
                    port = int(port_str)
                    if 1 <= port <= 65535:
                        # Определяем тип если AUTO
                        if proxy_type == "AUTO":
                            print(f"\n  {C.YELLOW}Определение типа прокси...{C.RESET}")
                            proxy_type = detect_proxy_type(host, port)
                            if proxy_type == "UNKNOWN":
                                print(f"  {C.RED}Не удалось определить тип прокси{C.RESET}")
                                print(f"\n  Нажмите любую клавишу...")
                                wait_for_key()
                                continue
                            print(f"  {C.GREEN}Определён тип: {proxy_type}{C.RESET}")
                        
                        # Сохраняем конфигурацию
                        config.proxy = ProxyConfig(
                            enabled=True,
                            type=proxy_type,
                            host=host,
                            port=port,
                            user=user,
                            password=password
                        )
                        
                        # Показываем результаты проверки
                        show_proxy_test_results(host, port, proxy_type, user, password)
                        
                        # Добавляем в историю если прокси работает
                        results = test_proxy_full(host, port, proxy_type, user, password)
                        if any(r[0] == "OK" for r in results):
                            entry = f"{proxy_type}://{user + ':*****@' if user else ''}{host}:{port}"
                            if entry not in config.proxy_history:
                                config.proxy_history.insert(0, entry)
                                config.proxy_history = config.proxy_history[:5]
                            save_config()
                    else:
                        print(f"\n  {C.RED}Порт вне диапазона 1-65535{C.RESET}")
                        time.sleep(1)
                except ValueError:
                    print(f"\n  {C.RED}Неверный формат порта{C.RESET}")
                    time.sleep(1)
            else:
                print(f"\n  {C.RED}Формат: host:port{C.RESET}")
                time.sleep(1)
        elif key in "45678":
            # Выбор из истории
            idx = int(key) - 4
            if idx < len(config.proxy_history):
                entry = config.proxy_history[idx]
                match = re.match(r'(?i)(http|socks5)://(?:([^:]+):\*\*\*\*\*@)?([^:]+):(\d+)', entry)
                if match:
                    proxy_type = match.group(1).upper()
                    user = match.group(2) or ""
                    host = match.group(3)
                    port = int(match.group(4))
                    
                    password = ""
                    if user:
                        print(f"\n\n  Пароль для {user}: ", end="", flush=True)
                        password = read_line()
                    
                    config.proxy = ProxyConfig(
                        enabled=True,
                        type=proxy_type,
                        host=host,
                        port=port,
                        user=user,
                        password=password
                    )
                    
                    # Показываем результаты проверки
                    show_proxy_test_results(host, port, proxy_type, user, password)
                    save_config()

def show_help():
    """Экран справки."""
    clear_screen()
    w, _ = get_terminal_size()
    w = min(w, 100)
    
    print(f"\n{C.CYAN} {'─' * w}{C.RESET}")
    print(f"{C.CYAN}   YT-DPI v{VERSION} — Справка (Python){C.RESET}")
    print(f"{C.CYAN} {'─' * w}{C.RESET}")
    
    print(f"""
{C.WHITE}[ ЧТО ДЕЛАЕТ ]{C.RESET}
  Проверяет доступность YouTube/Google доменов: TCP/HTTP (80), TLS 1.2/1.3 (443).
  Диагностирует DPI (Deep Packet Inspection) провайдера.

{C.WHITE}[ ГОРЯЧИЕ КЛАВИШИ ]{C.RESET}
  ENTER   — полное сканирование
  S       — настройки
  P       — прокси
  D       — DNS тест (system vs DoH)
  E       — EXTRA диагностика (QUIC, TCP16, IP-vs-SNI)
  R       — сохранить отчёт
  H       — справка
  Q       — выход

{C.WHITE}[ ВЕРДИКТЫ ]{C.RESET}
  {C.GREEN}AVAILABLE{C.RESET}   — всё работает
  {C.YELLOW}THROTTLED{C.RESET}   — частичная блокировка (один TLS OK, другой нет)
  {C.RED}DPI RESET{C.RESET}   — RST от DPI (классическая инъекция)
  {C.RED}DPI BLOCK{C.RESET}   — обрыв/таймаут на TLS
  {C.RED}IP BLOCK{C.RESET}    — полная блокировка IP

{C.WHITE}[ КОДЫ TLS ]{C.RESET}
  {C.GREEN}OK{C.RESET}      — handshake успешен
  {C.RED}RST{C.RESET}     — соединение сброшено (RST* = во время ClientHello)
  {C.RED}DRP{C.RESET}     — таймаут/обрыв
  {C.GRAY}N/A{C.RESET}     — не применимо

{C.WHITE}[ ПРОКСИ ]{C.RESET}
  Поддерживаются HTTP CONNECT и SOCKS5 прокси.
  Тип определяется автоматически при вводе адреса.
  Проверка показывает: TCP, туннели 80/443, HTTP через прокси.

{C.WHITE}[ CLI РЕЖИМ ]{C.RESET}
  yt-dpi.py --batch           — headless скан + отчёт
  yt-dpi.py --batch --json    — JSON отчёт
  yt-dpi.py --no-extras       — без доп. диагностики
""")
    
    print(f"{C.CYAN} {'─' * w}{C.RESET}")
    print(f"  Нажмите любую клавишу для возврата...")
    wait_for_key()

def show_extra_diag():
    """Экран дополнительной диагностики."""
    clear_screen()
    print(f"\n{C.CYAN} YT-DPI — Дополнительная диагностика{C.RESET}")
    print(f"{C.GRAY} {'─' * 60}{C.RESET}\n")
    
    # DNS
    print(f"{C.WHITE}DNS: система vs DoH:{C.RESET}")
    if extra_diag.dns:
        for d in extra_diag.dns:
            status_color = C.GREEN if d["status"] == "OK" else C.RED
            print(f"  {d['host']}: {status_color}{d['status']}{C.RESET}")
            print(f"    sys: {', '.join(d['system'][:3])}")
            print(f"    doh: {', '.join(d['doh'][:3])}")
    else:
        print(f"  {C.GRAY}(нет данных — выполните скан){C.RESET}")
    
    # QUIC
    print(f"\n{C.WHITE}QUIC (UDP 443):{C.RESET}")
    if extra_diag.quic:
        q = extra_diag.quic
        status_color = C.GREEN if q["summary"] == "QUIC_OK" else C.RED
        print(f"  Summary: {status_color}{q['summary']}{C.RESET}")
        print(f"  YouTube: {q['youtube'].get('status', 'N/A')} ({q['youtube'].get('ip', '-')})")
        print(f"  Control: {q['control'].get('status', 'N/A')} ({q['control'].get('ip', '-')})")
    else:
        print(f"  {C.GRAY}(нет данных){C.RESET}")
    
    # TCP16
    print(f"\n{C.WHITE}TCP16 (обрыв на 16-20KB):{C.RESET}")
    if extra_diag.tcp16:
        t = extra_diag.tcp16
        status_color = C.GREEN if t["status"] == "TCP16_OK" else C.RED
        print(f"  Status: {status_color}{t['status']}{C.RESET}")
        print(f"  Host: {t['host']} | Bytes: {t['bytes']} | {t.get('detail', '')}")
    else:
        print(f"  {C.GRAY}(нет данных){C.RESET}")
    
    # IP vs SNI
    print(f"\n{C.WHITE}IP vs SNI:{C.RESET}")
    if extra_diag.ip_vs_sni:
        x = extra_diag.ip_vs_sni
        status_color = C.GREEN if x["status"] == "OK" else C.RED
        print(f"  Status: {status_color}{x['status']}{C.RESET}")
        print(f"  IP: {x.get('ip', '-')}")
        print(f"  YouTube SNI: {x.get('youtube_cell', '-')} | Control SNI: {x.get('control_cell', '-')}")
    else:
        print(f"  {C.GRAY}(нет данных){C.RESET}")
    
    # Рекомендации
    print(f"\n{C.WHITE}РЕКОМЕНДАЦИИ:{C.RESET}")
    if extra_diag.recommendations:
        for r in extra_diag.recommendations:
            print(f"  {C.YELLOW}*{C.RESET} {r}")
    else:
        print(f"  {C.GRAY}(выполните скан для получения рекомендаций){C.RESET}")
    
    print(f"\n{C.GRAY} {'─' * 60}{C.RESET}")
    print(f"  Нажмите любую клавишу для возврата...")
    wait_for_key()

# ══════════════════════════════════════════════════════════════════════════════
# ОТЧЁТЫ
# ══════════════════════════════════════════════════════════════════════════════

def save_txt_report(path: str = None) -> str:
    """
    Сохранить TXT отчёт.
    
    Args:
        path: Путь к файлу (или None для дефолтного)
    
    Returns:
        Путь к сохранённому файлу
    
    Формат: таблица результатов + extra диагностика + рекомендации.
    """
    if not path:
        path = str(SCRIPT_DIR / "YT-DPI_Report.txt")
    
    lines = [
        f"=== YT-DPI REPORT v{VERSION} (Python) ===",
        f"TIME: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"ISP:  {net_info.isp} ({net_info.loc})",
        f"IP:   {net_info.external_ip}",
        f"DNS:  {net_info.dns}",
        f"CDN:  {net_info.cdn}",
        f"PROXY: {config.proxy.type + ' ' + config.proxy.host + ':' + str(config.proxy.port) if config.proxy.enabled else 'OFF'}",
        "-" * 90,
        f"{'TARGET DOMAIN':<38} {'IP ADDRESS':<16} {'HTTP':<6} {'TLS 1.2':<8} {'TLS 1.3':<8} {'LAT (ms)':<6} RESULT",
        "-" * 90
    ]
    
    for r in last_scan_results:
        ip = "[ PROXIED ]" if config.proxy.enabled else r.ip
        lines.append(f"{r.target:<38} {ip:<16} {r.http:<6} {r.t12:<8} {r.t13:<8} {r.lat:<6} {r.verdict.value}")
    
    lines.append("")
    lines.append("=== ДОП. ДИАГНОСТИКА ===")
    
    if extra_diag.dns:
        lines.append("DNS: система vs DoH:")
        for d in extra_diag.dns:
            lines.append(f"  {d['host']}: {d['status']}  sys=[{','.join(d['system'][:2])}] doh=[{','.join(d['doh'][:2])}]")
    
    if extra_diag.quic:
        q = extra_diag.quic
        lines.append(f"QUIC: {q['summary']}  yt={q['youtube'].get('status', '-')}/{q['youtube'].get('ip', '-')}  ctrl={q['control'].get('status', '-')}")
    
    if extra_diag.tcp16:
        t = extra_diag.tcp16
        lines.append(f"TCP16: {t['status']}  host={t['host']} bytes={t['bytes']} ({t.get('detail', '')})")
    
    if extra_diag.ip_vs_sni:
        x = extra_diag.ip_vs_sni
        lines.append(f"IP vs SNI: {x['status']}  ip={x.get('ip', '-')} yt={x.get('youtube_cell', '-')} ctrl={x.get('control_cell', '-')}")
    
    lines.append("")
    lines.append("=== РЕКОМЕНДАЦИИ ===")
    for r in extra_diag.recommendations:
        lines.append(f"* {r}")
    
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    
    return path

def save_json_report(path: str = None) -> str:
    """
    Сохранить JSON отчёт.
    
    Args:
        path: Путь к файлу (или None для дефолтного)
    
    Returns:
        Путь к сохранённому файлу
    
    Формат: структурированный JSON для машинной обработки.
    """
    if not path:
        path = str(SCRIPT_DIR / "YT-DPI_Report.json")
    
    doc = {
        "version": VERSION,
        "timestamp": datetime.now().isoformat(),
        "net": {
            "isp": net_info.isp,
            "loc": net_info.loc,
            "external_ip": net_info.external_ip,
            "dns": net_info.dns,
            "cdn": net_info.cdn
        },
        "targets": [
            {
                "domain": r.target,
                "ip": r.ip,
                "http": r.http,
                "t12": r.t12,
                "t13": r.t13,
                "rst_phase12": r.rst_phase12,
                "rst_phase13": r.rst_phase13,
                "lat": r.lat,
                "lat_ms": r.lat_ms,
                "verdict": r.verdict.value
            }
            for r in last_scan_results
        ],
        "extra": {
            "dns": extra_diag.dns,
            "quic": extra_diag.quic,
            "tcp16": extra_diag.tcp16,
            "ip_vs_sni": extra_diag.ip_vs_sni
        },
        "recommendations": extra_diag.recommendations
    }
    
    with open(path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    
    return path

# ══════════════════════════════════════════════════════════════════════════════
# BATCH РЕЖИМ
# ══════════════════════════════════════════════════════════════════════════════

def run_batch(no_extras: bool = False, json_path: str = None, txt_path: str = None):
    """
    Headless режим для CI/CD.
    
    Args:
        no_extras: Пропустить дополнительную диагностику
        json_path: Путь для JSON отчёта
        txt_path: Путь для TXT отчёта
    
    Exit codes:
        0 — всё OK
        1 — обнаружен DPI/блокировки
        2 — нет интернета
    """
    print(f"[ BATCH ] YT-DPI {VERSION} headless suite (Python)")
    
    if not test_internet():
        print("[ ERROR ] No internet")
        sys.exit(2)
    
    refresh_net_info()
    load_targets()
    
    print(f"[ SCAN ] {len(targets)} targets...")
    results = run_scan(targets)
    
    # Статистика
    available = sum(1 for r in results if r.verdict == Verdict.AVAILABLE)
    throttled = sum(1 for r in results if r.verdict == Verdict.THROTTLED)
    dpi = sum(1 for r in results if r.verdict in (Verdict.DPI_RESET, Verdict.DPI_BLOCK))
    blocked = sum(1 for r in results if r.verdict == Verdict.IP_BLOCK)
    
    print(f"[ DONE ] Available: {available} | Throttled: {throttled} | DPI: {dpi} | Blocked: {blocked}")
    
    if not no_extras:
        run_extra_diagnostics()
    
    txt_file = save_txt_report(txt_path)
    print(f"[ REPORT ] TXT: {txt_file}")
    
    json_file = save_json_report(json_path)
    print(f"[ REPORT ] JSON: {json_file}")
    
    # Exit code для CI/CD
    if dpi > 0 or throttled > 0:
        sys.exit(1)
    sys.exit(0)

# ══════════════════════════════════════════════════════════════════════════════
# ИНТЕРАКТИВНЫЙ РЕЖИМ
# ══════════════════════════════════════════════════════════════════════════════

def run_interactive():
    """
    Интерактивный TUI режим.
    
    Главный цикл:
    1. Отрисовка UI
    2. Ожидание клавиши
    3. Обработка команды
    4. Перерисовка UI
    
    Горячие клавиши:
    - ENTER: полное сканирование
    - S: настройки
    - P: прокси
    - D: DNS тест
    - E: EXTRA диагностика
    - R: сохранить отчёт
    - H: справка
    - Q: выход
    
    ВАЖНО: ISP и external_ip НЕ загружаются из кэша — они всегда свежие.
    Кэшируются только DNS и CDN (меняются редко).
    """
    global net_info
    
    load_config()
    config.run_count += 1
    
    write_debug_header()
    
    # Включаем raw mode для мгновенного чтения клавиш
    enable_raw_mode()
    hide_cursor()
    
    try:
        # Загрузка кэша сети — ТОЛЬКО DNS и CDN (не ISP/IP!)
        if config.net_cache:
            net_info.dns = config.net_cache.get("dns", "UNKNOWN")
            net_info.cdn = config.net_cache.get("cdn", "manifest.googlevideo.com")
            net_info.has_ipv6 = config.net_cache.get("has_ipv6", False)
            # ISP, loc, external_ip — НЕ загружаем из кэша, всегда свежие
        
        # Всегда обновляем ISP/IP при старте (они могут измениться)
        # DNS и CDN берём из кэша если свежие (<1 часа)
        cache_age = time.time() - config.net_cache.get("timestamp", 0) if config.net_cache else float('inf')
        
        if cache_age > 3600 or net_info.cdn == "manifest.googlevideo.com":
            # Полное обновление (DNS, CDN, ISP, IP)
            refresh_net_info()
        else:
            # Частичное обновление (только ISP и IP — они меняются чаще)
            net_info.isp, net_info.loc, net_info.external_ip = get_geo_info()
        
        load_targets()
        
        # Фоновое обновление DNS/CDN для следующего запуска
        def bg_refresh():
            refresh_net_info()
            save_config()
        
        if cache_age > 3600:
            threading.Thread(target=bg_refresh, daemon=True).start()
        
        print_full_ui()
        
        # === Главный цикл ===
        while True:
            try:
                print_status_bar()
                
                key = wait_for_key()
                
                if key == "q" or key == "escape":
                    save_config()
                    show_cursor()
                    disable_raw_mode()
                    clear_screen()
                    print(f"{C.GREEN}До свидания!{C.RESET}\n")
                    break
                
                elif key == "enter":
                    # Полное сканирование
                    print_status_bar("[ SCAN ] Сканирование...", C.BG_CYAN)
                    
                    if not test_internet():
                        print_status_bar("[ ERROR ] НЕТ ИНТЕРНЕТА!", C.BG_RED)
                        time.sleep(2)
                        continue
                    
                    # Обновляем ISP/IP перед сканированием (могли измениться)
                    if not net_info.isp or net_info.isp in ("Loading...", "Unknown"):
                        net_info.isp, net_info.loc, net_info.external_ip = get_geo_info()
                    
                    results = run_scan(targets)
                    print_full_ui(results)
                    
                    # Extra диагностика в фоне
                    threading.Thread(target=run_extra_diagnostics, daemon=True).start()
                
                elif key == "s":
                    show_settings_menu()
                    print_full_ui(last_scan_results if last_scan_results else None)
                
                elif key == "p":
                    show_proxy_menu()
                    print_full_ui(last_scan_results if last_scan_results else None)
                
                elif key == "d":
                    print_status_bar("[ DNS ] Проверка...", C.BG_CYAN)
                    probe_dns_doh()
                    show_extra_diag()
                    print_full_ui(last_scan_results if last_scan_results else None)
                
                elif key == "e":
                    if not extra_diag.dns and not extra_diag.quic:
                        print_status_bar("[ EXTRA ] Запуск диагностики...", C.BG_CYAN)
                        run_extra_diagnostics()
                    show_extra_diag()
                    print_full_ui(last_scan_results if last_scan_results else None)
                
                elif key == "r":
                    print_status_bar("[ REPORT ] Сохранение...", C.BG_CYAN)
                    txt = save_txt_report()
                    js = save_json_report()
                    print_status_bar(f"[ OK ] Сохранено: {txt}", C.BG_GREEN)
                    time.sleep(2)
                
                elif key == "h":
                    show_help()
                    print_full_ui(last_scan_results if last_scan_results else None)
                
                elif key == "ctrl_c":
                    raise KeyboardInterrupt
                
            except KeyboardInterrupt:
                save_config()
                show_cursor()
                disable_raw_mode()
                clear_screen()
                print(f"{C.GREEN}До свидания!{C.RESET}\n")
                break
            except Exception as e:
                write_debug(f"Main loop error: {e}", "ERROR")
                print_status_bar(f"[ ERROR ] {e}", C.BG_RED)
                time.sleep(2)
    
    finally:
        # Гарантированно восстанавливаем терминал
        show_cursor()
        disable_raw_mode()

# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════

def main():
    """
    Точка входа.
    
    Парсит аргументы командной строки и запускает соответствующий режим:
    - Без аргументов: интерактивный TUI
    - --batch: headless режим для CI/CD
    """
    parser = argparse.ArgumentParser(description=f"YT-DPI {VERSION} — YouTube DPI Checker (Python)")
    parser.add_argument("--batch", action="store_true", help="Headless режим (без TUI)")
    parser.add_argument("--no-extras", action="store_true", help="Пропустить доп. диагностику")
    parser.add_argument("--json", nargs="?", const="", help="JSON отчёт (путь опционально)")
    parser.add_argument("--report", nargs="?", const="", help="TXT отчёт (путь опционально)")
    parser.add_argument("--version", action="version", version=f"YT-DPI {VERSION}")
    
    args = parser.parse_args()
    
    if args.batch:
        json_path = args.json if args.json else None
        txt_path = args.report if args.report else None
        run_batch(no_extras=args.no_extras, json_path=json_path, txt_path=txt_path)
    else:
        run_interactive()

if __name__ == "__main__":
    main()
