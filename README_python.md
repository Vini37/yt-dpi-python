# YT-DPI Python Edition

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](https://www.docker.com/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg)]()

> **Python Edition** проекта [Shiperoid/YT-DPI](https://github.com/Shiperoid/YT-DPI) — переписан для кроссплатформенности.
>
> **Author**: [Vini37](https://github.com/Vini37)  
> **Original idea**: [Shiperoid](https://github.com/Shiperoid)

## О проекте

**YT-DPI** — легковесная диагностическая утилита для выявления проблем с подключением к YouTube, вызванных DPI (Deep Packet Inspection) или блокировкой на уровне IP-адреса.

### Возможности

- 🔍 **Сканирование доменов** — проверка 25+ доменов YouTube/Google
- 🔒 **TLS 1.2/1.3 тесты** — определение DPI по SNI (Server Name Indication)
- 🌐 **DNS диагностика** — сравнение системного DNS и DoH (DNS over HTTPS)
- 📡 **QUIC тест** — проверка UDP:443 (HTTP/3)
- 📦 **TCP16 тест** — обнаружение обрыва на 16-20KB (паттерн ТСПУ)
- 🔀 **IP vs SNI** — определение типа блокировки (по IP или по имени)
- 🔗 **Прокси** — поддержка HTTP CONNECT и SOCKS5
- 📊 **Отчёты** — TXT и JSON форматы
- 🖥️ **TUI** — интерактивный терминальный интерфейс с графиком latency
- ⚡ **Мгновенные клавиши** — команды без нажатия Enter

## Скриншот

```
 ██╗   ██╗████████╗    ██████╗ ██████╗ ██╗  ██████╗     ██████╗ 
 ╚██╗ ██╔╝╚══██╔══╝    ██╔══██╗██╔══██╗██║  ╚════██╗   ██╔═══██╗
  ╚████╔╝    ██║ █████╗██║  ██║██████╔╝██║   █████╔╝   ██║   ██║
   ╚██╔╝     ██║ ╚════╝██║  ██║██╔═══╝ ██║   ╚═══██╗   ██║   ██║
    ██║      ██║       ██████║ ██║     ██║  ██████╔╝██╗╚██████╔╝
    ╚═╝      ╚═╝       ╚═════╝ ╚═╝     ╚═╝  ╚═════╝ ╚═╝ ╚═════╝ 

                         [ Python ]

> SYS STATUS: [ ONLINE ]
> LOCAL DNS: 192.168.1.1
> CDN NODE: r1.fra16s12.googlevideo.com
> AUTHOR: https://github.com/Vini37
> Original idea: github.com/Shiperoid
> ISP / LOC: Deutsche Telekom (Frankfurt, DE)
> PROXY: [ OFF ]
> VERSION: 3.0.2 (Python)
```

## Быстрый старт

### Docker (рекомендуется)

```bash
# Клонирование
git clone https://github.com/Vini37/yt-dpi-python.git
cd yt-dpi-python

# Сборка образа (~50 MB на Alpine)
docker build -t yt-dpi .

# Интерактивный режим (TUI) — по умолчанию
docker run --rm -it --network host yt-dpi

# Batch режим (скан + отчёт)
docker run --rm --network host \
  -v \$(pwd)/reports:/app/reports \
  yt-dpi --batch
```

### Docker Compose

```bash
# Интерактивный режим
docker compose run --rm yt-dpi

# Batch режим
docker compose --profile batch run --rm yt-dpi-batch
```

### Без Docker

```bash
# Требуется Python 3.10+
python3 yt-dpi.py              # Интерактивный режим
python3 yt-dpi.py --batch      # Batch режим
```

## Использование

### Интерактивный режим (TUI)

Клавиши срабатывают **мгновенно** — без нажатия Enter:

| Клавиша | Действие |
|---------|----------|
| `ENTER` | Полное сканирование |
| `S` | Настройки |
| `P` | Прокси |
| `D` | DNS тест (system vs DoH) |
| `E` | EXTRA диагностика (QUIC, TCP16, IP-vs-SNI) |
| `R` | Сохранить отчёт |
| `H` | Справка |
| `Q` / `ESC` | Выход |

### CLI режим

```bash
# Полный скан с отчётами
python3 yt-dpi.py --batch

# Только скан (без extra диагностики)
python3 yt-dpi.py --batch --no-extras

# Кастомные пути отчётов
python3 yt-dpi.py --batch \
  --json /path/to/report.json \
  --report /path/to/report.txt

# Справка
python3 yt-dpi.py --help
```

### Exit codes

| Code | Значение |
|------|----------|
| 0 | Всё OK |
| 1 | Обнаружен DPI/блокировки |
| 2 | Нет интернета |

## Вердикты

| Вердикт | Описание | Цвет |
|---------|----------|------|
| `AVAILABLE` | Всё работает | 🟢 Зелёный |
| `THROTTLED` | Частичная блокировка (один TLS OK, другой нет) | 🟡 Жёлтый |
| `DPI RESET` | RST от DPI во время ClientHello | 🔴 Красный |
| `DPI BLOCK` | Обрыв/таймаут на TLS | 🔴 Красный |
| `IP BLOCK` | Полная блокировка IP | 🔴 Красный |

## Коды TLS

| Код | Описание |
|-----|----------|
| `OK` | Handshake успешен |
| `RST` | Соединение сброшено |
| `RST*` | RST во время ClientHello (классический DPI) |
| `DRP` | Таймаут/обрыв |
| `N/A` | Не применимо (выбран режим TLS12 или TLS13) |

## Конфигурация

### Файл конфигурации

| Платформа | Путь |
|-----------|------|
| Windows | `%LOCALAPPDATA%\YT-DPI\config.json` |
| Linux/macOS | `~/.config/yt-dpi/config.json` |
| Docker | `/home/ytdpi/.config/yt-dpi/config.json` |

### Кастомные цели

Создайте `targets.txt` рядом со скриптом:

```
# Комментарий
youtube.com
googlevideo.com
custom-domain.com
```

### Переменные окружения

| Переменная | Описание |
|------------|----------|
| `YT_DPI_DEBUG=1` | Включить отладочный лог |

## Docker

### Размер образа

| Базовый образ | Размер |
|---------------|--------|
| `python:3.12` | ~1 GB |
| `python:3.12-slim` | ~120 MB |
| `python:3.12-alpine` | **~50 MB** ✅ |

### Структура проекта

```
yt-dpi-python/
├── Dockerfile           # Multi-stage build (Alpine)
├── docker-compose.yml   # Compose конфигурация
├── .dockerignore        # Исключения для build context
├── .gitignore           # Git исключения
├── yt-dpi.py            # Основной скрипт
├── README.md            # Документация
├── LICENSE              # MIT License
├── reports/             # Отчёты (volume)
└── config/              # Конфигурация (volume)
```

### Полезные команды

```bash
# Пересборка без кэша
docker build --no-cache -t yt-dpi .

# Просмотр размера
docker images yt-dpi

# Анализ слоёв
docker history yt-dpi

# Запуск с кастомным targets.txt
docker run --rm -it --network host \
  -v \$(pwd)/targets.txt:/app/targets.txt:ro \
  yt-dpi

# Отладка
docker run --rm -it --network host \
  -e YT_DPI_DEBUG=1 \
  yt-dpi
```

### Почему `--network host`?

YT-DPI выполняет низкоуровневые сетевые операции (TCP connect, TLS handshake, UDP probes). В bridge-режиме Docker контейнер получает NAT и свой сетевой стек, что искажает результаты DPI-диагностики. Режим `host` даёт контейнеру прямой доступ к сети хоста.

## Отличия от оригинала

| Функция | Оригинал (PS1) | Python Edition |
|---------|----------------|----------------|
| Платформа | Windows only | Windows/Linux/macOS/Docker |
| TLS 1.3 тест | C# TlsScanner | Нативный Python (struct) |
| TLS 1.2 тест | SslStream | ssl.SSLContext |
| Прокси SOCKS5 | C# реализация | Нативный socket |
| DNS | WMI/DnsClient | resolv.conf / PowerShell |
| TUI | Console API | ANSI escape codes |
| Клавиши | ReadKey | msvcrt / termios |
| Конфиг | AppData JSON | ~/.config/yt-dpi/ |
| Docker | ❌ | ✅ ~50 MB |

## Технические детали

### Как определяется DPI

1. **RST во время ClientHello** — DPI инжектирует TCP RST пакет при виде запрещённого SNI
2. **Таймаут на TLS** — DPI дропает пакеты с определённым SNI
3. **TCP16 обрыв** — ТСПУ обрывает соединение после 16-20KB данных
4. **IP vs SNI** — если с другим SNI работает, блокировка по имени

### Latency измерение

Latency измеряется как время **полного HTTP запроса** (TCP connect + GET + response), а не просто TCP connect. Это даёт более реалистичные значения, соответствующие оригинальной версии.

### TLS 1.3 ClientHello

TLS 1.3 ClientHello строится вручную (не через ssl модуль) для точного контроля содержимого пакета. Это важно для DPI тестов — пакет должен быть максимально похож на Chrome.

## Требования

- **Python**: 3.10+
- **Docker**: 20.10+ (опционально)
- **Сеть**: доступ к интернету

## Лицензия

MIT License — см. [LICENSE](LICENSE)

## Авторы

- **[Vini37](https://github.com/Vini37)** — Python Edition
- **[Shiperoid](https://github.com/Shiperoid)** — оригинальная идея и [YT-DPI](https://github.com/Shiperoid/YT-DPI)

## Ссылки

- Оригинальный проект: https://github.com/Shiperoid/YT-DPI
- Python Edition: https://github.com/Vini37/yt-dpi-python
- Issues: https://github.com/Vini37/yt-dpi-python/issues

---

**Disclaimer**: Этот инструмент предназначен только для диагностики сетевых проблем. Используйте в соответствии с законодательством вашей страны.
