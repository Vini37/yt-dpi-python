# ---------- stage 1: подготовка ----------
FROM python:3.12-alpine AS builder

WORKDIR /build
COPY yt-dpi.py .

# ---------- stage 2: runtime ----------
FROM python:3.12-alpine

# Метаданные
LABEL org.opencontainers.image.title="YT-DPI Python" \
      org.opencontainers.image.description="YouTube DPI Checker — Python fork of Shiperoid/YT-DPI" \
      org.opencontainers.image.source="https://github.com/Vini37/yt-dpi-python" \
      org.opencontainers.image.licenses="MIT"

# Только необходимое
RUN apk add --no-cache ca-certificates \
    && update-ca-certificates

# Non-root пользователь
RUN adduser -D -u 10001 ytdpi

WORKDIR /app

# Копируем скрипт
COPY --from=builder /build/yt-dpi.py .

# Создаём директории
RUN mkdir -p /app/reports /home/ytdpi/.config/yt-dpi \
    && chown -R ytdpi:ytdpi /app /home/ytdpi/.config

USER ytdpi

# Volumes
VOLUME ["/app/reports"]

# Healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import socket; socket.create_connection(('8.8.8.8', 53), timeout=3)" || exit 1

# ИНТЕРАКТИВНЫЙ РЕЖИМ ПО УМОЛЧАНИЮ
# Просто запускаем скрипт без аргументов — он стартует в TUI
ENTRYPOINT ["python3", "yt-dpi.py"]

# CMD пустой — интерактивный режим по умолчанию
# Для batch режима: docker run yt-dpi --batch
CMD []
