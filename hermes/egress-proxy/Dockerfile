# hermes-egress-proxy — sidecar HTTP/HTTPS CONNECT-прокси с allowlist доменов.
#
# Batch 12 (Network Containment): контейнер hermes лишён прямого egress и
# подключён только к internal-сетям; весь внешний трафик агента идёт сюда
# (HTTP_PROXY/HTTPS_PROXY -> hermes-egress-proxy:3128). Прокси:
#   - фильтрует по хосту (FilterURLs Off) — работает и для HTTPS CONNECT;
#   - разрешает CONNECT-туннели ТОЛЬКО на 443 (ConnectPort 443);
#   - default-deny по allowlist (FilterDefaultDeny Yes).
#
# Минимальный и полностью аудируемый: base — официальный alpine, единственная
# установка — tinyproxy из репозитория alpine.
FROM alpine:3.21

RUN apk add --no-cache tinyproxy \
    && mkdir -p /run/tinyproxy

COPY tinyproxy.conf /etc/tinyproxy/tinyproxy.conf
COPY allowlist.example /etc/tinyproxy/allowlist

# Порт прокси. На хост НЕ публикуется (ports: [] в compose) — доступ только
# из internal-сети hermes-egress по имени hermes-egress-proxy:3128.
EXPOSE 3128

# Непривилегированный пользователь (создаётся пакетом tinyproxy в alpine).
USER tinyproxy

# ВАЖНО: в tinyproxy 1.11.2 (alpine 3.21) демонизация включена по умолчанию,
# флаг -d означает «НЕ демонизировать» (run in foreground) — без него процесс
# уходит в daemon и контейнер сразу завершается, а лог в stdout отключается.
# -c — путь к конфигу.
CMD ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]