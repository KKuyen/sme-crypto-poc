#!/bin/sh
# Kong DB-less; tự nạp lại khi edge-agent ghi kong.yml mới (xoay JWKS, gia hạn cert).
CONF=/kong/kong.yml
until [ -s "$CONF" ]; do sleep 0.5; done
(
  last=$(cksum < "$CONF")
  while sleep 1; do
    now=$(cksum < "$CONF")
    if [ "$now" != "$last" ]; then last=$now; kong reload && echo "kong: đã nạp lại cấu hình"; fi
  done
) &
exec /docker-entrypoint.sh kong docker-start
