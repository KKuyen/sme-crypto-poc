#!/bin/sh
# Kênh C6: bắt buộc TLS với kết nối qua mạng (hostssl), trừ baseline chưa bật mTLS nội bộ.
cat > /tmp/pg_hba.conf <<HBA
local all all trust
host  all app_super samenet scram-sha-256
hostssl all all all scram-sha-256
HBA
chown postgres /tmp/pg_hba.conf
exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/tls.pem -c ssl_key_file=/tls/tls.key \
  -c ssl_min_protocol_version=TLSv1.3 -c hba_file=/tmp/pg_hba.conf -c max_connections=150
