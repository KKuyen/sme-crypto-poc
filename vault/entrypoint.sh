#!/bin/sh
# Lab: 1 unseal key lưu trên volume riêng để Vault tự mở sau khi khởi động lại (dữ liệu KEK không mất
# như dev mode). Production phải dùng auto-unseal bằng KMS/HSM hoặc chia khóa Shamir.
export VAULT_ADDR=https://127.0.0.1:8200 VAULT_TLS_SERVER_NAME=vault VAULT_CACERT=/pki/ca.pem
umask 077
vault server -config=/vault-conf/config.hcl &
pid=$!
trap 'kill -TERM $pid; wait $pid' TERM INT
while :; do vault status >/dev/null 2>&1; [ $? -ne 1 ] && break; sleep 0.3; done
if [ ! -s /vault-boot/init.txt ]; then
  vault operator init -key-shares=1 -key-threshold=1 > /vault-boot/init.txt || { rm -f /vault-boot/init.txt; exit 1; }
  sed -n 's/^Initial Root Token: //p' /vault-boot/init.txt > /vault-boot/root-token
fi
vault operator unseal "$(sed -n 's/^Unseal Key 1: //p' /vault-boot/init.txt)" >/dev/null && echo "vault: đã mở niêm phong"
wait $pid
