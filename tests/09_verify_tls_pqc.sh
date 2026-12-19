#!/usr/bin/env bash
# Verifica el handshake TLS 1.3 y soporte de grupo híbrido poscuántico (X25519MLKEM768)
HOST="${1:-otp-test.it2id.cc}"
echo "Verificando TLS 1.3 en $HOST:443..."
echo | openssl s_client -connect "${HOST}:443" -servername "$HOST" -tls1_3 2>/dev/null | grep -E "Protocol|Cipher|Server Temp Key|Peer signing digest" || true
