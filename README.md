# `https-server`

Low-RAM HTTPS/1.1 server for ESP32 and host built on unmodified `pkg-http` and pure-Toit `tls13` (`secp384r1` + `TLS_AES_256_GCM_SHA384`).

## Features

- Per-request TLS/peer metadata via `server.connection-info` (`ConnectionInfo`).
- Strict SNI-to-`Host` header validation (`--verify-sni-host=true`, returning HTTP `421 Misdirected Request` on mismatch).
- Bounded HTTP request-line + headers (`--max-header-size=8192`, returning HTTP `431 Request Header Fields Too Large`).
- ESP32-friendly defaults (`--max-tasks=4`, `--read-timeout=(Duration --s=10)`).

## Usage

```toit
import https-server
import http
import net

main:
  network := net.open
  server := https-server.Server.from-pem
      --cert-pem=CERT-PEM
      --key-pem=KEY-PEM
  server.listen network 443:: | request/http.RequestIncoming writer/http.ResponseWriter |
    writer.headers.set "Content-Type" "text/plain"
    writer.out.write "Hello over TLS 1.3!"
    writer.close
```
