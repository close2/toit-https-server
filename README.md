# `https-server`

Low-RAM HTTPS/1.1 server for ESP32 and host built on unmodified `pkg-http` and pure-Toit `tls13` (`secp384r1` + `TLS_AES_256_GCM_SHA384` by default).

## Features

- Per-request TLS/peer metadata via `server.connection-info` (`ConnectionInfo`).
- SNI-to-`Host` validation (`--verify-sni-host=true`): a `Host` that doesn't match the SNI name (ignoring the port and one trailing dot) gets `421 Misdirected Request`, and the connection is closed.
- Requests with more than one `Host` header get `400 Bad Request`, and the connection is closed.
- Every request head (request line + headers), including later requests on a keep-alive connection, is limited by `--max-header-size=8192`. Larger heads get `431 Request Header Fields Too Large`, and the connection is closed.
- Every socket read and write after the TLS handshake has an idle timeout (`--idle-timeout=(Duration --s=10)`, `null` disables it). This also covers reading request bodies, so a client that stops sending in the middle of an upload can't hold a worker forever. WebSocket connections are exempt.
- A client's `Connection: close` is honoured: the connection is closed after the response instead of waiting for `--read-timeout`.
- Peer disconnects during a handler (`Connection reset by peer`, `Broken pipe`, ...) are logged at debug level instead of being traced.
- ESP32-friendly defaults (`--max-tasks=4`, `--read-timeout=(Duration --s=10)`, one concurrent handshake).

## Limitations

- `HEAD` requests always get `405 Method Not Allowed` from `pkg-http`. The handler is never called for them.
- Request bodies have no size limit. The handler reads `request.body` itself and must enforce its own limit, for example by checking `request.content-length` (see `examples/esp32-heap-soak.toit`). The idle timeout limits how long a body read can stall, not its total duration.
- `--read-timeout` bounds the wait for the next request head on a connection. Because the idle timeout applies to every read, a keep-alive connection is closed after whichever of the two is shorter.
- `--max-tasks` is the number of connections served at once. Browsers open up to 6 parallel connections per host, so with the default of 4 some of their connections wait in the TCP accept backlog until a worker is free (at most `--read-timeout` per idle keep-alive connection). Raise `--max-tasks` if your device has the RAM for it.
- Memory per connection is bounded by `--max-header-size` plus at most two TLS records (16 KB each at most, less if the client honours the `record_size_limit` extension) for the request head, plus whatever the handler buffers.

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

`Server.from-pem` forwards the `tls13.ServerConfig` options (`--cipher-suites`, `--alpn-protocols`, `--handshake-timeout`, `--enable-resumption`, `--ticket-lifetime`, `--record-size-limit`, `--ephemeral-key-ttl`, `--max-concurrent-handshakes`, `--max-pending-handshakes`, `--require-close-notify`, `--ticket-key`). Alternatively, pass either `--certificate` or a complete `--tls-config` (not both) to the main constructor.

A `Server` listens once: calling `listen` while it is listening or after `close` throws.
