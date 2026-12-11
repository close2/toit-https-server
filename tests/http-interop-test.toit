// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import expect show *
import host.directory
import host.file
import host.pipe
import http
import https-server
import io
import monitor
import net
import tls13

run-s-client args/List --http-request/string="GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" --marker/string="Hello TLS 1.3" -> string:
  proc := pipe.fork "openssl" (["openssl"] + args)
      --create-stdin=true
      --create-stdout=true
      --create-stderr=true
  out-buf := io.Buffer
  err-buf := io.Buffer
  err-done := monitor.Latch
  task::
    while chunk := proc.stderr.in.read:
      err-buf.write chunk
    err-done.set true

  proc.stdin.out.write http-request
  while chunk := proc.stdout.in.read:
    out-buf.write chunk
    if out-buf.bytes.to-string-non-throwing.contains marker:
      sleep --ms=50
      catch: proc.stdin.out.close

  exit-code := proc.wait
  err-done.get
  combined := out-buf.bytes.to-string-non-throwing + "\n" + err-buf.bytes.to-string-non-throwing
  expect ((pipe.exit-code exit-code) == 0) --message="openssl s_client failed:\n$combined"
  return combined

start-test-server cert-pem/string key-pem/ByteArray --cipher-suites/List=[tls13.TLS-AES-256-GCM-SHA384] -> List:
  network := net.open
  tcp-socket := network.tcp-listen 0
  port := tcp-socket.local-address.port

  chain := tls13.CertificateChain.from-pem --pem-chain=cert-pem --private-key=key-pem
  cfg := tls13.ServerConfig --certificate=chain --cipher-suites=cipher-suites
  server := https-server.Server --tls-config=cfg --max-tasks=4
  slow-started := monitor.Latch
  release-slow := monitor.Latch
  server-done := monitor.Latch

  task::
    try:
      server.listen tcp-socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
        path := request.query.resource
        info := server.connection-info
        if path == "/echo" and request.method == http.POST:
          writer.headers.set "Content-Type" "application/octet-stream"
          while chunk := request.body.read:
            writer.out.write chunk
        else if path == "/slow":
          slow-started.set true
          release-slow.get
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write "slow-done"
        else if path == "/info":
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write "sni=$info.server-name alpn=$info.alpn-protocol suite=$info.cipher-suite.name"
        else:
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write "Hello TLS 1.3 ($path)"
        writer.close
    finally:
      server-done.set true

  return [server, port, slow-started, release-slow, server-done, network]

// --- Part B helpers: a raw TLS 1.3 client (tls13) for byte-exact requests. ---

tls-connect network/net.Client port/int cert-pem/string -> tls13.Socket:
  raw := network.tcp-connect "127.0.0.1" port
  cfg := tls13.ClientConfig
      --trust-roots=(tls13.TrustAnchor.list-from-pem cert-pem)
      --verify-hostname=false
      --alpn-protocols=["http/1.1"]
  return tls13.Socket.client raw --server-name="localhost" --config=cfg

/**
Reads until $marker has been received; returns everything read so far.
Fails if the marker doesn't show up within $timeout.
*/
read-until sock/tls13.Socket marker/string --timeout/Duration=(Duration --s=5) -> string:
  buf := io.Buffer
  with-timeout timeout:
    while not buf.bytes.to-string-non-throwing.contains marker:
      chunk := sock.in.read
      if not chunk: break
      buf.write chunk
  result := buf.bytes.to-string-non-throwing
  expect (result.contains marker) --message="missing '$marker' in: $result"
  return result

/**
Reads until the server closes the connection; returns everything read.
Connection errors (reset, alerts) count as a close. Fails if the server
  doesn't close within $timeout.
*/
read-to-eof sock/tls13.Socket --timeout/Duration=(Duration --s=5) -> string:
  buf := io.Buffer
  with-timeout timeout:
    catch --unwind=(: it == DEADLINE-EXCEEDED-ERROR):
      while chunk := sock.in.read: buf.write chunk
  catch: sock.close
  return buf.bytes.to-string-non-throwing

GET-FIRST ::= "GET /first HTTP/1.1\r\nHost: localhost\r\n\r\n"
GET-AGAIN ::= "GET /again HTTP/1.1\r\nHost: localhost\r\n\r\n"
HUGE-HEAD ::= "GET /huge HTTP/1.1\r\nHost: localhost\r\nX-Huge: $("A" * 9000)\r\n\r\n"

run-hardening-tests network/net.Client cert-pem/string key-pem/ByteArray -> none:
  // from-pem forwards the tls13.ServerConfig options.
  server := https-server.Server.from-pem
      --cert-pem=cert-pem
      --key-pem=key-pem
      --cipher-suites=[tls13.TLS-AES-256-GCM-SHA384, tls13.TLS-CHACHA20-POLY1305-SHA256]
      --alpn-protocols=["http/1.1"]
      --record-size-limit=4096
      --require-close-notify=false
      --ticket-key=(ByteArray 32: it)
      --max-tasks=4
      --read-timeout=(Duration --s=5)
      --idle-timeout=(Duration --s=1)
  expect-equals 2 server.tls-config.cipher-suites.size
  expect-equals 4096 server.tls-config.record-size-limit
  expect-not server.tls-config.require-close-notify

  // S9: --certificate together with --tls-config is rejected.
  expect-throw "INVALID_ARGUMENT: provide either --certificate or --tls-config, not both":
    https-server.Server --certificate=server.tls-config.certificate --tls-config=server.tls-config

  tcp-socket := network.tcp-listen 0
  port := tcp-socket.local-address.port
  server-done := monitor.Latch
  task::
    try:
      server.listen tcp-socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
        path := request.query.resource
        if path == "/ws":
          ws := server.web-socket request writer
          if ws:
            while msg := ws.receive: ws.send msg
            ws.close
        else if path == "/echo" and request.method == http.POST:
          while chunk := request.body.read:
            writer.out.write chunk
          writer.close
        else:
          writer.headers.set "Content-Type" "text/plain"
          writer.out.write "Hello TLS 1.3 ($path)"
          writer.close
    finally:
      server-done.set true

  try:
    while not server.local-address: sleep --ms=5

    // S7: a second listen throws without disturbing the running one.
    expect-throw "ALREADY_LISTENING": server.listen network 0:: null

    // S1: keep-alive second request with a 9 KB header gets 431.
    sock := tls-connect network port cert-pem
    sock.out.write GET-FIRST
    read-until sock "Hello TLS 1.3 (/first)"
    sock.out.write HUGE-HEAD
    rest := read-to-eof sock
    expect (rest.contains "431") --message="keep-alive oversized head: $rest"
    expect-not (rest.contains "(/huge)")

    // S1: the same when both requests arrive pipelined.
    sock = tls-connect network port cert-pem
    sock.out.write GET-FIRST + HUGE-HEAD
    rest = read-to-eof sock
    expect (rest.contains "Hello TLS 1.3 (/first)") --message="pipelined: $rest"
    expect (rest.contains "431") --message="pipelined: $rest"

    // S1: pkg-http's own HEAD -> 405 re-arms the budget, too.
    sock = tls-connect network port cert-pem
    sock.out.write "HEAD / HTTP/1.1\r\nHost: localhost\r\n\r\n"
    read-until sock "405"
    sock.out.write HUGE-HEAD
    rest = read-to-eof sock
    expect (rest.contains "431") --message="after HEAD: $rest"

    // S1: a fake end-of-head marker inside a header line doesn't switch off the
    // budget: the connection is dropped instead of buffering without limit.
    sock = tls-connect network port cert-pem
    sock.out.write "GET /x HTTP/1.1\r\nHost: localhost\r\nX\r\n\r\n"
    catch:
      8.repeat: sock.out.write ("B" * 4096)
    read-to-eof sock

    // S3: a stalled request body is cut off by the idle timeout.
    start := Time.monotonic-us
    sock = tls-connect network port cert-pem
    sock.out.write "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n0123456789"
    read-to-eof sock
    elapsed-ms := (Time.monotonic-us - start) / 1000
    expect elapsed-ms < 4_000 --message="stalled body held for $elapsed-ms ms"

    // S8: duplicate Host -> 400 and the connection is closed.
    sock = tls-connect network port cert-pem
    sock.out.write "GET / HTTP/1.1\r\nHost: localhost\r\nHost: other.example\r\n\r\n" + GET-AGAIN
    rest = read-to-eof sock
    expect (rest.starts-with "HTTP/1.1 400") --message="duplicate Host: $rest"
    expect-not (rest.contains "(/again)")

    // S8: 421 closes the connection.
    sock = tls-connect network port cert-pem
    sock.out.write "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n" + GET-AGAIN
    rest = read-to-eof sock
    expect (rest.starts-with "HTTP/1.1 421") --message="misdirected: $rest"
    expect-not (rest.contains "(/again)")

    // S8: a trailing dot in Host matches the SNI name.
    sock = tls-connect network port cert-pem
    sock.out.write "GET /dot HTTP/1.1\r\nHost: localhost.:443\r\nConnection: close\r\n\r\n"
    rest = read-to-eof sock
    expect (rest.contains "Hello TLS 1.3 (/dot)") --message="trailing dot: $rest"

    // Server WebSocket: echo, and quiet periods longer than the idle timeout
    // don't kill the connection.
    sock = tls-connect network port cert-pem
    sock.out.write "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    status-line := sock.in.read-line
    expect (status-line.starts-with "HTTP/1.1 101") --message="upgrade: $status-line"
    while line := sock.in.read-line:
      if line.is-empty: break
    ws := http.WebSocket sock --client
    ws.send "ping-1"
    expect-equals "ping-1" ws.receive
    sleep --ms=1_500
    ws.send "ping-2"
    expect-equals "ping-2" ws.receive
    ws.close
    catch: sock.close

    // The server is still healthy.
    sock = tls-connect network port cert-pem
    sock.out.write "GET /healthy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    rest = read-to-eof sock
    expect (rest.contains "Hello TLS 1.3 (/healthy)") --message="healthy: $rest"
  finally:
    server.close

  expect server-done.get
  // S9: listen after close throws.
  expect-throw "SERVER_CLOSED": server.listen network 0:: null

main:
  tmp-dir := directory.mkdtemp "/tmp/toit-https-interop-"
  server/https-server.Server? := null
  network/net.Client? := null
  try:
    key-path := "$tmp-dir/key.pem"
    cert-path := "$tmp-dir/cert.pem"
    sess-path := "$tmp-dir/sess.pem"
    payload-path := "$tmp-dir/payload.bin"

    pipe.backticks [
      "openssl", "req", "-x509", "-newkey", "ec",
      "-pkeyopt", "ec_paramgen_curve:secp384r1",
      "-keyout", key-path,
      "-out", cert-path,
      "-days", "1", "-nodes",
      "-subj", "/CN=localhost",
      "-sha384",
    ]

    cert-pem := (file.read-contents cert-path).to-string
    key-pem := file.read-contents key-path

    // Part A: Multi-suite server verifying 0x1302, 0x1303, 0x1301, HRR, resumption,
    // keep-alive, 32 KB POST, SNI/Host 421, oversized header 431, and graceful close.
    started := start-test-server cert-pem key-pem --cipher-suites=[
      tls13.TLS-AES-256-GCM-SHA384,
      tls13.TLS-CHACHA20-POLY1305-SHA256,
      tls13.TLS-AES-128-GCM-SHA256,
    ]
    server = started[0] as https-server.Server
    port := started[1] as int
    slow-started := started[2] as monitor.Latch
    release-slow := started[3] as monitor.Latch
    server-done := started[4] as monitor.Latch
    network = started[5] as net.Client

    // 1. OpenSSL default groups -> exercises HelloRetryRequest -> secp384r1 + AES-256-GCM.
    out-hrr := run-s-client [
      "s_client", "-connect", "127.0.0.1:$port", "-tls1_3",
      "-alpn", "http/1.1", "-servername", "localhost",
    ]
    expect (out-hrr.contains "TLSv1.3")
    expect (out-hrr.contains "TLS_AES_256_GCM_SHA384")
    expect (out-hrr.contains "ALPN protocol: http/1.1")
    expect (out-hrr.contains "Hello TLS 1.3 (/hello)")

    // 2. Direct 1-RTT with -groups secp384r1 + save session ticket.
    out-1rtt := run-s-client [
      "s_client", "-connect", "127.0.0.1:$port", "-tls1_3",
      "-groups", "secp384r1",
      "-alpn", "http/1.1",
      "-sess_out", sess-path,
    ]
    expect (out-1rtt.contains "TLS_AES_256_GCM_SHA384")
    expect (out-1rtt.contains "Hello TLS 1.3 (/hello)")

    // 3. Session resumption with saved ticket -> must report Reused, TLSv1.3.
    out-resumed := run-s-client [
      "s_client", "-connect", "127.0.0.1:$port", "-tls1_3",
      "-groups", "secp384r1",
      "-alpn", "http/1.1",
      "-sess_in", sess-path,
    ]
    expect (out-resumed.contains "Reused, TLSv1.3")
    expect (out-resumed.contains "Hello TLS 1.3 (/hello)")

    // 4. Secondary cipher suites via OpenSSL -ciphersuites.
    ["TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"].do: | cs-name |
      out-cs := run-s-client [
        "s_client", "-connect", "127.0.0.1:$port", "-tls1_3",
        "-groups", "secp384r1", "-ciphersuites", cs-name,
        "-alpn", "http/1.1", "-servername", "localhost",
      ] --http-request="GET /info HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" --marker="suite=$cs-name"
      expect (out-cs.contains cs-name)
      expect (out-cs.contains "sni=localhost alpn=http/1.1 suite=$cs-name")

    // 5. curl keep-alive across multiple URLs in one TCP connection.
    keepalive-out := pipe.backticks [
      "curl", "-sS", "--tlsv1.3", "--http1.1", "-k",
      "https://127.0.0.1:$port/one",
      "https://127.0.0.1:$port/two",
    ]
    expect-equals "Hello TLS 1.3 (/one)Hello TLS 1.3 (/two)" keepalive-out

    // 6. curl 32 KB POST upload echoed back through >16 KB TLS records.
    payload := ByteArray 32_768: (0x20 + ((it * 17 + 3) % 95))
    file.write-contents payload --path=payload-path
    echoed := pipe.backticks [
      "curl", "-sS", "--tlsv1.3", "--http1.1", "-k",
      "--data-binary", "@$payload-path",
      "https://127.0.0.1:$port/echo",
    ]
    expect-equals payload echoed.to-byte-array

    // 7. S5: SNI ("localhost") vs mismatched Host ("evil.example") returns HTTP 421.
    sni-mismatch := pipe.backticks [
      "curl", "-sS", "--tlsv1.3", "--http1.1", "-k",
      "-o", "/dev/null", "-w", "%{http_code}",
      "--resolve", "localhost:$port:127.0.0.1",
      "-H", "Host: evil.example",
      "https://localhost:$port/hello",
    ]
    expect-equals "421" sni-mismatch

    // 8. S3: Oversized HTTP request headers (> 8192 B) rejected with 431 without crashing server.
    big-val := "A" * 9000
    big-hdr-status := pipe.backticks [
      "curl", "-sS", "--tlsv1.3", "--http1.1", "-k",
      "-o", "/dev/null", "-w", "%{http_code}",
      "-H", "X-Huge: $big-val",
      "https://127.0.0.1:$port/hello",
    ]
    expect-equals "431" big-hdr-status

    // Verify server still handles healthy requests afterward.
    post-431 := pipe.backticks [
      "curl", "-sS", "--tlsv1.3", "--http1.1", "-k",
      "https://127.0.0.1:$port/after-431",
    ]
    expect-equals "Hello TLS 1.3 (/after-431)" post-431

    // 9. S4.1: Calling server.close while a slow request is in-flight immediately
    // stops accepting new connections while completing the in-flight response cleanly.
    slow-resp-latch := monitor.Latch
    task::
      slow-resp-latch.set (pipe.backticks [
        "python3", "-c",
        "import os, sys; os.closerange(3, 1024); os.execvp('curl', ['curl'] + sys.argv[1:])",
        "-sS", "--tlsv1.3", "--http1.1", "-k",
        "https://127.0.0.1:$port/slow",
      ])
    slow-started.get

    close-done := monitor.Latch
    task::
      server.close
      close-done.set true

    // Wait until server.close marks server closed and closes the listener socket.
    while server.local-address != null:
      sleep --ms=5
    net-err := catch:
      sock := net.open.tcp-connect "127.0.0.1" port
      sock.close
    expect-not-null net-err

    // Release slow handler and verify graceful completion.
    release-slow.set true
    expect-equals "slow-done" slow-resp-latch.get
    expect close-done.get
    expect server-done.get
    server = null

    // Part B: header budget on keep-alive, idle timeout, Host/SNI handling,
    // WebSocket, from-pem and listen/close API checks with a raw TLS client.
    run-hardening-tests network cert-pem key-pem

    print "http-interop-test: ALL PASSED"
  finally:
    if server: catch: server.close
    if network: catch: network.close
    catch: directory.rmdir tmp-dir --recursive
