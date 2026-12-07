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

    print "http-interop-test: ALL PASSED"
  finally:
    if server: catch: server.close
    if network: catch: network.close
    catch: directory.rmdir tmp-dir --recursive
