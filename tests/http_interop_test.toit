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
import net

run-s-client args/List -> string:
  proc := pipe.fork "openssl" (["openssl"] + args)
      --create-stdin=true
      --create-stdout=true
      --create-stderr=true
  out-buf := io.Buffer
  err-buf := io.Buffer
  done-err := false
  task::
    while chunk := proc.stderr.in.read:
      err-buf.write chunk
    done-err = true

  proc.stdin.out.write "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
  while chunk := proc.stdout.in.read:
    out-buf.write chunk
    if out-buf.bytes.to-string-non-throwing.contains "Hello TLS 1.3":
      // Allow a brief moment for NewSessionTicket before closing stdin.
      sleep --ms=50
      catch: proc.stdin.out.close

  exit-code := proc.wait
  while not done-err: sleep --ms=5
  combined := out-buf.bytes.to-string-non-throwing + "\n" + err-buf.bytes.to-string-non-throwing
  expect ((pipe.exit-code exit-code) == 0) --message="openssl s_client failed:\n$combined"
  return combined

main:
  tmp-dir := directory.mkdtemp "/tmp/toit-https-interop-"
  server/https-server.Server? := null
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

    network := net.open
    tcp-socket := network.tcp-listen 0
    port := tcp-socket.local-address.port

    server = https-server.Server.from-pem
        --cert-pem=cert-pem
        --key-pem=key-pem
        --max-tasks=4
    server-done := false
    task::
      catch:
        server.listen tcp-socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
          path := request.query.resource
          if path == "/echo" and request.method == http.POST:
            writer.headers.set "Content-Type" "application/octet-stream"
            while chunk := request.body.read:
              writer.out.write chunk
          else:
            writer.headers.set "Content-Type" "text/plain"
            writer.out.write "Hello TLS 1.3 ($path)"
          writer.close
      server-done = true

    // 1. OpenSSL default groups -> exercises HelloRetryRequest -> secp384r1.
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
    expect (out-resumed.contains "Reused, TLSv1.3") --message="Expected resumed session:\n$out-resumed"
    expect (out-resumed.contains "Hello TLS 1.3 (/hello)")

    // 4. curl keep-alive across multiple URLs in one TCP connection.
    keepalive-out := pipe.backticks [
      "curl", "-sS", "--tlsv1.3", "--http1.1", "-k",
      "https://127.0.0.1:$port/one",
      "https://127.0.0.1:$port/two",
    ]
    expect-equals "Hello TLS 1.3 (/one)Hello TLS 1.3 (/two)" keepalive-out

    // 5. curl 32 KB POST upload echoed back through >16 KB TLS records.
    payload := ByteArray 32_768: (0x20 + ((it * 17 + 3) % 95))
    file.write-contents payload --path=payload-path
    echoed := pipe.backticks [
      "curl", "-sS", "--tlsv1.3", "--http1.1", "-k",
      "--data-binary", "@$payload-path",
      "https://127.0.0.1:$port/echo",
    ]
    expect-equals payload echoed.to-byte-array

    // 6. Graceful server shutdown.
    server.close
    server = null
    deadline := Time.now.ms-since-epoch + 3000
    while not server-done and Time.now.ms-since-epoch < deadline:
      sleep --ms=10
    expect server-done

    print "http_interop_test: ALL PASSED"
  finally:
    if server: catch: server.close
    catch: directory.rmdir tmp-dir --recursive
