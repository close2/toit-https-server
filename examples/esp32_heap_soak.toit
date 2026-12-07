// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import encoding.json
import http
import https-server
import net
import net.wifi
import system

AP-SSID ::= "toit-tls13-example"
AP-PASSWORD ::= "change-me-123456"

CERT-PEM ::= """
-----BEGIN CERTIFICATE-----
REPLACE_WITH_P384_CERTIFICATE_CHAIN_PEM
-----END CERTIFICATE-----
"""

KEY-PEM ::= """
-----BEGIN EC PRIVATE KEY-----
REPLACE_WITH_P384_PRIVATE_KEY_PEM
-----END EC PRIVATE KEY-----
"""

format-stats -> Map:
  stats := system.process-stats --gc
  return {
    "gc_count": stats[system.STATS-INDEX-GC-COUNT],
    "proc_alloc": stats[system.STATS-INDEX-ALLOCATED-MEMORY],
    "obj_heap": stats[system.STATS-INDEX-BYTES-ALLOCATED-IN-OBJECT-HEAP],
    "sys_free": stats[system.STATS-INDEX-SYSTEM-FREE-MEMORY],
    "sys_largest": stats[system.STATS-INDEX-SYSTEM-LARGEST-FREE],
  }

main:
  ap := wifi.establish --ssid=AP-SSID --password=AP-PASSWORD
  try:
    print "SoftAP ready at $ap.address (SSID=$AP-SSID)"
    print "Baseline stats: $(format-stats)"

    server := https-server.Server.from-pem
        --cert-pem=CERT-PEM
        --key-pem=KEY-PEM
        --max-tasks=2
        --max-concurrent-handshakes=1
    server.listen ap 443:: | request/http.RequestIncoming writer/http.ResponseWriter |
      path := request.query.resource
      if path == "/stats":
        writer.headers.set "Content-Type" "application/json"
        writer.out.write (json.encode format-stats)
      else if path == "/echo" and request.method == http.POST:
        writer.headers.set "Content-Type" "application/octet-stream"
        while chunk := request.body.read:
          writer.out.write chunk
      else:
        writer.headers.set "Content-Type" "text/html; charset=utf-8"
        writer.out.write "<!doctype html><html><body><h1>toit-tls13 OK</h1></body></html>\n"
      writer.close
  finally:
    ap.close
