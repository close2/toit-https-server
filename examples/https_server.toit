// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import http
import https-server
import net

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

main:
  network := net.open
  server := https-server.Server.from-pem
      --cert-pem=CERT-PEM
      --key-pem=KEY-PEM
  tcp-socket := network.tcp-listen 443
  print "Listening on https://$network.address:$tcp-socket.local-address.port/"
  server.listen tcp-socket:: | request/http.RequestIncoming writer/http.ResponseWriter |
    writer.headers.set "Content-Type" "text/plain"
    writer.out.write "Hello over low-RAM TLS 1.3!\n"
    writer.close
