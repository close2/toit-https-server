// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import http
import io
import log
import net
import net.tcp
import tls13

/**
Low-RAM HTTPS/1.1 server combining `pkg-http` with pure-Toit TLS 1.3 (`tls13`).

Defaults to `--max-tasks=2` (for browser speculative connections and HTTP
keep-alive) paired with `tls13.ServerConfig`'s `--max-concurrent-handshakes=1`
to bound transient P-384 bignum scratch memory on ESP32 targets.
*/
class Server:
  static DEFAULT-MAX-TASKS ::= 2

  tls-config/tls13.ServerConfig
  http-server_/http.Server
  tls-server-socket_/tls13.ServerSocket? := null
  owns-tcp-server_/bool := false

  /**
  Constructs an HTTPS server from an existing $tls13.CertificateChain or custom
  $tls13.ServerConfig.
  */
  constructor
      --certificate/tls13.CertificateChain?=null
      --tls-config/tls13.ServerConfig?=null
      --max-tasks/int=DEFAULT-MAX-TASKS
      --read-timeout/Duration=http.Server.DEFAULT-READ-TIMEOUT
      --logger/log.Logger=log.default:
    if tls-config:
      this.tls-config = tls-config
    else if certificate:
      this.tls-config = tls13.ServerConfig --certificate=certificate
    else:
      throw "INVALID_ARGUMENT: provide --certificate or --tls-config"
    http-server_ = http.Server --read-timeout=read-timeout --max-tasks=max-tasks --logger=logger

  /**
  Constructs an HTTPS server directly from a PEM certificate chain and PEM/DER
  private key (`secp384r1` or `secp521r1`).
  */
  constructor.from-pem
      --cert-pem/string
      --key-pem/io.Data
      --password/string=""
      --max-tasks/int=DEFAULT-MAX-TASKS
      --read-timeout/Duration=http.Server.DEFAULT-READ-TIMEOUT
      --handshake-timeout/Duration=(Duration --s=10)
      --enable-resumption/bool=true
      --ticket-lifetime/Duration=(Duration --h=12)
      --ephemeral-key-ttl/Duration?=null
      --max-concurrent-handshakes/int=1
      --logger/log.Logger=log.default:
    chain := tls13.CertificateChain.from-pem
        --pem-chain=cert-pem
        --private-key=key-pem
        --password=password
    cfg := tls13.ServerConfig
        --certificate=chain
        --handshake-timeout=handshake-timeout
        --enable-resumption=enable-resumption
        --ticket-lifetime=ticket-lifetime
        --ephemeral-key-ttl=ephemeral-key-ttl
        --max-concurrent-handshakes=max-concurrent-handshakes
    return Server
        --tls-config=cfg
        --max-tasks=max-tasks
        --read-timeout=read-timeout
        --logger=logger

  /**
  Listens for HTTPS/1.1 connections on $network and $port, invoking $handler for
  each incoming request with `(request/http.RequestIncoming writer/http.ResponseWriter)`.
  */
  listen network/tcp.Interface port/int handler/Lambda -> none:
    tcp-server := network.tcp-listen port
    owns-tcp-server_ = true
    listen tcp-server handler

  /**
  Listens for HTTPS/1.1 connections on an existing $tcp-server-socket, invoking
  $handler for each incoming request.
  */
  listen tcp-server-socket/tcp.ServerSocket handler/Lambda -> none:
    if tls-server-socket_: throw "ALREADY_LISTENING"
    tls-server-socket_ = tls13.ServerSocket tcp-server-socket tls-config
    http-server_.listen tls-server-socket_ handler

  /**
  Returns the bound local socket address while listening, or `null` if not listening.
  */
  local-address -> net.SocketAddress?:
    if not tls-server-socket_: return null
    return tls-server-socket_.local-address

  /**
  Upgrades an incoming HTTPS request to a WebSocket (WSS) over TLS 1.3.
  */
  web-socket request/http.RequestIncoming writer/http.ResponseWriter -> http.WebSocket?:
    return http-server_.web-socket request writer

  /** Whether this server has been closed. */
  is-closed -> bool:
    return http-server_.is-closed

  /**
  Gracefully stops accepting new connections, waits for active handlers to
  finish, and closes the underlying TLS/TCP server socket.
  */
  close -> none:
    http-server_.close
    if tls-server-socket_:
      if owns-tcp-server_:
        tls-server-socket_.close
      else:
        catch: tls-server-socket_.close
      tls-server-socket_ = null
