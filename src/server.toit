// Copyright (C) 2026 close2.
// Use of this source code is governed by an MIT-style license that can be
// found in the LICENSE file.

import http
import io
import log
import monitor
import net
import net.tcp
import tls13

/**
TLS 1.3 and peer metadata for an active HTTPS connection.
*/
class ConnectionInfo:
  /** Remote TCP peer address. */
  peer-address/net.SocketAddress
  /** SNI hostname offered by the client, or `null`. */
  server-name/string?
  /** Negotiated ALPN protocol, or `null`. */
  alpn-protocol/string?
  /** Whether the TLS 1.3 session was resumed via PSK. */
  session-resumed/bool
  /** Negotiated TLS 1.3 cipher suite, or `null` before handshake completion. */
  cipher-suite/tls13.CipherSuite?

  constructor
      --.peer-address
      --.server-name
      --.alpn-protocol
      --.session-resumed
      --.cipher-suite:

class HttpsConnectionSocket_ extends Object with io.CloseableInMixin io.CloseableOutMixin implements tcp.Socket:
  tls-socket_/tls13.Socket
  max-header-size_/int
  logger_/log.Logger
  active-conns_/List

  handler-task/Task? := null
  counting-headers_/bool := true
  header-bytes-seen_/int := 0
  cr-state_/int := 0
  closed_/bool := false

  constructor .tls-socket_ .max-header-size_ .logger_ .active-conns_:

  to-info -> ConnectionInfo:
    return ConnectionInfo
        --peer-address=tls-socket_.peer-address
        --server-name=tls-socket_.server-name
        --alpn-protocol=tls-socket_.alpn-protocol
        --session-resumed=tls-socket_.session-resumed
        --cipher-suite=tls-socket_.cipher-suite

  is-budget-enabled -> bool:
    return counting-headers_

  reset-header-budget -> none:
    counting-headers_ = true
    header-bytes-seen_ = 0
    cr-state_ = 0

  disable-header-budget -> none:
    counting-headers_ = false

  register-task_ -> none:
    t := Task.current
    if not identical handler-task t:
      if not handler-task: active-conns_.add this
      handler-task = t

  read -> ByteArray?:
    return read_

  read_ -> ByteArray?:
    register-task_
    chunk/ByteArray? := null
    err := catch --unwind=(: it is not tls13.TlsAlertException):
      chunk = tls-socket_.in.read
    if err:
      logger_.debug "tls connection alert" --tags={
        "peer": (catch: peer-address) or "unknown",
        "reason": err.stringify,
      }
      catch: close
      throw "Connection closed"

    if chunk and counting-headers_:
      for i := 0; i < chunk.size; i++:
        header-bytes-seen_++
        if header-bytes-seen_ > max-header-size_:
          catch:
            tls-socket_.out.write "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n"
          catch: close
          throw "Connection closed"
        b := chunk[i]
        if cr-state_ == 0:
          if b == '\r': cr-state_ = 1
        else if cr-state_ == 1:
          if b == '\n': cr-state_ = 2
          else if b == '\r': cr-state_ = 1
          else: cr-state_ = 0
        else if cr-state_ == 2:
          if b == '\r': cr-state_ = 3
          else: cr-state_ = 0
        else if cr-state_ == 3:
          if b == '\n':
            cr-state_ = 4
            counting-headers_ = false
            break
          else if b == '\r':
            cr-state_ = 1
          else:
            cr-state_ = 0

    return chunk

  write data/io.Data from/int=0 to/int=data.byte-size -> int:
    return try-write_ data from to

  try-write_ data/io.Data from/int to/int -> int:
    register-task_
    written := 0
    err := catch --unwind=(: it is not tls13.TlsAlertException):
      written = tls-socket_.out.try-write data from to
    if err:
      logger_.debug "tls write alert" --tags={
        "peer": (catch: peer-address) or "unknown",
        "reason": err.stringify,
      }
      catch: close
      throw "Connection closed"
    return written

  close-reader_ -> none:
    tls-socket_.in.close

  close-write -> none:
    close-writer_

  close-writer_ -> none:
    tls-socket_.out.close

  close -> none:
    if closed_: return
    closed_ = true
    if handler-task:
      active-conns_.remove this
      handler-task = null
    try:
      tls-socket_.close
    finally:
      mark-reader-closed_
      mark-writer-closed_

  local-address -> net.SocketAddress:
    return tls-socket_.local-address

  peer-address -> net.SocketAddress:
    return tls-socket_.peer-address

  no-delay -> bool:
    return tls-socket_.no-delay

  no-delay= value/bool -> none:
    tls-socket_.no-delay = value

  mtu -> int:
    return tls-socket_.mtu

class HttpsServerSocket_ implements tcp.ServerSocket:
  tls-server-socket_/tls13.ServerSocket
  max-header-size_/int
  logger_/log.Logger
  active-conns_/List

  constructor .tls-server-socket_ .max-header-size_ .logger_ .active-conns_:

  local-address -> net.SocketAddress:
    return tls-server-socket_.local-address

  accept -> tcp.Socket?:
    sock := tls-server-socket_.accept
    if not sock: return null
    return HttpsConnectionSocket_ sock max-header-size_ logger_ active-conns_

  close -> none:
    tls-server-socket_.close

/**
Low-RAM HTTPS/1.1 server combining `pkg-http` with pure-Toit TLS 1.3 (`tls13`).

Defaults to `--max-tasks=4` and `--read-timeout=(Duration --s=10)` paired with
`tls13.ServerConfig`'s `--max-concurrent-handshakes=1` to bound transient P-384
bignum scratch memory on ESP32 targets while preventing single-client keep-alive
starvation.
*/
class Server:
  /** Default concurrent connection worker tasks. */
  static DEFAULT-MAX-TASKS ::= 4
  /** Default idle HTTP request read timeout. */
  static DEFAULT-READ-TIMEOUT ::= Duration --s=10
  /** Default maximum total HTTP request-line + headers size in bytes. */
  static DEFAULT-MAX-HEADER-SIZE ::= 8192

  tls-config/tls13.ServerConfig
  http-server_/http.Server
  max-header-size_/int
  verify-sni-host_/bool
  logger_/log.Logger

  tls-server-socket_/tls13.ServerSocket? := null
  owns-tcp-server_/bool := false
  closing_/bool := false
  active-conns_/List := []

  /**
  Constructs an HTTPS server from an existing $tls13.CertificateChain or custom
  $tls13.ServerConfig.
  */
  constructor
      --certificate/tls13.CertificateChain?=null
      --tls-config/tls13.ServerConfig?=null
      --max-tasks/int=DEFAULT-MAX-TASKS
      --read-timeout/Duration=DEFAULT-READ-TIMEOUT
      --max-header-size/int=DEFAULT-MAX-HEADER-SIZE
      --verify-sni-host/bool=true
      --logger/log.Logger=log.default:
    if tls-config:
      this.tls-config = tls-config
    else if certificate:
      this.tls-config = tls13.ServerConfig --certificate=certificate
    else:
      throw "INVALID_ARGUMENT: provide --certificate or --tls-config"
    if max-header-size < 256:
      throw "INVALID_ARGUMENT: max-header-size must be >= 256"
    max-header-size_ = max-header-size
    verify-sni-host_ = verify-sni-host
    logger_ = logger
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
      --read-timeout/Duration=DEFAULT-READ-TIMEOUT
      --max-header-size/int=DEFAULT-MAX-HEADER-SIZE
      --verify-sni-host/bool=true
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
        --max-header-size=max-header-size
        --verify-sni-host=verify-sni-host
        --logger=logger

  current-conn_ -> HttpsConnectionSocket_?:
    t := Task.current
    active-conns_.do: | item |
      conn := item as HttpsConnectionSocket_
      if identical conn.handler-task t: return conn
    return null

  /**
  Returns TLS and peer metadata for the request currently executing in `handler`,
  or `null` outside an active request handler.
  */
  connection-info -> ConnectionInfo?:
    conn := current-conn_
    return conn ? conn.to-info : null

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
    wrapper := HttpsServerSocket_ tls-server-socket_ max-header-size_ logger_ active-conns_

    wrapped-handler := :: | request/http.RequestIncoming writer/http.ResponseWriter |
      conn := current-conn_
      try:
        if verify-sni-host_ and conn and conn.to-info.server-name and
            not host-matches-sni_ (request.headers.single "Host") conn.to-info.server-name:
          writer.headers.set "Connection" "close"
          writer.write-headers 421 --message="Misdirected Request"
          writer.close
        else:
          handler.call request writer
      finally:
        if conn and conn.is-budget-enabled:
          conn.reset-header-budget

    try:
      http-server_.listen wrapper wrapped-handler
    finally:
      if owns-tcp-server_:
        catch: tcp-server-socket.close
      tls-server-socket_ = null
      owns-tcp-server_ = false

  /**
  Returns the bound local socket address while listening, or `null` if not listening.
  */
  local-address -> net.SocketAddress?:
    sock := tls-server-socket_
    if not sock: return null
    addr/net.SocketAddress? := null
    err := catch:
      addr = sock.local-address
    if err:
      if closing_ or is-closed or not tls-server-socket_: return null
      throw err
    return tls-server-socket_ ? addr : null

  /**
  Upgrades an incoming HTTPS request to a WebSocket (WSS) over TLS 1.3.
  */
  web-socket request/http.RequestIncoming writer/http.ResponseWriter -> http.WebSocket?:
    conn := current-conn_
    if conn: conn.disable-header-budget
    return http-server_.web-socket request writer

  /** Whether this server has been closed. */
  is-closed -> bool:
    return http-server_.is-closed

  /**
  Gracefully stops accepting new connections immediately, waits for active
  request handlers to finish, and closes the underlying server socket.
  */
  close -> none:
    if closing_ or http-server_.is-closed:
      if tls-server-socket_:
        sock := tls-server-socket_
        catch: sock.close
        tls-server-socket_ = null
      return
    closing_ = true

    done := monitor.Latch
    task::
      try:
        http-server_.close
      finally:
        done.set true

    // Yield until http-server_.close marks is-closed = true, then immediately
    // close the listener socket to unblock accept() while in-flight handlers drain.
    while not http-server_.is-closed:
      yield
    if tls-server-socket_:
      sock := tls-server-socket_
      catch: sock.close
      tls-server-socket_ = null
    done.get

  static host-matches-sni_ host-header/string? sni/string -> bool:
    if not host-header: return false
    trimmed := host-header.trim
    if trimmed.is-empty: return false
    hostname := trimmed
    if trimmed.starts-with "[":
      end-bracket := trimmed.index-of "]"
      if end-bracket < 0: return false
      hostname = trimmed[1..end-bracket]
    else:
      colon := trimmed.index-of ":"
      if colon >= 0:
        hostname = trimmed[..colon]
    return hostname.to-ascii-lower == sni.to-ascii-lower
