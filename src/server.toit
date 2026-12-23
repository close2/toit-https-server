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

/** The exception thrown by the connection wrapper once the connection is gone. */
CONNECTION-CLOSED-ERROR_ ::= "Connection closed"
/** The exception `tls13` throws when writing to a closed socket. */
TLS13-CONNECTION-CLOSED-ERROR_ ::= "CONNECTION_CLOSED"

/**
Whether $exception signals that the peer or the transport went away.

Such exceptions are expected (clients disconnect at any time) and are not
  traced.
*/
is-close-exception_ exception -> bool:
  return exception == CONNECTION-CLOSED-ERROR_
      or exception == TLS13-CONNECTION-CLOSED-ERROR_
      or exception == io.Reader.UNEXPECTED-END-OF-READER
      or exception == "Connection reset by peer"
      or exception == "Broken pipe"
      or exception == "NOT_CONNECTED"

/**
Maps pkg-http connection tasks to their connections.

A task serves at most one connection at a time (with `--max-tasks=1` the
  listening task serves the connections one after the other), so registering
  a connection replaces any earlier entry of the same task.
*/
class ConnectionRegistry_:
  conns_/List := []  // Of HttpsConnectionSocket_.

  register task/Task conn/HttpsConnectionSocket_ -> none:
    conns_.filter --in-place: | other/HttpsConnectionSocket_ |
      not identical other.handler-task task
    conns_.add conn

  unregister task/Task conn/HttpsConnectionSocket_ -> none:
    conns_.filter --in-place: | other/HttpsConnectionSocket_ | not identical other conn

  lookup task/Task -> HttpsConnectionSocket_?:
    conns_.do: | conn/HttpsConnectionSocket_ |
      if identical conn.handler-task task: return conn
    return null

class HttpsConnectionSocket_ extends Object with io.CloseableInMixin io.CloseableOutMixin implements tcp.Socket:
  static RESPONSE-431_ ::= "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
  /** The bytes `\r\n\r` packed into 24 bits; followed by `\n` they end a request head. */
  static CR-LF-CR_ ::= ('\r' << 16) | ('\n' << 8) | '\r'
  static TAIL-MASK_ ::= 0xff_ffff

  tls-socket_/tls13.Socket
  max-header-size_/int
  idle-timeout_/Duration? := ?
  logger_/log.Logger
  registry_/ConnectionRegistry_

  /** The task that performed the first I/O on this connection (the pkg-http connection task). */
  handler-task/Task? := null

  // Request-head budget.  Bytes are counted while no request handler runs:
  // that is when pkg-http reads the request line and headers.
  in-handler_/bool := false
  budget-disabled_/bool := false
  // Bytes up to (and including) the first CRLFCRLF seen since the last re-arm.
  head-bytes_/int := 0
  // All bytes read since the last re-arm.  pkg-http only asks for more data
  //   while it hasn't finished parsing the head, so if this exceeds the budget
  //   before a read the head is too large, no matter what it contains.
  raw-bytes_/int := 0
  head-ended_/bool := false
  // The last three bytes seen by the CRLFCRLF scanner, packed into 24 bits.
  tail_/int := 0

  eof-after-response_/bool := false
  timed-out_/bool := false
  peer-tag-cache_/string? := null
  registered_/bool := false
  closed_/bool := false

  constructor .tls-socket_ .max-header-size_ .idle-timeout_ .logger_ .registry_:

  to-info -> ConnectionInfo:
    return ConnectionInfo
        --peer-address=tls-socket_.peer-address
        --server-name=tls-socket_.server-name
        --alpn-protocol=tls-socket_.alpn-protocol
        --session-resumed=tls-socket_.session-resumed
        --cipher-suite=tls-socket_.cipher-suite

  /** SNI hostname offered by the client, or `null`. */
  server-name -> string?:
    return tls-socket_.server-name

  /** Whether the last I/O failure was an idle timeout. */
  timed-out -> bool:
    return timed-out_

  /** Called when the user handler starts. */
  handler-started -> none:
    in-handler_ = true

  /** Called when the user handler ends. Re-arms the header budget for the next request. */
  handler-finished -> none:
    in-handler_ = false
    rearm-header-budget_

  /**
  Makes the connection report end-of-stream once the current response has
    been sent, so that pkg-http closes it instead of waiting for another
    request.
  */
  close-after-response -> none:
    eof-after-response_ = true
    // Drop pipelined requests that are already buffered.
    in.clear

  /**
  Switches the connection to WebSocket mode: no header budget and no idle
    timeout (WebSocket connections may legitimately be quiet for long periods).
  */
  upgrade-to-web-socket -> none:
    budget-disabled_ = true
    idle-timeout_ = null

  rearm-header-budget_ -> none:
    // The start of a pipelined request may have arrived together with the
    // previous one. If the rest of its head is still missing, then the buffered
    // bytes are part of the head. Otherwise the numbers aren't used.
    buffered := in.buffered-size
    head-bytes_ = buffered
    raw-bytes_ = buffered
    head-ended_ = false
    tail_ = 0
    for i := max 0 (buffered - 3); i < buffered; i++:
      tail_ = (tail_ << 8) | (in.peek-byte i)

  register-task_ -> none:
    // Only the first I/O registers, so that a WebSocket used from another
    // task or a read after close-write doesn't re-register.
    if registered_ or closed_: return
    registered_ = true
    // Remember the peer for log messages; it may not be available after a
    // failure.
    catch: peer-tag-cache_ = tls-socket_.peer-address.stringify
    t := Task.current
    handler-task = t
    registry_.register t this

  unregister-task_ -> none:
    t := handler-task
    if not t: return
    handler-task = null
    registry_.unregister t this

  peer-tag_ -> string:
    if peer-tag-cache_: return peer-tag-cache_
    address/net.SocketAddress? := null
    catch: address = tls-socket_.peer-address
    return address ? address.stringify : "unknown"

  /**
  The idle timeout for a single read or write.

  Before the handshake has completed no timeout is applied; the handshake has
    its own `handshake-timeout` and may have to wait for other handshakes.
  */
  io-timeout_ -> Duration?:
    return tls-socket_.cipher-suite ? idle-timeout_ : null

  read -> ByteArray?:
    return read_

  read_ -> ByteArray?:
    if closed_ or eof-after-response_: return null
    register-task_
    counting := not in-handler_ and not budget-disabled_
    if counting and raw-bytes_ > max-header-size_: reject-oversized-head_
    chunk/ByteArray? := null
    err := catch --unwind=(: not is-io-failure_ it):
      with-timeout io-timeout_:
        chunk = tls-socket_.in.read
    if err: handle-io-failure_ err --op="read"
    if chunk and counting: account-head-bytes_ chunk
    return chunk

  write data/io.Data from/int=0 to/int=data.byte-size -> int:
    return try-write_ data from to

  try-write_ data/io.Data from/int to/int -> int:
    if closed_: throw CONNECTION-CLOSED-ERROR_
    register-task_
    // Every write that happens outside a handler (pkg-http's own 405 for HEAD,
    // 500 responses, or the final chunk) ends the current request.
    if not in-handler_: rearm-header-budget_
    written := 0
    err := catch --unwind=(: not is-io-failure_ it):
      with-timeout io-timeout_:
        written = tls-socket_.out.try-write data from to
    if err: handle-io-failure_ err --op="write"
    return written

  static is-io-failure_ exception -> bool:
    return exception is tls13.TlsAlertException
        or exception == DEADLINE-EXCEEDED-ERROR
        or exception == TLS13-CONNECTION-CLOSED-ERROR_

  handle-io-failure_ err --op/string -> none:
    if err == DEADLINE-EXCEEDED-ERROR:
      timed-out_ = true
      logger_.debug "tls connection $op timeout" --tags={"peer": peer-tag_}
      catch: close
      // Keep the deadline exception, so that a surrounding `with-timeout` in
      // user code behaves as expected.
      throw err
    logger_.debug "tls connection $op failed" --tags={
      "peer": peer-tag_,
      "reason": err.stringify,
    }
    catch: close
    throw CONNECTION-CLOSED-ERROR_

  account-head-bytes_ chunk/ByteArray -> none:
    if not head-ended_:
      end := find-head-end_ chunk
      head-bytes_ += end >= 0 ? end : chunk.size
      if end >= 0: head-ended_ = true
      if head-bytes_ > max-header-size_: reject-oversized-head_
    raw-bytes_ += chunk.size

  /**
  Returns the index just past the first `\r\n\r\n` in $chunk (taking the last
    bytes of earlier chunks into account), or -1 if there is none.
  */
  find-head-end_ chunk/ByteArray -> int:
    size := chunk.size
    from := 0
    while from < size:
      nl := chunk.index-of '\n' --from=from
      if nl < 0: break
      if (preceding-bytes_ chunk nl) == CR-LF-CR_: return nl + 1
      from = nl + 1
    if size >= 3:
      tail_ = (chunk[size - 3] << 16) | (chunk[size - 2] << 8) | chunk[size - 1]
    else:
      chunk.do: tail_ = ((tail_ << 8) | it) & TAIL-MASK_
    return -1

  /** The three bytes before $index, packed into 24 bits. */
  preceding-bytes_ chunk/ByteArray index/int -> int:
    if index >= 3:
      return (chunk[index - 3] << 16) | (chunk[index - 2] << 8) | chunk[index - 1]
    result := tail_
    for i := 0; i < index; i++:
      result = ((result << 8) | chunk[i]) & TAIL-MASK_
    return result

  reject-oversized-head_ -> none:
    logger_.debug "request head too large" --tags={
      "peer": peer-tag_,
      "limit": max-header-size_,
    }
    catch:
      with-timeout io-timeout_:
        tls-socket_.out.write RESPONSE-431_
    catch: close
    throw CONNECTION-CLOSED-ERROR_

  close-reader_ -> none:
    tls-socket_.in.close

  close-write -> none:
    close-writer_

  close-writer_ -> none:
    // pkg-http won't serve another request on this connection.
    unregister-task_
    if eof-after-response_:
      // We decided to end the connection: release it completely instead of
      // waiting for the peer to close its side.
      close
      return
    tls-socket_.out.close

  close -> none:
    if closed_: return
    closed_ = true
    unregister-task_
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
  idle-timeout_/Duration?
  logger_/log.Logger
  registry_/ConnectionRegistry_

  constructor .tls-server-socket_ .max-header-size_ .idle-timeout_ .logger_ .registry_:

  local-address -> net.SocketAddress:
    return tls-server-socket_.local-address

  accept -> tcp.Socket?:
    sock := tls-server-socket_.accept
    if not sock: return null
    return HttpsConnectionSocket_ sock max-header-size_ idle-timeout_ logger_ registry_

  close -> none:
    tls-server-socket_.close

/**
Low-RAM HTTPS/1.1 server combining `pkg-http` with pure-Toit TLS 1.3 (`tls13`).

Defaults to `--max-tasks=4`, `--read-timeout=(Duration --s=10)` and
  `--idle-timeout=(Duration --s=10)`, paired with `tls13.ServerConfig`'s
  `--max-concurrent-handshakes=1`, to bound transient P-384 bignum scratch
  memory on ESP32 targets while preventing single-client keep-alive starvation.
*/
class Server:
  /** Default concurrent connection worker tasks. */
  static DEFAULT-MAX-TASKS ::= 4
  /** Default timeout for receiving the next request head on a connection. */
  static DEFAULT-READ-TIMEOUT ::= Duration --s=10
  /** Default timeout for a single socket read or write after the handshake. */
  static DEFAULT-IDLE-TIMEOUT ::= Duration --s=10
  /** Default maximum total HTTP request-line + headers size in bytes. */
  static DEFAULT-MAX-HEADER-SIZE ::= 8192
  /** Smallest accepted `--max-header-size`. */
  static MIN-MAX-HEADER-SIZE ::= 256

  tls-config/tls13.ServerConfig
  http-server_/http.Server
  max-header-size_/int
  idle-timeout_/Duration?
  verify-sni-host_/bool
  logger_/log.Logger

  tls-server-socket_/tls13.ServerSocket? := null
  listening_/bool := false
  closing_/bool := false
  registry_/ConnectionRegistry_ := ConnectionRegistry_

  /**
  Constructs an HTTPS server from an existing $tls13.CertificateChain or custom
    $tls13.ServerConfig.

  Exactly one of $certificate and $tls-config must be given.

  The $read-timeout bounds the wait for the next request head on a connection.
  The $idle-timeout bounds every single socket read or write after the TLS
    handshake (including reads of request bodies done by the handler), so that
    stalled peers can't occupy one of the $max-tasks workers forever. Use `null`
    to disable it. WebSocket connections are exempt.
  The $max-header-size bounds the request line plus headers of every request;
    larger heads are rejected with `431 Request Header Fields Too Large`.
  */
  constructor
      --certificate/tls13.CertificateChain?=null
      --tls-config/tls13.ServerConfig?=null
      --max-tasks/int=DEFAULT-MAX-TASKS
      --read-timeout/Duration=DEFAULT-READ-TIMEOUT
      --idle-timeout/Duration?=DEFAULT-IDLE-TIMEOUT
      --max-header-size/int=DEFAULT-MAX-HEADER-SIZE
      --verify-sni-host/bool=true
      --logger/log.Logger=log.default:
    if tls-config and certificate:
      throw "INVALID_ARGUMENT: provide either --certificate or --tls-config, not both"
    if tls-config:
      this.tls-config = tls-config
    else if certificate:
      this.tls-config = tls13.ServerConfig --certificate=certificate
    else:
      throw "INVALID_ARGUMENT: provide --certificate or --tls-config"
    if max-header-size < MIN-MAX-HEADER-SIZE:
      throw "INVALID_ARGUMENT: max-header-size must be >= $MIN-MAX-HEADER-SIZE"
    if idle-timeout and idle-timeout <= Duration.ZERO:
      throw "INVALID_ARGUMENT: idle-timeout must be positive"
    max-header-size_ = max-header-size
    idle-timeout_ = idle-timeout
    verify-sni-host_ = verify-sni-host
    logger_ = logger
    http-server_ = http.Server --read-timeout=read-timeout --max-tasks=max-tasks --logger=logger

  /**
  Constructs an HTTPS server directly from a PEM certificate chain and PEM/DER
    private key (`secp384r1` or `secp521r1`).

  The TLS options are forwarded to $tls13.ServerConfig; see there for their
    meaning. The remaining options are as for the main constructor.
  */
  constructor.from-pem
      --cert-pem/string
      --key-pem/io.Data
      --password/string=""
      --max-tasks/int=DEFAULT-MAX-TASKS
      --read-timeout/Duration=DEFAULT-READ-TIMEOUT
      --idle-timeout/Duration?=DEFAULT-IDLE-TIMEOUT
      --max-header-size/int=DEFAULT-MAX-HEADER-SIZE
      --verify-sni-host/bool=true
      --cipher-suites/List=[tls13.TLS-AES-256-GCM-SHA384]
      --alpn-protocols/List=["http/1.1"]
      --handshake-timeout/Duration=(Duration --s=10)
      --enable-resumption/bool=true
      --ticket-lifetime/Duration=(Duration --h=12)
      --record-size-limit/int=tls13.ServerConfig.DEFAULT-RECORD-SIZE-LIMIT
      --ephemeral-key-ttl/Duration?=null
      --max-concurrent-handshakes/int=1
      --max-pending-handshakes/int=tls13.ServerConfig.DEFAULT-MAX-PENDING-HANDSHAKES
      --require-close-notify/bool=true
      --ticket-key/ByteArray?=null
      --logger/log.Logger=log.default:
    chain := tls13.CertificateChain.from-pem
        --pem-chain=cert-pem
        --private-key=key-pem
        --password=password
    cfg := tls13.ServerConfig
        --certificate=chain
        --cipher-suites=cipher-suites
        --alpn-protocols=alpn-protocols
        --handshake-timeout=handshake-timeout
        --enable-resumption=enable-resumption
        --ticket-lifetime=ticket-lifetime
        --record-size-limit=record-size-limit
        --ephemeral-key-ttl=ephemeral-key-ttl
        --max-concurrent-handshakes=max-concurrent-handshakes
        --max-pending-handshakes=max-pending-handshakes
        --require-close-notify=require-close-notify
        --ticket-key=ticket-key
    return Server
        --tls-config=cfg
        --max-tasks=max-tasks
        --read-timeout=read-timeout
        --idle-timeout=idle-timeout
        --max-header-size=max-header-size
        --verify-sni-host=verify-sni-host
        --logger=logger

  current-conn_ -> HttpsConnectionSocket_?:
    return registry_.lookup Task.current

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

  Throws if the server is already listening or has been closed.
  */
  listen network/tcp.Interface port/int handler/Lambda -> none:
    start-listening_
    tcp-server/tcp.ServerSocket? := null
    try:
      tcp-server = network.tcp-listen port
    finally:
      if not tcp-server: listening_ = false
    serve_ tcp-server handler --owns-socket

  /**
  Listens for HTTPS/1.1 connections on an existing $tcp-server-socket, invoking
    $handler for each incoming request.

  Throws if the server is already listening or has been closed.
  */
  listen tcp-server-socket/tcp.ServerSocket handler/Lambda -> none:
    start-listening_
    serve_ tcp-server-socket handler --no-owns-socket

  start-listening_ -> none:
    if closing_ or http-server_.is-closed: throw "SERVER_CLOSED"
    if listening_: throw "ALREADY_LISTENING"
    listening_ = true

  serve_ tcp-server-socket/tcp.ServerSocket handler/Lambda --owns-socket/bool -> none:
    try:
      tls-server-socket_ = tls13.ServerSocket tcp-server-socket tls-config
      wrapper := HttpsServerSocket_ tls-server-socket_ max-header-size_ idle-timeout_ logger_ registry_

      wrapped-handler := :: | request/http.RequestIncoming writer/http.ResponseWriter |
        conn := current-conn_
        if conn: conn.handler-started
        try:
          e := catch --unwind=(: not is-expected-handler-exception_ it conn):
            if not reject-request_ request writer conn:
              handler.call request writer
          if e:
            // The peer went away. pkg-http would trace this; just drop the
            // connection.
            logger_.debug "connection lost during request" --tags={"reason": e}
            if conn: catch: conn.close
        finally:
          if conn:
            conn.handler-finished
            // pkg-http ignores a client's `Connection: close` and would keep
            // the worker task waiting for another request until the timeout.
            if request.headers.matches "Connection" "close": conn.close-after-response

      http-server_.listen wrapper wrapped-handler
    finally:
      if owns-socket: catch: tcp-server-socket.close
      tls-server-socket_ = null
      listening_ = false

  static is-expected-handler-exception_ exception conn/HttpsConnectionSocket_? -> bool:
    if is-close-exception_ exception: return true
    return exception == DEADLINE-EXCEEDED-ERROR and conn != null and conn.timed-out

  /**
  Rejects requests with duplicate `Host` headers (400) or a `Host` that doesn't
    match the TLS SNI name (421). Returns whether the request was rejected.
  */
  reject-request_ request/http.RequestIncoming writer/http.ResponseWriter conn/HttpsConnectionSocket_? -> bool:
    hosts := request.headers.get "Host"
    if hosts and hosts.size > 1:
      respond-and-close_ writer conn http.STATUS-BAD-REQUEST
      return true
    if verify-sni-host_ and conn:
      sni := conn.server-name
      if sni and not host-matches-sni_ (hosts ? hosts.first : null) sni:
        respond-and-close_ writer conn http.STATUS-MISDIRECTED-REQUEST
        return true
    return false

  static respond-and-close_ writer/http.ResponseWriter conn/HttpsConnectionSocket_? status/int -> none:
    writer.headers.set "Connection" "close"
    writer.write-headers status
    writer.close
    if conn: conn.close-after-response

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

  The connection is exempt from the idle timeout and the header budget from
    then on.
  */
  web-socket request/http.RequestIncoming writer/http.ResponseWriter -> http.WebSocket?:
    conn := current-conn_
    ws := http-server_.web-socket request writer
    if ws and conn: conn.upgrade-to-web-socket
    return ws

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
    return (strip-trailing-dot_ hostname).to-ascii-lower == (strip-trailing-dot_ sni).to-ascii-lower

  static strip-trailing-dot_ name/string -> string:
    return name.ends-with "." ? name[..name.size - 1] : name
