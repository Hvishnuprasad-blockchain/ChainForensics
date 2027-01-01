"""HTTP protocol for the firewall's dedicated TCP loopback listener."""

import socket

from uvicorn.protocols.http.h11_impl import H11Protocol


class LoopbackHTTPProtocol(H11Protocol):
    def connection_made(self, transport):
        # Uvicorn sends headers and the bounded JSON body separately. Avoid delaying
        # the second small write while the client waits for the response body.
        accepted = transport.get_extra_info('socket')
        accepted.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().connection_made(transport)
