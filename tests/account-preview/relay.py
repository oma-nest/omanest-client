"""Fixed, local TCP bridge. No request logging, alternate destination or fake replies."""
import selectors
import socket
import socketserver
import time

LISTEN = ('127.0.0.1', 8787)
UPSTREAM = ('hub', 8787)


def forward(client):
    with client:
        try:
            with socket.create_connection(UPSTREAM, timeout=2) as upstream:
                client.settimeout(2)
                upstream.settimeout(2)
                with selectors.DefaultSelector() as selector:
                    selector.register(client, selectors.EVENT_READ, upstream)
                    selector.register(upstream, selectors.EVENT_READ, client)
                    deadline = time.monotonic() + 10
                    while selector.get_map() and time.monotonic() < deadline:
                        for key, _ in selector.select(.25):
                            data = key.fileobj.recv(65536)
                            if data:
                                key.data.sendall(data)
                            else:
                                selector.unregister(key.fileobj)
                                key.data.shutdown(socket.SHUT_WR)
        except OSError:
            # A failed upstream must be observed as a transport failure by the client.
            return


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        forward(self.request)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 16


if __name__ == '__main__':
    with Server(LISTEN, Handler) as server:
        server.serve_forever()
