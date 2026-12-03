"""``python -m openedr.relay``: the Live Response relay (one process, one worker: sessions live in memory)."""

import uvicorn


def main() -> None:
    uvicorn.run(
        "openedr.relay.app:app",
        host="0.0.0.0",  # noqa: S104 - container port, published only through nginx
        port=8000,
        workers=1,
        ws="websockets-sansio",
        ws_max_size=1024 * 1024,  # the agent's own frame ceiling (crate 05 ws.rs)
        ws_ping_interval=15.0,  # both peers see traffic well inside the agent's 45 s keepalive
        ws_ping_timeout=30.0,
        ws_per_message_deflate=False,  # the agent refuses any Sec-WebSocket-Extensions it did not ask for
        server_header=False,
        proxy_headers=False,  # client addresses come from openedr.http.client_ip (trusted proxies only)
        access_log=False,
        log_config=None,
    )


if __name__ == "__main__":
    main()
