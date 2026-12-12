"""OpenEDR platform backend.

Two ASGI applications share this package:

* ``openedr.gateway.app:app`` — the agent-gateway. It speaks only the wire protocol of the
  SEGARK Linux sensor (``sensor-agentd``) and is the only service published to agents.
* ``openedr.api.app:app`` — the management API used by the web console. It never talks to
  agents directly and never holds signing keys.
"""

__version__ = "1.3.1"
