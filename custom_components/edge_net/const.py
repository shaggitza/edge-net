"""Constants for the edge_net integration.

`edge_net` is the renamed, standalone successor of the former `edge_rules`
integration. The storage key and notification ID keep their historical
`edge_rules_net` spelling on purpose so a running installation migrates in
place without losing its acknowledged native snapshot.
"""

DOMAIN = "edge_net"
LEGACY_DOMAIN = "edge_rules"
STORAGE_KEY = "edge_rules_net"  # Preserved intentionally for seamless migration from edge_rules native
STORAGE_VERSION = 2
PANEL_URL_PATH = "edge-mesh"
STATIC_URL_PATH = "/edge_net_static"
WS_PREFIX = "edge_net"
NOTIFICATION_ID = "edge_rules_net"
COMPONENT_VERSION = "0.1.0-alpha.1"
PROTOCOL_VERSION = 3
