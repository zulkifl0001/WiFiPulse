# Contributing a Router Adapter

WiFi Pulse works out of the box on **any router** via `GenericLanAdapter` (`routers/generic_lan.py`). If you want to unlock router-native features for your specific router model (per-device Wi-Fi bandwidth, `2.4GHz`/`5GHz` band labels, VDSL2/fiber line stats, or 1-click DHCP DNS switching), you can add a lightweight adapter!

## 1. Subclass `RouterAdapter`

Create a new file in `routers/`, e.g. `routers/asus_merlin.py`, and implement `RouterAdapter` from `routers/base.py`:

```python
from routers.base import RouterAdapter, RouterCapabilities


class AsusMerlinAdapter(RouterAdapter):
    adapter_name = "asus_merlin"
    capabilities = RouterCapabilities(
        per_device_bandwidth=True,
        wifi_band_info=True,
        dsl_stats=False,
        traffic_monitor_toggle=False,
        dhcp_dns_control=False,
        radio_details=True,
    )

    def __init__(self, host: str, username: str, password: str) -> None:
        self.host = host
        self.username = username
        self.password = password

    def poll(self) -> dict:
        return {
            "timestamp": ...,
            "hosts": [
                {
                    "IPAddress": "192.168.1.50",
                    "MACAddress": "AA:BB:CC:DD:EE:FF",
                    "hostName": "Living-Room-TV",
                    "active": "1",
                    "X_TP_ConnType": "3",  # "0" = LAN, "1" = 2.4GHz, "3" = 5GHz
                }
            ],
            "assoc_devs": [],
            "wlans": [],
            "stat_cfg": {},
            "traffic_monitor_enabled": False,
            "dsl_cfg": [],
            "wan_ppp": [],
            "dsl_stats": {},
            "device_info": {"modelName": "Asus Router", "upTime": "0"},
            "dhcp_cfg": {},
            "if_sts": [],
            "stat_entries": [],
        }
```

## 2. PR Checklist

1. Never store or commit real router credentials, MAC addresses, SSIDs, or `.env` / `*.db` files.
2. Keep `capabilities` accurate so the dashboard automatically hides unsupported panels (like VDSL2 line stats).
3. Register your adapter in `routers/__init__.py` and `server.py` (`--mode` choices).
4. Test both live polling and `--demo` mode before opening a pull request.
