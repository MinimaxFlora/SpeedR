# SpeedR

Proxy node speed test powered by the sing-box core. Functionally mirrors
SSRSpeedN: subscription import, ping, download speed, streaming unlock
checks, GeoIP inbound/outbound, multiplex detection, result table image.

Supported protocols: Shadowsocks, VMess, VLESS (WS/TLS, Reality, gRPC),
Trojan, Hysteria2, AnyTLS. Clash YAML configs are supported too.
ShadowsocksR is not supported because sing-box has no SSR outbound.

## Usage

Windows: run `开始测速.bat` as administrator, choose 2 to install
dependencies, then 1 to start. Python 3.14 recommended.

Command line:

```
pip install -r requirements.txt
python main.py -u "https://example.com/subscription" -g 良心云 -y
python main.py -c clash.yaml -g MyGroup
python main.py -i results/2026-12-20-12-00-00.json
```

Results (PNG image + JSON) are saved under `results/`.
The sing-box core lives in `clients/sing-box/`.
