# -*- coding: utf-8 -*-
"""SpeedR - proxy node speed test powered by sing-box.

Functionally mirrors SSRSpeedN: subscription/config import, node
filtering, ping, download speed, streaming unlock checks, GeoIP
inbound/outbound, multiplex detection and a result table image.
"""

import argparse
import copy
import json
import os
import sys
import time

from speedr.parser import parse_link, parse_clash, parse_subscription
from speedr.core import (
    SingBoxClient, tcp_ping, google_ping, download_speed,
    unlock_checks, geo_info, outbound_ip, resolve, nat_type,
)
from speedr.export import export_png

VERSION = "1.0"

BASE_RESULT = {
    "group": "N/A", "remarks": "N/A", "loss": 1, "ping": 0,
    "gPingLoss": 1, "gPing": 0, "dspeed": -1, "maxDSpeed": -1,
    "trafficUsed": 0,
    "geoIP": {
        "inbound": {"address": "N/A", "info": "N/A"},
        "outbound": {"address": "N/A", "info": "N/A"},
    },
    "ntt": {"type": "", "internal_ip": "", "internal_port": 0,
            "public_ip": "", "public_port": 0},
    "Ntype": "None", "Htype": False, "Dtype": False, "Ytype": False,
    "Ttype": False, "Atype": False, "Btype": False, "Ctype": False,
    "Bltype": "N/A", "InRes": "N/A", "OutRes": "N/A",
    "InIP": "N/A", "OutIP": "N/A", "port": 0,
}


def load_config():
    with open("speedr_config.json", encoding="utf-8") as f:
        return json.load(f)


def filter_nodes(nodes, include, exclude):
    def keep(node):
        text = node["group"] + " " + node["remarks"]
        if include and not any(word in text for word in include):
            return False
        if exclude and any(word in text for word in exclude):
            return False
        return True
    return [node for node in nodes if keep(node)]


def test_node(node, config):
    result = copy.deepcopy(BASE_RESULT)
    result["group"] = node["group"]
    result["remarks"] = node["remarks"]
    result["port"] = node["server_port"]
    result["InIP"] = resolve(node["server"])
    if config.get("geoip", True):
        result["InRes"] = geo_info(result["InIP"])

    if config.get("ping", True):
        result["loss"], result["ping"] = tcp_ping(node["server"], node["server_port"])

    client = SingBoxClient(config["localAddress"], config["localPort"])
    if not client.start(node):
        print("[{}] {} - core failed to start".format(node["group"], node["remarks"]))
        client.stop()
        return result
    try:
        if config.get("gping", True):
            result["gPingLoss"], result["gPing"] = google_ping(
                config["localAddress"], config["localPort"])
            if node["outbound"]["type"] == "hysteria2":
                # UDP protocol: TCP ping loss is meaningless, use Google ping loss.
                result["loss"] = result["gPingLoss"]
        if config.get("speed", True):
            avg, maximum, used = download_speed(
                config["localAddress"], config["localPort"],
                config["downloadUrl"], config.get("speedSeconds", 10))
            result["dspeed"] = avg
            result["maxDSpeed"] = maximum
            result["trafficUsed"] = used
        enabled = set()
        if config.get("netflix", True):
            enabled.add("Ntype")
        if config.get("stream", True):
            enabled.update({"Dtype", "Htype", "Ytype", "Atype", "Ttype", "BahamutType"})
        if config.get("chatgpt", True):
            enabled.add("Ctype")
        if config.get("bilibili", True):
            enabled.add("Btype")
        result.update(unlock_checks(config["localAddress"], config["localPort"], enabled))
        result["Bltype"] = "解锁" if result["Btype"] else "N/A"
        if config.get("ntt", True):
            result["ntt"]["type"] = nat_type(config["localAddress"], config["localPort"])
        result["OutIP"] = outbound_ip(config["localAddress"], config["localPort"])
        if config.get("geoip", True):
            result["OutRes"] = geo_info(result["OutIP"])
    finally:
        client.stop()
    print("[{}] {} - Loss: {:.2f}% - Google Ping: {:.0f}ms - AvgSpeed: {:.2f}MB/s".format(
        node["group"], node["remarks"], result["loss"] * 100,
        result["gPing"] * 1000, max(result["dspeed"], 0) / 1024 / 1024))
    return result


def main():
    parser = argparse.ArgumentParser(description="SpeedR proxy speed test")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("-u", "--url", help="subscription url or share link")
    parser.add_argument("-c", "--config", help="Clash YAML config file")
    parser.add_argument("-i", "--import", dest="import_file",
                        help="import result JSON and re-export image")
    parser.add_argument("-g", "--group", help="custom group name")
    parser.add_argument("--include", nargs="*", default=[])
    parser.add_argument("--exclude", nargs="*", default=[])
    parser.add_argument("-S", "--sort", choices=["speed", "rspeed", "ping", "rping"])
    parser.add_argument("-y", "--yes", action="store_true")
    args = parser.parse_args()

    if args.version:
        print("SpeedR {}".format(VERSION))
        return

    config = load_config()
    os.makedirs("results", exist_ok=True)
    os.makedirs("logs", exist_ok=True)
    started = time.time()

    if args.import_file:
        with open(args.import_file, encoding="utf-8") as f:
            results = json.load(f)
        group = results[0]["group"] if results else "机场"
    else:
        if args.config:
            with open(args.config, encoding="utf-8") as f:
                nodes = parse_clash(f.read())
        elif args.url:
            nodes = parse_subscription(args.url)
        else:
            url = input("Subscription url: ").strip()
            nodes = parse_subscription(url)
        if args.group:
            for node in nodes:
                node["group"] = args.group
        nodes = filter_nodes(nodes, args.include, args.exclude + config.get("excludeRemarks", []))
        print("{} node(s) loaded".format(len(nodes)))
        for node in nodes:
            print("  {} - {}".format(node["group"], node["remarks"]))
        if not args.yes:
            answer = input("Before the test please confirm the nodes, Ctrl-C to exit. (Y/N)")
            if answer.upper() != "Y":
                return
        results = [test_node(node, config) for node in nodes]
        group = args.group or (nodes[0]["group"] if nodes else "机场")

    if args.sort == "speed":
        results.sort(key=lambda r: r["dspeed"])
    elif args.sort == "rspeed":
        results.sort(key=lambda r: r["dspeed"], reverse=True)
    elif args.sort == "ping":
        results.sort(key=lambda r: r["gPing"])
    elif args.sort == "rping":
        results.sort(key=lambda r: r["gPing"], reverse=True)

    stamp = time.strftime("%Y-%m-%d-%H-%M-%S")
    json_path = os.path.join("results", stamp + ".json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, ensure_ascii=False, indent=2)
    elapsed = time.strftime("%H:%M:%S", time.gmtime(time.time() - started))
    png_path = os.path.join("results", stamp + ".png")
    export_png(results, group, elapsed, png_path)
    print("Result image saved as {}".format(png_path))


if __name__ == "__main__":
    main()
