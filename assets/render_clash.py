#!/usr/bin/env python3
"""Render Mihomo base profile, proxy-providers node list, and offline backup YAML.

Supports single-region ($10/mo) and dual-region ($40+/mo) topologies, plus an
optional single-UDP-port Hysteria 2 node on the primary VM. Uses Python 3
stdlib only so it works identically on macOS, Linux, and Windows.
"""
import argparse
import json
import pathlib
import sys
import urllib.parse


def yaml_quote(value: str) -> str:
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def render_node_block(node: dict) -> list[str]:
    node_type = node["type"]
    name = yaml_quote(node["name"])
    server = str(node["server"]).strip()
    port = int(node["port"])

    if node_type == "vless":
        return [
            f"  - name: {name}",
            "    type: vless",
            f"    server: {server}",
            f"    port: {port}",
            f"    uuid: {node['uuid']}",
            "    network: tcp",
            "    tls: true",
            "    udp: true",
            "    tfo: true",
            "    flow: xtls-rprx-vision",
            f"    servername: {node['servername']}",
            "    reality-opts:",
            f"      public-key: {node['public_key']}",
            f"      short-id: {yaml_quote(node['short_id'])}",
            "      support-x25519mlkem768: true",
            f"    client-fingerprint: {node.get('client_fingerprint', 'chrome')}",
        ]

    if node_type == "hysteria2":
        lines = [
            f"  - name: {name}",
            "    type: hysteria2",
            f"    server: {server}",
            f"    port: {port}",
        ]
        if node.get("ports"):
            lines.append(f"    ports: {yaml_quote(node['ports'])}")
        if node.get("hop_interval"):
            lines.append(f"    hop-interval: {int(node['hop_interval'])}")
        lines.extend(
            [
                f"    password: {yaml_quote(node['password'])}",
                "    obfs: salamander",
                f"    obfs-password: {yaml_quote(node['obfs_password'])}",
                f"    sni: {node.get('sni', server)}",
                "    skip-cert-verify: false",
                f"    fingerprint: {yaml_quote(node['fingerprint'])}",
                "    fast-open: true",
                "    disable-mtu-discovery: false",
                "    alpn:",
                "      - h3",
            ]
        )
        if node.get("up"):
            lines.append(f"    up: {yaml_quote(node['up'])}")
        if node.get("down"):
            lines.append(f"    down: {yaml_quote(node['down'])}")
        return lines

    raise ValueError(f"unsupported node type: {node_type}")


def render_proxies_yaml_lines(nodes: list[dict]) -> str:
    if not nodes:
        raise ValueError("at least one node is required")
    blocks: list[str] = []
    for node in nodes:
        blocks.append("\n".join(render_node_block(node)))
    return "\n\n".join(blocks)


def render_vm_bypass_rules(nodes: list[dict]) -> str:
    seen: list[str] = []
    for node in nodes:
        ip = str(node["server"]).strip()
        if ip and ip not in seen:
            seen.append(ip)
    return "\n".join(f"  - IP-CIDR,{ip}/32,DIRECT,no-resolve" for ip in seen)


def render_remote_providers_section(
    providers_url: str,
    interval: int = 3600,
    provider_proxy: str = "DIRECT",
    health_check_interval: int = 60,
) -> str:
    lines = [
        "proxy-providers:",
        "  gcp-nodes:",
        "    type: http",
        f"    url: {yaml_quote(providers_url)}",
        f"    interval: {int(interval)}",
        "    path: ./providers/gcp-nodes.yaml",
        f"    proxy: {provider_proxy}",
        "    health-check:",
        "      enable: true",
        '      url: "https://www.gstatic.com/generate_204"',
        f"      interval: {int(health_check_interval)}",
        "      timeout: 2000",
        "      expected-status: 204",
        "      lazy: true",
    ]
    return "\n".join(lines)


def render_proxy_groups_section(
    nodes: list[dict],
    is_remote: bool,
    enable_failover: bool = False,
) -> str:
    if not enable_failover:
        if is_remote:
            return "\n".join(
                [
                    "proxy-groups:",
                    '  - name: "Proxy"',
                    "    type: select",
                    "    proxies:",
                    '      - "auto"',
                    "    use:",
                    "      - gcp-nodes",
                    "",
                    '  - name: "auto"',
                    "    type: url-test",
                    "    hidden: true",
                    '    url: "https://www.gstatic.com/generate_204"',
                    "    interval: 60",
                    "    timeout: 2000",
                    "    tolerance: 30",
                    "    expected-status: 204",
                    "    max-failed-times: 2",
                    "    lazy: true",
                    "    use:",
                    "      - gcp-nodes",
                ]
            )
        node_names_lines = "\n".join(f"      - {yaml_quote(n['name'])}" for n in nodes)
        return "\n".join(
            [
                "proxy-groups:",
                '  - name: "Proxy"',
                "    type: select",
                "    proxies:",
                '      - "auto"',
                node_names_lines,
                "      - REJECT",
                "",
                '  - name: "auto"',
                "    type: url-test",
                "    hidden: true",
                '    url: "https://www.gstatic.com/generate_204"',
                "    interval: 60",
                "    timeout: 2000",
                "    tolerance: 30",
                "    expected-status: 204",
                "    max-failed-times: 2",
                "    lazy: true",
                "    proxies:",
                node_names_lines,
            ]
        )

    if is_remote:
        source_block = "    use:\n      - gcp-nodes"
    else:
        node_names_lines = "\n".join(f"      - {yaml_quote(n['name'])}" for n in nodes)
        source_block = f"    proxies:\n{node_names_lines}"

    return "\n".join(
        [
            "proxy-groups:",
            '  - name: "Proxy"',
            "    type: select",
            "    proxies:",
            '      - "Auto-Failover"',
            '      - "Manual-Select"',
            "      - REJECT",
            "",
            '  - name: "Auto-Failover"',
            "    type: fallback",
            '    url: "https://www.gstatic.com/generate_204"',
            "    interval: 60",
            "    timeout: 2000",
            "    expected-status: 204",
            "    max-failed-times: 2",
            "    lazy: true",
            source_block,
            "",
            '  - name: "Manual-Select"',
            "    type: select",
            source_block,
        ]
    )


def replace_exact_once(template: str, token: str, value: str) -> str:
    count = template.count(token)
    if count != 1:
        raise ValueError(f"expected token {token!r} exactly once, found {count}")
    return template.replace(token, value, 1)


def render_all(
    profile_template: str,
    providers_template: str,
    nodes: list[dict],
    providers_url: str,
    provider_interval: int = 3600,
    provider_proxy: str = "DIRECT",
    enable_failover: bool = False,
) -> tuple[str, str, str]:
    """Return (providers_yaml, remote_profile_yaml, offline_profile_yaml)."""
    sub_host = urllib.parse.urlsplit(providers_url).hostname or ""
    if not sub_host:
        raise ValueError(f"cannot extract hostname from providers_url: {providers_url}")

    proxies_block = render_proxies_yaml_lines(nodes)
    vm_bypass = render_vm_bypass_rules(nodes)

    providers_yaml = replace_exact_once(
        providers_template, "__PROVIDERS_PROXIES_BLOCK__", proxies_block
    )

    health_interval = 60
    remote_profile = replace_exact_once(profile_template, "__SUB_HOST__", sub_host)
    remote_profile = replace_exact_once(remote_profile, "__VM_BYPASS_RULES__", vm_bypass)
    remote_profile = replace_exact_once(
        remote_profile,
        "__PROVIDERS_OR_PROXIES_BLOCK__",
        render_remote_providers_section(
            providers_url=providers_url,
            interval=provider_interval,
            provider_proxy=provider_proxy,
            health_check_interval=health_interval,
        ),
    )
    remote_profile = replace_exact_once(
        remote_profile,
        "__PROXY_GROUPS_BLOCK__",
        render_proxy_groups_section(nodes=nodes, is_remote=True, enable_failover=enable_failover),
    )

    offline_profile = replace_exact_once(profile_template, "__SUB_HOST__", sub_host)
    offline_profile = replace_exact_once(offline_profile, "__VM_BYPASS_RULES__", vm_bypass)
    offline_profile = replace_exact_once(
        offline_profile, "__PROVIDERS_OR_PROXIES_BLOCK__", f"proxies:\n{proxies_block}"
    )
    offline_profile = replace_exact_once(
        offline_profile,
        "__PROXY_GROUPS_BLOCK__",
        render_proxy_groups_section(nodes=nodes, is_remote=False, enable_failover=enable_failover),
    )

    return providers_yaml, remote_profile, offline_profile


def main() -> int:
    parser = argparse.ArgumentParser(description="Render Mihomo profiles from node manifest JSON")
    parser.add_argument("--manifest", required=True, help="JSON file with nodes and providers_url")
    parser.add_argument("--profile-template", required=True)
    parser.add_argument("--providers-template", required=True)
    parser.add_argument("--out-providers", required=True)
    parser.add_argument("--out-remote-profile", required=True)
    parser.add_argument("--out-offline-profile", required=True)
    parser.add_argument(
        "--enable-failover",
        action="store_true",
        help="Render Auto-Failover + Manual-Select groups instead of the single Proxy select group",
    )
    args = parser.parse_args()

    manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8"))
    profile_tmpl = pathlib.Path(args.profile_template).read_text(encoding="utf-8")
    providers_tmpl = pathlib.Path(args.providers_template).read_text(encoding="utf-8")

    enable_failover = bool(args.enable_failover or manifest.get("enable_failover", False))

    providers_yaml, remote_yaml, offline_yaml = render_all(
        profile_template=profile_tmpl,
        providers_template=providers_tmpl,
        nodes=manifest["nodes"],
        providers_url=manifest["providers_url"],
        provider_interval=int(manifest.get("provider_interval", 3600)),
        provider_proxy=str(manifest.get("provider_proxy", "DIRECT")),
        enable_failover=enable_failover,
    )

    pathlib.Path(args.out_providers).write_text(providers_yaml, encoding="utf-8", newline="\n")
    pathlib.Path(args.out_remote_profile).write_text(remote_yaml, encoding="utf-8", newline="\n")
    pathlib.Path(args.out_offline_profile).write_text(offline_yaml, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
