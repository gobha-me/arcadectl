#!/usr/bin/env python3
# Copyright 2026 gobha-me
# SPDX-License-Identifier: Apache-2.0

"""Render the Arcadectl UI manifest from explicit operator-reviewed inputs."""

import argparse
import ipaddress
import json
from pathlib import Path
import re


DNS_COMPONENT = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?")
LABEL_VALUE = re.compile(r"[A-Za-z0-9](?:[-_.A-Za-z0-9]{0,61}[A-Za-z0-9])?")
REPOSITORY_PART = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")


def dns_subdomain(name):
    return len(name) <= 253 and all(DNS_COMPONENT.fullmatch(part) for part in name.split("."))


def dns_hostname(name):
    return dns_subdomain(name) and all(len(part) <= 63 for part in name.split("."))


def valid_label_key(key):
    prefix, separator, name = key.rpartition("/")
    return LABEL_VALUE.fullmatch(name) and (not separator or dns_subdomain(prefix))


def pinned_image(image):
    reference, separator, digest = image.partition("@")
    if not separator or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        return False
    registry, slash, repository = reference.partition("/")
    hostname, colon, port = registry.partition(":")
    if not slash or (hostname != "localhost" and "." not in hostname and not colon):
        return False
    if not dns_hostname(hostname):
        return False
    if colon and (not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) <= 65535):
        return False
    return len(reference) <= 255 and all(
        REPOSITORY_PART.fullmatch(part) for part in repository.split("/")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="UI image reference with its manifest digest")
    parser.add_argument("--service-ip", required=True, help="assigned internal IPv4 address")
    parser.add_argument("--source-range", required=True, action="append",
                        help="approved IPv4 client CIDR, repeated for each allowed path")
    parser.add_argument("--api-tls-name", required=True, help="verified administrator API certificate name")
    parser.add_argument("--ca-configmap", required=True, help="reviewed public CA ConfigMap with ca.crt")
    parser.add_argument("--dns-label-key", required=True, help="verified DNS Pod label key")
    parser.add_argument("--dns-label-value", required=True, help="verified DNS Pod label value")
    args = parser.parse_args()

    if not pinned_image(args.image):
        parser.error("image must be a fully qualified, digest-pinned repository reference")
    try:
        address = ipaddress.IPv4Address(args.service_ip)
        ranges = [ipaddress.IPv4Network(value) for value in args.source_range]
    except ValueError:
        parser.error("service IP and source ranges must be canonical IPv4 values")
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        parser.error("service IP must identify an internal service")
    if any(network.prefixlen == 0 or network.is_multicast for network in ranges):
        parser.error("source ranges must be explicit unicast client networks")
    if len(set(ranges)) != len(ranges):
        parser.error("duplicate source range")
    if not dns_hostname(args.api_tls_name):
        parser.error("TLS name must be a DNS hostname")
    if not dns_subdomain(args.ca_configmap):
        parser.error("CA ConfigMap must be a DNS subdomain")
    if not valid_label_key(args.dns_label_key):
        parser.error("DNS selector key must be a Kubernetes label key")
    if args.dns_label_value and not LABEL_VALUE.fullmatch(args.dns_label_value):
        parser.error("DNS selector value must be a Kubernetes label value")

    values = {
        "UI_IMAGE": json.dumps(args.image),
        "UI_HOST": json.dumps(str(address)),
        "API_TLS_NAME": json.dumps(args.api_tls_name),
        "UI_CA_CONFIGMAP": json.dumps(args.ca_configmap),
        "DNS_LABEL_KEY": json.dumps(args.dns_label_key),
        "DNS_LABEL_VALUE": json.dumps(args.dns_label_value),
        "SERVICE_RANGES": "\n".join("  - " + json.dumps(str(value)) for value in ranges),
        "POLICY_RANGES": "\n".join(
            "    - ipBlock:\n        cidr: " + json.dumps(str(value)) for value in ranges
        ),
    }
    source = Path(__file__).resolve().parent.parent / "config/ui/manifests.yaml.tmpl"
    rendered = source.read_text(encoding="utf-8")
    for name, value in values.items():
        marker = f"@@{name}@@"
        if marker not in rendered:
            parser.error(f"missing template marker {name}")
        rendered = rendered.replace(marker, value)
    if "@@" in rendered:
        parser.error("manifest contains unresolved template markers")
    print(rendered, end="")


if __name__ == "__main__":
    main()
