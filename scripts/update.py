#!/usr/bin/env python3
"""Aggregate, deduplicate, rank, and publish fast V2Ray/Hiddify VPN configs.

Uses only the Python 3 standard library so GitHub Actions needs no extra packages.
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REPO_SLUG = "pirlokhaled/fast-vpn-sub"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO_SLUG}/main"
REPO_URL = f"https://github.com/{REPO_SLUG}"

SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
UDP_SCHEMES = {"hysteria2", "hy2", "tuic"}

FETCH_TIMEOUT = 20
TCP_TIMEOUT = 2.5
MAX_WORKERS = 50
MIN_TOTAL_CONFIGS = 10
PRIORITY_MIN_PAD = 3


@dataclass(frozen=True)
class Bucket:
    key: str
    label: str
    arabic_name: str
    cap: int
    priority: bool
    urls: tuple[str, ...]


@dataclass
class Node:
    uri: str
    scheme: str
    host: str
    port: int
    rank: int
    latency_ms: float | None = None
    measured_ms: int | None = None

    @property
    def dedup_key(self) -> tuple[str, str, int]:
        norm_scheme = "hysteria2" if self.scheme == "hy2" else self.scheme
        return (norm_scheme, self.host.lower().strip("[]"), self.port)


PRIORITY_BUCKETS: tuple[Bucket, ...] = (
    Bucket(
        key="egypt",
        label="🇪🇬 Egypt",
        arabic_name="مصر",
        cap=20,
        priority=True,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Egypt.txt",
        ),
    ),
    Bucket(
        key="saudi",
        label="🇸🇦 Saudi Arabia",
        arabic_name="السعودية",
        cap=20,
        priority=True,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Saudi_Arabia.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/SA/v2ray-base64-0001.txt",
            "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/Saudi_Arabia.txt",
        ),
    ),
    Bucket(
        key="uae",
        label="🇦🇪 UAE",
        arabic_name="الإمارات",
        cap=15,
        priority=True,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/United_Arab_Emirates.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/AE/v2ray-base64-0001.txt",
            "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Countries/United_Arab_Emirates.txt",
        ),
    ),
    Bucket(
        key="bahrain",
        label="🇧🇭 Bahrain",
        arabic_name="البحرين",
        cap=5,
        priority=True,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Bahrain.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/BH/v2ray-base64-0001.txt",
        ),
    ),
    Bucket(
        key="kuwait",
        label="🇰🇼 Kuwait",
        arabic_name="الكويت",
        cap=5,
        priority=True,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Kuwait.txt",
        ),
    ),
    Bucket(
        key="oman",
        label="🇴🇲 Oman",
        arabic_name="عُمان",
        cap=5,
        priority=True,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Oman.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/OM/v2ray-base64-0001.txt",
        ),
    ),
)

TOP_FAST_BUCKET = Bucket(
    key="top_fast",
    label="⚡ Fast",
    arabic_name="الأسرع عالمياً",
    cap=25,
    priority=False,
    urls=(
        "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    ),
)

GLOBAL_BUCKETS: tuple[Bucket, ...] = (
    Bucket(
        key="germany",
        label="🇩🇪 Germany",
        arabic_name="ألمانيا",
        cap=15,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Germany.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/DE/v2ray-base64-0001.txt",
        ),
    ),
    Bucket(
        key="netherlands",
        label="🇳🇱 Netherlands",
        arabic_name="هولندا",
        cap=15,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/The_Netherlands.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/NL/v2ray-base64-0001.txt",
        ),
    ),
    Bucket(
        key="uk",
        label="🇬🇧 UK",
        arabic_name="بريطانيا",
        cap=12,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/United_Kingdom.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/GB/v2ray-base64-0001.txt",
        ),
    ),
    Bucket(
        key="france",
        label="🇫🇷 France",
        arabic_name="فرنسا",
        cap=12,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/France.txt",
        ),
    ),
    Bucket(
        key="turkey",
        label="🇹🇷 Turkey",
        arabic_name="تركيا",
        cap=10,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Turkey.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/TR/v2ray-base64-0001.txt",
        ),
    ),
    Bucket(
        key="singapore",
        label="🇸🇬 Singapore",
        arabic_name="سنغافورة",
        cap=10,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Singapore.txt",
            "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/country/SG/v2ray-base64-0001.txt",
        ),
    ),
    Bucket(
        key="usa",
        label="🇺🇸 USA",
        arabic_name="أمريكا",
        cap=15,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/United_States.txt",
        ),
    ),
    Bucket(
        key="switzerland",
        label="🇨🇭 Switzerland",
        arabic_name="سويسرا",
        cap=8,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Switzerland.txt",
        ),
    ),
    Bucket(
        key="sweden",
        label="🇸🇪 Sweden",
        arabic_name="السويد",
        cap=8,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Sweden.txt",
        ),
    ),
    Bucket(
        key="canada",
        label="🇨🇦 Canada",
        arabic_name="كندا",
        cap=8,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Canada.txt",
        ),
    ),
    Bucket(
        key="japan",
        label="🇯🇵 Japan",
        arabic_name="اليابان",
        cap=8,
        priority=False,
        urls=(
            "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/Countries/Japan.txt",
        ),
    ),
)

FETCH_ORDER: tuple[Bucket, ...] = (*PRIORITY_BUCKETS, *GLOBAL_BUCKETS, TOP_FAST_BUCKET)
OUTPUT_ORDER: tuple[Bucket, ...] = (*PRIORITY_BUCKETS, TOP_FAST_BUCKET, *GLOBAL_BUCKETS)


def b64_decode_padded(data: str) -> bytes | None:
    cleaned = "".join(data.strip().split())
    if not cleaned:
        return None
    pad = (-len(cleaned)) % 4
    cleaned += "=" * pad
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return decoder(cleaned.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            continue
    return None


def fetch_url(url: str) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "fast-vpn-sub/1.0 (+https://github.com/pirlokhaled/fast-vpn-sub)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"[warn] failed to fetch {url}: {exc}", file=sys.stderr)
        return ""


def _extract_uri_lines(text: str) -> list[str]:
    uris: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()
        if any(lower.startswith(scheme) for scheme in SCHEMES):
            uris.append(line)
    return uris


def parse_uris(text: str) -> list[str]:
    uris = _extract_uri_lines(text)
    if uris:
        return uris
    decoded = b64_decode_padded(text)
    if decoded is None:
        return []
    return _extract_uri_lines(decoded.decode("utf-8", errors="replace"))


def _parse_host_port(hostport: str) -> tuple[str, int] | None:
    hostport = hostport.strip()
    if not hostport:
        return None
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return None
        host = hostport[1:end]
        rest = hostport[end + 1 :]
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    else:
        if ":" not in hostport:
            return None
        host, port_str = hostport.rsplit(":", 1)
    host = host.strip()
    if not host or any(ch.isspace() for ch in host):
        return None
    try:
        port = int(port_str.strip())
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None
    return host, port


def extract_endpoint(uri: str) -> tuple[str, str, int] | None:
    if "://" not in uri:
        return None
    scheme, remainder = uri.split("://", 1)
    scheme = scheme.lower()

    if scheme == "vmess":
        payload = remainder.split("#", 1)[0].strip()
        decoded = b64_decode_padded(payload)
        if decoded is None:
            return None
        try:
            obj = json.loads(decoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(obj, dict):
            return None
        host = str(obj.get("add", "")).strip()
        try:
            port = int(obj.get("port", 0))
        except (TypeError, ValueError):
            return None
        if not host or not (1 <= port <= 65535):
            return None
        return scheme, host, port

    if scheme == "ss":
        no_frag = remainder.split("#", 1)[0]
        no_query = no_frag.split("?", 1)[0].strip()
        if "@" in no_query:
            hostport = no_query.rsplit("@", 1)[1]
            # Strip trailing slash if present (e.g., plugin path formatting)
            hostport = hostport.split("/", 1)[0]
            parsed = _parse_host_port(hostport)
            if parsed is None:
                return None
            return scheme, parsed[0], parsed[1]
        decoded = b64_decode_padded(no_query)
        if decoded is None:
            return None
        decoded_str = decoded.decode("utf-8", errors="ignore")
        if "@" not in decoded_str:
            return None
        hostport = decoded_str.rsplit("@", 1)[1].split("/", 1)[0]
        parsed = _parse_host_port(hostport)
        if parsed is None:
            return None
        return scheme, parsed[0], parsed[1]

    try:
        parts = urllib.parse.urlsplit(uri)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host or port is None or not (1 <= port <= 65535):
        return None
    return scheme, host, port


def protocol_rank(scheme: str, uri: str) -> int:
    if scheme == "vless":
        try:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(uri).query)
            security = [v.lower() for v in query.get("security", [])]
            if "reality" in security:
                return 0
        except ValueError:
            pass
        return 2
    if scheme in UDP_SCHEMES:
        return 1
    if scheme == "trojan":
        return 3
    if scheme == "vmess":
        return 4
    if scheme == "ss":
        return 5
    return 6


def has_direct_tcp_egress() -> bool:
    for target in (("1.1.1.1", 443), ("8.8.8.8", 443)):
        try:
            with socket.create_connection(target, timeout=2.0):
                return True
        except OSError:
            continue
    return False


def probe_tcp(node: Node) -> float | None:
    start = time.monotonic()
    try:
        with socket.create_connection((node.host, node.port), timeout=TCP_TIMEOUT):
            return (time.monotonic() - start) * 1000.0
    except OSError:
        return None


def relabel_uri(node: Node, label: str) -> str:
    if node.scheme == "vmess":
        remainder = node.uri.split("://", 1)[1].split("#", 1)[0].strip()
        decoded = b64_decode_padded(remainder)
        if decoded is not None:
            try:
                obj = json.loads(decoded.decode("utf-8"))
                if isinstance(obj, dict):
                    obj["ps"] = label
                    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    return "vmess://" + base64.b64encode(raw).decode("ascii")
            except (ValueError, UnicodeDecodeError):
                pass
        return node.uri

    base = node.uri.split("#", 1)[0]
    return f"{base}#{urllib.parse.quote(label, safe='')}"


def build_header(title: str) -> str:
    return "\n".join(
        [
            f"#profile-title: {title}",
            "#profile-update-interval: 1",
            "#subscription-userinfo: upload=0; download=0; total=0; expire=0",
            f"#profile-web-page-url: {REPO_URL}",
        ]
    )


def select_nodes(bucket: Bucket, candidates: list[Node], tcp_enabled: bool) -> list[Node]:
    if not candidates:
        return []

    candidates.sort(key=lambda n: n.rank)

    if not tcp_enabled:
        return candidates[: bucket.cap]

    # Probe all candidates for priority Arab countries; bound probing for huge global lists.
    probe_pool = candidates if bucket.priority else candidates[: max(bucket.cap * 10, 120)]
    passed: list[Node] = []
    tcp_candidates: list[Node] = []

    for node in probe_pool:
        if node.scheme in UDP_SCHEMES:
            node.latency_ms = 150.0
            node.measured_ms = None
            passed.append(node)
        else:
            tcp_candidates.append(node)

    if tcp_candidates:
        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {executor.submit(probe_tcp, node): node for node in tcp_candidates}
            for fut in as_completed(futures):
                latency = fut.result()
                if latency is not None:
                    node = futures[fut]
                    node.latency_ms = latency
                    node.measured_ms = max(1, round(latency))
                    passed.append(node)

    passed.sort(key=lambda n: (n.rank, n.latency_ms if n.latency_ms is not None else 9999.0))
    selected = passed[: bucket.cap]

    if bucket.priority and len(selected) < PRIORITY_MIN_PAD:
        chosen_keys = {n.dedup_key for n in selected}
        for node in candidates:
            if node.dedup_key in chosen_keys:
                continue
            selected.append(node)
            chosen_keys.add(node.dedup_key)
            if len(selected) >= min(PRIORITY_MIN_PAD, bucket.cap):
                break

    return selected


def render_readme(
    selected_by_key: dict[str, list[Node]],
    updated_at: str,
    tcp_enabled: bool,
    total_count: int,
) -> str:
    rows: list[str] = []
    for bucket in OUTPUT_ORDER:
        count = len(selected_by_key.get(bucket.key, []))
        rows.append(f"| {bucket.label} ({bucket.arabic_name}) | {count} |")

    probe_note_ar = (
        "تم فحص الاتصال الفعلي (TCP) وترتيب السيرفرات حسب البروتوكول والأسرع استجابة."
        if tcp_enabled
        else "تم الترتيب حسب سرعة البروتوكول (VLESS Reality / Hysteria2 / TUIC أولاً)."
    )
    probe_note_en = (
        "TCP reachability probed and sorted by protocol rank + lowest latency."
        if tcp_enabled
        else "Sorted by protocol rank (VLESS Reality / Hysteria2 / TUIC first)."
    )

    table = "\n".join(rows)
    return f"""# Fast VPN Subscription (`fast-vpn-sub`)

اشتراك مجاني ومفتوح المصدر لتطبيق **Hiddify** وبرامج **V2Ray / sing-box**، يتحدث تلقائياً **كل ساعة** عبر GitHub Actions، مع أولوية لمصر 🇪🇬 والسعودية 🇸🇦 ودول الخليج، بالإضافة لأسرع السيرفرات العالمية.

- **آخر تحديث (UTC):** `{updated_at}`
- **إجمالي السيرفرات:** `{total_count}`
- **حالة الفحص:** {probe_note_ar}

---

## روابط الاشتراك المباشرة (انسخ الرابط وضعه في Hiddify)

| القائمة | الرابط |
|---|---|
| **الرابط الشامل (كل الدول — مستحسن)** | `{RAW_BASE}/sub.txt` |
| **نسخة Base64 لبرامج V2Ray الصارمة** | `{RAW_BASE}/sub_base64.txt` |
| **🇪🇬 مصر فقط** | `{RAW_BASE}/countries/egypt.txt` |
| **🇸🇦 السعودية فقط** | `{RAW_BASE}/countries/saudi.txt` |

### طريقة التشغيل على Hiddify
1. انسخ الرابط الشامل بالأعلى.
2. افتح تطبيق **Hiddify** واضغط **`+`** ← **إضافة من الحافظة (Add from Clipboard)**.
3. من إعدادات البروفايل فعّل **Auto Update** كل ساعة (`1` hour).
4. اضغط اتصال واختر الدولة التي تريدها من تبويب **Proxies**.

---

## عدد السيرفرات حسب الدولة

| الدولة | العدد |
|---|---:|
{table}

---

## English Overview

Auto-updating V2Ray / Hiddify subscription prioritizing Egypt, Saudi Arabia, Gulf neighbors, and high-speed global servers. Refreshed hourly via GitHub Actions.

- **Main subscription:** `{RAW_BASE}/sub.txt`
- **Base64 subscription:** `{RAW_BASE}/sub_base64.txt`
- **Egypt only:** `{RAW_BASE}/countries/egypt.txt`
- **Saudi Arabia only:** `{RAW_BASE}/countries/saudi.txt`
- **Check mode:** {probe_note_en}

> **Security note:** Public free servers are best for general browsing and apps. Avoid using them for sensitive banking or password logins.
"""


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    tcp_enabled = has_direct_tcp_egress()
    print(f"[info] direct TCP egress available: {tcp_enabled}")

    seen_keys: set[tuple[str, str, int]] = set()
    selected_by_key: dict[str, list[Node]] = {}

    for bucket in FETCH_ORDER:
        bucket_seen: set[tuple[str, str, int]] = set()
        candidates: list[Node] = []
        for url in bucket.urls:
            body = fetch_url(url)
            if not body:
                continue
            for uri in parse_uris(body):
                ep = extract_endpoint(uri)
                if ep is None:
                    continue
                scheme, host, port = ep
                node = Node(
                    uri=uri,
                    scheme=scheme,
                    host=host,
                    port=port,
                    rank=protocol_rank(scheme, uri),
                )
                key = node.dedup_key
                if key in seen_keys or key in bucket_seen:
                    continue
                bucket_seen.add(key)
                candidates.append(node)

        selected = select_nodes(bucket, candidates, tcp_enabled)
        for node in selected:
            seen_keys.add(node.dedup_key)
        selected_by_key[bucket.key] = selected
        print(f"[info] {bucket.key}: {len(candidates)} unique candidates -> {len(selected)} selected")

    relabeled_by_key: dict[str, list[str]] = {}
    all_uris: list[str] = []

    for bucket in OUTPUT_ORDER:
        lines: list[str] = []
        for idx, node in enumerate(selected_by_key.get(bucket.key, []), start=1):
            label = f"{bucket.label} #{idx:02d}"
            if node.measured_ms is not None:
                label = f"{label} ({node.measured_ms}ms)"
            lines.append(relabel_uri(node, label))
        relabeled_by_key[bucket.key] = lines
        all_uris.extend(lines)

    if len(all_uris) < MIN_TOTAL_CONFIGS:
        print(
            f"[error] only {len(all_uris)} configs collected (< {MIN_TOTAL_CONFIGS}); aborting write",
            file=sys.stderr,
        )
        return 1

    updated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    (repo_root / "sub.txt").write_text(
        build_header("Khaled Fast VPN") + "\n" + "\n".join(all_uris) + "\n",
        encoding="utf-8",
    )

    encoded_sub = base64.b64encode(("\n".join(all_uris) + "\n").encode("utf-8")).decode("ascii")
    (repo_root / "sub_base64.txt").write_text(encoded_sub + "\n", encoding="utf-8")

    countries_dir = repo_root / "countries"
    countries_dir.mkdir(parents=True, exist_ok=True)

    egypt_lines = relabeled_by_key.get("egypt", [])
    (countries_dir / "egypt.txt").write_text(
        build_header("Egypt VPN") + "\n" + ("\n".join(egypt_lines) + "\n" if egypt_lines else ""),
        encoding="utf-8",
    )

    saudi_lines = relabeled_by_key.get("saudi", [])
    (countries_dir / "saudi.txt").write_text(
        build_header("Saudi VPN") + "\n" + ("\n".join(saudi_lines) + "\n" if saudi_lines else ""),
        encoding="utf-8",
    )

    readme = render_readme(selected_by_key, updated_at, tcp_enabled, len(all_uris))
    (repo_root / "README.md").write_text(readme, encoding="utf-8")

    print(f"[ok] wrote {len(all_uris)} configs (egypt={len(egypt_lines)}, saudi={len(saudi_lines)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
