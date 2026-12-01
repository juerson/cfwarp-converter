#!/usr/bin/env python3.11

# 注意：刚注册，可能的不生效，要等一会才账户才生效！
import argparse
import base64
import json
import os
import re
import secrets
import sys
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

# PyInstaller 打包后 __file__ 指向 _internal 临时目录，需改用 exe 所在目录
IS_FROZEN = getattr(sys, "frozen", False)
BASE_DIR = (
    Path(sys.executable).resolve().parent
    if IS_FROZEN
    else Path(__file__).resolve().parent
)

DEFAULT_MASQUE_OUTPUT = BASE_DIR / "配置文件" / "masque-config.json"
DEFAULT_WG_OUTPUT = BASE_DIR / "配置文件" / "wg-config.conf"

CONSUMER_API_URL = "https://api.cloudflareclient.com/v0a4471"
CONSUMER_CLIENT_VERSION = "a-6.35-4471"
CONSUMER_MASQUE_SERVER_NAME = "consumer-masque.cloudflareclient.com"

# Zero Trust 设备注册接口（来自 pbtrung/cfmesh），用于 WireGuard；
# MASQUE 走消费者 API + Access JWT（来自 usque-app），见 register_zero_trust_masque。
ZERO_TRUST_API_URL = "https://zero-trust-client.cloudflareclient.com/v0a2158"
ZERO_TRUST_CLIENT_VERSION = "a-6.30-3596"
ZERO_TRUST_USER_AGENT = "okhttp/3.12.1"
ZERO_TRUST_SNI = "zt-masque.cloudflareclient.com"


@dataclass
class ZeroTrustOptions:
    """Cloudflare Zero Trust 注册参数；team 为空时保持原有的消费者 WARP 流程。"""

    team: str = ""
    access_client_id: str = ""
    access_client_secret: str = ""
    access_jwt: str = ""
    device_name: str = ""

    @property
    def enabled(self):
        return bool(self.team.strip())


class CloudflareRegistrationBase:
    def __init__(self, zero_trust=None):
        self.api_url = CONSUMER_API_URL
        self.headers = {
            "User-Agent": "WARP for Android",
            "CF-Client-Version": CONSUMER_CLIENT_VERSION,
            "Content-Type": "application/json; charset=UTF-8",
            "Accept": "application/json",
        }
        self.timeout = 15
        self.zero_trust = zero_trust or ZeroTrustOptions()

    @staticmethod
    def generate_wg_keypair():
        """一次生成 WireGuard 密钥对，避免私钥 Base64 后再解码回对象算公钥。"""
        private_obj = x25519.X25519PrivateKey.generate()
        private_key = base64.b64encode(
            private_obj.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
        ).decode()
        public_key = base64.b64encode(
            private_obj.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        ).decode()
        return private_key, public_key

    def _request(self, method, path, headers=None, **kwargs):
        response = requests.request(
            method,
            f"{self.api_url}{path}",
            headers=headers or self.headers,
            timeout=self.timeout,
            **kwargs,
        )
        if not response.ok:
            raise requests.HTTPError(
                f"HTTP {response.status_code}: {response.text}", response=response
            )
        return response

    def _request_url(self, method, url, headers=None, **kwargs):
        """与 _request 相同，但允许指定完整 URL（Zero Trust 使用不同 API 域名）。"""
        response = requests.request(
            method,
            url,
            headers=headers or self.headers,
            timeout=self.timeout,
            **kwargs,
        )
        if not response.ok:
            detail = response.text
            hint = ""
            if "token is expired" in detail or '"code":1039' in detail:
                hint = (
                    "\n提示：Access JWT 已过期。请重新登录获取新的回调地址，"
                    "或改用 Access Service Token（CF_CLIENT_ID / CF_CLIENT_SECRET）。"
                )
            raise requests.HTTPError(
                f"HTTP {response.status_code}: {detail}{hint}", response=response
            )
        return response

    @staticmethod
    def _tos():
        return (
            datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        )

    @staticmethod
    def normalize_zero_trust_team(team):
        """校验并规范化 Zero Trust 团队名（<team>.cloudflareaccess.com 的单级名称）。"""
        normalized = str(team or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", normalized):
            raise ValueError(
                "Zero Trust 团队名无效：应填写 <team>.cloudflareaccess.com 中的单级名称"
            )
        return normalized

    @staticmethod
    def _parse_zero_trust_callback(team, value):
        """解析浏览器登录后的回调地址，或直接接受 Access JWT。"""
        value = str(value or "").strip()
        if not value:
            raise ValueError("Zero Trust 回调地址或 Access JWT 为空")
        if value.lower().startswith(("com.cloudflare.warp://", "https://")):
            parsed = urlparse(value)
            expected = f"{team}.cloudflareaccess.com"
            if (
                parsed.scheme.lower() not in ("com.cloudflare.warp", "https")
                or (parsed.netloc or "").lower() != expected
                or parsed.path != "/auth"
            ):
                raise ValueError(
                    f"回调地址必须为 com.cloudflare.warp://{expected}/auth?token=..."
                )
            tokens = parse_qs(parsed.query, keep_blank_values=True).get("token", [])
            if len(tokens) != 1 or not tokens[0].strip():
                raise ValueError("回调地址中缺少唯一的 token 参数")
            return tokens[0].strip()
        # 也允许直接粘贴三段式 Access JWT
        if value.count(".") == 2 and not re.search(r"\s", value):
            return value
        raise ValueError("无法识别的 Zero Trust 凭证：请提供回调地址或 Access JWT")

    @staticmethod
    def _extract_token_from_response(response):
        """从 Access 的 302 Location、响应体或 CF_Authorization Cookie 中取 JWT。"""
        blob = (response.headers.get("Location") or "") + response.text
        match = re.search(r"token=([A-Za-z0-9._-]+)", blob)
        if match:
            return match.group(1)
        cookies = []
        try:
            cookies.extend(response.raw.headers.getlist("Set-Cookie"))
        except (AttributeError, TypeError):
            pass
        set_cookie = response.headers.get("Set-Cookie")
        if set_cookie:
            cookies.append(set_cookie)
        for cookie in cookies:
            match = re.match(r"CF_Authorization=([^;]+)", cookie)
            if match:
                return match.group(1)
        return ""

    @staticmethod
    def _jwt_expiry(token):
        """解析 Access JWT 的 exp 声明（不校验签名）；无法解析时返回 None。"""
        try:
            payload = str(token).split(".")[1]
            payload += "=" * (-len(payload) % 4)
            data = json.loads(base64.urlsafe_b64decode(payload))
            return datetime.fromtimestamp(float(data["exp"]), UTC)
        except (IndexError, KeyError, TypeError, ValueError):
            return None

    def _check_assertion_expiry(self, assertion):
        """提前拦下已过期的 Access JWT，给出可操作的提示。"""
        expiry = self._jwt_expiry(assertion)
        if expiry is not None and expiry <= datetime.now(UTC):
            raise ValueError(
                f"Access JWT 已于 {expiry.strftime('%Y-%m-%d %H:%M:%S UTC')} 过期；"
                "请重新在浏览器打开 https://<team>.cloudflareaccess.com/warp 登录，"
                "粘贴新的回调地址，或改用 Access Service Token"
                "（CF_CLIENT_ID / CF_CLIENT_SECRET）"
            )
        return assertion

    def _fetch_service_token_assertion(self, team, client_id, client_secret):
        """用 Access Service Token 换取 JWT（cfmesh 的非交互方式）。"""
        url = f"https://{team}.cloudflareaccess.com/warp"
        headers = {
            "CF-Access-Client-Id": client_id,
            "CF-Access-Client-Secret": client_secret,
            "User-Agent": ZERO_TRUST_USER_AGENT,
        }
        response = requests.get(
            url, headers=headers, allow_redirects=False, timeout=self.timeout
        )
        token = self._extract_token_from_response(response)
        if not token:
            raise ValueError(
                f"未能从 Access 响应中获取 JWT（HTTP {response.status_code}）；"
                "请确认 Service Token 有效，且 Access 应用已配置 Service Auth 策略"
            )
        return token

    def _zero_trust_assertion(self):
        """获取一次性 Access JWT：优先 --access-jwt，其次 Service Token，最后交互粘贴。"""
        team = self.normalize_zero_trust_team(self.zero_trust.team)
        raw = self.zero_trust.access_jwt.strip()
        if raw:
            return self._check_assertion_expiry(
                self._parse_zero_trust_callback(team, raw)
            )

        client_id = (
            self.zero_trust.access_client_id.strip()
            or os.environ.get("CF_CLIENT_ID", "").strip()
        )
        client_secret = (
            self.zero_trust.access_client_secret.strip()
            or os.environ.get("CF_CLIENT_SECRET", "").strip()
        )
        if client_id or client_secret:
            if not (client_id and client_secret):
                raise ValueError(
                    "使用 Access Service Token 需要同时提供 Client ID 和 Client Secret"
                )
            return self._check_assertion_expiry(
                self._fetch_service_token_assertion(team, client_id, client_secret)
            )

        login_url = f"https://{team}.cloudflareaccess.com/warp"
        print(f"[*] 请在浏览器打开并完成 Zero Trust 登录：\n    {login_url}")
        print(
            "    登录后复制浏览器跳转的 com.cloudflare.warp://.../auth?token=... "
            "回调地址（或 Access JWT）。"
        )
        try:
            raw = input("请粘贴回调地址或 Access JWT：").strip()
        except (EOFError, KeyboardInterrupt):
            raise ValueError("未提供 Zero Trust 回调，已取消") from None
        return self._check_assertion_expiry(
            self._parse_zero_trust_callback(team, raw)
        )

    @staticmethod
    def _zero_trust_headers():
        return {
            "User-Agent": ZERO_TRUST_USER_AGENT,
            "CF-Client-Version": ZERO_TRUST_CLIENT_VERSION,
            "Content-Type": "application/json; charset=UTF-8",
            "Accept": "application/json",
        }

    def _ensure_device_config(self, data, api_url, headers):
        """部分注册响应不含 config，需再用设备 token GET 一次（与 usque 一致）。"""
        if data.get("config", {}).get("peers"):
            return data
        device_id = data.get("id")
        token = data.get("token")
        if not device_id or not token:
            return data
        response = self._request_url(
            "GET",
            f"{api_url}/reg/{device_id}",
            headers={**headers, "Authorization": f"Bearer {token}"},
        )
        return response.json()

    def register_zero_trust_wireguard(self, public_key):
        """Zero Trust WireGuard 注册（POST /reg，参考 cfmesh）。"""
        assertion = self._zero_trust_assertion()
        body = {
            "key": public_key,
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "install_id": "",
            "fcm_token": "",
            "model": "PC",
            "type": "PC",
            "name": self.zero_trust.device_name.strip()
            or f"WARP-{secrets.token_hex(4)}",
            "serial_number": str(uuid.uuid4()),
            "locale": "en_US",
            "tos": self._tos(),
        }
        headers = {
            **self._zero_trust_headers(),
            "CF-Access-Jwt-Assertion": assertion,
        }
        response = self._request_url(
            "POST", f"{ZERO_TRUST_API_URL}/reg", headers=headers, json=body
        )
        data = response.json()
        return self._ensure_device_config(data, ZERO_TRUST_API_URL, headers)

    def register_zero_trust_masque(self, ec_public_key):
        """Zero Trust MASQUE 注册：先 POST 建设备，再用 Bearer 升级为 MASQUE（usque）。"""
        assertion = self._zero_trust_assertion()
        _, placeholder_public_key = self.generate_wg_keypair()
        registration = {
            "key": placeholder_public_key,
            "install_id": "",
            "fcm_token": "",
            "tos": self._tos(),
            "model": "PC",
            "serial_number": secrets.token_hex(8),
            "os_version": "",
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "locale": "en_US",
        }
        headers = {**self.headers, "CF-Access-Jwt-Assertion": assertion}
        res1 = self._request_url(
            "POST", f"{self.api_url}/reg", headers=headers, json=registration
        ).json()
        device_id = res1["id"]
        token = res1["token"]

        enrollment = {
            "key": ec_public_key,
            "key_type": "secp256r1",
            "tunnel_type": "masque",
            "name": self.zero_trust.device_name.strip()
            or f"MASQUE-{secrets.token_hex(4)}",
        }
        auth_headers = {**self.headers, "Authorization": f"Bearer {token}"}
        res2 = self._request_url(
            "PATCH",
            f"{self.api_url}/reg/{device_id}",
            headers=auth_headers,
            json=enrollment,
        ).json()
        if not res2.get("config", {}).get("peers"):
            res2 = self._request_url(
                "GET", f"{self.api_url}/reg/{device_id}", headers=auth_headers
            ).json()
        return res1, res2

    def enable_warp(self, device_id, token):
        """新注册设备默认 warp_enabled=false，必须显式启用才能建立隧道。"""
        headers = {**self.headers, "Authorization": f"Bearer {token}"}
        data = self._request(
            "PATCH", f"/reg/{device_id}", headers=headers, json={"warp_enabled": True}
        ).json()
        if not data.get("warp_enabled"):
            raise ValueError("设备未能启用 WARP（warp_enabled 仍为 false）")
        return data

    @staticmethod
    def _parse_ttl(account):
        ttl = (account or {}).get("ttl")
        if not ttl:
            return None
        try:
            return datetime.strptime(str(ttl)[:19], "%Y-%m-%dT%H:%M:%S").replace(
                tzinfo=UTC
            )
        except ValueError:
            return None

    @classmethod
    def ttl_local(cls, account):
        """把 account.ttl 转成本地时间字符串，供写入配置文件。"""
        ttl = (account or {}).get("ttl")
        expire = cls._parse_ttl(account)
        if expire is None:
            return str(ttl) if ttl else ""
        return expire.astimezone().strftime("%Y-%m-%d %H:%M:%S")

    @classmethod
    def describe_ttl(cls, account):
        """account.ttl 只在 POST /reg 响应下发，GET/PATCH 不回显，属服务端只读字段。"""
        ttl = (account or {}).get("ttl")
        if not ttl:
            return "未知（接口未返回 ttl）"
        expire = cls._parse_ttl(account)
        if expire is None:
            return str(ttl)
        days = (expire - datetime.now(UTC)).days
        return f"{ttl}（本地 {cls.ttl_local(account)}，剩余约 {days} 天）"

    def write_output(self, text):
        """写入配置前创建父目录，并备份同名旧文件，避免设备 ID/私钥被静默覆盖。"""
        path = Path(self.output_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            backup = path.with_name(path.name + ".bak")
            backup.write_bytes(path.read_bytes())
            print(f"[!] 检测到已有配置文件，已备份到 {backup}")
        path.write_text(text, encoding="utf-8")

    def register_device(self, public_key, tunnel_type="wireguard"):
        tos = (
            datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
        )
        registration = {
            "key": public_key,
            "install_id": str(uuid.uuid4()),
            "fcm_token": "",
            "tos": tos,
            "model": "PC",
            "serial_number": secrets.token_hex(8),
            "os_version": "",
            "key_type": "curve25519",
            "tunnel_type": tunnel_type,
        }
        return self._request("POST", "/reg", json=registration).json()


class MasqueConfigGenerator(CloudflareRegistrationBase):
    def __init__(self, output_file=DEFAULT_MASQUE_OUTPUT, zero_trust=None):
        super().__init__(zero_trust=zero_trust)
        # Cloudflare 默认的 MASQUE 节点公钥 (固定值)
        self.CF_ENDPOINT_PUB_KEY = (
            "-----BEGIN PUBLIC KEY-----\n"
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG\n"
            "7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==\n"
            "-----END PUBLIC KEY-----\n"
        )
        self.output_file = output_file

    def generate_keys(self):
        """生成 WireGuard 注册用的 WG 密钥和 MASQUE 用的 P-256 密钥"""
        # WireGuard Key（仅取公钥用于基础注册，私钥 MASQUE 流程不需要）
        _, wg_pub = self.generate_wg_keypair()

        # P-256 Key (MASQUE)
        ec_priv_obj = ec.generate_private_key(ec.SECP256R1())
        # usque sends the public key as ASN.1 PKIX/SubjectPublicKeyInfo DER.
        ec_pub = base64.b64encode(
            ec_priv_obj.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        ).decode()
        # 导出为 SEC1/传统 EC 私钥
        ec_priv = base64.b64encode(
            ec_priv_obj.private_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        ).decode()

        return wg_pub, ec_pub, ec_priv

    def run(self, verbose=True):
        """verbose=False 时不打印完整配置（含私钥/Token），仅提示保存路径。"""
        wg_pub, ec_pub, ec_priv = self.generate_keys()

        if self.zero_trust.enabled:
            team = self.normalize_zero_trust_team(self.zero_trust.team)
            print(f"[*] 正在通过 Cloudflare Zero Trust（{team}）注册 MASQUE 设备...")
            try:
                res1, res2 = self.register_zero_trust_masque(ec_pub)
            except (requests.RequestException, ValueError, KeyError, TypeError) as e:
                print(f"[-] Zero Trust MASQUE 注册失败: {e}")
                return False
            device_id = res2.get("id") or res1.get("id")
            token = res1.get("token", "")
            account = res2.get("account", {}) or res1.get("account", {})
            server_name = ZERO_TRUST_SNI
            print(f"[OK] Zero Trust MASQUE 设备已注册：{device_id}")
        else:
            # 1. 基础注册
            print("[*] 正在向 Cloudflare 注册新设备...")
            try:
                res1 = self.register_device(wg_pub)
            except (requests.RequestException, ValueError) as e:
                print(f"[-] 注册请求失败: {e}")
                return False

            try:
                device_id = res1["id"]
                token = res1["token"]
            except (ValueError, KeyError, TypeError) as e:
                print(f"[-] 注册响应格式无效: {e}")
                return False

            # 2. 升级到 MASQUE
            auth_headers = {**self.headers, "Authorization": f"Bearer {token}"}
            enroll_data = {
                "key": ec_pub,
                "key_type": "secp256r1",
                "tunnel_type": "masque",
                "name": f"MASQUE-{secrets.token_hex(4)}",
                "warp_enabled": True,
            }

            print("[*] 正在开启 MASQUE 协议并获取 IP 分配...")
            try:
                res2 = self._request(
                    "PATCH", f"/reg/{device_id}", headers=auth_headers, json=enroll_data
                ).json()
                if not res2.get("warp_enabled"):
                    res2 = self.enable_warp(device_id, token)
            except (requests.RequestException, ValueError) as e:
                print(f"[-] MASQUE 升级失败: {e}")
                return False

            account = res2.get("account", {})
            warp_plus = account.get("warp_plus", False)
            quota = account.get("quota", 0)
            print(
                f"[OK] WARP 已启用: {res2.get('warp_enabled')}, "
                f"Warp+ 账户: {warp_plus}, quota(配额): {quota}"
            )
            print(
                f"[OK] 账户有效期(ttl): "
                f"{self.describe_ttl(res1.get('account', {}) or account)}"
            )
            server_name = CONSUMER_MASQUE_SERVER_NAME

        try:
            peer = res2["config"]["peers"][0]
            endpoint = peer["endpoint"]
            endpoint_v4 = endpoint["v4"].rsplit(":", 1)[0]
            endpoint_v6 = endpoint["v6"]
            if endpoint_v6.startswith("[") and "]" in endpoint_v6:
                endpoint_v6 = endpoint_v6[1 : endpoint_v6.index("]")]
            elif endpoint_v6.endswith(":0"):
                endpoint_v6 = endpoint_v6[:-2]
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            print(f"[-] 注册响应缺少有效的 MASQUE 端点: {e}")
            return False

        # 3. 构造输出的格式
        # 节点公钥优先取接口返回值（CF 轮换密钥时不会失效），硬编码值仅作兜底
        endpoint_pub_key = peer.get("public_key") or self.CF_ENDPOINT_PUB_KEY
        config_output = {
            "private_key": ec_priv,
            "endpoint_v4": endpoint_v4,
            "endpoint_v6": endpoint_v6,
            "endpoint_h2_v4": endpoint_v4,
            "endpoint_h2_v6": endpoint_v6,
            "endpoint_pub_key": endpoint_pub_key,
            "server_name": server_name,
            # 本程序据此决定是否使用 Zero Trust 官方 CIDR 端点，避免误用优选文件
            "warp_mode": "zero_trust" if self.zero_trust.enabled else "consumer",
            "license": account.get("license", ""),
            "ttl": self.ttl_local(res1.get("account", {}) or account),
            "id": device_id,
            "access_token": token,
            "ipv4": res2.get("config", {})
            .get("interface", {})
            .get("addresses", {})
            .get("v4", ""),
            "ipv6": res2.get("config", {})
            .get("interface", {})
            .get("addresses", {})
            .get("v6", ""),
        }
        if self.zero_trust.enabled:
            config_output["zero_trust"] = self.zero_trust.team.strip().lower()

        config_text = json.dumps(config_output, indent=2)
        try:
            self.write_output(config_text)
        except OSError as error:
            print(f"[-] 写入配置失败: {error}")
            return False

        print("[OK] 注册成功！")
        if verbose:
            print("以下是生成的配置：\n")
            print(config_text)
        print(f"\n[!] masque 配置已保存到 {self.output_file}")
        return True


class WireGuardConfigGenerator(CloudflareRegistrationBase):
    """注册 Cloudflare WireGuard 设备并生成标准 WireGuard 配置。"""

    def __init__(self, output_file=DEFAULT_WG_OUTPUT, zero_trust=None):
        super().__init__(zero_trust=zero_trust)
        self.output_file = output_file

    @staticmethod
    def _with_prefix(address, prefix):
        address = str(address).strip()
        if not address:
            return ""
        return address if "/" in address else f"{address}/{prefix}"

    @staticmethod
    def _format_endpoint(endpoint):
        endpoint = str(endpoint).strip()
        if not endpoint:
            raise ValueError("注册响应中没有有效的 peer.endpoint")
        if endpoint.startswith("[") or ":" not in endpoint:
            return endpoint
        # IPv6 端点在 WireGuard 配置文件中需要使用方括号
        host, port = endpoint.rsplit(":", 1)
        if ":" not in host:
            return endpoint
        if "]" not in host:
            return f"[{host}]:{port}"
        return endpoint

    @staticmethod
    def _get_endpoint(endpoint_data, prefer_ip=False):
        if isinstance(endpoint_data, dict):
            fields = ("v4", "host", "v6") if prefer_ip else ("host", "v4", "v6")
            for field in fields:
                endpoint = endpoint_data.get(field)
                if endpoint:
                    return endpoint
        elif endpoint_data:
            return endpoint_data
        raise ValueError("注册响应中没有有效的 peer.endpoint")

    @classmethod
    def render_config(
        cls, response, private_key, require_client_id=True, prefer_ip=False
    ):
        config = response.get("config", {})
        interface = config.get("interface", {})
        addresses = interface.get("addresses", {})
        peers = config.get("peers", [])
        if not peers:
            raise ValueError("注册响应中没有 WireGuard peer")

        peer = peers[0]
        peer_key = peer.get("public_key") or peer.get("publicKey") or peer.get("key")
        if not peer_key:
            raise ValueError("注册响应中没有 peer 公钥")
        endpoint_data = peer.get("endpoint", {})
        endpoint = cls._format_endpoint(
            cls._get_endpoint(endpoint_data, prefer_ip=prefer_ip)
        )

        ipv4 = cls._with_prefix(addresses.get("v4", ""), 32)
        ipv6 = cls._with_prefix(addresses.get("v6", ""), 128)
        interface_addresses = ", ".join(item for item in (ipv4, ipv6) if item)
        allowed_ips = (
            peer.get("allowed_ips") or peer.get("allowedIPs") or ["0.0.0.0/0", "::/0"]
        )
        allowed_ips = ", ".join(str(item) for item in allowed_ips)
        dns = (
            interface.get("dns")
            or config.get("dns")
            or ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]
        )
        dns = (
            ", ".join(str(item) for item in dns) if isinstance(dns, list) else str(dns)
        )
        mtu = interface.get("mtu") or config.get("mtu") or 1340

        # 消费者版必须带 Reserved（由 config.client_id 解码）；
        # Zero Trust 设备可能没有 client_id，此时省略 Reserved 仍可连接。
        client_id = config.get("client_id")
        reserved = None
        if client_id:
            try:
                reserved = list(base64.b64decode(client_id, validate=True))
            except (ValueError, TypeError) as error:
                if require_client_id:
                    raise ValueError("config.client_id 不是有效的 Base64") from error
        elif require_client_id:
            raise ValueError("注册响应中没有 config.client_id")
        if require_client_id and not reserved:
            raise ValueError("config.client_id 解码后为空")

        lines = [
            "[Interface]",
            f"PrivateKey = {private_key}",
            f"Address = {interface_addresses}",
            f"DNS = {dns}",
            f"MTU = {mtu}",
            "[Peer]",
            f"PublicKey = {peer_key}",
            f"AllowedIPs = {allowed_ips}",
            f"Endpoint = {endpoint}",
        ]
        if reserved:
            lines.append(f"Reserved = {json.dumps(reserved, separators=(', ', ':'))}")
        return "\n".join(lines)

    def run(self, verbose=True):
        """verbose=False 时不打印完整配置（含私钥），仅提示保存路径。"""
        private_key, public_key = self.generate_wg_keypair()

        if self.zero_trust.enabled:
            team = self.normalize_zero_trust_team(self.zero_trust.team)
            print(f"[*] 正在通过 Cloudflare Zero Trust（{team}）注册 WireGuard 设备...")
            try:
                response_data = self.register_zero_trust_wireguard(public_key)
                account = response_data.get("account", {})
                config_text = self.render_config(
                    response_data,
                    private_key,
                    require_client_id=False,
                    prefer_ip=True,
                )
                ttl_local = self.ttl_local(account)
                if ttl_local:
                    config_text = config_text.replace(
                        "[Interface]",
                        f"[Interface]\n# 账户有效期(ttl): {ttl_local}（本地时间）",
                        1,
                    )
            except (requests.RequestException, ValueError, KeyError, TypeError) as error:
                print(f"[-] Zero Trust WireGuard 注册失败: {error}")
                return False
            print(
                f"[OK] Zero Trust WireGuard 设备已注册："
                f"{response_data.get('id', '')}"
            )
        else:
            print("[*] 正在向 Cloudflare 注册 WireGuard 设备...")
            try:
                response_data = self.register_device(public_key)
                account = response_data.get("account", {})
                self.enable_warp(response_data["id"], response_data["token"])
                print(
                    f"[OK] WARP 已启用: True, "
                    f"Warp+ 账户: {account.get('warp_plus', False)}, "
                    f"Quota(配额): {account.get('quota', 0)}"
                )
                print(f"[OK] 账户有效期(ttl): {self.describe_ttl(account)}")
                config_text = self.render_config(response_data, private_key)
                ttl_local = self.ttl_local(account)
                if ttl_local:
                    config_text = config_text.replace(
                        "[Interface]",
                        f"[Interface]\n# 账户有效期(ttl): {ttl_local}（本地时间）",
                        1,
                    )
            except (requests.RequestException, ValueError, KeyError, TypeError) as error:
                print(f"[-] WireGuard 注册失败: {error}")
                return False

            print("[OK] WireGuard 注册成功！")

        # 本程序据此决定是否使用 Zero Trust 官方 CIDR 端点，避免误用优选文件
        warp_mode = "zero_trust" if self.zero_trust.enabled else "consumer"
        config_text = f"# warp-mode: {warp_mode}\n{config_text}"

        if verbose:
            print("以下是生成的配置：\n")
            print(config_text)

        try:
            self.write_output(config_text)
        except OSError as error:
            print(f"[-] 写入配置失败: {error}")
            return False
        print(f"\n[!] WireGuard 配置已保存到 {self.output_file}")
        return True


def select_generator(input_func=input, zero_trust=None):
    """读取并校验协议选择，返回对应的生成器实例。"""
    options = {
        "1": MasqueConfigGenerator,
        "masque": MasqueConfigGenerator,
        "2": WireGuardConfigGenerator,
        "wireguard": WireGuardConfigGenerator,
        "wg": WireGuardConfigGenerator,
    }

    while True:
        try:
            choice = (
                input_func(
                    "请选择注册的协议类型 (1: masque, 2: wireguard，q: 退出，"
                    "-h 查看命令行用法): "
                )
                .strip()
                .lower()
            )
        except (EOFError, KeyboardInterrupt):
            print("\n已取消注册。")
            return None

        if choice in ("q", "quit", "exit"):
            print("已取消注册。")
            return None

        generator_class = options.get(choice)
        if generator_class is not None:
            return generator_class(zero_trust=zero_trust)

        print("输入无效，请输入 1、2、masque、wireguard 或 q。")


CANONICAL_TYPES = {
    "masque": "masque",
    "mq": "masque",
    "wireguard": "wireguard",
    "wg": "wireguard",
}

TYPE_ALIASES = {
    "masque": (MasqueConfigGenerator, DEFAULT_MASQUE_OUTPUT),
    "wireguard": (WireGuardConfigGenerator, DEFAULT_WG_OUTPUT),
}


def parse_type(value):
    key = str(value).strip().lower()
    if key not in CANONICAL_TYPES:
        raise argparse.ArgumentTypeError(
            f"不支持的协议类型 {value!r}，可选 masque、mq、wireguard、wg"
        )
    return CANONICAL_TYPES[key]


def build_parser():
    parser = argparse.ArgumentParser(
        prog=Path(sys.argv[0]).name,
        description="注册 Cloudflare WARP 设备并生成 masque / WireGuard 配置。",
        epilog=(
            "不传 --type 时进入交互菜单；传 --type 时直接注册并写入文件，"
            "适合脚本或计划任务调用。返回码 0=成功，1=失败。"
        ),
    )
    parser.add_argument(
        "--type",
        "-t",
        type=parse_type,
        metavar="masque|wireguard",
        help="协议类型（masque/mq 或 wireguard/wg），省略则进入交互菜单",
    )
    parser.add_argument(
        "--output",
        "-o",
        metavar="PATH",
        help="输出文件路径，默认 配置文件/masque-config.json 或 wg-config.conf",
    )
    parser.add_argument(
        "--show",
        action="store_true",
        help="命令行模式下同时打印完整配置（默认只提示保存路径）",
    )

    zero_trust = parser.add_argument_group(
        "Cloudflare Zero Trust（可选，不传 --team 时仍注册消费者版 WARP）"
    )
    zero_trust.add_argument(
        "--team",
        "--zero-trust",
        dest="team",
        metavar="TEAM",
        help="Zero Trust 团队名，即 <team>.cloudflareaccess.com 中的 <team>",
    )
    zero_trust.add_argument(
        "--access-client-id",
        default=None,
        metavar="ID",
        help="Access Service Token Client ID（也可用环境变量 CF_CLIENT_ID）",
    )
    zero_trust.add_argument(
        "--access-client-secret",
        default=None,
        metavar="SECRET",
        help="Access Service Token Client Secret（也可用环境变量 CF_CLIENT_SECRET）",
    )
    zero_trust.add_argument(
        "--access-jwt",
        default=None,
        metavar="URI|JWT",
        help="浏览器登录后的 com.cloudflare.warp://... 回调地址，或直接粘贴 Access JWT",
    )
    zero_trust.add_argument(
        "--device-name",
        default=None,
        metavar="NAME",
        help="Zero Trust 设备名称（默认自动生成）",
    )
    return parser


def build_zero_trust_options(parser, args):
    team = (args.team or "").strip()
    # 只有显式传入 ZT 参数才算启用；避免用户环境里恰好有 CF_CLIENT_ID
    # 等变量时，影响默认的消费者版注册流程。
    explicit = any(
        value is not None
        for value in (
            args.access_client_id,
            args.access_client_secret,
            args.access_jwt,
            args.device_name,
        )
    )
    if not team:
        if explicit:
            parser.error("使用 Zero Trust 参数时必须同时提供 --team")
        return ZeroTrustOptions()
    return ZeroTrustOptions(
        team=team,
        access_client_id=(
            args.access_client_id or os.environ.get("CF_CLIENT_ID", "") or ""
        ).strip(),
        access_client_secret=(
            args.access_client_secret or os.environ.get("CF_CLIENT_SECRET", "") or ""
        ).strip(),
        access_jwt=(args.access_jwt or "").strip(),
        device_name=(args.device_name or "").strip(),
    )


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    zero_trust = build_zero_trust_options(parser, args)

    if args.type is None:
        generator = select_generator(zero_trust=zero_trust)
        if generator is None:
            return 0
        if args.output:
            generator.output_file = Path(args.output)
        return 0 if generator.run() else 1

    generator_class, default_output = TYPE_ALIASES[args.type]
    generator = generator_class(
        output_file=Path(args.output) if args.output else default_output,
        zero_trust=zero_trust,
    )
    return 0 if generator.run(verbose=args.show) else 1


if __name__ == "__main__":
    sys.exit(main())
