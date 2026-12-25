r"""Exact SimpleCrypt + Qt QDataStream parser/serializer for Windscribe 2.26.9 EngineSettings.

Verified against Windscribe/Desktop-App tag v2.26.9:
  - Registry key: HKCU\Software\Windscribe\Windscribe2\engineSettings
  - SimpleCrypt key: 0x4572A4ACF31A31BA (src/client/client-common/types/global_consts.h)
  - SimpleCrypt format: version 0x03, flags (0x01 compression, 0x02 CRC-16 checksum, 0x04 SHA-1),
    XOR-CBC with 8-byte little-endian key parts, base64 ASCII string.
  - Qt qCompress: 4-byte big-endian uncompressed length + zlib level 9 stream.
  - Qt qChecksum: CRC-16/ISO-3309 (Qt 6.12.1 qbytearray.cpp), stored big-endian quint16.
  - EngineSettings magic: 0x7745C2AE, versionForSerialization_: 13.
"""

from __future__ import annotations

import base64
import copy
import datetime
import hashlib
import os
import secrets
import struct
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

SIMPLE_CRYPT_KEY: int = 0x4572A4ACF31A31BA
ENGINE_SETTINGS_MAGIC: int = 0x7745C2AE
ENGINE_SETTINGS_VERSION: int = 13

REGISTRY_SUBKEY: str = r"Software\Windscribe\Windscribe2"
REGISTRY_VALUE_NAME: str = "engineSettings"

PROTOCOL_TWEAKS_AUTO: int = 0
PROTOCOL_TWEAKS_ENABLED: int = 1
PROTOCOL_TWEAKS_DISABLED: int = 2

PROTOCOL_TWEAKS_NAMES: dict[int, str] = {
    PROTOCOL_TWEAKS_AUTO: "Auto",
    PROTOCOL_TWEAKS_ENABLED: "Enabled",
    PROTOCOL_TWEAKS_DISABLED: "Disabled",
}

# Exact 16-entry CRC-16/ISO-3309 nibble table from Qt 6.12.1 src/corelib/text/qbytearray.cpp
_QT_CRC16_TBL: tuple[int, ...] = (
    0x0000, 0x1081, 0x2102, 0x3183,
    0x4204, 0x5285, 0x6306, 0x7387,
    0x8408, 0x9489, 0xA50A, 0xB58B,
    0xC60C, 0xD68D, 0xE70E, 0xF78F,
)


def qt_checksum_iso3309(data: bytes) -> int:
    """Exact match for Qt 6 qChecksum(data, Qt::ChecksumIso3309)."""
    crc = 0xFFFF
    for b in data:
        crc = ((crc >> 4) & 0x0FFF) ^ _QT_CRC16_TBL[(crc ^ b) & 0x0F]
        b >>= 4
        crc = ((crc >> 4) & 0x0FFF) ^ _QT_CRC16_TBL[(crc ^ b) & 0x0F]
    return (~crc) & 0xFFFF


def qt_compress(data: bytes, level: int = 9) -> bytes:
    """Exact match for Qt qCompress(QByteArray, compressionLevel=9)."""
    if not data:
        return b"\x00\x00\x00\x00"
    return struct.pack(">I", len(data)) + zlib.compress(data, level)


def qt_uncompress(data: bytes) -> bytes:
    """Exact match for Qt qUncompress(QByteArray)."""
    if len(data) < 4:
        raise ValueError("qt_uncompress: input too short")
    expected_len = struct.unpack(">I", data[:4])[0]
    if expected_len == 0:
        return b""
    out = zlib.decompress(data[4:])
    if len(out) != expected_len:
        raise ValueError(
            f"qt_uncompress: length mismatch (expected {expected_len}, got {len(out)})"
        )
    return out


class SimpleCryptError(ValueError):
    """Raised when SimpleCrypt decryption or integrity validation fails."""


class SimpleCrypt:
    """Exact Python implementation of Windscribe's SimpleCrypt (version 3)."""

    FLAG_NONE = 0x00
    FLAG_COMPRESSION = 0x01
    FLAG_CHECKSUM = 0x02
    FLAG_HASH = 0x04

    COMPRESSION_AUTO = 0
    COMPRESSION_ALWAYS = 1
    COMPRESSION_NEVER = 2

    PROTECTION_NONE = 0
    PROTECTION_CHECKSUM = 1
    PROTECTION_HASH = 2

    def __init__(
        self,
        key: int = SIMPLE_CRYPT_KEY,
        compression_mode: int = COMPRESSION_AUTO,
        protection_mode: int = PROTECTION_CHECKSUM,
    ) -> None:
        self.key = key & 0xFFFFFFFFFFFFFFFF
        self.compression_mode = compression_mode
        self.protection_mode = protection_mode
        self._key_parts = bytes((self.key >> (8 * i)) & 0xFF for i in range(8))

    def encrypt_to_bytes(self, plaintext: bytes, *, random_byte: Optional[int] = None) -> bytes:
        ba = bytes(plaintext)
        flags = self.FLAG_NONE

        if self.compression_mode == self.COMPRESSION_ALWAYS:
            ba = qt_compress(ba, 9)
            flags |= self.FLAG_COMPRESSION
        elif self.compression_mode == self.COMPRESSION_AUTO:
            compressed = qt_compress(ba, 9)
            if len(compressed) < len(ba):
                ba = compressed
                flags |= self.FLAG_COMPRESSION

        integrity = b""
        if self.protection_mode == self.PROTECTION_CHECKSUM:
            flags |= self.FLAG_CHECKSUM
            integrity = struct.pack(">H", qt_checksum_iso3309(ba))
        elif self.protection_mode == self.PROTECTION_HASH:
            flags |= self.FLAG_HASH
            integrity = hashlib.sha1(ba).digest()

        rand_b = secrets.randbelow(256) if random_byte is None else (random_byte & 0xFF)
        buf = bytearray(bytes([rand_b]) + integrity + ba)

        last_char = 0
        key_parts = self._key_parts
        for pos in range(len(buf)):
            enc = buf[pos] ^ key_parts[pos % 8] ^ last_char
            buf[pos] = enc
            last_char = enc

        return bytes([0x03, flags]) + bytes(buf)

    def encrypt_to_string(self, plaintext: bytes, *, random_byte: Optional[int] = None) -> str:
        return base64.b64encode(self.encrypt_to_bytes(plaintext, random_byte=random_byte)).decode("ascii")

    def decrypt_to_bytes(self, cypher: bytes) -> bytes:
        if len(cypher) < 3:
            raise SimpleCryptError("Ciphertext too short")
        version = cypher[0]
        if version != 3:
            raise SimpleCryptError(f"Unsupported SimpleCrypt version: {version}")
        flags = cypher[1]

        buf = bytearray(cypher[2:])
        last_char = 0
        key_parts = self._key_parts
        for pos in range(len(buf)):
            current = buf[pos]
            buf[pos] = current ^ last_char ^ key_parts[pos % 8]
            last_char = current

        # Drop leading random byte
        ba = bytes(buf[1:])

        if flags & self.FLAG_CHECKSUM:
            if len(ba) < 2:
                raise SimpleCryptError("Missing checksum")
            stored_crc = struct.unpack(">H", ba[:2])[0]
            ba = ba[2:]
            actual_crc = qt_checksum_iso3309(ba)
            if actual_crc != stored_crc:
                raise SimpleCryptError(
                    f"Checksum mismatch (stored=0x{stored_crc:04x}, actual=0x{actual_crc:04x})"
                )
        elif flags & self.FLAG_HASH:
            if len(ba) < 20:
                raise SimpleCryptError("Missing SHA-1 hash")
            stored_hash = ba[:20]
            ba = ba[20:]
            if hashlib.sha1(ba).digest() != stored_hash:
                raise SimpleCryptError("SHA-1 integrity check failed")

        if flags & self.FLAG_COMPRESSION:
            ba = qt_uncompress(ba)

        return ba

    def decrypt_string_to_bytes(self, cypher_str: str) -> bytes:
        try:
            raw = base64.b64decode(cypher_str.encode("latin1"), validate=False)
        except Exception as exc:
            raise SimpleCryptError(f"Base64 decode failed: {exc}") from exc
        return self.decrypt_to_bytes(raw)


# ---------------------------------------------------------------------------
# Qt QDataStream BigEndian reader / writer
# ---------------------------------------------------------------------------

class QDataStreamReader:
    """Big-endian Qt QDataStream reader matching Qt 6 defaults."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def _read(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ValueError(
                f"QDataStream underflow at offset {self._pos}: need {n} bytes, have {self.remaining}"
            )
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def read_bool(self) -> bool:
        return self._read(1)[0] != 0

    def read_int32(self) -> int:
        return struct.unpack(">i", self._read(4))[0]

    def read_uint32(self) -> int:
        return struct.unpack(">I", self._read(4))[0]

    def read_qstring(self) -> Optional[str]:
        """Returns None for null QString (0xFFFFFFFF), '' for empty (0x00000000)."""
        byte_len = self.read_uint32()
        if byte_len == 0xFFFFFFFF:
            return None
        if byte_len == 0:
            return ""
        if byte_len % 2 != 0:
            raise ValueError(f"Invalid QString byte length: {byte_len}")
        raw = self._read(byte_len)
        return raw.decode("utf-16-be")

    def read_qstringlist(self) -> list[Optional[str]]:
        count = self.read_uint32()
        return [self.read_qstring() for _ in range(count)]

    def read_list(self, item_reader: Callable[[QDataStreamReader], Any]) -> list[Any]:
        count = self.read_uint32()
        return [item_reader(self) for _ in range(count)]

    def read_map(
        self,
        key_reader: Callable[[QDataStreamReader], Any],
        val_reader: Callable[[QDataStreamReader], Any],
    ) -> list[tuple[Any, Any]]:
        """Reads QMap as ordered list of (key, value) pairs to preserve exact wire order."""
        count = self.read_uint32()
        return [(key_reader(self), val_reader(self)) for _ in range(count)]


class QDataStreamWriter:
    """Big-endian Qt QDataStream writer matching Qt 6 defaults."""

    def __init__(self) -> None:
        self._buf = bytearray()

    def to_bytes(self) -> bytes:
        return bytes(self._buf)

    def write_bool(self, val: bool) -> None:
        self._buf.append(1 if val else 0)

    def write_int32(self, val: int) -> None:
        self._buf.extend(struct.pack(">i", val))

    def write_uint32(self, val: int) -> None:
        self._buf.extend(struct.pack(">I", val))

    def write_qstring(self, val: Optional[str]) -> None:
        if val is None:
            self.write_uint32(0xFFFFFFFF)
        elif val == "":
            self.write_uint32(0)
        else:
            raw = val.encode("utf-16-be")
            self.write_uint32(len(raw))
            self._buf.extend(raw)

    def write_qstringlist(self, vals: list[Optional[str]]) -> None:
        self.write_uint32(len(vals))
        for s in vals:
            self.write_qstring(s)

    def write_list(self, vals: list[Any], item_writer: Callable[[QDataStreamWriter, Any], None]) -> None:
        self.write_uint32(len(vals))
        for item in vals:
            item_writer(self, item)

    def write_map(
        self,
        entries: list[tuple[Any, Any]],
        key_writer: Callable[[QDataStreamWriter, Any], None],
        val_writer: Callable[[QDataStreamWriter, Any], None],
    ) -> None:
        self.write_uint32(len(entries))
        for k, v in entries:
            key_writer(self, k)
            val_writer(self, v)


# ---------------------------------------------------------------------------
# Nested EngineSettings types (verified against Windscribe v2.26.9)
# ---------------------------------------------------------------------------

@dataclass
class FirewallSettings:
    version: int = 1
    mode: int = 1   # FIREWALL_MODE_AUTOMATIC
    when: int = 0   # FIREWALL_WHEN_BEFORE_CONNECTION

    @classmethod
    def read(cls, r: QDataStreamReader) -> FirewallSettings:
        ver = r.read_uint32()
        if ver > 1:
            raise ValueError(f"Unsupported FirewallSettings version: {ver}")
        return cls(version=ver, mode=r.read_int32(), when=r.read_int32())

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_int32(self.mode)
        w.write_int32(self.when)


@dataclass
class ConnectionSettings:
    version: int = 1
    protocol: int = 5   # WIREGUARD
    port: int = 443
    is_automatic: bool = True

    @classmethod
    def read(cls, r: QDataStreamReader) -> ConnectionSettings:
        ver = r.read_uint32()
        if ver > 1:
            raise ValueError(f"Unsupported ConnectionSettings version: {ver}")
        return cls(
            version=ver,
            protocol=r.read_int32(),
            port=r.read_uint32(),
            is_automatic=r.read_bool(),
        )

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_int32(self.protocol)
        w.write_uint32(self.port)
        w.write_bool(self.is_automatic)


@dataclass
class ApiResolutionSettings:
    version: int = 1
    is_automatic: bool = True
    manual_address: Optional[str] = None

    @classmethod
    def read(cls, r: QDataStreamReader) -> ApiResolutionSettings:
        ver = r.read_uint32()
        if ver > 1:
            raise ValueError(f"Unsupported ApiResolutionSettings version: {ver}")
        return cls(version=ver, is_automatic=r.read_bool(), manual_address=r.read_qstring())

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_bool(self.is_automatic)
        w.write_qstring(self.manual_address)


@dataclass
class ProxySettings:
    version: int = 1
    option: int = 0
    address: Optional[str] = None
    port: int = 0
    username: Optional[str] = None
    password: Optional[str] = None

    @classmethod
    def read(cls, r: QDataStreamReader) -> ProxySettings:
        ver = r.read_uint32()
        if ver > 1:
            raise ValueError(f"Unsupported ProxySettings version: {ver}")
        return cls(
            version=ver,
            option=r.read_int32(),
            address=r.read_qstring(),
            port=r.read_uint32(),
            username=r.read_qstring(),
            password=r.read_qstring(),
        )

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_int32(self.option)
        w.write_qstring(self.address)
        w.write_uint32(self.port)
        w.write_qstring(self.username)
        w.write_qstring(self.password)


@dataclass
class PacketSize:
    version: int = 1
    is_automatic: bool = True
    mtu: int = -1

    @classmethod
    def read(cls, r: QDataStreamReader) -> PacketSize:
        ver = r.read_uint32()
        if ver > 1:
            raise ValueError(f"Unsupported PacketSize version: {ver}")
        return cls(version=ver, is_automatic=r.read_bool(), mtu=r.read_int32())

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_bool(self.is_automatic)
        w.write_int32(self.mtu)


@dataclass
class NetworkInterface:
    version: int = 2
    interface_index: int = -1
    interface_name: Optional[str] = None
    interface_guid: Optional[str] = None
    network_or_ssid: Optional[str] = None
    interface_type: int = 0
    trust_type: int = 0
    active: bool = False
    friendly_name: Optional[str] = None
    # Legacy v1 field
    legacy_requested: bool = False
    metric: int = 100
    physical_address: Optional[str] = None
    mtu: int = 1470
    # Legacy v1 trailing fields
    legacy_state: int = 0
    legacy_dw_type: int = 0
    legacy_device_name: Optional[str] = None
    legacy_connector_present: bool = False
    legacy_end_point_interface: bool = False

    @classmethod
    def read(cls, r: QDataStreamReader) -> NetworkInterface:
        ver = r.read_uint32()
        if ver > 2:
            raise ValueError(f"Unsupported NetworkInterface version: {ver}")
        obj = cls(
            version=ver,
            interface_index=r.read_int32(),
            interface_name=r.read_qstring(),
            interface_guid=r.read_qstring(),
            network_or_ssid=r.read_qstring(),
            interface_type=r.read_int32(),
            trust_type=r.read_int32(),
            active=r.read_bool(),
            friendly_name=r.read_qstring(),
        )
        if ver < 2:
            obj.legacy_requested = r.read_bool()
        obj.metric = r.read_int32()
        obj.physical_address = r.read_qstring()
        obj.mtu = r.read_int32()
        if ver < 2:
            obj.legacy_state = r.read_int32()
            obj.legacy_dw_type = r.read_int32()
            obj.legacy_device_name = r.read_qstring()
            obj.legacy_connector_present = r.read_bool()
            obj.legacy_end_point_interface = r.read_bool()
        return obj

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_int32(self.interface_index)
        w.write_qstring(self.interface_name)
        w.write_qstring(self.interface_guid)
        w.write_qstring(self.network_or_ssid)
        w.write_int32(self.interface_type)
        w.write_int32(self.trust_type)
        w.write_bool(self.active)
        w.write_qstring(self.friendly_name)
        if self.version < 2:
            w.write_bool(self.legacy_requested)
        w.write_int32(self.metric)
        w.write_qstring(self.physical_address)
        w.write_int32(self.mtu)
        if self.version < 2:
            w.write_int32(self.legacy_state)
            w.write_int32(self.legacy_dw_type)
            w.write_qstring(self.legacy_device_name)
            w.write_bool(self.legacy_connector_present)
            w.write_bool(self.legacy_end_point_interface)


@dataclass
class MacAddrSpoofing:
    version: int = 1
    is_enabled: bool = False
    mac_address: Optional[str] = None
    is_auto_rotate: bool = False
    selected_network_interface: NetworkInterface = field(default_factory=NetworkInterface)
    network_interfaces: list[NetworkInterface] = field(default_factory=list)

    @classmethod
    def read(cls, r: QDataStreamReader) -> MacAddrSpoofing:
        ver = r.read_uint32()
        if ver > 1:
            raise ValueError(f"Unsupported MacAddrSpoofing version: {ver}")
        return cls(
            version=ver,
            is_enabled=r.read_bool(),
            mac_address=r.read_qstring(),
            is_auto_rotate=r.read_bool(),
            selected_network_interface=NetworkInterface.read(r),
            network_interfaces=r.read_list(NetworkInterface.read),
        )

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_bool(self.is_enabled)
        w.write_qstring(self.mac_address)
        w.write_bool(self.is_auto_rotate)
        self.selected_network_interface.write(w)
        w.write_list(self.network_interfaces, lambda wr, item: item.write(wr))


@dataclass
class ConnectedDnsInfo:
    version: int = 3
    dns_type: int = 0
    upstream1: Optional[str] = None
    is_split_dns: bool = False
    upstream2: Optional[str] = None
    hostnames: list[Optional[str]] = field(default_factory=list)
    controld_api_key: Optional[str] = None
    controld_devices: list[tuple[Optional[str], Optional[str]]] = field(default_factory=list)

    @classmethod
    def read(cls, r: QDataStreamReader) -> ConnectedDnsInfo:
        ver = r.read_uint32()
        if ver > 3:
            raise ValueError(f"Unsupported ConnectedDnsInfo version: {ver}")
        obj = cls(version=ver, dns_type=r.read_int32(), upstream1=r.read_qstring())
        if ver >= 2:
            obj.is_split_dns = r.read_bool()
            obj.upstream2 = r.read_qstring()
            obj.hostnames = r.read_qstringlist()
        if ver >= 3:
            obj.controld_api_key = r.read_qstring()
            obj.controld_devices = r.read_list(
                lambda rd: (rd.read_qstring(), rd.read_qstring())
            )
        return obj

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_int32(self.dns_type)
        w.write_qstring(self.upstream1)
        if self.version >= 2:
            w.write_bool(self.is_split_dns)
            w.write_qstring(self.upstream2)
            w.write_qstringlist(self.hostnames)
        if self.version >= 3:
            w.write_qstring(self.controld_api_key)
            w.write_list(
                self.controld_devices,
                lambda wr, pair: (wr.write_qstring(pair[0]), wr.write_qstring(pair[1])),
            )


@dataclass
class DecoyTrafficSettings:
    version: int = 1
    enabled: bool = False
    volume: int = 0

    @classmethod
    def read(cls, r: QDataStreamReader) -> DecoyTrafficSettings:
        ver = r.read_uint32()
        if ver > 1:
            raise ValueError(f"Unsupported DecoyTrafficSettings version: {ver}")
        return cls(version=ver, enabled=r.read_bool(), volume=r.read_int32())

    def write(self, w: QDataStreamWriter) -> None:
        w.write_uint32(self.version)
        w.write_bool(self.enabled)
        w.write_int32(self.volume)


@dataclass
class EngineSettings:
    magic: int = ENGINE_SETTINGS_MAGIC
    version: int = ENGINE_SETTINGS_VERSION
    language: Optional[str] = None
    update_channel: int = 0
    legacy_ignore_ssl_errors: bool = False  # Only present if version < 12
    is_terminate_sockets: bool = True
    is_allow_lan_traffic: bool = False
    firewall_settings: FirewallSettings = field(default_factory=FirewallSettings)
    connection_settings: ConnectionSettings = field(default_factory=ConnectionSettings)
    api_resolution_settings: ApiResolutionSettings = field(default_factory=ApiResolutionSettings)
    proxy_settings: ProxySettings = field(default_factory=ProxySettings)
    packet_size: PacketSize = field(default_factory=PacketSize)
    mac_addr_spoofing: MacAddrSpoofing = field(default_factory=MacAddrSpoofing)
    dns_policy: int = 1
    tap_adapter: int = 1
    custom_ovpn_configs_path: Optional[str] = None
    is_keep_alive_enabled: bool = False
    connected_dns_info: ConnectedDnsInfo = field(default_factory=ConnectedDnsInfo)
    dns_manager: int = 0
    network_preferred_protocols: list[tuple[Optional[str], ConnectionSettings]] = field(default_factory=list)
    legacy_last_known_good: list[tuple[Optional[str], tuple[int, int]]] = field(default_factory=list)
    is_api_anti_censorship: bool = False
    decoy_traffic_settings: DecoyTrafficSettings = field(default_factory=DecoyTrafficSettings)
    amneziawg_preset: Optional[str] = None
    server_routing_method: int = 0
    protocol_tweaks_method: int = PROTOCOL_TWEAKS_AUTO
    ip_stack_egress: int = 0
    custom_sni_domain: Optional[str] = None

    @classmethod
    def from_bytes(cls, data: bytes) -> EngineSettings:
        r = QDataStreamReader(data)
        magic = r.read_uint32()
        version = r.read_int32()
        if magic != ENGINE_SETTINGS_MAGIC:
            raise ValueError(f"Invalid EngineSettings magic: 0x{magic:08X}")
        if version < 1 or version > ENGINE_SETTINGS_VERSION:
            raise ValueError(
                f"Unsupported EngineSettings version: {version}. "
                f"This tester supports versions 1 through {ENGINE_SETTINGS_VERSION} "
                f"(Windscribe Desktop 2.26.9). Refusing to modify Registry settings "
                f"so a newer or unexpected Windscribe layout cannot be corrupted."
            )

        obj = cls(magic=magic, version=version)
        obj.language = r.read_qstring()
        obj.update_channel = r.read_int32()
        if version < 12:
            obj.legacy_ignore_ssl_errors = r.read_bool()
        obj.is_terminate_sockets = r.read_bool()
        obj.is_allow_lan_traffic = r.read_bool()
        obj.firewall_settings = FirewallSettings.read(r)
        obj.connection_settings = ConnectionSettings.read(r)
        obj.api_resolution_settings = ApiResolutionSettings.read(r)
        obj.proxy_settings = ProxySettings.read(r)
        obj.packet_size = PacketSize.read(r)
        obj.mac_addr_spoofing = MacAddrSpoofing.read(r)
        obj.dns_policy = r.read_int32()
        obj.tap_adapter = r.read_int32()
        obj.custom_ovpn_configs_path = r.read_qstring()
        obj.is_keep_alive_enabled = r.read_bool()
        obj.connected_dns_info = ConnectedDnsInfo.read(r)
        obj.dns_manager = r.read_int32()

        if version >= 2:
            obj.network_preferred_protocols = r.read_map(
                lambda rd: rd.read_qstring(),
                ConnectionSettings.read,
            )
        if 3 <= version <= 6:
            obj.legacy_last_known_good = r.read_map(
                lambda rd: rd.read_qstring(),
                lambda rd: (rd.read_int32(), rd.read_uint32()),
            )
        if version >= 4:
            obj.is_api_anti_censorship = r.read_bool()
        if version >= 6:
            obj.decoy_traffic_settings = DecoyTrafficSettings.read(r)
        if version >= 8:
            obj.amneziawg_preset = r.read_qstring()
        if version >= 9:
            obj.server_routing_method = r.read_int32()
        if version >= 10:
            obj.protocol_tweaks_method = r.read_int32()
        if version >= 11:
            obj.ip_stack_egress = r.read_int32()
        if version >= 13:
            obj.custom_sni_domain = r.read_qstring()

        if r.remaining != 0:
            raise ValueError(
                f"EngineSettings trailing unread bytes: {r.remaining} (parsed {r.pos}/{len(data)})"
            )
        return obj

    def to_bytes(self, *, force_version: Optional[int] = None) -> bytes:
        ver = self.version if force_version is None else force_version
        w = QDataStreamWriter()
        w.write_uint32(self.magic)
        w.write_int32(ver)
        w.write_qstring(self.language)
        w.write_int32(self.update_channel)
        if ver < 12:
            w.write_bool(self.legacy_ignore_ssl_errors)
        w.write_bool(self.is_terminate_sockets)
        w.write_bool(self.is_allow_lan_traffic)
        self.firewall_settings.write(w)
        self.connection_settings.write(w)
        self.api_resolution_settings.write(w)
        self.proxy_settings.write(w)
        self.packet_size.write(w)
        self.mac_addr_spoofing.write(w)
        w.write_int32(self.dns_policy)
        w.write_int32(self.tap_adapter)
        w.write_qstring(self.custom_ovpn_configs_path)
        w.write_bool(self.is_keep_alive_enabled)
        self.connected_dns_info.write(w)
        w.write_int32(self.dns_manager)

        if ver >= 2:
            w.write_map(
                self.network_preferred_protocols,
                lambda wr, k: wr.write_qstring(k),
                lambda wr, v: v.write(wr),
            )
        if 3 <= ver <= 6:
            w.write_map(
                self.legacy_last_known_good,
                lambda wr, k: wr.write_qstring(k),
                lambda wr, pair: (wr.write_int32(pair[0]), wr.write_uint32(pair[1])),
            )
        if ver >= 4:
            w.write_bool(self.is_api_anti_censorship)
        if ver >= 6:
            self.decoy_traffic_settings.write(w)
        if ver >= 8:
            w.write_qstring(self.amneziawg_preset)
        if ver >= 9:
            w.write_int32(self.server_routing_method)
        if ver >= 10:
            w.write_int32(self.protocol_tweaks_method)
        if ver >= 11:
            w.write_int32(self.ip_stack_egress)
        if ver >= 13:
            w.write_qstring(self.custom_sni_domain)

        return w.to_bytes()

    @classmethod
    def from_encrypted_string(cls, encrypted: str) -> tuple[EngineSettings, bytes]:
        sc = SimpleCrypt(SIMPLE_CRYPT_KEY)
        raw = sc.decrypt_string_to_bytes(encrypted)
        return cls.from_bytes(raw), raw

    def to_encrypted_string(self, *, force_version: Optional[int] = None) -> str:
        sc = SimpleCrypt(SIMPLE_CRYPT_KEY)
        return sc.encrypt_to_string(self.to_bytes(force_version=force_version))

    def with_anti_censorship(
        self,
        *,
        circumvent_censorship: Optional[bool] = None,
        protocol_tweaks_method: Optional[int] = None,
        amneziawg_preset: Optional[str] = None,
    ) -> EngineSettings:
        """Return a deep copy with updated anti-censorship fields."""
        clone = copy.deepcopy(self)
        if clone.version < 10:
            clone.version = ENGINE_SETTINGS_VERSION
        if circumvent_censorship is not None:
            clone.is_api_anti_censorship = bool(circumvent_censorship)
        if protocol_tweaks_method is not None:
            if protocol_tweaks_method not in PROTOCOL_TWEAKS_NAMES:
                raise ValueError(f"Invalid protocolTweaksMethod: {protocol_tweaks_method}")
            clone.protocol_tweaks_method = protocol_tweaks_method
        if amneziawg_preset is not None:
            if len(amneziawg_preset) > 64 or "\x00" in amneziawg_preset:
                raise ValueError(f"Invalid amneziawgPreset: {amneziawg_preset!r}")
            clone.amneziawg_preset = amneziawg_preset
        return clone

    def safe_summary(self) -> dict[str, Any]:
        """Redacted summary suitable for logging/UI (never exposes credentials)."""
        return {
            "version": self.version,
            "isAPIAntiCensorship": self.is_api_anti_censorship,
            "protocolTweaksMethod": self.protocol_tweaks_method,
            "protocolTweaksMethodName": PROTOCOL_TWEAKS_NAMES.get(
                self.protocol_tweaks_method, f"Unknown({self.protocol_tweaks_method})"
            ),
            "amneziawgPreset": self.amneziawg_preset or "",
            "firewallMode": self.firewall_settings.mode,
            "allowLanTraffic": self.is_allow_lan_traffic,
            "customSniDomain": self.custom_sni_domain or "",
            "proxyEnabled": self.proxy_settings.option != 0,
        }


# ---------------------------------------------------------------------------
# Windows Registry I/O & Safe Backup / Restore
# ---------------------------------------------------------------------------

def _import_winreg():
    if sys.platform != "win32":
        raise RuntimeError("Windows Registry access is only available on Windows")
    import winreg
    return winreg


def read_registry_engine_settings() -> str:
    r"""Read raw encrypted engineSettings string from HKCU\Software\Windscribe\Windscribe2."""
    winreg = _import_winreg()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_SUBKEY, 0, winreg.KEY_READ) as key:
            val, reg_type = winreg.QueryValueEx(key, REGISTRY_VALUE_NAME)
    except FileNotFoundError as exc:
        raise RuntimeError(
            "Windscribe settings were not found in the Windows Registry "
            r"(HKCU\Software\Windscribe\Windscribe2\engineSettings). "
            "Install Windscribe Desktop for Windows, open it once, and log in, then try again."
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Could not read Windscribe Registry settings: {exc}") from exc
    if not isinstance(val, str) or not val:
        raise ValueError(f"Unexpected registry value type/content: {reg_type}")
    return val


def assert_safe_engine_settings_write(encrypted_value: str) -> dict[str, Any]:
    """Run an in-memory round-trip check that must pass before any Registry write.

    A future Windscribe update that changes the binary layout will fail this check,
    and the tester will refuse to write so the user's settings stay untouched.
    """
    try:
        return verify_encrypted_settings(encrypted_value)
    except Exception as exc:
        raise RuntimeError(
            "Refusing to write Windscribe engineSettings because the in-memory "
            "round-trip safety check failed. Your current Windscribe settings were "
            f"left unchanged. Details: {exc}"
        ) from exc


def write_registry_engine_settings(encrypted_value: str) -> None:
    r"""Write encrypted engineSettings string to HKCU\Software\Windscribe\Windscribe2."""
    # Never touch the Registry unless decrypt + parse + re-serialize matches exactly.
    assert_safe_engine_settings_write(encrypted_value)
    winreg = _import_winreg()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_SUBKEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, REGISTRY_VALUE_NAME, 0, winreg.REG_SZ, encrypted_value)
    except FileNotFoundError as exc:
        raise RuntimeError(
            "Windscribe Registry key was not found, so settings were not written. "
            "Install Windscribe Desktop, open it once, and log in, then try again."
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Could not write Windscribe Registry settings: {exc}") from exc


def verify_encrypted_settings(encrypted_value: str) -> dict[str, Any]:
    """Decrypt, parse, re-serialize, and assert byte-for-byte round-trip equality."""
    settings, original_raw = EngineSettings.from_encrypted_string(encrypted_value)
    reserialized_raw = settings.to_bytes()
    if reserialized_raw != original_raw:
        raise AssertionError(
            f"QDataStream round-trip mismatch! orig={len(original_raw)}B, new={len(reserialized_raw)}B"
        )
    re_encrypted = settings.to_encrypted_string()
    _, roundtrip_raw = EngineSettings.from_encrypted_string(re_encrypted)
    if roundtrip_raw != original_raw:
        raise AssertionError("SimpleCrypt re-encryption round-trip mismatch!")

    summary = settings.safe_summary()
    summary["encryptedLength"] = len(encrypted_value)
    summary["decryptedBytes"] = len(original_raw)
    summary["roundTripExactMatch"] = True
    return summary


def prepare_safe_engine_settings_update(
    current_encrypted: str,
    *,
    circumvent_censorship: Optional[bool] = None,
    protocol_tweaks_method: Optional[int] = None,
    amneziawg_preset: Optional[str] = None,
) -> tuple[str, dict[str, Any]]:
    """Verify the current blob, apply anti-censorship fields, and re-verify before write.

    Returns (new_encrypted_string, safe_summary). Raises RuntimeError if either
    round-trip check fails so callers never write an unverified blob.
    """
    assert_safe_engine_settings_write(current_encrypted)
    settings, _ = EngineSettings.from_encrypted_string(current_encrypted)
    updated = settings.with_anti_censorship(
        circumvent_censorship=circumvent_censorship,
        protocol_tweaks_method=protocol_tweaks_method,
        amneziawg_preset=amneziawg_preset,
    )
    new_encrypted = updated.to_encrypted_string()
    summary = assert_safe_engine_settings_write(new_encrypted)
    return new_encrypted, summary


class SettingsBackupManager:
    """Manages timestamped backups and a crash-safe active original backup pointer."""

    def __init__(self, backup_dir: Path | str) -> None:
        self.backup_dir = Path(backup_dir)
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.latest_original_path = self.backup_dir / "latest_original.bak"

    def has_active_original(self) -> bool:
        return self.latest_original_path.exists() and self.latest_original_path.stat().st_size > 0

    def get_active_original(self) -> Optional[str]:
        if not self.has_active_original():
            return None
        return self.latest_original_path.read_text(encoding="utf-8").strip()

    def create_backup(self, encrypted_value: str) -> Path:
        """Save timestamped backup, and save latest_original.bak ONLY if none is active."""
        # Full round-trip check so we never store a blob we could not restore safely
        assert_safe_engine_settings_write(encrypted_value)
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        snap = self.backup_dir / f"engineSettings_{ts}.bak"
        snap.write_text(encrypted_value, encoding="utf-8")
        if not self.has_active_original():
            self.latest_original_path.write_text(encrypted_value, encoding="utf-8")
        return snap

    def clear_active_original(self) -> None:
        """Remove active pointer after successful restore (timestamped snapshots remain)."""
        if self.latest_original_path.exists():
            self.latest_original_path.unlink()

    def list_backups(self) -> list[Path]:
        return sorted(self.backup_dir.glob("engineSettings_*.bak"), reverse=True)
