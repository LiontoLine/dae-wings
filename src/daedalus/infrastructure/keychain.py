"""Cross-platform OS credential stores (zero third-party SDK) and Quiet Hours policy.

- macOS: `Security.framework` via `ctypes` (`macos_keychain`)
- Windows: CredMan + DPAPI via `ctypes` with explicit 64-bit `argtypes`/`restype` (`windows_credman`)
- Linux: `secret-tool` passing secrets strictly over stdin, never argv/env (`linux_secret_service`)
All backends fail closed with `SecureCredentialError` when unavailable — never falling back to
plaintext files.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from daedalus.errors import DaedalusError

MAX_CREDENTIAL_BYTES = 65536


class SecureCredentialError(DaedalusError):
    code = "secure_credential_unavailable"


def _scoped_service(service: str, profile_id: str) -> str:
    base = str(service or "").strip()
    prof = str(profile_id or "default").strip() or "default"
    if prof == "default":
        return base
    return f"{base}::{prof}"


class MacOSKeychain:
    backend = "macos_keychain"

    def __init__(self, service: str, *, profile_id: str = "default"):
        self.profile_id = str(profile_id or "default").strip() or "default"
        self._base_service = str(service)
        self.service = _scoped_service(service, self.profile_id)
        self.supported = False
        if sys.platform != "darwin":
            return
        try:
            self.cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            self.sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
            signatures = {
                "CFStringCreateWithCString": (
                    [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32],
                    ctypes.c_void_p,
                ),
                "CFDataCreate": (
                    [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long],
                    ctypes.c_void_p,
                ),
                "CFDictionaryCreateMutable": (
                    [ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p],
                    ctypes.c_void_p,
                ),
                "CFDictionarySetValue": ([ctypes.c_void_p] * 3, None),
                "CFRelease": ([ctypes.c_void_p], None),
                "CFDataGetLength": ([ctypes.c_void_p], ctypes.c_long),
                "CFDataGetBytePtr": ([ctypes.c_void_p], ctypes.c_void_p),
                "CFGetTypeID": ([ctypes.c_void_p], ctypes.c_ulong),
                "CFDataGetTypeID": ([], ctypes.c_ulong),
            }
            for name, (args, result) in signatures.items():
                function = getattr(self.cf, name)
                function.argtypes, function.restype = args, result
            for name, args in {
                "SecItemAdd": [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)],
                "SecItemCopyMatching": [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)],
                "SecItemDelete": [ctypes.c_void_p],
            }.items():
                function = getattr(self.sec, name)
                function.argtypes, function.restype = args, ctypes.c_int32
            self.supported = True
        except (OSError, AttributeError):
            pass

    def _constant(self, name, library=None):
        try:
            return ctypes.c_void_p.in_dll(library or self.sec, name).value
        except ValueError:
            raise SecureCredentialError("系统钥匙串接口不可用，未保存密钥") from None

    def _status(self, status):
        if status == 0:
            return
        messages = {
            -25300: "系统钥匙串中没有此连接的凭证，请重新保存模型设置",
            -25308: "系统钥匙串已锁定或需要授权，请先解锁并允许后端访问",
            -25293: "系统钥匙串访问未获授权，请检查系统授权",
            -25291: "系统钥匙串服务不可用，未使用明文文件保存凭证",
            -25299: "系统钥匙串条目已存在，请重新保存连接",
            -128: "系统钥匙串操作已取消，模型设置未保存",
        }
        raise SecureCredentialError(messages.get(status, "系统钥匙串操作失败，请检查系统授权"), os_status=status)

    @contextmanager
    def _query(self, account: str):
        if not self.supported:
            raise SecureCredentialError("当前系统不支持此安全凭证存储，未使用明文文件替代")
        owned = []
        key_callbacks = ctypes.addressof(ctypes.c_byte.in_dll(self.cf, "kCFTypeDictionaryKeyCallBacks"))
        value_callbacks = ctypes.addressof(ctypes.c_byte.in_dll(self.cf, "kCFTypeDictionaryValueCallBacks"))
        query = self.cf.CFDictionaryCreateMutable(None, 0, key_callbacks, value_callbacks)
        if not query:
            raise SecureCredentialError("无法创建系统钥匙串请求")

        def string(text):
            value = self.cf.CFStringCreateWithCString(None, text.encode(), 0x08000100)
            if not value:
                raise SecureCredentialError("无法创建系统钥匙串请求")
            owned.append(value)
            return value

        def set_value(key, value):
            self.cf.CFDictionarySetValue(query, self._constant(key), value)

        try:
            set_value("kSecClass", self._constant("kSecClassGenericPassword"))
            set_value("kSecAttrService", string(self.service))
            set_value("kSecAttrAccount", string(account))
            # Classic login keychain, not iCloud synchronisation or a custom crypto file.
            set_value("kSecAttrSynchronizable", self._constant("kCFBooleanFalse", self.cf))
            yield query, set_value, owned
        finally:
            self.cf.CFRelease(query)
            for value in reversed(owned):
                self.cf.CFRelease(value)

    def put(self, account: str, payload: str):
        raw = payload.encode()
        if len(raw) > 65536:
            raise SecureCredentialError("凭证记录超过安全存储大小限制")
        with self._query(account) as (query, set_value, owned):
            data = self.cf.CFDataCreate(None, ctypes.c_char_p(raw), len(raw))
            if not data:
                raise SecureCredentialError("无法创建系统凭证记录")
            owned.append(data)
            set_value("kSecValueData", data)
            self._status(self.sec.SecItemAdd(query, None))

    def get(self, account: str) -> str:
        with self._query(account) as (query, set_value, _):
            set_value("kSecReturnData", self._constant("kCFBooleanTrue", self.cf))
            set_value("kSecMatchLimit", self._constant("kSecMatchLimitOne"))
            # Unattended calls must fail promptly instead of waiting for a password dialog.
            set_value("kSecUseAuthenticationUI", self._constant("kSecUseAuthenticationUIFail"))
            result = ctypes.c_void_p()
            self._status(self.sec.SecItemCopyMatching(query, ctypes.byref(result)))
            try:
                if not result.value or self.cf.CFGetTypeID(result) != self.cf.CFDataGetTypeID():
                    raise SecureCredentialError("系统凭证记录类型无效")
                length = self.cf.CFDataGetLength(result)
                if not 0 <= length <= 65536:
                    raise SecureCredentialError("系统凭证记录大小无效")
                return ctypes.string_at(self.cf.CFDataGetBytePtr(result), length).decode()
            finally:
                if result.value:
                    self.cf.CFRelease(result)

    def delete(self, account: str):
        with self._query(account) as (query, _, _):
            status = self.sec.SecItemDelete(query)
            if status != -25300:
                self._status(status)


class WindowsCredentialStore:
    """Windows Credential Manager + DPAPI via stdlib `ctypes` with explicit 64-bit signatures."""

    backend = "windows_credman"
    _CRED_TYPE_GENERIC = 1
    _CRED_PERSIST_LOCAL_MACHINE = 2
    _CRED_PERSIST_ENTERPRISE = 3
    _ERROR_NOT_FOUND = 1168

    def __init__(self, service: str, *, profile_id: str = "default") -> None:
        self.profile_id = str(profile_id or "default").strip() or "default"
        self._base_service = str(service)
        self.service = _scoped_service(service, self.profile_id)
        self.supported = False
        self._advapi32: Any = None
        self._crypt32: Any = None
        self._kernel32: Any = None
        if sys.platform != "win32":
            return
        try:
            from ctypes import wintypes

            class _DATA_BLOB(ctypes.Structure):
                _fields_ = [
                    ("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_char)),
                ]

            class _FILETIME(ctypes.Structure):
                _fields_ = [
                    ("dwLowDateTime", wintypes.DWORD),
                    ("dwHighDateTime", wintypes.DWORD),
                ]

            class _CREDENTIALW(ctypes.Structure):
                _fields_ = [
                    ("Flags", wintypes.DWORD),
                    ("Type", wintypes.DWORD),
                    ("TargetName", wintypes.LPWSTR),
                    ("Comment", wintypes.LPWSTR),
                    ("LastWritten", _FILETIME),
                    ("CredentialBlobSize", wintypes.DWORD),
                    ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
                    ("Persist", wintypes.DWORD),
                    ("AttributeCount", wintypes.DWORD),
                    ("Attributes", ctypes.c_void_p),
                    ("TargetAlias", wintypes.LPWSTR),
                    ("UserName", wintypes.LPWSTR),
                ]

            self._DATA_BLOB = _DATA_BLOB
            self._CREDENTIALW = _CREDENTIALW
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

            # Explicit argtypes/restype for 64-bit pointer safety (NB1).
            advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
            advapi32.CredWriteW.restype = wintypes.BOOL
            advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))]
            advapi32.CredReadW.restype = wintypes.BOOL
            advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
            advapi32.CredDeleteW.restype = wintypes.BOOL
            advapi32.CredFree.argtypes = [ctypes.c_void_p]
            advapi32.CredFree.restype = None

            crypt32.CryptProtectData.argtypes = [
                ctypes.POINTER(_DATA_BLOB),
                wintypes.LPCWSTR,
                ctypes.POINTER(_DATA_BLOB),
                ctypes.c_void_p,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(_DATA_BLOB),
            ]
            crypt32.CryptProtectData.restype = wintypes.BOOL
            crypt32.CryptUnprotectData.argtypes = [
                ctypes.POINTER(_DATA_BLOB),
                ctypes.POINTER(wintypes.LPWSTR),
                ctypes.POINTER(_DATA_BLOB),
                ctypes.c_void_p,
                ctypes.c_void_p,
                wintypes.DWORD,
                ctypes.POINTER(_DATA_BLOB),
            ]
            crypt32.CryptUnprotectData.restype = wintypes.BOOL

            kernel32.LocalFree.argtypes = [ctypes.c_void_p]
            kernel32.LocalFree.restype = ctypes.c_void_p

            self._advapi32 = advapi32
            self._crypt32 = crypt32
            self._kernel32 = kernel32
            self.supported = True
        except (OSError, AttributeError):
            self.supported = False

    def _target(self, account: str) -> str:
        return f"{self.service}/{account}"

    def _require_supported(self) -> None:
        if not self.supported:
            raise SecureCredentialError("Windows 凭据库不可用，未使用明文文件替代")

    def _dpapi_protect(self, raw: bytes) -> bytes:
        buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = self._DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = self._DATA_BLOB()
        ok = self._crypt32.CryptProtectData(ctypes.byref(in_blob), self.service, None, None, None, 0, ctypes.byref(out_blob))
        if not ok:
            raise SecureCredentialError("DPAPI 加密失败，未保存凭据")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)

    def _dpapi_unprotect(self, protected: bytes) -> bytes:
        buf = ctypes.create_string_buffer(protected, len(protected))
        in_blob = self._DATA_BLOB(len(protected), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
        out_blob = self._DATA_BLOB()
        ok = self._crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob))
        if not ok:
            raise SecureCredentialError("DPAPI 解密失败")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                self._kernel32.LocalFree(out_blob.pbData)

    def put(self, account: str, payload: str) -> None:
        self._require_supported()
        raw = payload.encode("utf-8")
        if len(raw) > MAX_CREDENTIAL_BYTES:
            raise SecureCredentialError("凭证记录超过安全存储大小限制")
        protected = self._dpapi_protect(raw)
        blob_buf = (ctypes.c_ubyte * len(protected)).from_buffer_copy(protected)
        cred = self._CREDENTIALW()
        cred.Type = self._CRED_TYPE_GENERIC
        cred.TargetName = self._target(account)
        cred.CredentialBlobSize = len(protected)
        cred.CredentialBlob = ctypes.cast(blob_buf, ctypes.POINTER(ctypes.c_ubyte))
        cred.Persist = self._CRED_PERSIST_LOCAL_MACHINE
        cred.UserName = account
        if not self._advapi32.CredWriteW(ctypes.byref(cred), 0):
            raise SecureCredentialError("Windows CredWriteW 失败，未保存凭据")

    def get(self, account: str) -> str:
        self._require_supported()
        cred_ptr = ctypes.POINTER(self._CREDENTIALW)()
        if not self._advapi32.CredReadW(self._target(account), self._CRED_TYPE_GENERIC, 0, ctypes.byref(cred_ptr)):
            raise SecureCredentialError("Windows 凭据库中没有此连接的凭证")
        try:
            cred = cred_ptr.contents
            protected = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize)
            return self._dpapi_unprotect(protected).decode("utf-8")
        finally:
            if cred_ptr:
                self._advapi32.CredFree(cred_ptr)

    def delete(self, account: str) -> None:
        self._require_supported()
        ok = self._advapi32.CredDeleteW(self._target(account), self._CRED_TYPE_GENERIC, 0)
        if not ok:
            err = ctypes.get_last_error()
            if err != self._ERROR_NOT_FOUND:
                raise SecureCredentialError("Windows CredDeleteW 失败", os_status=err)


class LinuxSecretServiceStore:
    """Linux Secret Service via `secret-tool` (secret strictly over stdin, never argv/env)."""

    backend = "linux_secret_service"

    def __init__(self, service: str, *, profile_id: str = "default") -> None:
        self.profile_id = str(profile_id or "default").strip() or "default"
        self._base_service = str(service)
        self.service = _scoped_service(service, self.profile_id)
        tool_path = shutil.which("secret-tool")
        self._tool_path = tool_path
        if not tool_path:
            self.supported = False
            return
        if sys.platform.startswith("linux"):
            # Headless Linux without a live D-Bus session bus must fail closed as unsupported.
            dbus_addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").strip()
            xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
            has_dbus = bool(dbus_addr) or (bool(xdg_runtime) and (Path(xdg_runtime) / "bus").exists())
            self.supported = has_dbus
        else:
            self.supported = True

    def _require_supported(self) -> str:
        if not self.supported or not self._tool_path:
            raise SecureCredentialError("Linux Secret Service (secret-tool) 不可用，未使用明文文件替代")
        return self._tool_path

    def put(self, account: str, payload: str) -> None:
        tool = self._require_supported()
        raw = payload.encode("utf-8")
        if len(raw) > MAX_CREDENTIAL_BYTES:
            raise SecureCredentialError("凭证记录超过安全存储大小限制")
        label = f"{self.service}:{account}"
        try:
            # Secret strictly travels over stdin `input=`, never argv or environment.
            proc = subprocess.run(
                [tool, "store", f"--label={label}", "service", self.service, "account", account],
                input=payload,
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as err:
            raise SecureCredentialError("secret-tool 不可用或调用失败，未使用明文文件替代") from err
        if proc.returncode != 0:
            raise SecureCredentialError("secret-tool 保存凭据失败，未使用明文文件替代", os_status=proc.returncode)

    def get(self, account: str) -> str:
        tool = self._require_supported()
        try:
            proc = subprocess.run(
                [tool, "lookup", "service", self.service, "account", account],
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as err:
            raise SecureCredentialError("secret-tool 查询失败") from err
        if proc.returncode != 0:
            raise SecureCredentialError("Linux 密钥环中没有此连接的凭证", os_status=proc.returncode)
        stdout = proc.stdout
        text = stdout.decode("utf-8") if isinstance(stdout, (bytes, bytearray)) else str(stdout or "")
        return text.rstrip("\r\n")

    def delete(self, account: str) -> None:
        tool = self._require_supported()
        try:
            proc = subprocess.run(
                [tool, "clear", "service", self.service, "account", account],
                text=True,
                encoding="utf-8",
                capture_output=True,
                timeout=10.0,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as err:
            raise SecureCredentialError("secret-tool 删除失败") from err
        if proc.returncode != 0:
            raise SecureCredentialError("secret-tool 删除凭据失败", os_status=proc.returncode)


def get_credential_store(
    service: str,
    *,
    profile_id: str = "default",
    platform_name: str | None = None,
) -> MacOSKeychain | WindowsCredentialStore | LinuxSecretServiceStore:
    """Factory returning the OS-appropriate zero-SDK credential store isolated by `profile_id`."""
    plat = (platform_name if platform_name is not None else sys.platform).lower()
    if plat in {"darwin", "macos"}:
        return MacOSKeychain(service, profile_id=profile_id)
    if plat.startswith("win"):
        return WindowsCredentialStore(service, profile_id=profile_id)
    return LinuxSecretServiceStore(service, profile_id=profile_id)


def _parse_hhmm(value: str) -> int:
    raw = str(value or "").strip()
    parts = raw.split(":")
    if len(parts) != 2:
        raise ValueError(f"invalid HH:MM time: {value!r}")
    hour, minute = int(parts[0]), int(parts[1])
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ValueError(f"HH:MM out of range: {value!r}")
    return hour * 60 + minute


@dataclass(frozen=True, slots=True)
class QuietHoursPolicy:
    """Profile-scoped Quiet Hours policy deferring non-critical notifications."""

    enabled: bool = False
    start_hhmm: str = "22:00"
    end_hhmm: str = "08:00"
    timezone: str = "UTC"
    allow_critical_override: bool = True
    profile_id: str = "default"

    def __post_init__(self) -> None:
        _parse_hhmm(self.start_hhmm)
        _parse_hhmm(self.end_hhmm)
        self._resolve_tz()

    def _resolve_tz(self) -> Any:
        tz_name = str(self.timezone or "UTC").strip() or "UTC"
        if tz_name.upper() == "UTC":
            return UTC
        try:
            return ZoneInfo(tz_name)
        except (ZoneInfoNotFoundError, ValueError, KeyError) as err:
            raise ValueError(f"invalid IANA timezone: {tz_name!r}") from err

    def is_quiet(self, now: datetime | None = None) -> bool:
        if not self.enabled:
            return False
        tz = self._resolve_tz()
        if now is None:
            local_dt = datetime.now(tz)
        elif now.tzinfo is None:
            local_dt = now.replace(tzinfo=UTC).astimezone(tz)
        else:
            local_dt = now.astimezone(tz)
        cur_min = local_dt.hour * 60 + local_dt.minute
        start_min = _parse_hhmm(self.start_hhmm)
        end_min = _parse_hhmm(self.end_hhmm)
        if start_min == end_min:
            return True
        if start_min < end_min:
            return start_min <= cur_min < end_min
        return cur_min >= start_min or cur_min < end_min

    def should_defer(self, severity: str, *, now: datetime | None = None) -> bool:
        if not self.is_quiet(now):
            return False
        sev = str(severity.value if hasattr(severity, "value") else severity).strip().lower()
        if sev in {"approval_required", "alert"} and self.allow_critical_override:
            return False
        return sev in {"info", "warning"} or not self.allow_critical_override

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.enabled),
            "start_hhmm": str(self.start_hhmm),
            "end_hhmm": str(self.end_hhmm),
            "timezone": str(self.timezone),
            "allow_critical_override": bool(self.allow_critical_override),
            "profile_id": str(self.profile_id),
        }

    @classmethod
    def from_dict(cls, data: Any) -> QuietHoursPolicy:
        mapping = dict(data or {})
        return cls(
            enabled=bool(mapping.get("enabled", False)),
            start_hhmm=str(mapping.get("start_hhmm") or "22:00"),
            end_hhmm=str(mapping.get("end_hhmm") or "08:00"),
            timezone=str(mapping.get("timezone") or "UTC"),
            allow_critical_override=bool(mapping.get("allow_critical_override", True)),
            profile_id=str(mapping.get("profile_id") or "default"),
        )
