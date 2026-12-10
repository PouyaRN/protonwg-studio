"""OS-native secure credential storage backend for Proton sessions."""

from __future__ import annotations

import base64
import binascii
import json
import zlib
from typing import Any, Optional, Union

from ._base import Keyring
from .exceptions import KeyringError as ProtonKeyringError
from .exceptions import KeyringLocked as ProtonKeyringLocked


class KeyringBackendOS(Keyring):
    """Stores Proton session payloads in the OS native Keyring (Credential Manager / Keychain / SecretService).

    Payloads are JSON-minified, zlib-compressed, and split into <= 900-char chunks so
    even large ProtonVPN session dictionaries fit comfortably inside Windows Credential
    Manager's 2,560-byte UTF-16LE credential blob limit.
    """

    SERVICE_NAME = "ProtonWG-Studio"
    CHUNK_SIZE = 900

    @classmethod
    def _get_priority(cls) -> int:
        return 100

    @classmethod
    def _validate(cls) -> bool:
        try:
            import keyring
            from keyring.backends import fail

            null_mod = None
            chainer_mod = None
            try:
                from keyring.backends import null as null_mod
            except ImportError:
                pass
            try:
                from keyring.backends import chainer as chainer_mod
            except ImportError:
                pass

            backend = keyring.get_keyring()
            if isinstance(backend, fail.Keyring):
                return False
            if null_mod is not None and isinstance(backend, null_mod.Keyring):
                return False
            if chainer_mod is not None and isinstance(backend, chainer_mod.ChainerBackend):
                if not getattr(backend, "backends", None):
                    return False
            if getattr(backend, "priority", 0) <= 0:
                return False
            return True
        except Exception:
            return False

    @classmethod
    def backend_display_name(cls) -> str:
        try:
            import keyring

            return type(keyring.get_keyring()).__name__
        except Exception:
            return "Unavailable"

    def _translate_error(self, exc: Exception) -> ProtonKeyringError:
        try:
            from keyring.errors import KeyringLocked as NativeLocked

            if isinstance(exc, NativeLocked):
                return ProtonKeyringLocked(str(exc))
        except ImportError:
            pass
        return ProtonKeyringError(str(exc))

    def _get_chunk_count_if_any(self, key: str) -> int:
        import keyring

        try:
            raw = keyring.get_password(self.SERVICE_NAME, key)
        except Exception:
            return 0
        if not raw or not raw.startswith("{"):
            return 0
        try:
            meta = json.loads(raw)
        except (ValueError, TypeError):
            return 0
        if isinstance(meta, dict) and meta.get("__chunked__"):
            try:
                return max(0, int(meta.get("n", 0)))
            except (TypeError, ValueError):
                return 0
        return 0

    def _delete_chunk_range(self, key: str, start: int, end: int) -> None:
        import keyring
        from keyring.errors import PasswordDeleteError

        for idx in range(start, end):
            try:
                keyring.delete_password(self.SERVICE_NAME, f"{key}#{idx}")
            except PasswordDeleteError:
                pass
            except Exception:
                pass

    def _get_item(self, key: str) -> Union[dict, list]:
        import keyring
        from keyring.errors import KeyringError as NativeKeyringError

        try:
            raw = keyring.get_password(self.SERVICE_NAME, key)
        except NativeKeyringError as exc:
            raise self._translate_error(exc) from exc

        if raw is None:
            raise KeyError(key)

        payload = raw
        if raw.startswith("{"):
            try:
                obj = json.loads(raw)
            except ValueError as exc:
                raise KeyError(key) from exc

            if isinstance(obj, dict) and obj.get("__chunked__"):
                try:
                    n = int(obj.get("n", 0))
                except (TypeError, ValueError) as exc:
                    raise KeyError(key) from exc
                if n <= 0:
                    raise KeyError(key)

                parts: list[str] = []
                for idx in range(n):
                    try:
                        chunk = keyring.get_password(self.SERVICE_NAME, f"{key}#{idx}")
                    except NativeKeyringError as exc:
                        raise self._translate_error(exc) from exc
                    if chunk is None:
                        raise KeyError(key)
                    parts.append(chunk)
                payload = "".join(parts)
            elif isinstance(obj, (dict, list)):
                return obj
            else:
                raise KeyError(key)

        if payload.startswith("z:"):
            try:
                compressed = base64.b64decode(payload[2:], validate=True)
                decompressed = zlib.decompress(compressed).decode("utf-8")
                obj = json.loads(decompressed)
            except (binascii.Error, zlib.error, UnicodeDecodeError, ValueError) as exc:
                raise KeyError(key) from exc
            if not isinstance(obj, (dict, list)):
                raise KeyError(key)
            return obj

        try:
            obj = json.loads(payload)
            if isinstance(obj, (dict, list)):
                return obj
        except ValueError:
            pass
        raise KeyError(key)

    def _set_item(self, key: str, value: Union[dict, list]) -> None:
        import keyring
        from keyring.errors import KeyringError as NativeKeyringError

        try:
            serialized = json.dumps(value, separators=(",", ":"))
        except TypeError as exc:
            raise ValueError(value) from exc

        compressed = zlib.compress(serialized.encode("utf-8"), 9)
        payload = "z:" + base64.b64encode(compressed).decode("ascii")

        old_chunk_count = self._get_chunk_count_if_any(key)

        try:
            if len(payload) <= self.CHUNK_SIZE:
                keyring.set_password(self.SERVICE_NAME, key, payload)
                if old_chunk_count > 0:
                    self._delete_chunk_range(key, 0, old_chunk_count)
            else:
                chunks = [
                    payload[i : i + self.CHUNK_SIZE]
                    for i in range(0, len(payload), self.CHUNK_SIZE)
                ]
                for idx, chunk in enumerate(chunks):
                    keyring.set_password(self.SERVICE_NAME, f"{key}#{idx}", chunk)
                manifest = json.dumps({"__chunked__": True, "n": len(chunks)}, separators=(",", ":"))
                keyring.set_password(self.SERVICE_NAME, key, manifest)
                if old_chunk_count > len(chunks):
                    self._delete_chunk_range(key, len(chunks), old_chunk_count)
        except NativeKeyringError as exc:
            raise self._translate_error(exc) from exc

    def _del_item(self, key: str) -> None:
        import keyring
        from keyring.errors import KeyringError as NativeKeyringError
        from keyring.errors import PasswordDeleteError

        try:
            raw = keyring.get_password(self.SERVICE_NAME, key)
        except NativeKeyringError as exc:
            raise self._translate_error(exc) from exc

        if raw is None:
            raise KeyError(key)

        chunk_count = 0
        if raw.startswith("{"):
            try:
                meta = json.loads(raw)
                if isinstance(meta, dict) and meta.get("__chunked__"):
                    chunk_count = max(0, int(meta.get("n", 0)))
            except Exception:
                chunk_count = 0

        if chunk_count > 0:
            self._delete_chunk_range(key, 0, chunk_count)

        try:
            keyring.delete_password(self.SERVICE_NAME, key)
        except PasswordDeleteError as exc:
            raise KeyError(key) from exc
        except NativeKeyringError as exc:
            raise self._translate_error(exc) from exc


def get_app_setting(name: str, default: Any = None) -> Any:
    """Read an app-level setting from the active Proton keyring backend."""
    key = f"protonwg-studio-{name}"
    try:
        kr = Keyring.get_from_factory()
        data = kr[key]
        if isinstance(data, dict) and "value" in data:
            return data["value"]
    except Exception:
        pass
    return default


def set_app_setting(name: str, value: Optional[Any]) -> None:
    """Persist or delete an app-level setting in the active Proton keyring backend."""
    key = f"protonwg-studio-{name}"
    try:
        kr = Keyring.get_from_factory()
        if value is None or value == "":
            try:
                del kr[key]
            except KeyError:
                pass
        else:
            kr[key] = {"value": value}
    except Exception:
        pass
