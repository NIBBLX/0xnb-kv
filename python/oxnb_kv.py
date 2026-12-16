import ctypes
import os
from typing import Optional


def _find_lib() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(here, "..", "build", "liboxnb_kv.so"),
        os.path.join(here, "liboxnb_kv.so"),
        "liboxnb_kv.so",
    ]
    for p in candidates:
        if os.path.exists(p):
            return os.path.abspath(p)
    raise FileNotFoundError("liboxnb_kv.so not found; build with `make lib`")


class OxnbKV:
    """Embedded zero-dependency Python SDK for 0xNB-KV."""

    def __init__(self, num_shards: int = 4, max_memory_bytes: int = 0, data_dir: str = ""):
        self._lib = ctypes.CDLL(_find_lib())
        self._lib.oxnb_kv_create.argtypes = [ctypes.c_uint32, ctypes.c_uint64, ctypes.c_char_p]
        self._lib.oxnb_kv_create.restype = ctypes.c_void_p
        self._lib.oxnb_kv_destroy.argtypes = [ctypes.c_void_p]
        self._lib.oxnb_kv_set.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int64,
        ]
        self._lib.oxnb_kv_set.restype = ctypes.c_int
        self._lib.oxnb_kv_get.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t,
        ]
        self._lib.oxnb_kv_get.restype = ctypes.c_int64
        self._lib.oxnb_kv_del.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
        self._lib.oxnb_kv_del.restype = ctypes.c_int
        self._lib.oxnb_kv_dbsize.argtypes = [ctypes.c_void_p]
        self._lib.oxnb_kv_dbsize.restype = ctypes.c_uint64
        self._lib.oxnb_kv_memory_bytes.argtypes = [ctypes.c_void_p]
        self._lib.oxnb_kv_memory_bytes.restype = ctypes.c_uint64
        self._lib.oxnb_kv_save.argtypes = [ctypes.c_void_p]
        self._lib.oxnb_kv_save.restype = ctypes.c_int

        dd = data_dir.encode("utf-8") if data_dir else b""
        self._h = self._lib.oxnb_kv_create(num_shards, max_memory_bytes, dd)
        if not self._h:
            raise MemoryError("Failed to create OxnbKV engine")
        self._buf = ctypes.create_string_buffer(65536)

    def __del__(self):
        if getattr(self, "_h", None):
            self._lib.oxnb_kv_destroy(self._h)
            self._h = None

    def set(self, key: bytes | str, val: bytes | str, ttl_ms: int = -1) -> bool:
        kb = key.encode("utf-8") if isinstance(key, str) else key
        vb = val.encode("utf-8") if isinstance(val, str) else val
        return bool(self._lib.oxnb_kv_set(self._h, kb, len(kb), vb, len(vb), ttl_ms))

    def get(self, key: bytes | str) -> Optional[bytes]:
        kb = key.encode("utf-8") if isinstance(key, str) else key
        n = self._lib.oxnb_kv_get(self._h, kb, len(kb), self._buf, len(self._buf))
        if n < 0:
            return None
        if n <= len(self._buf):
            return self._buf.raw[:n]
        big = ctypes.create_string_buffer(n)
        self._lib.oxnb_kv_get(self._h, kb, len(kb), big, n)
        return big.raw[:n]

    def delete(self, key: bytes | str) -> bool:
        kb = key.encode("utf-8") if isinstance(key, str) else key
        return bool(self._lib.oxnb_kv_del(self._h, kb, len(kb)))

    def dbsize(self) -> int:
        return int(self._lib.oxnb_kv_dbsize(self._h))

    def memory_bytes(self) -> int:
        return int(self._lib.oxnb_kv_memory_bytes(self._h))

    def save(self) -> bool:
        return bool(self._lib.oxnb_kv_save(self._h))
