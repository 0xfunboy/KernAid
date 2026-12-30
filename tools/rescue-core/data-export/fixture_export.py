"""Disposable synthetic USTAR images only. No path, mount, device or shell API."""
from dataclasses import dataclass, field, replace
from hashlib import sha256
from io import BytesIO
from threading import Lock
from uuid import UUID, uuid4
import errno
import json
import tarfile
import unicodedata


MAX_IMAGE = 16 << 20
MAX_ITEMS = 2048
BLOCK = tarfile.BLOCKSIZE
RECORD = tarfile.RECORDSIZE
MANIFEST = "KA-LAB-MANIFEST.json"
FOLDERS = frozenset("desktop documents downloads pictures music videos".split())
TYPES = {
    "pdf": "pdf",
    "foto": "jpg jpeg png heic heif webp bmp gif tif tiff dng cr2 nef arw",
    "video": "mp4 mov avi mkv webm m4v mts 3gp",
    "documenti": "doc docx xls xlsx ppt pptx odt ods odp rtf txt csv",
    "audio": "mp3 wav aac flac m4a ogg wma",
    "archivi": "zip rar 7z tar gz",
    "posta": "pst mbox eml msg",
}
_BY_EXT = {ext: group for group, values in TYPES.items() for ext in values.split()}
_DEVICES = {"nul", "con", "aux", "prn", "conin$", "conout$"} | {
    f"{p}{i}" for p in ("com", "lpt") for i in range(10)
}


class Stop(Exception):
    """Fixed reason only. Never include a path or observed text in the message."""


@dataclass(frozen=True)
class Image:
    parent: UUID
    payload: bytes = field(repr=False)
    capacity: int = MAX_IMAGE

    def __post_init__(self):
        if (type(self.parent) is not UUID or not self.parent.int or
                type(self.payload) is not bytes or type(self.capacity) is not int or
                not RECORD <= len(self.payload) <= self.capacity <= MAX_IMAGE):
            raise Stop("invalid-image")

    @classmethod
    def blank(cls, capacity=MAX_IMAGE):
        return cls(uuid4(), bytes(RECORD), capacity)


@dataclass(frozen=True)
class File:
    name: str = field(repr=False)
    group: str
    size: int
    digest: str = field(repr=False)


@dataclass(frozen=True)
class Plan:
    source: UUID
    target: UUID
    source_sha256: str
    before_sha256: str
    capacity: int
    required: int
    categories: tuple[str, ...]
    selected: tuple[File, ...] = field(repr=False)
    excluded: int
    risk: str = "Partial export, disclosure, destination collision"
    precondition: str = "Distinct synthetic parents, unchanged input and empty target, exact review"
    backup: str = "Retain the complete immutable destination preimage and source"
    validation: str = "Reparse the candidate, compare all paths, sizes and SHA-256 digests with the plan"
    rollback: str = "Discard staging or return the retained preimage only for an exact verified result"


@dataclass(frozen=True)
class Receipt:
    files: int
    logical_bytes: int
    image_sha256: str


def _digest(data):
    return sha256(data).hexdigest()


def _align(n, unit):
    return ((n + unit - 1) // unit) * unit


def _parts(name):
    parts = name.split("/")
    if len(parts) > 26 or len(name.encode("utf-8")) > 240:
        raise Stop("unsafe-name")
    for p in parts:
        if (not p or p[-1] in ". " or p != unicodedata.normalize("NFKC", p)
                or any(c in '<>:"\\|?*' or unicodedata.category(c).startswith("C") for c in p)
                or p.split(".", 1)[0].rstrip(" ").casefold() in _DEVICES):
            raise Stop("unsafe-name")
    return parts


def _claim(parts, directory, seen):
    """Model Windows case-insensitivity for each prefix, including implicit parents."""
    prefix = []
    for pos, part in enumerate(parts):
        prefix.append(part.casefold())
        key = tuple(prefix)
        last = pos == len(parts) - 1
        is_dir = not last or directory
        prior = seen.get(key)
        if prior and (prior[:2] != (part, is_dir) or last and prior[2]):
            raise Stop("collision")
        seen[key] = (part, is_dir, last or bool(prior and prior[2]))


def _header(name, size, kind=tarfile.REGTYPE):
    item = tarfile.TarInfo(name)
    item.size = size
    item.type = kind
    try:
        return item.tobuf(format=tarfile.USTAR_FORMAT, encoding="utf-8", errors="strict")
    except (ValueError, tarfile.TarError):
        raise Stop("invalid-header") from None


def _read(blob):
    # Fixed USTAR dialect only. Do not follow links, parse extension records,
    # decompress archives, or pass archive paths to the host filesystem.
    files, seen = {}, {}
    at = 0
    for _ in range(MAX_ITEMS + 1):
        block = blob[at:at + BLOCK]
        if block == bytes(BLOCK):
            if len(blob) != _align(at + 2 * BLOCK, RECORD) or any(memoryview(blob)[at:]):
                raise Stop("invalid-trailer")
            return files
        if len(block) != BLOCK:
            raise Stop("truncated")
        try:
            item = tarfile.TarInfo.frombuf(block, "utf-8", "strict")
        except (tarfile.TarError, ValueError, OverflowError):
            raise Stop("invalid-header") from None
        if item.type not in (tarfile.REGTYPE, tarfile.DIRTYPE) or item.linkname:
            raise Stop("link-or-special")
        if (item.size < 0 or item.size > MAX_IMAGE or (item.isdir() and item.size)
                or block != _header(item.name, item.size, item.type)):
            raise Stop("invalid-header")
        _claim(_parts(item.name), item.isdir(), seen)
        at += BLOCK
        end = at + item.size
        padded = _align(end, BLOCK)
        if padded > len(blob) or any(blob[end:padded]):
            raise Stop("truncated")
        if not item.isdir():
            files[item.name] = memoryview(blob)[at:end]
        at = padded
    raise Stop("too-many-items")


def _category(name):
    parts = name.casefold().split("/")
    if (len(parts) < 4 or parts[0] != "users" or parts[2] not in FOLDERS
            or parts[1] in {"default", "default user", "defaultuser0", "all users"}
            or any(p.startswith(".") for p in parts) or "." not in parts[-1]):
        return None
    return _BY_EXT.get(parts[-1].rsplit(".", 1)[1])


def _manifest(selected):
    records = [{"name": f.name, "group": f.group, "bytes": f.size, "sha256": f.digest}
               for f in selected]
    return json.dumps({"schema": "kernaid.synthetic-export.v1", "files": records},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _plan(source, target, categories):
    if type(source) is not Image or type(target) is not Image or source.parent == target.parent:
        raise Stop("wrong-parent")
    if (type(categories) is not tuple or not categories or
            any(type(g) is not str or g not in TYPES for g in categories)
            or len(set(categories)) != len(categories)):
        raise Stop("scope")
    files = _read(source.payload)
    _read(target.payload)
    if target.payload != bytes(RECORD):
        raise Stop("destination-occupied")
    selected = tuple(File(name, group, len(data), _digest(data))
                     for name, data in sorted(files.items())
                     if (group := _category(name)) in categories)
    if not selected:
        raise Stop("empty-selection")
    if len(selected) + 1 > MAX_ITEMS:
        raise Stop("too-many-items")
    sizes = [f.size for f in selected] + [len(_manifest(selected))]
    required = _align(sum(BLOCK + _align(n, BLOCK) for n in sizes) + 2 * BLOCK, RECORD)
    if required > target.capacity:
        raise Stop("no-space")
    return Plan(source.parent, target.parent, _digest(source.payload), _digest(target.payload),
                target.capacity, required, tuple(sorted(categories)), selected,
                len(files) - len(selected))


def _write(stage, data, capacity):
    if stage.tell() + len(data) > capacity:
        raise OSError(errno.ENOSPC, "capacity")
    if stage.write(data) != len(data):
        raise Stop("short-write")


def _stage(plan, source):
    files = _read(source.payload)
    with BytesIO() as pending:
        for name in [f.name for f in plan.selected] + [MANIFEST]:
            payload = _manifest(plan.selected) if name == MANIFEST else files[name]
            _write(pending, _header(name, len(payload)), plan.capacity)
            for i in range(0, len(payload), 65536):
                _write(pending, payload[i:i + 65536], plan.capacity)
            _write(pending, bytes((-len(payload)) % BLOCK), plan.capacity)
        _write(pending, bytes(plan.required - pending.tell()), plan.capacity)
        return Image(plan.target, pending.getvalue(), plan.capacity)


def verify(plan, image):
    if (type(image) is not Image or image.parent != plan.target
            or image.capacity != plan.capacity or len(image.payload) != plan.required):
        raise Stop("wrong-output")
    actual = _read(image.payload)
    if (tuple(actual) != tuple(f.name for f in plan.selected) + (MANIFEST,)
            or actual[MANIFEST] != _manifest(plan.selected)):
        raise Stop("manifest-mismatch")
    for f in plan.selected:
        data = actual[f.name]
        if len(data) != f.size or _digest(data) != f.digest:
            raise Stop("digest-mismatch")
    return Receipt(len(plan.selected), sum(f.size for f in plan.selected), _digest(image.payload))


class Trial:
    """One local synthetic review and exactly one attempt. No production authorization."""

    def __init__(self, source, target, categories):
        self._plan = _plan(source, target, categories)
        self._before = target
        self._source = source
        self._guard = Lock()
        self._state = "prepared"
        self._receipt = None

    @property
    def review(self):
        return self._plan

    @property
    def state(self):
        return self._state

    def apply(self, approved, source, target):
        with self._guard:
            if self._state != "prepared":
                raise Stop("spent")
            self._state = "pending"
            try:
                if (approved is not self._plan or source != self._source or target != self._before
                        or _plan(source, target, self._plan.categories) != self._plan):
                    raise Stop("changed")
                candidate = _stage(self._plan, source)
                self._receipt = verify(self._plan, candidate)
                self._state = "verified"
                return candidate, self._receipt
            except OSError as exc:
                raise Stop("no-space" if exc.errno == errno.ENOSPC else "write-failed") from None
            finally:
                if self._state == "pending":
                    self._state = "aborted"

    def rollback(self, current):
        with self._guard:
            if (self._state != "verified" or verify(self._plan, current) != self._receipt
                    or _digest(self._before.payload) != self._plan.before_sha256):
                raise Stop("not-owned")
            self._state = "rolled-back"
            return self._before
