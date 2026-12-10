"""Register PQCARD with older Linux libccid drivers."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING
from xml.dom import minidom
from xml.parsers.expat import ExpatError

if TYPE_CHECKING:
    from xml.dom.minidom import Element, Node

PLIST_PATHS = (
    Path("/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist"),
    Path("/etc/libccid_Info.plist"),
)
USB_DEVICES = Path("/sys/bus/usb/devices")
VENDOR_ID = "2e8a"
PRODUCT_ID = "10ff"
READER_ENTRIES = {
    "ifdVendorID": "0x2E8A",
    "ifdProductID": "0x10FF",
    "ifdFriendlyName": "Pol Henarejos Pico OpenPGP",
}


def locate_plist() -> Path:
    if sys.platform != "linux":
        raise ValueError("setup-ccid is only available on Linux")
    for path in PLIST_PATHS:
        if path.is_file():
            return path.resolve(strict=True)
    raise FileNotFoundError("libccid Info.plist was not found. Install libccid first.")


def _elements(node: Node) -> list[Element]:
    return [child for child in node.childNodes if isinstance(child, minidom.Element)]


def _text(node: Element) -> str:
    return "".join(
        child.data for child in node.childNodes if isinstance(child, minidom.Text)
    )


def _reader_arrays(document: minidom.Document) -> dict[str, Element]:
    root = document.documentElement
    if root is None or root.tagName != "plist":
        raise ValueError("expected an XML plist")
    dictionaries = _elements(root)
    if len(dictionaries) != 1 or dictionaries[0].tagName != "dict":
        raise ValueError("expected a plist dictionary")
    fields = _elements(dictionaries[0])
    arrays: dict[str, Element] = {}
    for key, value in zip(fields[::2], fields[1::2], strict=True):
        if key.tagName != "key":
            raise ValueError("expected a plist dictionary key")
        name = _text(key)
        if name not in READER_ENTRIES:
            continue
        if name in arrays or value.tagName != "array":
            raise ValueError(f"expected exactly one {name} array")
        if any(
            entry.tagName != "string" or _elements(entry) for entry in _elements(value)
        ):
            raise ValueError(f"{name} must contain only strings")
        arrays[name] = value
    if arrays.keys() != READER_ENTRIES.keys():
        raise ValueError("missing libccid reader arrays")
    if len({len(_elements(array)) for array in arrays.values()}) != 1:
        raise ValueError("libccid reader arrays must have equal lengths")
    return arrays


def updated_plist(original: str) -> str:
    """Return a validated XML plist with the PQCARD reader registered."""
    try:
        # Keep the driver's comments and whitespace. minidom skips external
        # entities, and the installed driver XML has no internal DTD subset.
        document = minidom.parseString(original)  # noqa: S318
    except ExpatError as error:
        raise ValueError(f"invalid libccid Info.plist XML: {error}") from error
    if document.doctype is not None and document.doctype.internalSubset is not None:
        raise ValueError("libccid Info.plist must not contain an internal DTD subset")
    arrays = _reader_arrays(document)
    for vendor, product in zip(
        _elements(arrays["ifdVendorID"]),
        _elements(arrays["ifdProductID"]),
        strict=True,
    ):
        if (_text(vendor).strip().lower(), _text(product).strip().lower()) == (
            "0x" + VENDOR_ID,
            "0x" + PRODUCT_ID,
        ):
            return original
    for name, value in READER_ENTRIES.items():
        array = arrays[name]
        entry = document.createElement("string")
        entry.appendChild(document.createTextNode(value))
        # libccid's scanner expects each string on its own line.
        closing_indent = array.lastChild
        if isinstance(closing_indent, minidom.Text) and not closing_indent.data.strip():
            array.insertBefore(document.createTextNode("\n\t\t"), closing_indent)
            array.insertBefore(entry, closing_indent)
            if "\n" not in closing_indent.data:
                closing_indent.data = "\n\t"
        else:
            array.appendChild(document.createTextNode("\n\t\t"))
            array.appendChild(entry)
            array.appendChild(document.createTextNode("\n\t"))
    _reader_arrays(document)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + "".join(
        child.toxml() + "\n" for child in document.childNodes
    )


def _write_copy(
    path: Path, contents: str, metadata: os.stat_result, label: str
) -> Path:
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f"{path.name}.{label}.",
        delete=False,
    ) as stream:
        copy = Path(stream.name)
        try:
            stream.write(contents)
            stream.flush()
            descriptor = stream.fileno()
            owner = os.fstat(descriptor)
            if (owner.st_uid, owner.st_gid) != (metadata.st_uid, metadata.st_gid):
                os.fchown(descriptor, metadata.st_uid, metadata.st_gid)
            os.fchmod(descriptor, metadata.st_mode & 0o7777)
            os.fsync(descriptor)
        except BaseException:
            copy.unlink()
            raise
    return copy


def register(path: Path) -> Path | None:
    """Back up and atomically replace the resolved file when an edit is needed."""
    import fcntl

    # The directory inode remains stable across replacements, so concurrent
    # setup commands always read the latest contents after taking the lock.
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        with path.open(encoding="utf-8", newline="") as stream:
            original = stream.read()
            metadata = os.fstat(stream.fileno())
        updated = updated_plist(original)
        if updated == original:
            return None
        backup = _write_copy(path, original, metadata, "bak")
        replacement = _write_copy(path, updated, metadata, "tmp")
        try:
            os.fsync(directory)
            replacement.replace(path)
        finally:
            replacement.unlink(missing_ok=True)
        return backup
    finally:
        os.close(directory)


def _usb_attached() -> bool:
    for device in USB_DEVICES.iterdir():
        try:
            vendor = (device / "idVendor").read_text(encoding="ascii").strip().lower()
            product = (device / "idProduct").read_text(encoding="ascii").strip().lower()
        except (OSError, UnicodeError):
            continue
        if (vendor, product) == (VENDOR_ID, PRODUCT_ID):
            return True
    return False


def no_readers_message() -> str:
    message = "no PC/SC readers found"
    if sys.platform == "linux":
        try:
            if _usb_attached():
                path = locate_plist()
                original = path.read_bytes().decode("utf-8")
                if updated_plist(original) != original:
                    return (
                        f"{message}. USB device {VENDOR_ID}:{PRODUCT_ID} is connected "
                        f"but missing from {path}. Run pqcard setup-ccid --diff to "
                        "preview the fix, then run pqcard setup-ccid with sudo."
                    )
        except (OSError, ValueError, RuntimeError):
            # A missing or unreadable local file must not mask the PC/SC error.
            pass
    return message
