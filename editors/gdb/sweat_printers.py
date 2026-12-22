"""GDB Pretty-Printers for Sweat core types and standard containers.

Provides automatic GDB pretty-printing for Sweat `-g` compiled binaries:
  - String        : UTF-8 string value (ptr, len)
  - Bytes         : Byte buffer with hex + ASCII preview and byte children
  - List<T>       : Dynamic array elements, length, and capacity
  - Map<K, V>     : Live key/value entries from Sweat's open-addressed Map
  - Set<T>        : Live unique elements backed by Map<T, U8>
  - Deque<T>      : Ring-buffer elements in logical front-to-back order
  - BinaryHeap<T> : MinHeap / MaxHeap elements
  - Option<T>     : Option.none / Option.some(value)
  - Result<T, E>  : Result.ok(value) / Result.err(error)
  - Box<T>        : Reference-counted heap allocation (strong/weak counts + value)
  - Weak<T>       : Non-owning weak pointer (live value or expired status)
  - Tuple         : Positional tuple fields (_0, _1, ...)
  - Sweat enums   : Tagged enums with `<Enum>__Tag` showing only the active variant

Usage inside GDB:
  (gdb) source editors/gdb/sweat_printers.py
  (gdb) break my_fn
  (gdb) run
  (gdb) info locals
  (gdb) print my_var
"""

try:
    import gdb
    import gdb.printing
except ImportError:  # Allow offline syntax / unit import outside GDB
    gdb = None


MAX_STRING_PREVIEW = 4096
MAX_BYTES_PREVIEW = 16
MAX_CONTAINER_ITEMS = 256


def _strip_type_name(val):
    ty = val.type.strip_typedefs()
    if ty.tag:
        return ty.tag
    return str(ty)


def _has_field(val, name):
    try:
        for f in val.type.strip_typedefs().fields():
            if f.name == name:
                return True
    except Exception:
        pass
    return False


class SweatStringPrinter:
    """Pretty-printer for Sweat `String` ({ptr: U8*, len: U64})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        try:
            length = int(self.val["len"])
            ptr_addr = int(self.val["ptr"])
        except Exception as exc:
            return f"<invalid String: {exc}>"
        if length == 0 or ptr_addr == 0:
            return ""
        read_len = min(length, MAX_STRING_PREVIEW)
        try:
            raw = gdb.selected_inferior().read_memory(ptr_addr, read_len).tobytes()
            text = raw.decode("utf-8", errors="replace")
            if length > MAX_STRING_PREVIEW:
                text += f"... (+{length - MAX_STRING_PREVIEW} bytes)"
            return text
        except Exception as exc:
            return f"<unreadable String @ 0x{ptr_addr:x}, len={length}: {exc}>"

    def display_hint(self):
        return "string"


class SweatBytesPrinter:
    """Pretty-printer for Sweat `Bytes` ({ptr: U8*, len: U64, cap: U64}) with hex+ASCII preview."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        name = _strip_type_name(self.val)
        try:
            length = int(self.val["len"])
            cap = int(self.val["cap"])
            ptr_addr = int(self.val["ptr"])
        except Exception as exc:
            return f"<invalid Bytes: {exc}>"
        if length == 0 or ptr_addr == 0:
            return f"{name} (len={length}, cap={cap})"
        preview_len = min(length, MAX_BYTES_PREVIEW)
        try:
            raw = gdb.selected_inferior().read_memory(ptr_addr, preview_len).tobytes()
            hex_part = " ".join(f"{b:02x}" for b in raw)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
            suffix = "..." if length > preview_len else ""
            return f"{name} (len={length}, cap={cap}) [{hex_part}{suffix} | {ascii_part}{suffix}]"
        except Exception:
            return f"{name} (len={length}, cap={cap})"

    def children(self):
        length = int(self.val["len"])
        ptr = self.val["ptr"]
        if length == 0 or int(ptr) == 0:
            return
        limit = min(length, MAX_CONTAINER_ITEMS)
        for idx in range(limit):
            yield (f"[{idx}]", (ptr + idx).dereference())

    def display_hint(self):
        return "array"


class SweatListPrinter:
    """Pretty-printer for Sweat `List<T>` ({ptr: T*, len: U64, cap: U64})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        name = _strip_type_name(self.val)
        length = int(self.val["len"])
        cap = int(self.val["cap"])
        return f"{name} (len={length}, cap={cap})"

    def children(self):
        length = int(self.val["len"])
        ptr = self.val["ptr"]
        if length == 0 or int(ptr) == 0:
            return
        limit = min(length, MAX_CONTAINER_ITEMS)
        for idx in range(limit):
            yield (f"[{idx}]", (ptr + idx).dereference())

    def display_hint(self):
        return "array"


def _map_slots(table):
    """Yield live dense indices, including binaries with the old byte flags."""
    packed = _has_field(table, "removed")
    flags = table["removed" if packed else "alive"]
    ptr = int(flags["ptr"])
    width = 8 if packed else 1
    slots = min(int(table["keys"]["len"]), int(table["vals"]["len"]), int(flags["len"]) * width)
    remaining = min(int(table["count"]), MAX_CONTAINER_ITEMS)
    if not ptr or not remaining:
        return
    for start in range(0, slots, MAX_CONTAINER_ITEMS):
        n = min(slots - start, MAX_CONTAINER_ITEMS)
        raw = gdb.selected_inferior().read_memory(ptr + start // width, (n + width - 1) // width).tobytes()
        for i in range(n):
            live = not (raw[i // 8] & (1 << (i % 8))) if packed else raw[i] != 0
            if live:
                yield start + i
                remaining -= 1
                if not remaining:
                    return


class SweatMapPrinter:
    """Pretty-printer for Sweat `Map<K, V>`."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        name = _strip_type_name(self.val)
        count = int(self.val["count"])
        return f"{name} (len={count})"

    def children(self):
        k_ptr = self.val["keys"]["ptr"]
        v_ptr = self.val["vals"]["ptr"]
        if int(k_ptr) and int(v_ptr):
            for i, slot in enumerate(_map_slots(self.val)):
                yield (f"k{i}", (k_ptr + slot).dereference())
                yield (f"v{i}", (v_ptr + slot).dereference())

    def display_hint(self):
        return "map"


class SweatSetPrinter:
    """Pretty-printer for Sweat `Set<T>` ({inner: Map<T, U8>})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        name = _strip_type_name(self.val)
        count = int(self.val["inner"]["count"])
        return f"{name} (len={count})"

    def children(self):
        inner = self.val["inner"]
        k_ptr = inner["keys"]["ptr"]
        if int(k_ptr):
            for i, slot in enumerate(_map_slots(inner)):
                yield (f"[{i}]", (k_ptr + slot).dereference())

    def display_hint(self):
        return "array"


class SweatDequePrinter:
    """Pretty-printer for Sweat `Deque<T>` ({slots: List<Option<T>>, head: USize, size: USize})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        name = _strip_type_name(self.val)
        size = int(self.val["size"])
        return f"{name} (len={size})"

    def children(self):
        size = int(self.val["size"])
        head = int(self.val["head"])
        slots = self.val["slots"]
        cap = int(slots["len"])
        ptr = slots["ptr"]
        if size == 0 or cap == 0 or int(ptr) == 0:
            return
        limit = min(size, MAX_CONTAINER_ITEMS)
        for i in range(limit):
            slot = (ptr + ((head + i) % cap)).dereference()
            try:
                if int(slot["tag"]) != 0:
                    yield (f"[{i}]", slot["value"])
                else:
                    yield (f"[{i}]", slot)
            except Exception:
                yield (f"[{i}]", slot)

    def display_hint(self):
        return "array"


class SweatHeapPrinter:
    """Pretty-printer for Sweat `BinaryHeap<T>` / `MinHeap<T>` / `MaxHeap<T>`."""

    def __init__(self, val):
        self.val = val

    def _items(self):
        if _has_field(self.val, "items"):
            return self.val["items"]
        if _has_field(self.val, "inner"):
            inner = self.val["inner"]
            if _has_field(inner, "items"):
                return inner["items"]
            return inner
        return None

    def to_string(self):
        name = _strip_type_name(self.val)
        items = self._items()
        length = int(items["len"]) if items is not None else 0
        if _has_field(self.val, "minimum"):
            kind = "MinHeap" if int(self.val["minimum"]) != 0 else "MaxHeap"
            return f"{kind} (len={length})"
        return f"{name} (len={length})"

    def children(self):
        items = self._items()
        if items is None:
            return
        length = int(items["len"])
        ptr = items["ptr"]
        if length == 0 or int(ptr) == 0:
            return
        limit = min(length, MAX_CONTAINER_ITEMS)
        for idx in range(limit):
            yield (f"[{idx}]", (ptr + idx).dereference())

    def display_hint(self):
        return "array"


class SweatOptionPrinter:
    """Pretty-printer for Sweat `Option<T>` ({tag: U32, value: T})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        tag = int(self.val["tag"])
        if tag == 0:
            return "Option.none"
        return "Option.some"

    def children(self):
        tag = int(self.val["tag"])
        if tag != 0:
            yield ("value", self.val["value"])


class SweatResultPrinter:
    """Pretty-printer for Sweat `Result<T, E>` ({tag: U32, ok: T, err: E})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        tag = int(self.val["tag"])
        if tag == 0:
            return "Result.ok"
        return "Result.err"

    def children(self):
        tag = int(self.val["tag"])
        if tag == 0:
            yield ("ok", self.val["ok"])
        else:
            yield ("err", self.val["err"])


class SweatBoxPrinter:
    """Pretty-printer for Sweat `Box<T>` ({ctrl: BoxCtrl<T>*})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        ctrl = self.val["ctrl"]
        if int(ctrl) == 0:
            return "Box(null)"
        cb = ctrl.dereference()
        strong = int(cb["strong_rc"])
        weak = int(cb["weak_rc"])
        return f"Box(strong={strong}, weak={weak})"

    def children(self):
        ctrl = self.val["ctrl"]
        if int(ctrl) != 0:
            cb = ctrl.dereference()
            yield ("value", cb["value"])


class SweatWeakPrinter:
    """Pretty-printer for Sweat `Weak<T>` ({ctrl: BoxCtrl<T>*})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        ctrl = self.val["ctrl"]
        if int(ctrl) == 0:
            return "Weak(empty)"
        cb = ctrl.dereference()
        strong = int(cb["strong_rc"])
        weak = int(cb["weak_rc"])
        if strong == 0:
            return f"Weak(expired, weak={weak})"
        return f"Weak(strong={strong}, weak={weak})"

    def children(self):
        ctrl = self.val["ctrl"]
        if int(ctrl) != 0:
            cb = ctrl.dereference()
            if int(cb["strong_rc"]) > 0:
                yield ("value", cb["value"])


class SweatTuplePrinter:
    """Pretty-printer for Sweat `Tuple` ({_0, _1, ...})."""

    def __init__(self, val):
        self.val = val

    def to_string(self):
        fields = self.val.type.strip_typedefs().fields()
        return f"Tuple (len={len(fields)})"

    def children(self):
        for f in self.val.type.strip_typedefs().fields():
            if f.name:
                yield (f.name, self.val[f.name])


class SweatEnumPrinter:
    """Pretty-printer for Sweat tagged enums emitting `<Enum>__Tag` DWARF discriminants."""

    def __init__(self, val):
        self.val = val

    def _variant_name(self):
        raw = str(self.val["tag"])
        if "::" in raw:
            raw = raw.rsplit("::", 1)[-1]
        return raw

    def to_string(self):
        name = _strip_type_name(self.val)
        variant = self._variant_name()
        return f"{name}.{variant}"

    def children(self):
        variant = self._variant_name()
        prefix = variant + "_"
        fields = self.val.type.strip_typedefs().fields()
        for f in fields[1:]:
            if not f.name:
                continue
            if f.name == variant:
                yield ("value", self.val[f.name])
            elif f.name.startswith(prefix):
                yield (f.name[len(prefix):], self.val[f.name])


def lookup_sweat_enum(val):
    """Fallback GDB pretty-printer matcher for Sweat tagged enums."""
    if gdb is None:
        return None
    try:
        ty = val.type.strip_typedefs()
        if ty.code != gdb.TYPE_CODE_STRUCT:
            return None
        fields = ty.fields()
        if not fields or fields[0].name != "tag":
            return None
        tag_ty = fields[0].type.strip_typedefs()
        if tag_ty.code != gdb.TYPE_CODE_ENUM:
            return None
        tag_name = tag_ty.tag or str(tag_ty)
        if not tag_name.endswith("__Tag"):
            return None
        return SweatEnumPrinter(val)
    except Exception:
        return None


def build_pretty_printer():
    """Construct the Sweat RegexpCollectionPrettyPrinter."""
    pp = gdb.printing.RegexpCollectionPrettyPrinter("sweat")
    pp.add_printer("String", r"^String$", SweatStringPrinter)
    pp.add_printer("Bytes", r"^(Bytes|List<U8>)$", SweatBytesPrinter)
    pp.add_printer("List", r"^List<.*>$", SweatListPrinter)
    pp.add_printer("Map", r"^Map(<.*>)?$", SweatMapPrinter)
    pp.add_printer("Set", r"^Set(<.*>)?$", SweatSetPrinter)
    pp.add_printer("Deque", r"^Deque(<.*>)?$", SweatDequePrinter)
    pp.add_printer("Heap", r"^(BinaryHeap|MinHeap|MaxHeap)(<.*>)?$", SweatHeapPrinter)
    pp.add_printer("Option", r"^Option<.*>$", SweatOptionPrinter)
    pp.add_printer("Result", r"^Result<.*>$", SweatResultPrinter)
    pp.add_printer("Box", r"^Box<.*>$", SweatBoxPrinter)
    pp.add_printer("Weak", r"^Weak<.*>$", SweatWeakPrinter)
    pp.add_printer("Tuple", r"^Tuple$", SweatTuplePrinter)
    return pp


def register_sweat_printers(objfile=None):
    """Register Sweat pretty-printers (collections + tagged enums) with GDB."""
    if gdb is None:
        return
    gdb.printing.register_pretty_printer(objfile, build_pretty_printer(), replace=True)
    enum_pp = gdb.printing.PrettyPrinter("sweat-enums", [])
    enum_pp.__call__ = lookup_sweat_enum
    # Register enum fallback via SubPrettyPrinter-compatible callable
    target = gdb.pretty_printers if objfile is None else objfile.pretty_printers
    target[:] = [p for p in target if getattr(p, "name", None) != "sweat-enums"]

    class _EnumMatcher:
        name = "sweat-enums"
        enabled = True

        def __call__(self, val):
            if not self.enabled:
                return None
            return lookup_sweat_enum(val)

    target.append(_EnumMatcher())


if gdb is not None:
    register_sweat_printers(gdb.current_objfile())
