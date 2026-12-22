"""LLDB Summary & Synthetic Children Providers for Sweat.

Provides rich LLDB formatting for Sweat `-g` binaries:
  - String        : UTF-8 string value (ptr, len)
  - Bytes         : Length, capacity, hex + ASCII preview, and byte children
  - List<T>       : Length, capacity, and indexed elements
  - Map<K, V>     : Live key/value entries from Sweat's open-addressed Map
  - Set<T>        : Live elements backed by Map<T, U8>
  - Deque<T>      : Ring-buffer elements in logical order
  - BinaryHeap<T> : MinHeap / MaxHeap elements
  - Option<T>     : Option.none / Option.some(value)
  - Result<T, E>  : Result.ok(value) / Result.err(error)
  - Box<T>        : Strong/weak refcounts + inner value
  - Weak<T>       : Live value or expired status
  - Tuple         : Positional fields (_0, _1, ...)
  - Sweat enums   : Tagged enums with `<Enum>__Tag` showing only the active variant

Usage inside LLDB:
  (lldb) command script import editors/lldb/sweat_lldb.py
  (lldb) b my_fn
  (lldb) run
  (lldb) frame variable
"""

try:
    import lldb
except ImportError:  # Allow offline import / unit verification outside LLDB
    lldb = None


MAX_STRING_PREVIEW = 4096
MAX_BYTES_PREVIEW = 16
MAX_CONTAINER_ITEMS = 256


def _non_synth(valobj):
    try:
        return valobj.GetNonSyntheticValue()
    except Exception:
        return valobj


def _read_bytes(valobj, ptr_addr, length):
    if length <= 0 or ptr_addr == 0:
        return b""
    err = lldb.SBError()
    data = valobj.GetProcess().ReadMemory(ptr_addr, length, err)
    if err.Fail() or data is None:
        return None
    return data


def sweat_string_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    length = v.GetChildMemberWithName("len").GetValueAsUnsigned(0)
    ptr_addr = v.GetChildMemberWithName("ptr").GetValueAsUnsigned(0)
    if length == 0 or ptr_addr == 0:
        return '""'
    read_len = min(length, MAX_STRING_PREVIEW)
    raw = _read_bytes(v, ptr_addr, read_len)
    if raw is None:
        return f"<unreadable String @ 0x{ptr_addr:x}, len={length}>"
    text = raw.decode("utf-8", errors="replace")
    if length > MAX_STRING_PREVIEW:
        text += f"... (+{length - MAX_STRING_PREVIEW} bytes)"
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{escaped}"'


def sweat_bytes_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    length = v.GetChildMemberWithName("len").GetValueAsUnsigned(0)
    cap = v.GetChildMemberWithName("cap").GetValueAsUnsigned(0)
    ptr_addr = v.GetChildMemberWithName("ptr").GetValueAsUnsigned(0)
    if length == 0 or ptr_addr == 0:
        return f"Bytes (len={length}, cap={cap})"
    preview_len = min(length, MAX_BYTES_PREVIEW)
    raw = _read_bytes(v, ptr_addr, preview_len)
    if raw is None:
        return f"Bytes (len={length}, cap={cap})"
    hex_part = " ".join(f"{b:02x}" for b in raw)
    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
    suffix = "..." if length > preview_len else ""
    return f"Bytes (len={length}, cap={cap}) [{hex_part}{suffix} | {ascii_part}{suffix}]"


def sweat_list_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    length = v.GetChildMemberWithName("len").GetValueAsUnsigned(0)
    cap = v.GetChildMemberWithName("cap").GetValueAsUnsigned(0)
    return f"len={length}, cap={cap}"


class SweatListSynthProvider:
    """Synthetic children provider for `List<T>` and `Bytes`."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.ptr = None
        self.elem_type = None
        self.elem_size = 0
        self.length = 0
        self.update()

    def num_children(self):
        return min(self.length, MAX_CONTAINER_ITEMS)

    def get_child_index(self, name):
        try:
            return int(name.lstrip("[").rstrip("]"))
        except Exception:
            return -1

    def get_child_at_index(self, index):
        if index < 0 or index >= self.num_children() or self.ptr is None or self.elem_size == 0:
            return None
        offset = index * self.elem_size
        return self.ptr.CreateChildAtOffset(f"[{index}]", offset, self.elem_type)

    def update(self):
        v = _non_synth(self.valobj)
        self.ptr = v.GetChildMemberWithName("ptr")
        self.length = v.GetChildMemberWithName("len").GetValueAsUnsigned(0)
        if self.ptr and self.ptr.IsValid():
            self.elem_type = self.ptr.GetType().GetPointeeType()
            self.elem_size = self.elem_type.GetByteSize()
        else:
            self.elem_type = None
            self.elem_size = 0
        return False


def sweat_map_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    count = v.GetChildMemberWithName("count").GetValueAsUnsigned(0)
    return f"len={count}"


def _map_slots(table, total):
    """Yield live dense indices, including binaries with the old byte flags."""
    flags = table.GetChildMemberWithName("removed")
    packed = flags.IsValid()
    if not packed:
        flags = table.GetChildMemberWithName("alive")
    flags = _non_synth(flags)
    ptr = flags.GetChildMemberWithName("ptr").GetValueAsUnsigned(0)
    width = 8 if packed else 1
    slots = min(total, flags.GetChildMemberWithName("len").GetValueAsUnsigned(0) * width)
    remaining = min(table.GetChildMemberWithName("count").GetValueAsUnsigned(0), MAX_CONTAINER_ITEMS)
    if not ptr or not remaining:
        return
    for start in range(0, slots, MAX_CONTAINER_ITEMS):
        n = min(slots - start, MAX_CONTAINER_ITEMS)
        size = (n + width - 1) // width
        raw = _read_bytes(table, ptr + start // width, size)
        if not raw or len(raw) < size:
            return
        for i in range(n):
            live = not (raw[i // 8] & (1 << (i % 8))) if packed else raw[i] != 0
            if live:
                yield start + i
                remaining -= 1
                if not remaining:
                    return


class SweatMapSynthProvider:
    """Synthetic children provider for Sweat `Map<K, V>`."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.entries = []
        self.update()

    def num_children(self):
        return len(self.entries)

    def get_child_index(self, name):
        try:
            return int(name.lstrip("[").rstrip("]"))
        except Exception:
            return -1

    def get_child_at_index(self, index):
        if 0 <= index < len(self.entries):
            return self.entries[index]
        return None

    def update(self):
        self.entries = []
        v = _non_synth(self.valobj)
        keys = _non_synth(v.GetChildMemberWithName("keys"))
        vals = _non_synth(v.GetChildMemberWithName("vals"))
        total = min(keys.GetChildMemberWithName("len").GetValueAsUnsigned(0),
                    vals.GetChildMemberWithName("len").GetValueAsUnsigned(0))
        k_ptr = keys.GetChildMemberWithName("ptr")
        v_ptr = vals.GetChildMemberWithName("ptr")
        if not total or not k_ptr.GetValueAsUnsigned(0) or not v_ptr.GetValueAsUnsigned(0):
            return False
        k_ty = k_ptr.GetType().GetPointeeType()
        v_ty = v_ptr.GetType().GetPointeeType()
        for i, slot in enumerate(_map_slots(v, total)):
            self.entries.append(k_ptr.CreateChildAtOffset(f"key[{i}]", slot * k_ty.GetByteSize(), k_ty))
            self.entries.append(v_ptr.CreateChildAtOffset(f"val[{i}]", slot * v_ty.GetByteSize(), v_ty))
        return False


def sweat_set_summary(valobj, _internal_dict):
    return sweat_map_summary(_non_synth(valobj).GetChildMemberWithName("inner"), _internal_dict)


class SweatSetSynthProvider:
    """Synthetic children provider for Sweat `Set<T>`."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.items = []
        self.update()

    def num_children(self):
        return len(self.items)

    def get_child_at_index(self, index):
        if 0 <= index < len(self.items):
            return self.items[index]
        return None

    def update(self):
        self.items = []
        v = _non_synth(self.valobj)
        inner = _non_synth(v.GetChildMemberWithName("inner"))
        keys = _non_synth(inner.GetChildMemberWithName("keys"))
        total = keys.GetChildMemberWithName("len").GetValueAsUnsigned(0)
        k_ptr = keys.GetChildMemberWithName("ptr")
        if not total or not k_ptr.GetValueAsUnsigned(0):
            return False
        k_ty = k_ptr.GetType().GetPointeeType()
        for i, slot in enumerate(_map_slots(inner, total)):
            self.items.append(k_ptr.CreateChildAtOffset(f"[{i}]", slot * k_ty.GetByteSize(), k_ty))
        return False


def sweat_deque_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    size = v.GetChildMemberWithName("size").GetValueAsUnsigned(0)
    return f"len={size}"


class SweatDequeSynthProvider:
    """Synthetic children provider for Sweat `Deque<T>`."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.items = []
        self.update()

    def num_children(self):
        return len(self.items)

    def get_child_at_index(self, index):
        if 0 <= index < len(self.items):
            return self.items[index]
        return None

    def update(self):
        self.items = []
        v = _non_synth(self.valobj)
        size = v.GetChildMemberWithName("size").GetValueAsUnsigned(0)
        head = v.GetChildMemberWithName("head").GetValueAsUnsigned(0)
        slots = v.GetChildMemberWithName("slots")
        cap = slots.GetChildMemberWithName("len").GetValueAsUnsigned(0)
        ptr = slots.GetChildMemberWithName("ptr")
        if size == 0 or cap == 0 or ptr.GetValueAsUnsigned(0) == 0:
            return False
        slot_ty = ptr.GetType().GetPointeeType()
        slot_sz = slot_ty.GetByteSize()
        for i in range(min(size, MAX_CONTAINER_ITEMS)):
            slot = ptr.CreateChildAtOffset(f"[{i}]", ((head + i) % cap) * slot_sz, slot_ty)
            val = slot.GetChildMemberWithName("value")
            if val.IsValid():
                self.items.append(val.Clone(f"[{i}]") if hasattr(val, "Clone") else val)
            else:
                self.items.append(slot)
        return False


def sweat_heap_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    items = v.GetChildMemberWithName("items")
    length = items.GetChildMemberWithName("len").GetValueAsUnsigned(0) if items.IsValid() else 0
    min_f = v.GetChildMemberWithName("minimum")
    if min_f.IsValid():
        kind = "MinHeap" if min_f.GetValueAsUnsigned(0) != 0 else "MaxHeap"
        return f"{kind} (len={length})"
    return f"len={length}"


class SweatHeapSynthProvider:
    """Synthetic children provider for Sweat `BinaryHeap<T>` / `MinHeap<T>` / `MaxHeap<T>`."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.list_prov = None
        self.update()

    def num_children(self):
        return self.list_prov.num_children() if self.list_prov else 0

    def get_child_at_index(self, index):
        return self.list_prov.get_child_at_index(index) if self.list_prov else None

    def update(self):
        v = _non_synth(self.valobj)
        items = v.GetChildMemberWithName("items")
        self.list_prov = SweatListSynthProvider(items, {}) if items.IsValid() else None
        return False


def sweat_option_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    tag = v.GetChildMemberWithName("tag").GetValueAsUnsigned(0)
    if tag == 0:
        return "Option.none"
    return "Option.some"


class SweatOptionSynthProvider:
    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.has_val = False
        self.update()

    def num_children(self):
        return 1 if self.has_val else 0

    def get_child_at_index(self, index):
        if index == 0 and self.has_val:
            return _non_synth(self.valobj).GetChildMemberWithName("value")
        return None

    def update(self):
        v = _non_synth(self.valobj)
        self.has_val = v.GetChildMemberWithName("tag").GetValueAsUnsigned(0) != 0
        return False


def sweat_result_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    tag = v.GetChildMemberWithName("tag").GetValueAsUnsigned(0)
    return "Result.ok" if tag == 0 else "Result.err"


class SweatResultSynthProvider:
    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.is_ok = True
        self.update()

    def num_children(self):
        return 1

    def get_child_at_index(self, index):
        if index != 0:
            return None
        v = _non_synth(self.valobj)
        return v.GetChildMemberWithName("ok" if self.is_ok else "err")

    def update(self):
        v = _non_synth(self.valobj)
        self.is_ok = v.GetChildMemberWithName("tag").GetValueAsUnsigned(0) == 0
        return False


def sweat_box_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    ctrl = v.GetChildMemberWithName("ctrl")
    if ctrl.GetValueAsUnsigned(0) == 0:
        return "Box(null)"
    cb = ctrl.Dereference()
    strong = cb.GetChildMemberWithName("strong_rc").GetValueAsUnsigned(0)
    weak = cb.GetChildMemberWithName("weak_rc").GetValueAsUnsigned(0)
    return f"Box(strong={strong}, weak={weak})"


class SweatBoxSynthProvider:
    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.val = None
        self.update()

    def num_children(self):
        return 1 if self.val is not None else 0

    def get_child_at_index(self, index):
        return self.val if index == 0 else None

    def update(self):
        v = _non_synth(self.valobj)
        ctrl = v.GetChildMemberWithName("ctrl")
        if ctrl.GetValueAsUnsigned(0) == 0:
            self.val = None
        else:
            self.val = ctrl.Dereference().GetChildMemberWithName("value")
        return False


def sweat_weak_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    ctrl = v.GetChildMemberWithName("ctrl")
    if ctrl.GetValueAsUnsigned(0) == 0:
        return "Weak(empty)"
    cb = ctrl.Dereference()
    strong = cb.GetChildMemberWithName("strong_rc").GetValueAsUnsigned(0)
    weak = cb.GetChildMemberWithName("weak_rc").GetValueAsUnsigned(0)
    if strong == 0:
        return f"Weak(expired, weak={weak})"
    return f"Weak(strong={strong}, weak={weak})"


class SweatWeakSynthProvider:
    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.val = None
        self.update()

    def num_children(self):
        return 1 if self.val is not None else 0

    def get_child_at_index(self, index):
        return self.val if index == 0 else None

    def update(self):
        v = _non_synth(self.valobj)
        ctrl = v.GetChildMemberWithName("ctrl")
        if ctrl.GetValueAsUnsigned(0) == 0:
            self.val = None
        else:
            cb = ctrl.Dereference()
            if cb.GetChildMemberWithName("strong_rc").GetValueAsUnsigned(0) > 0:
                self.val = cb.GetChildMemberWithName("value")
            else:
                self.val = None
        return False


def sweat_enum_summary(valobj, _internal_dict):
    v = _non_synth(valobj)
    tag = v.GetChildMemberWithName("tag")
    if not tag.IsValid():
        return ""
    variant = tag.GetValue() or str(tag.GetValueAsUnsigned(0))
    return f"{v.GetTypeName()}.{variant}"


def _is_sweat_enum(sbtype, _internal_dict):
    try:
        if sbtype.GetNumberOfFields() == 0:
            return False
        first = sbtype.GetFieldAtIndex(0)
        if first.GetName() != "tag":
            return False
        return first.GetType().GetName().endswith("__Tag")
    except Exception:
        return False


class SweatEnumSynthProvider:
    """Synthetic children provider showing only the active variant payload of a Sweat enum."""

    def __init__(self, valobj, _internal_dict):
        self.valobj = valobj
        self.fields = []
        self.update()

    def num_children(self):
        return len(self.fields)

    def get_child_at_index(self, index):
        if 0 <= index < len(self.fields):
            return self.fields[index]
        return None

    def update(self):
        self.fields = []
        v = _non_synth(self.valobj)
        tag = v.GetChildMemberWithName("tag")
        if not tag.IsValid():
            return False
        variant = tag.GetValue() or ""
        if "::" in variant:
            variant = variant.rsplit("::", 1)[-1]
        prefix = variant + "_"
        for i in range(1, v.GetNumChildren()):
            child = v.GetChildAtIndex(i)
            cname = child.GetName() or ""
            if cname == variant or cname.startswith(prefix):
                self.fields.append(child)
        return False


def __lldb_init_module(debugger, _internal_dict):
    """Register all Sweat summary and synthetic providers in the `sweat` category."""
    if lldb is None:
        return
    cat = "sweat"
    mod = __name__
    cmds = [
        f'type summary add -w {cat} -F {mod}.sweat_string_summary -x "^String$"',
        f'type summary add -w {cat} -F {mod}.sweat_bytes_summary -x "^(Bytes|List<U8>)$"',
        f'type synthetic add -w {cat} -l {mod}.SweatListSynthProvider -x "^(Bytes|List<U8>)$"',
        f'type summary add -w {cat} -F {mod}.sweat_list_summary -x "^List<.*>$"',
        f'type synthetic add -w {cat} -l {mod}.SweatListSynthProvider -x "^List<.*>$"',
        f'type summary add -w {cat} -F {mod}.sweat_map_summary -x "^Map(<.*>)?$"',
        f'type synthetic add -w {cat} -l {mod}.SweatMapSynthProvider -x "^Map(<.*>)?$"',
        f'type summary add -w {cat} -F {mod}.sweat_set_summary -x "^Set(<.*>)?$"',
        f'type synthetic add -w {cat} -l {mod}.SweatSetSynthProvider -x "^Set(<.*>)?$"',
        f'type summary add -w {cat} -F {mod}.sweat_deque_summary -x "^Deque(<.*>)?$"',
        f'type synthetic add -w {cat} -l {mod}.SweatDequeSynthProvider -x "^Deque(<.*>)?$"',
        f'type summary add -w {cat} -F {mod}.sweat_heap_summary -x "^(BinaryHeap|MinHeap|MaxHeap)(<.*>)?$"',
        f'type synthetic add -w {cat} -l {mod}.SweatHeapSynthProvider -x "^(BinaryHeap|MinHeap|MaxHeap)(<.*>)?$"',
        f'type summary add -w {cat} -F {mod}.sweat_option_summary -x "^Option<.*>$"',
        f'type synthetic add -w {cat} -l {mod}.SweatOptionSynthProvider -x "^Option<.*>$"',
        f'type summary add -w {cat} -F {mod}.sweat_result_summary -x "^Result<.*>$"',
        f'type synthetic add -w {cat} -l {mod}.SweatResultSynthProvider -x "^Result<.*>$"',
        f'type summary add -w {cat} -F {mod}.sweat_box_summary -x "^Box<.*>$"',
        f'type synthetic add -w {cat} -l {mod}.SweatBoxSynthProvider -x "^Box<.*>$"',
        f'type summary add -w {cat} -F {mod}.sweat_weak_summary -x "^Weak<.*>$"',
        f'type synthetic add -w {cat} -l {mod}.SweatWeakSynthProvider -x "^Weak<.*>$"',
        f'type summary add -w {cat} -F {mod}.sweat_enum_summary --recognizer-function {mod}._is_sweat_enum',
        f'type synthetic add -w {cat} -l {mod}.SweatEnumSynthProvider --recognizer-function {mod}._is_sweat_enum',
        f'type category enable {cat}',
    ]
    for cmd in cmds:
        debugger.HandleCommand(cmd)
