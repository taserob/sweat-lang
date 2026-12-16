"""Record entry coverage for a native Linux Sweat static PIE with debug symbols.

SWEAT_FUNCTION_COVERAGE=coverage.json gdb -nx -q --batch \
    -x editors/gdb/coverage_gdb.py --args ./build/sweat-stage2 check compiler

Only the initial process is measured. The report counts function entries,
including emitted generic instances. It does not measure lines or branches.
"""
import json
import os
from pathlib import Path
import subprocess

import gdb


def profile():
    output = Path(os.environ["SWEAT_FUNCTION_COVERAGE"])
    binary = Path(gdb.current_progspace().filename).resolve()
    symbols = []
    for row in subprocess.check_output(["nm", "-n", binary], text=True).splitlines():
        fields = row.split()
        if len(fields) == 3 and fields[1].lower() == "t" and fields[2].startswith("_SW"):
            symbols.append((int(fields[0], 16), fields[2]))
    if not symbols:
        raise ValueError(f"No Sweat function symbols in {binary}")
    addresses = "".join(f"{address:x}\n" for address, _ in symbols)
    locations = subprocess.run(["addr2line", "-f", "-e", binary], input=addresses,
                               text=True, check=True, capture_output=True).stdout.splitlines()
    gdb.execute("set pagination off")
    gdb.execute("set confirm off")
    gdb.execute("set print thread-events off")
    gdb.execute("set breakpoint always-inserted on")
    gdb.execute("set disable-randomization off")
    gdb.execute("starti", to_string=True)
    maps = Path(f"/proc/{gdb.selected_inferior().pid}/maps").read_text().splitlines()
    for mapping in maps:
        fields = mapping.split(maxsplit=5)
        if len(fields) == 6 and fields[5] == str(binary) and int(fields[2], 16) == 0:
            base = int(fields[0].split("-", 1)[0], 16)
            break
    else:
        raise ValueError(f"Cannot locate the PIE load address of {binary}")
    reached = set()
    ids = {}
    for address, symbol in symbols:
        bp = gdb.Breakpoint(f"*{base + address:#x}", temporary=True, internal=True)
        ids[bp.number] = symbol

    def observe(event):
        if isinstance(event, gdb.BreakpointEvent):
            reached.update(ids[b.number] for b in event.breakpoints if b.number in ids)

    gdb.events.stop.connect(observe)
    try:
        while gdb.selected_inferior().pid:
            gdb.execute("continue", to_string=True)
    finally:
        gdb.events.stop.disconnect(observe)
    status = gdb.parse_and_eval("$_exitcode")
    rows = []
    for i, (_, symbol) in enumerate(symbols):
        rows.append({"symbol": symbol, "function": locations[2 * i],
                     "location": locations[2 * i + 1], "entered": symbol in reached})
    output.write_text(json.dumps({"binary": binary.name, "exit": str(status),
                                  "functions": rows}) + "\n")


profile()
