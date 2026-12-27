# Stack budgets

`sweat stack-depth` estimates stack use from compiled frames and the static call
graph without running your program. Use `--max-bytes` to limit the largest stack
across entry points. Add `--budget NAME=BYTES` for any reachable function whose
call chain has a tighter limit. Repeat the option to check several functions in
one compilation.

## Compare targets

Run these commands from the repository root with a current compiler.

```sh
sweat stack-depth examples/levenshtein --target x86_64-linux --release \
  --max-bytes 32768 --budget single_word=256 --budget multi_word=2048
sweat stack-depth examples/levenshtein --target aarch64-linux --release \
  --max-bytes 32768 --budget single_word=256 --budget multi_word=2048
```

The limits here illustrate a regression test. In a local build both targets
fit the 32 KiB global limit. The x86-64 estimate for `single_word` was 176
bytes. On AArch64 its 224-byte frame plus an 80-byte call to `score_delta`
exceeded the 256-byte budget by 48 bytes. Frame sizes can change with compiler and
optimization settings. Match the target, features and build mode you ship.

## Read the result

Each budget counts the selected function and the deepest chain it can call.
It excludes callers and separate spawned stacks. `--top N` only limits the
table of individual frames. Use `--top 0` to hide that table. When a finite
function budget fails, the human report gives the excess and, if applicable,
the contribution of the deepest path leaving that function or recursion cycle.
This can identify a costly call outside the global deepest chain.

On Linux x86-64 the estimate includes temporary space below the compiled
frame for packed loops (64 bytes) and parallel dispatch (328 bytes:
272 for the descriptor, handles and saved registers and up to 56 for
the caller's chunk function and processor feature check).
Leave extra room for runtime helpers outside the static call graph.
Parallel workers each have a separate 256 KiB usable stack and a guard page.

When `main` declares `fails`, the native entry point reserves space for the
result before calling `main`. The `main` root total includes this slot once,
even for recursive programs. Its size appears as `startup_result_bytes` on
that root in `--json`. Use `--max-bytes` to include startup in the limit.
`--budget main=...` starts at `main` and excludes the slot.

- **Exit 0** means all requested checks passed. Equality with a limit passes.
- **Exit 1** indicates a failed check or compilation error. With `--json`,
  inspect `ok` for overall success and `exceeded_limit` for the global limit.
  Each requested entry in `budgets` contains `name`, `max_bytes_limit`,
  `max_stack_bytes` and a `status` of `ok`, `exceeded`, `unbounded` or `overflow`.
  The last two statuses have a null stack size.
- **Exit 2** indicates invalid input. Use a unique name such as `worker`,
  `Type.method` or `module.Type.method`. The analyzer rejects duplicate,
  ambiguous, unreachable and unknown targets. If the compiler inlined all
  calls and emitted no separate frame, budget the caller.

## Account for recursion

When the selected backend compiles a self-call into a jump to the top of
the function, the analyzer counts one frame. Evaluating arguments can still
call other functions and those frames count. A second recursive call that
keeps its caller's frame still needs a bound. Changing targets or turning
optimization off can change which calls become jumps.

Use `--recursion bounds.txt` when you can justify a positive bound. A line such
as `8 parse_list parse_item` allows eight times the sum of those two frames
for their mutual recursion cycle, plus the deepest path leaving the cycle.
List all members of each cycle together. The analyzer trusts these bounds.

If a bound or a caller's frame makes the estimate exceed the range of `U64`,
the global `max_stack_bytes` stops at the largest representable value. The
JSON report adds `estimate_overflow: true` in this case. Any `--max-bytes`
limit then fails, including the largest possible limit. Without a global
limit the report still shows the overflow and checks function budgets
independently.

`--allow-unbounded` lets you inspect a program with unrelated unresolved cycles.
Any budget that can reach an unresolved cycle still fails. Dynamic dispatch
can include multiple potential callees. Leave room for runtime, external
functions and hand-written assembly outside the modeled Sweat calls.

## Inspect direct self-calls

Add `--self-calls` to see which direct recursive calls reuse the current frame.
For example, save this program as `mixed.swt`.

```sweat
module mixed
@inline(never)
fn recurse(x: Int) -> Int {
  if x < 2 { return x }
  if x % 2 == 0 { return recurse(x - 1) }
  1 + recurse(x - 2)
}
fn main() {
  let _ = recurse(7)
}
```

```sh
sweat stack-depth mixed.swt --release --self-calls --allow-unbounded --top 0
```

In this example the return on line 5 becomes a `jump`. The call on line 6
keeps its frame for the addition, so the analyzer reports a `call` and
still finds a recursion cycle. Calls inside arguments also count. A local
borrow, custom destructor or postcondition can prevent a tail jump even
when the call appears last in the function.

With `--json`, the optional `self_calls` array contains the qualified `name`,
`file`, one-based `line` and `column`, and `kind` for each direct self-call
visited in a reachable function. A `jump` means the selected backend marked
that site as a tail jump. A `call` means the analyzer retains a recursive
edge. Generic specializations can share a source location and name.
Indirect calls and cycles between different functions are outside this list.

The option leaves budgets, recursion bounds and exit status unchanged.
`--top` only limits the frame table. Without `--self-calls`, the report
omits the section and JSON field.
