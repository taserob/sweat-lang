# Sweat render graph

Declare how each pass uses whole buffers and color images. Compile once, then
reuse the resulting execution order, barriers and storage assignments for
each frame with the same resource state. The planner is pure Sweat and has
no graphics loader dependency.

Add a path dependency named `render_graph` on this package. The following
function builds a two-pass frame.

```sweat
use render_graph (Graph, Resource, Usage, Plan)

fn plan_frame() fails String -> Plan {
  var graph = Graph.new()
  let hdr = graph.add_resource(Resource(
    name: "hdr", image: true, bytes: 16588800u64,
    initial: Usage.undefined, pool: 1usize))?
  let draw = graph.add_pass("scene")
  let tone = graph.add_pass("tone map")
  graph.access(draw, hdr, Usage.color_target)?
  graph.access(tone, hdr, Usage.sampled)?
  graph.compile()?
}
```

## Scheduling and storage

Pass IDs and resource IDs are local to their graph. Declare passes in
logical producer-to-consumer order. You can register accesses in any order.
Each pass declares one usage per resource. Use `compute_update` to read and
write a storage resource in a single pass. A fresh resource must first be
fully written. Explicit `graph.after(later, earlier)?` constraints cover
ordering outside the declared resources and may reference any existing
pass. Compilation rejects cycles.

The planner infers dependencies between writes and subsequent reads, writes
after readers or writers, and image reads requiring different layouts.
Compatible reads join through one internal node per group. This avoids
adding an edge for every pair of readers during a layout change. The
iterative topological traversal orders passes by earliest possible wave,
then by declaration order. Planning takes linear space and expected linear
time in the number of passes, resources, accesses and explicit edges.

- `plan.run(pool, work)?` dispatches CPU preparation through a
  `std.thread.TaskPool`. Each worker receives a pass ID and returns a
  boolean. A failed job stops later waves after its peers finish. Keep work
  thread-safe and avoid sharing Vulkan command buffers across workers.
- For GPU recording, walk `plan.waves()` sequentially. Emit
  `plan.barriers()[barrier_start..barrier_end]` before recording pass IDs
  in `plan.order()[start..end]`. Both ranges exclude their upper bounds.
  The [offscreen example](example/src/main.swt) shows the exact loops.
- `plan.lifetime(id)` gives inclusive first and last wave numbers and a
  physical slot. Unused resources have no lifetime or slot. Resources live
  during the same wave always occupy distinct slots.
- A zero `pool` disables reuse. Any other number identifies a group with
  identical backend descriptors, including dimensions, format, memory
  type and usage flags. The planner checks byte count and buffer/image kind.
  The caller must ensure the other descriptor fields match. Aliasing means
  reusing the same object after the preceding resource's final wave.
  `plan.slots()` lists the first descriptor assigned to each physical slot.
  `plan.reserved_bytes()` totals requested bytes before device alignment.
- `upload` is an initial host-written buffer state. `readback` and `present`
  are terminal uses and require a dedicated slot. Wait for the frame fence
  before inspecting host data or reusing the same physical objects.

## Vulkan

The synchronization scopes use Vulkan stage, access and layout values.
`sampled` targets the fragment stage, `color_target` assumes a full
overwrite, and compute image operations use the general layout. The graph
covers a single queue and whole, single-mip, single-layer color images.
Manage presentation semaphores, cross-queue transfers, subresource hazards
and synchronization within a pass separately. Explicit pass ordering
does not infer memory accesses for undeclared resources.

The example uses Sweat's `std.vulkan` API and the system Vulkan loader on
x86-64 Linux. Two consecutive clears reuse one physical image. The example
checks the contents of separate readback buffers and reports recording
allocations and GPU time when supported.

```sh
./build/sweat-stage2 build packages/render-graph/example --release --link-c -o build/graph-example
SWEAT_VK_VALIDATE=1 build/graph-example
python3 tests/test_render_graph.py
```

Pass `--qemu` to the Python test to run the planner on emulated AArch64.
Set `SWEAT_REQUIRE_VULKAN=1` to fail the runtime check if no Vulkan device
is available on an x86-64 test host.
