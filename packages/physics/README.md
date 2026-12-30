# `packages/physics` — Deterministic 2D & 3D Rigid-Body Physics Engine

First-class, zero-libc, 100% `@forbid(unsafe)`, `std.simd`-accelerated deterministic 2D & 3D rigid-body physics engine for Sweat, with `packages/ecs` integration.

## Highlights

- **100% Safe & Zero-Libc**: Every module declares `@forbid(unsafe)` with `"unused_must_use": "deny"`. Passes `sweat safety-audit packages/physics --strict` with 0 findings and links as a static PIE (`0 PT_INTERP`, `0 RWX`).
- **Deterministic Math & Interop (`physics.math`)**: `F64` `Vec2`, `Vec3`, unit `Quat` (exponential-map angular integration), `Mat3` (world inverse inertia tensor `R * I_inv * R^T`), `Transform2`, `Transform3`, `Aabb2`, `Aabb3`, `Ray2`, `Ray3` — all rejecting `NaN`/`Inf` cleanly, with `std.simd` (`F64x2`, `F32x4` 4-lane AABB overlap) and `std.vecmath` round-trip interop.
- **Analytical Shapes & Inertia (`physics.shapes`)**:
  - 2D: `Circle`, `Box2`, `Capsule2`, `ConvexPoly2` (monotone chain validation, up to 16 inline vertices).
  - 3D: `Sphere`, `Box3`, `Capsule3`, `ConvexHull3` (incremental 3D convex hull builder with exact Tonon/Mirtich tetrahedral volume & inertia tensor, up to 32 vertices / 64 faces inline).
- **Broadphase (`physics.broadphase`)**:
  - `Bvh2` & `Bvh3`: Dynamic AABB trees with SAH branch-and-bound insertion, AVL-style balancing rotations, fattened predictive AABBs, incremental refit, exact `raycast`, `query_aabb`, `query_point`, and canonical `O(N log N)` pair collection.
  - `SpatialHash2` & `SpatialHash3`: Uniform-cell hash grids with `O(1)` stamp clearing, `F32x4` SIMD overlap pre-filtering, and 0 steady-state allocations.
- **Narrowphase & CCD (`physics.narrowphase`)**:
  - Analytical fast paths: Circle-Circle, Circle-Box2, Box2-Box2 (2D SAT + Sutherland-Hodgman 2-point clipping), ConvexPoly2-ConvexPoly2, Sphere-Sphere, Sphere-Box3, Sphere-Capsule3, Capsule3-Capsule3, and Box3-Box3 (3D SAT + Sutherland-Hodgman face clipping + 4-point manifold reduction).
  - General **2D/3D GJK + EPA** (`gjk_intersect_*` + `epa_manifold_*`) for arbitrary convex polyhedra & capsules with strict iteration caps and degenerate/coplanar simplex guards (0 NaNs, 0 hangs, 0 heap allocations).
  - Swept Continuous Collision Detection (`cast_shape_2d` / `cast_shape_3d` via GJK distance Conservative Advancement) eliminating tunneling for high-speed `ccd` bodies.
- **Solver, Islands & Joints (`physics.solver`, `physics.joints`, `physics.world`)**:
  - `PhysicsWorld2D` & `PhysicsWorld3D`: Static, Kinematic, and Dynamic bodies with SoA hot-loop body/shape separation.
  - Warm-started Sequential Impulse solver with 2x2 simultaneous block normal solve (2D), Symmetric Gauss-Seidel sweeps, bounce-threshold restitution, isotropic 3D Coulomb friction cone, Split-Impulse position stabilization (zero artificial bounce on resting stacks), and automatic sleeping islands with instant wake-on-impact.
  - Joints (2D & 3D): `DistanceJoint`, `SpringJoint`, `RevoluteHingeJoint` (with angle limits & rotary motor), and `FixedJoint`.
  - **Zero-Allocation Steady-State Stepping**: `world.step(dt)` performs 0 heap allocations across steady-state frames.
  - **Bit-for-Bit Deterministic Multi-Core Stepping (`step_parallel(dt, ref pool)`)**: Parallel BVH queries, parallel narrowphase, and parallel independent island solving over `std.thread.TaskPool` producing bit-exact state hashes identical to serial `step(dt)`.
- **ECS Bridge (`physics.ecs_bridge`)**: Clean bidirectional sync between `PhysicsWorld2D`/`PhysicsWorld3D` and `packages/ecs` (`RigidBody*Comp`, `Transform*Comp`, `Velocity*Comp`).

## 500-Body Active Multi-Core Benchmark (`--release`, sleeping disabled, 4-worker `TaskPool`)

| Workload (500 dynamic bodies, 100 islands) | Serial `step` | Parallel `step_parallel` (4 workers) | Throughput (parallel) | Speedup | Serial == Parallel Hash |
|---|---:|---:|---:|---:|---|
| 2D rigid boxes (120 steps) | `2.25 ms/step` | `1.31 ms/step` | `765.3 steps/sec` | `1.72x` | Bit-exact (`11640480191146625846`) |
| 3D rigid boxes (120 steps) | `4.55 ms/step` | `2.25 ms/step` | `443.9 steps/sec` | `2.02x` | Bit-exact (`13701747952075919753`) |

## Verification

```bash
./build/sweat-stage2 check packages/physics
./build/sweat-stage2 lint packages/physics --deny-warnings
./build/sweat-stage2 safety-audit packages/physics --strict --json
./build/sweat-stage2 test packages/physics --check-leaks --report-allocs
./build/sweat-stage2 test packages/physics --filter zero_alloc --max-allocs 0
python3 tests/test_physics.py --compiler ./build/sweat-stage2
```
