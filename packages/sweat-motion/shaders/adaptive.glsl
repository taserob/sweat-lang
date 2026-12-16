// Full raster storage in 32 bits. A bias keeps subnormal near-black values
// representable. Store four exponent bits and 6/7/6 mantissa bits plus the
// breakdown flag. The interval [0, 63] covers the built-in HDR lighting.
const vec3 HDR_BIAS = vec3(1.0 / 1024.0);
const uvec3 HDR_SHIFT = uvec3(17u, 16u, 17u);
const uint HDR_ZERO = 117u << 23u;

uint adaptivePack(vec4 c) {
  uvec3 bits = floatBitsToUint(clamp(c.rgb, 0.0, 63.0) + HDR_BIAS);
  uvec3 v = (bits - HDR_ZERO + uvec3(65536u, 32768u, 65536u)) >> HDR_SHIFT;
  return v.r | (v.g << 10u) | (v.b << 21u) | (uint(c.a) << 31u);
}

vec4 unpackHdr(uint p) {
  uvec3 v = uvec3(p, p >> 10u, p >> 21u) & uvec3(1023u, 2047u, 1023u);
  return vec4(uintBitsToFloat((v << HDR_SHIFT) + HDR_ZERO) - HDR_BIAS, float(p >> 31u));
}

#ifdef SMOTION_TRACE
// Use even anchor coordinates when only the checkerboard is stored.
// A 16x16 group spans a 45x45 or 60x60 output tile. The
// border anchors overlap the next tile, so estimates use the same samples
// on either side. Only one group writes each output pixel.
#ifdef SMOTION_CHECKERBOARD
const uint STEP = 4u;
const uint SHIFT = 1u;
const vec2 CONTRAST = vec2(0.028, 0.18);
#else
const uint STEP = 3u;
const uint SHIFT = 0u;
const vec2 CONTRAST = vec2(0.009, 0.09);
#endif
shared vec4 anchors[256];
shared uint jobs[1800];
shared uint count;

void resolvePixel(uvec2 pos, vec4 low, vec4 high, vec4 estimate, uvec2 size) {
  if (any(greaterThanEqual(pos, size))) return;
  vec3 range = high.rgb - low.rgb;
  if (high.a != low.a || any(greaterThan(range, CONTRAST.x + CONTRAST.y * low.rgb))) {
    // Queue only high-contrast regions so that wavefronts of expensive
    // rays stay occupied, even at sparse edges.
    jobs[atomicAdd(count, 1u)] = (pos.y << 16u) | pos.x;
  } else {
    hdr_out[(pos.y * size.x + pos.x) >> SHIFT] = adaptivePack(estimate);
  }
}

void main() {
  uint lane = gl_LocalInvocationIndex;
  uvec2 id = gl_LocalInvocationID.xy;
  uvec2 base = (gl_WorkGroupID.xy * 15u + id) * STEP;
  uvec2 size = uvec2(pc.width, pc.height);
  uvec2 xy = min(base, size - 1u);
  vec4 a = tracePixel(xy.x, xy.y);
  anchors[lane] = a;
  if (lane == 0u) count = 0u;
  barrier();

  if (all(lessThan(id, uvec2(15))) && all(lessThan(base, size))) {
    hdr_out[(base.y * size.x + base.x) >> SHIFT] = adaptivePack(a);
    vec4 b = anchors[lane + 1u];
    vec4 c = anchors[lane + 16u];
    vec4 d = anchors[lane + 17u];
    vec4 low = min(min(a,b), min(c,d));
    vec4 high = max(max(a,b), max(c,d));
    // At most 225 * 8 queued jobs for the full grid, 225 * 7 for
    // checkerboard sampling. Even rows retain only even columns.
    for (uint y = 0u; y < STEP; y++) {
      for (uint x = (y & SHIFT); x < STEP; x += 1u + SHIFT) {
        if (x + y == 0u) continue;
        vec2 uv = vec2(x,y) / float(STEP);
        vec4 estimate = mix(mix(a,b,uv.x),mix(c,d,uv.x),uv.y);
        vec4 lo = x == 0u ? min(a,c) : y == 0u ? min(a,b) : low;
        vec4 hi = x == 0u ? max(a,c) : y == 0u ? max(a,b) : high;
        resolvePixel(base + uvec2(x,y), lo, hi, estimate, size);
      }
    }
  }
  barrier();

  for (uint j = lane; j < count; j += 256u) {
    uint pos = jobs[j];
    uint x = pos & 65535u, y = pos >> 16u;
    hdr_out[(y * size.x + x) >> SHIFT] = adaptivePack(tracePixel(x, y));
  }
}
#endif
