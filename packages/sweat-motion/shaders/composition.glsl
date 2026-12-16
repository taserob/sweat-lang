// One host-evaluated display list per frame. All color math here is in display
// space. Accumulators are premultiplied, source images use straight alpha.
struct Layer {
  vec4 op;         // kind, blend mode, ellipse mask, opacity
  vec4 box;        // center x, center y, width, height
  vec4 transform;  // cos / scale, sin / scale, radius, feather
  vec4 tint;       // RGB, reveal fraction
  vec4 textureRef; // offset in pixels (low/high 16 bits), width, height
  vec4 key;        // RGB, threshold or -1
  vec4 grade;      // brightness, contrast, saturation, key softness
  vec4 matte;
  vec4 typeMotion; // delay per cluster, local time, entrance duration, rise
  vec4 sampling;   // stabilization offset and crop
  vec4 geometry;   // geometry offset low/high, yaw, pitch
  vec4 material;   // roughness, metallic
  vec4 lamp;       // direction, power
  vec4 optics;     // camera distance, aperture, focus, samples
};

layout(std430, binding = 6) readonly buffer DisplayList {
  vec4 stage;  // number of commands, design width, design height, temporal samples
  vec4 background;
  vec4 lens;
  Layer layers[];
};
layout(std430, binding = 7) readonly buffer Atlas { uint texels[]; };

vec4 texelPM(uint i) {
  vec4 c = unpackUnorm4x8(texels[i]);
  return vec4(c.rgb * c.a, c.a);
}

vec4 readTexture(vec4 desc, vec2 uv) {
  uvec2 size = uvec2(desc.zw);
  vec2 xy = clamp(uv * size - 0.5, vec2(0.0), vec2(size - 1u));
  uvec2 a = uvec2(xy);
  uvec2 b = min(a + 1u, size - 1u);
  uint start = uint(desc.x) + (uint(desc.y) << 16u);
  uint top = start + a.y * size.x;
  uint bottom = start + b.y * size.x;
  vec2 f = fract(xy);
  vec4 c = mix(mix(texelPM(top + a.x), texelPM(top + b.x), f.x),
               mix(texelPM(bottom + a.x), texelPM(bottom + b.x), f.x), f.y);
  return vec4(c.rgb / max(c.a, 1e-7), c.a);
}

#ifdef SMOTION_MESH
#include "mesh.glsl"
#endif

vec3 blendMode(int mode, vec3 d, vec3 s) {
  if (mode == 1) return d * s;
  if (mode == 2) return d + s - d * s;
  if (mode == 3) return min(d + s, vec3(1.0));
  if (mode == 4) return mix(2.0 * d * s, 1.0 - 2.0 * (1.0 - d) * (1.0 - s), step(0.5, d));
  if (mode == 5) return abs(d - s);
  return s;
}

vec4 over(vec4 dst, vec4 src, int mode) {
  vec3 rgb = src.rgb;
  if (mode != 0) {
    vec3 straight = dst.rgb / max(dst.a, 1e-7);
    rgb = mix(src.rgb, blendMode(mode, straight, src.rgb), dst.a);
  }
  return dst * (1.0 - src.a) + vec4(rgb * src.a, src.a);
}

const vec3 LUMA = vec3(0.2126, 0.7152, 0.0722);

vec3 gradeColor(vec3 c, vec3 params) {
  vec3 rgb = (c - 0.5) * params.y + (0.5 + params.x);
  return clamp(mix(vec3(dot(rgb, LUMA)), rgb, params.z), 0.0, 1.0);
}

vec3 lutEntry(uint base, uint i) {
  uint p = base + i * 4u;
  return uintBitsToFloat(uvec3(texels[p], texels[p+1u], texels[p+2u]));
}

vec3 applyCube(vec3 color, vec2 ref) {
  uint base = uint(ref.x) + (uint(ref.y) << 16u);
  uint size = uint(uintBitsToFloat(texels[base+3u]));
  vec3 minColor = lutEntry(base, 0u);
  vec3 maxColor = lutEntry(base, 1u);
  vec3 p = clamp((color-minColor)/(maxColor-minColor),0.0,1.0) * (size-1u);
  uvec3 i = min(uvec3(p),uvec3(size-2u));
  vec3 f = p - vec3(i);
  uint stepZ = size*size;
  uint j = 2u + i.x + i.y*size + i.z*stepZ;
  vec3 result = vec3(0.0);
  for (uint z=0u; z<2u; ++z) {
    uint k = j + z*stepZ;
    vec3 a = mix(lutEntry(base,k), lutEntry(base,k+1u), f.x);
    vec3 b = mix(lutEntry(base,k+size), lutEntry(base,k+size+1u), f.x);
    result += mix(a,b,f.y) * (z == 0u ? 1.0 - f.z : f.z);
  }
  return clamp(result,0.0,1.0);
}

float coverage(Layer l, vec2 p) {
  vec2 h = l.box.zw * 0.5;
  float r = min(l.transform.z, min(h.x, h.y));
  vec2 q = abs(p) - h + r;
  float dist = min(max(q.x, q.y), 0.0) + length(max(q, 0.0)) - r;
  if (l.op.z > 0.5) dist = (length(p / h) - 1.0) * min(h.x, h.y);
  if (l.tint.a <= 0.0) return 0.0;
  dist = max(dist, p.x + h.x - l.tint.a * l.box.z);
  float f = max(0.5, l.transform.w);
  return l.op.w * (1.0 - smoothstep(-f, f, dist));
}

float particles(Layer l, vec2 st) {
  uint start = uint(l.geometry.x) + (uint(l.geometry.y) << 16u);
  uvec2 bin = uvec2(clamp(st*16.0,0.0,15.0));
  uint next = uint(uintBitsToFloat(texels[start + bin.x + bin.y*16u]));
  float alpha = 0.0;
  while (next != 0u) {
    uint at = start + next;
    vec2 xy = uintBitsToFloat(uvec2(texels[at+1u],texels[at+2u]));
    vec2 params = uintBitsToFloat(uvec2(texels[at+3u],texels[at+4u]));
    vec2 d = (st - xy) * l.box.zw / params.x;
    float falloff = max(0.0, 1.0 - dot(d,d));
    alpha += falloff * falloff * params.y;
    next = uint(uintBitsToFloat(texels[at]));
  }
  return min(alpha,1.0);
}

vec3 exposureSample(vec3 base, vec2 uv, int first) {
  vec2 coord = uv * stage.yz;
  vec4 dst = vec4(base, 1.0);
  // Validated in Composition.validate before upload.
  vec4 parentColor[8];
  vec4 parentState[8]; // x, y, group opacity, group blend mode
  int depth = 0;
  for (int i = 0; i < int(stage.x); ++i) {
    Layer l = layers[first+i];
    int kind = int(l.op.x);
    if (kind == 4) {
      --depth;
      vec4 state = parentState[depth];
      coord = state.xy;
      vec4 group = vec4(dst.rgb / max(dst.a, 1e-7), dst.a * state.z);
      dst = over(parentColor[depth], group, int(state.w));
      continue;
    }
    vec2 d = coord - l.box.xy;
    vec2 p = mat2(l.transform.x, -l.transform.y, l.transform.y, l.transform.x) * d;
    if (l.typeMotion.x > 0.0) {
      uvec2 size = uvec2(l.textureRef.zw);
      uint offset = uint(l.textureRef.x) + (uint(l.textureRef.y) << 16u);
      float col = (p.x / l.box.z + 0.5) * size.x;
      if (col < 0.0 || col >= float(size.x)) continue;
      uint cluster = texels[offset + size.x * size.y + uint(col)] & 65535u;
      float elapsed = l.typeMotion.y - float(cluster) * l.typeMotion.x;
      float amount = smoothstep(0.0, l.typeMotion.z, elapsed);
      l.op.w *= amount;
      p.y -= (1.0 - amount) * l.typeMotion.w;
    }
    vec2 st = p / l.box.zw + 0.5;
    float alpha = coverage(l, p);
    if (alpha > 0.0 && l.matte.z > 0.0) {
      vec4 m = readTexture(l.matte, st);
      alpha *= dot(m.rgb, LUMA) * m.a;
    }
    if (kind == 3) {
      parentColor[depth] = dst;
      parentState[depth++] = vec4(coord, alpha, l.op.y);
      coord = p + 0.5 * l.box.zw;
      dst = vec4(0.0);
      continue;
    }
    if (alpha <= 0.0) continue;
    if (kind == 5) {
      vec3 straight = dst.rgb / max(dst.a, 1e-7);
      vec3 graded = gradeColor(straight, l.grade.xyz);
      if (l.material.z > 0.5) graded = applyCube(graded, l.geometry.xy);
      dst.rgb = mix(dst.rgb, graded * dst.a, alpha);
      continue;
    }
    st = (st - 0.5) * l.sampling.z + 0.5 + l.sampling.xy;
    vec4 src = (kind == 2 || kind == 8) ? readTexture(l.textureRef, st) : vec4(1.0);
    if (kind == 8) {
      vec2 edge = min(st,1.0-st);
      src.a *= smoothstep(0.0,0.14,min(edge.x,edge.y));
    }
#ifdef SMOTION_MESH
    if (kind == 6) {
      src = renderModel(l, p);
      l.tint.rgb = vec3(1.0);
    }
#endif
    if (kind == 7) src.a = particles(l, st);
    if (l.key.w >= 0.0) {
      float diff = distance(src.rgb, l.key.rgb);
      alpha *= smoothstep(l.key.w, l.key.w + max(0.0001, l.grade.w), diff);
    }
    src.rgb = gradeColor(src.rgb * l.tint.rgb, l.grade.xyz);
    src.a *= alpha;
    dst = over(dst, src, int(l.op.y));
  }
  return dst.rgb;
}

// All samples use evaluated local clocks, so eased and nested transforms
// follow their actual paths during the exposure. Integrate in linear light.
vec3 composite(vec3 base, vec2 uv) {
  int samples = int(stage.w);
  vec2 d = uv - 0.5;
  float r2 = dot(d,d)*2.0;
  int channels = lens.y == 0.0 ? 1 : 3;
  vec3 result = vec3(0.0);
  for (int i = 0; i < samples; ++i) {
    vec3 col = vec3(0.0);
    for (int k = 0; k < channels; ++k) {
      vec2 point = uv + d * r2 * (lens.x + lens.y*float(k-1));
      vec3 value = exposureSample(base,point,i*int(stage.x));
      if (channels == 1) col = value;
      else col[k] = value[k];
    }
    result += samples == 1 ? col : pow(max(col,0.0),vec3(2.2));
  }
  if (samples > 1) result = pow(result/float(samples),vec3(1.0/2.2));
  return result * max(0.0,1.0 - lens.z*r2);
}
