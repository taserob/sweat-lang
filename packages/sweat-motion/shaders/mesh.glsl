// Stackless traversal. Node bounds and the first record beyond each
// subtree are computed once by the OBJ importer. Leaves hold 1..4 faces.
vec4 meshRecord(uint start, uint index) {
  uint p = start + 4u * index;
  return uintBitsToFloat(uvec4(texels[p], texels[p+1u], texels[p+2u], texels[p+3u]));
}

struct MeshHit {
  float distance;
  vec2 uv;
  vec3 normal;
};

bool meshTrace(uint start, vec3 ro, vec3 rd, bool shadow, out MeshHit hit) {
  uint end = uint(meshRecord(start, 0u).w);
  vec3 invRay = 1.0 / mix(rd, vec3(1e-12), lessThan(abs(rd), vec3(1e-12)));
  hit.distance = 1e6;
  uint best = 0u;
  vec3 weights;
  uint i = 0u;
  while (i < end) {
    vec4 lo = meshRecord(start, i);
    vec4 hi = meshRecord(start, i+1u);
    vec3 p = (lo.xyz - ro) * invRay;
    vec3 q = (hi.xyz - ro) * invRay;
    vec3 front = min(p,q), back = max(p,q);
    float nearT = max(max(front.x, front.y), max(front.z, 0.0));
    float farT = min(min(back.x, back.y), min(back.z, hit.distance));
    if (nearT > farT) {
      i = uint(lo.w);
      continue;
    }
    i += 2u;
    for (uint stop = i + 6u * uint(hi.w); i < stop; i += 6u) {
      vec3 a = meshRecord(start, i).xyz;
      vec3 ab = meshRecord(start, i+2u).xyz - a;
      vec3 ac = meshRecord(start, i+4u).xyz - a;
      vec3 h = cross(rd, ac);
      float det = dot(ab, h);
      if (abs(det) < 1e-9) continue;
      vec3 s = ro - a;
      float u = dot(s,h) / det;
      if (u < 0.0 || u > 1.0) continue;
      vec3 g = cross(s, ab);
      float v = dot(rd,g) / det;
      if (v < 0.0 || u + v > 1.0) continue;
      float t = dot(ac,g) / det;
      if (t <= 0.00005 || t >= hit.distance) continue;
      if (shadow) return true;
      hit.distance = t;
      best = i;
      weights = vec3(1.0-u-v, u, v);
    }
  }
  if (best == 0u) return false;
  hit.normal = vec3(0.0);
  hit.uv = vec2(0.0);
  for (uint k = 0u; k < 3u; ++k) {
    vec4 p = meshRecord(start, best + k*2u);
    vec4 n = meshRecord(start, best + k*2u + 1u);
    hit.uv += vec2(p.w, n.w) * weights[k];
    hit.normal += n.xyz * weights[k];
  }
  hit.normal *= inversesqrt(max(dot(hit.normal,hit.normal), 1e-12));
  if (dot(hit.normal,rd) > 0.0) hit.normal = -hit.normal;
  return true;
}

// Cook-Torrance microfacet reflection with GGX distribution, Smith
// visibility and Fresnel-Schlick, plus a diffuse studio environment.
vec3 meshLight(vec3 n, vec3 v, vec3 l, vec3 albedo, float rough, float metal, float strength) {
  vec3 halfVec = normalize(v+l);
  float a = max(0.04, rough * rough);
  float a2 = a*a;
  float nv = max(0.001, dot(n,v));
  float nl = max(0.0, dot(n,l));
  float nh = max(0.0, dot(n,halfVec));
  float den = 1.0 + nh*nh*(a2-1.0);
  float distribution = a2 / (3.141593 * den * den);
  float visibility = 0.5 / max(1e-5, nl*sqrt(nv*nv*(1.0-a2)+a2) + nv*sqrt(nl*nl*(1.0-a2)+a2));
  vec3 f0 = mix(vec3(0.04), albedo, metal);
  vec3 f = f0 + (1.0-f0)*pow(clamp(1.0-dot(halfVec,v),0.0,1.0),5.0);
  vec3 diffuse = (1.0-f)*(1.0-metal)*albedo / 3.141593;
  return (diffuse + f * (distribution * visibility)) * (nl * strength);
}

vec4 renderModel(Layer layer, vec2 p) {
  uint start = uint(layer.geometry.x) + (uint(layer.geometry.y) << 16u);
  vec2 angles = layer.geometry.zw;
  vec2 s = sin(angles), c = cos(angles);
  mat3 yaw = mat3(c.x,0,s.x, 0,1,0, -s.x,0,c.x);
  mat3 pitch = mat3(1,0,0, 0,c.y,-s.y, 0,s.y,c.y);
  mat3 worldToLocal = pitch * yaw;
  vec3 light = worldToLocal * normalize(layer.lamp.xyz);
  float distance = layer.optics.x;
  vec2 xy = vec2(p.x,-p.y) * 2.0 / min(layer.box.z,layer.box.w);
  vec3 target = vec3(xy * 1.12 * layer.optics.z / distance, distance-layer.optics.z);
  int samples = int(layer.optics.w);
  vec4 accum = vec4(0.0);
  for (int k = 0; k < samples; ++k) {
    // Stratified lens samples with a fixed pattern for temporal stability.
    float theta = 2.399963 * float(k);
    vec2 lens = vec2(cos(theta),sin(theta)) * layer.optics.y * sqrt((float(k)+0.5)/float(samples));
    vec3 origin = vec3(lens, distance);
    vec3 ro = worldToLocal * origin;
    vec3 rd = worldToLocal * normalize(target-origin);
    MeshHit hit;
    if (!meshTrace(start,ro,rd,false,hit)) continue;
    vec3 point = ro + rd * hit.distance;
    vec3 n = hit.normal;
    vec4 tex = vec4(1.0);
    if (layer.textureRef.z > 0.0) tex = readTexture(layer.textureRef, hit.uv);
    vec3 base = pow(tex.rgb * layer.tint.rgb, vec3(2.2));
    MeshHit blocker;
    float direct = layer.lamp.w;
    if (dot(light,n) > 0.0 && meshTrace(start,point+n*0.0004,light,true,blocker)) direct = 0.0;
    vec3 radiance = meshLight(n,-rd,light,base,layer.material.x,layer.material.y,direct);
    vec3 worldN = transpose(worldToLocal) * n;
    float sky = 0.5 + 0.5 * worldN.y;
    radiance += base * mix(vec3(0.06,0.05,0.08),vec3(0.28,0.36,0.48),sky);
    vec3 rim = worldToLocal * normalize(vec3(0.7,0.3,-0.6));
    radiance += vec3(0.38,0.65,1.0) * meshLight(n,-rd,rim,base,layer.material.x,layer.material.y,2.6);
    accum += vec4(radiance*tex.a,tex.a);
  }
  vec3 linear = accum.rgb / max(accum.a,1e-6);
  vec3 display = pow(linear / (1.0 + linear),vec3(1.0/2.2));
  return vec4(display, accum.a / float(samples));
}
