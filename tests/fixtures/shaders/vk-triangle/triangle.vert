#version 450
// Rotating RGB triangle. push.angle is in radians, push.aspect = height / width.
layout(push_constant) uniform Push { float angle; float aspect; } push;
layout(location = 0) out vec3 color;
const vec2 POS[3] = vec2[](vec2(0.0, -0.6), vec2(0.6, 0.5), vec2(-0.6, 0.5));
const vec3 COL[3] = vec3[](vec3(1.0, 0.0, 0.0), vec3(0.0, 1.0, 0.0), vec3(0.0, 0.0, 1.0));
void main() {
  vec2 p = POS[gl_VertexIndex];
  float c = cos(push.angle);
  float s = sin(push.angle);
  vec2 r = vec2(p.x * c - p.y * s, p.x * s + p.y * c);
  gl_Position = vec4(r.x * push.aspect, r.y, 0.0, 1.0);
  color = COL[gl_VertexIndex];
}
