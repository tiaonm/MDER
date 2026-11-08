// 三段WebGL2 GLSL作为原样模板字符串交付；本轮说明写在字符串外，不改着色器源码字节。
/** Complete WebGL2 shader sources. The environment is a planar Canvas texture. */
// 用gl_VertexID生成覆盖全屏的三角形，UV随顶点传给后续采样，无需顶点缓冲。
export const VERTEX_SHADER = `#version 300 es
precision highp float;
out vec2 vUv;
void main() {
  vec2 p = vec2(float((gl_VertexID << 1) & 2), float(gl_VertexID & 2));
  vUv = p;
  gl_Position = vec4(p * 2.0 - 1.0, 0.0, 1.0);
}`;

// 固定五个双线性采样近似高斯权重；uDirection切换横／纵两遍，避免每像素二维大核。
export const BLUR_FRAGMENT_SHADER = `#version 300 es
precision highp float;
in vec2 vUv;
uniform sampler2D uTexture;
uniform vec2 uDirection;
out vec4 outColor;
void main() {
  vec3 c = texture(uTexture, vUv).rgb * 0.2270270270;
  c += texture(uTexture, vUv + uDirection * 1.3846153846).rgb * 0.3162162162;
  c += texture(uTexture, vUv - uDirection * 1.3846153846).rgb * 0.3162162162;
  c += texture(uTexture, vUv + uDirection * 3.2307692308).rgb * 0.0702702703;
  c += texture(uTexture, vUv - uDirection * 3.2307692308).rgb * 0.0702702703;
  outColor = vec4(c, 1.0);
}`;

// 圆角SDF生成覆盖与倒角法线，CSS倾角转换到GL坐标后对已模糊平面纹理采样反射。
// 圆角／抗锯齿按CSS尺寸，微噪声与去饱和只改变视觉材质，不承载业务或检测结果。
export const REFLECTION_FRAGMENT_SHADER = `#version 300 es
precision highp float;
in vec2 vUv;
uniform sampler2D uEnvironment;
uniform vec2 uCssSize;
uniform vec2 uTilt;
uniform float uRadius;
out vec4 outColor;

float roundedBox(vec2 p, vec2 h, float r) {
  vec2 q = abs(p) - h + vec2(r);
  return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}
float grain(vec2 p) {
  return fract(sin(dot(p, vec2(127.1, 311.7))) * 43758.5453123);
}
mat3 rotateX(float a) {
  float c = cos(a), s = sin(a);
  return mat3(1.0, 0.0, 0.0, 0.0, c, s, 0.0, -s, c);
}
mat3 rotateY(float a) {
  float c = cos(a), s = sin(a);
  return mat3(c, 0.0, -s, 0.0, 1.0, 0.0, s, 0.0, c);
}
void main() {
  vec2 p = (vUv - 0.5) * uCssSize;
  vec2 h = uCssSize * 0.5;
  float radius = min(uRadius, min(h.x, h.y));
  float distanceToEdge = roundedBox(p, h, radius);
  float aa = max(fwidth(distanceToEdge), 0.7);
  float coverage = 1.0 - smoothstep(-aa, aa, distanceToEdge);
  if (coverage < 0.001) discard;

  float bevel = smoothstep(-8.0, 0.0, distanceToEdge);
  vec2 gradient = vec2(
    roundedBox(p + vec2(0.7, 0.0), h, radius) - roundedBox(p - vec2(0.7, 0.0), h, radius),
    roundedBox(p + vec2(0.0, 0.7), h, radius) - roundedBox(p - vec2(0.0, 0.7), h, radius)
  ) / 1.4;
  vec2 microNoise = vec2(grain(p * 1.7), grain(p.yx * 1.9 + 42.0)) - 0.5;
  vec3 localNormal = normalize(vec3(gradient * bevel * 0.82 + microNoise * 0.013, 1.0));

  // CSS rotateX(x) rotateY(y) composes Rx * Ry. CSS has y down;
  // GL has y up, so the same CSS angle x becomes -x in GL coordinates.
  mat3 rotation = rotateX(-uTilt.x) * rotateY(uTilt.y);
  vec3 N = normalize(rotation * localNormal);
  vec3 surfacePosition = rotation * vec3(p, 0.0);
  vec3 cameraPosition = vec3(0.0, 0.0, 900.0);
  vec3 I = normalize(surfacePosition - cameraPosition); // camera -> surface
  vec3 R = reflect(I, N);
  vec2 q = R.xy / max(R.z, 0.2);
  vec2 UV = vUv + 0.12 * q;
  vec3 reflected = texture(uEnvironment, clamp(UV, vec2(0.001), vec2(0.999))).rgb;
  // Desaturate AFTER sampling the two-pass blurred, real planar scene.
  float luminance = dot(reflected, vec3(0.2126, 0.7152, 0.0722));
  float brushed = (grain(vec2(floor(p.y * 2.0), 19.0)) - 0.5) * 0.017;
  vec3 metal = vec3(0.34 + 0.58 * luminance + brushed);
  metal *= vec3(0.976, 0.992, 1.0);
  float rim = pow(bevel, 2.0) * (0.10 + max(0.0, dot(N, normalize(vec3(-0.4, 0.7, 1.0)))) * 0.16);
  outColor = vec4(clamp(metal + rim, 0.0, 1.0), coverage);
}`;
