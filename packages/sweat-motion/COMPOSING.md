# Composing a shot

Run from the repository root with a Vulkan compute device, FFmpeg and
glslc. Install rsvg-convert for SVG and path layers and pango-view for
text. Staggered text needs Pango's layout serialization option.

    make smotion
    ./build/smotion render --scene-file examples/sweat-motion/orbit.json --out orbit.mp4
    ./build/smotion render --scene-file examples/sweat-motion/orbit.json --preset 1080p60 --out orbit-hd.mp4
    ./build/smotion beats music.flac

[Orbit](../../examples/sweat-motion/orbit.json) is a self-contained title
sequence. Change the output preset after loading the project. Paths in
layers and audio tracks resolve from the JSON file's directory. Flags take
effect in command-line order.

## A project with footage

This example expects three local assets. It holds the first shot at half
speed for a second, speeds up, and crossfades to the next shot at 1.75 s.
A pulse of 0.1 enlarges the title by up to ten percent on musical attacks.

~~~json
{
  "preset": "preview",
  "duration": 4,
  "background": "#101220",
  "canvas_width": 960,
  "canvas_height": 540,
  "layers": [
    {
      "type": "video", "src": "a.mov", "trim": 2, "duration": 2.25,
      "source_time": [
        {"time": 0, "value": 0}, {"time": 1, "value": 0.5},
        {"time": 2.25, "value": 2.5, "ease": "in_cubic"}
      ]
    },
    {"type": "video", "src": "b.mov", "start": 1.75, "fade_in": 0.5, "stabilize": 0.7},
    {"type": "grade", "saturation": 0.65, "contrast": 1.1},
    {"type": "text", "text": "NIGHT SHIFT", "font_size": 72, "stagger": 0.06, "rise": 25, "pulse": 0.1}
  ],
  "tracks": [{"src": "music.flac", "duration": 4, "gain": 0.8, "fade_out": 0.4}]
}
~~~

## Space and time

* Layers paint in array order, back to front. A background or layer list
  defaults to the canvas scene. Set scene to monolith, tase or portal to
  composite over the procedural render. Layers replace the demo HUD and
  default to no breakdown. Custom post shaders and CPU rendering do not
  support the display list.
* The design size defaults to output pixels. Set canvas_width and
  canvas_height for a project that can scale across presets. Positions
  x and y are centers in the parent coordinate system, measured from
  the upper left. Defaults center each layer and fill the parent. Width
  and height set the box in design pixels. Text fits inside it.
* A group has its own layers array, origin, playhead and transform.
  Children blend into a transparent buffer before the group mask and
  opacity apply. Nest up to eight groups. Layer start is in parent
  seconds. Duration zero extends to the end. Positive durations exclude
  the last instant. Use fade_in, fade_out and overlapping shots for
  transitions. A fade_out needs a duration.
* Animate x, y, rotation (clockwise degrees), scale, opacity, reveal
  (a horizontal wipe from 0 to 1), brightness, contrast and saturation.
  Supply a number or strictly increasing time/value keys in local seconds.
  The destination key's ease controls the segment. Options are linear,
  smooth, smoother, in_cubic, out_cubic, in_out_cubic, out_expo, in_out_expo,
  out_quint, out_back and hold. Outside the keyed span the end values hold.
* For video and groups, trim sets the source offset in seconds. Rate is
  a positive speed multiplier. Alternatively, source_time supplies a
  nondecreasing map from local time to seconds after trim. Equal values
  freeze the frame. Playback samples on the project frame clock and holds
  the last frame at EOF. Stabilize in 0..1 uses translation tracking and a
  fixed crop up to 8% per side to remove jitter. It does not correct roll.

## Layers

| Type | Settings |
| --- | --- |
| rect, ellipse | Solid color in #RRGGBB, optional rounded radius on rectangles |
| image, video | A local src. SVG images rasterize at the box size. FFmpeg reads other still and video formats. Images stretch to the box. |
| path | SVG path data in d, filled with the layer color. The view box runs from (0,0) to (width,height). |
| text | Plain text, font family and style in font, pixel font_size. Use stagger seconds per visual cluster, enter seconds for the entrance and rise pixels of travel. |
| particles, smoke | Ballistic sprites and a buoyant fluid. See [effects and exposure](#smoke-particles-and-exposure). |
| mesh | Wavefront OBJ, PBR material and optional albedo texture. See [3D models](#3d-models). |
| grade | Adjust brightness, contrast and saturation on the accumulated image inside the layer mask. |
| group | Nested layers with a local clock and isolated blending. |

Use mask rect or ellipse, feather in design pixels and a matte image
whose luminance times alpha controls coverage. The default color is white
and tints textures. Set chroma_key to a hex color with tolerance and
softness in normalized RGB distance. Blend modes are normal, multiply,
screen, add, overlay and difference. The compositor blends in display RGB
and uses premultiplied alpha for resampling and isolation.

The texture budget is 128 MiB per project, including one RGBA frame
per video, stills, mattes and text. Text uses Pango shaping. Staggered
animation uses the visual order of one line per layer and moves a column
range per glyph cluster. Overhanging glyphs can cross those boundaries.

## Audio

Tracks mix at 48 kHz in stereo. Each entry takes src, start, trim, duration,
linear gain, fade_in and fade_out. Include a video file here to mix its
audio stream. The mix fills the project duration with silence when
necessary. An empty canvas is silent by default. Set audio to true with
no tracks to use the procedural score. Put --no-audio after the scene
file to mute the output and disable layer pulses.

The beats command prints a JSON array of attack times in seconds. The
detector compares 10 ms energy windows to a rolling baseline and spaces
attacks by at least 140 ms. It works best with percussive music. Pulse
uses attacks in the final mix, including trims, gains and delays.

## Sweat API

Import Composition, Layer, AudioClip, fixed and color from
sweat_motion.composition, Track and RenderConfig from sweat_motion.timeline
and render_composition from sweat_motion. Set cfg.scene to "canvas" to start
with a blank frame. This fragment belongs in an io fails String function.

~~~sweat
var cfg = RenderConfig.uhd4k120()
cfg.scene = "canvas"
cfg.output_video = "title.mp4"
var project = Composition.new(1920.0, 1080.0)
project.background = color("#14122b")?
var title = Layer.new("text", 960.0, 540.0, 1600.0, 360.0)
title.text = "ORBIT"
title.font_size = 200.0
title.stagger = 0.08
title.rise = 60.0
(inout project).add(title)
(inout project).audio(AudioClip.new("music.flac"))
let _ = render_composition(cfg, project)?
~~~

To create a group, add a group layer, add its children and call end_group
on the composition. The same validation and GPU code serves both entry
points.

## 3D models

    ./build/smotion render --scene-file examples/sweat-motion/weave.json --out weave.mp4

[Weave](../../examples/sweat-motion/weave.json) animates a faceted trefoil
with 1,152 triangles. Import your own Wavefront OBJ with a mesh layer.
Vertices, normals, UVs, relative indices and convex polygon faces are
supported. Triangulate concave polygons before export. Each layer has one
material. Use texture to supply an albedo image with UVs in the unit square.
Color tints the texture, or sets the material color when no map is present.
The loader centers the mesh and scales it to fit a sphere of radius one.
The camera looks down the negative Z axis with Y up.

~~~json
{
  "type": "mesh", "src": "model.obj", "texture": "paint.png",
  "metallic": 0.3, "roughness": 0.42, "light_power": 5,
  "yaw": [{"time": 0, "value": 0}, {"time": 4, "value": 360}],
  "pitch": 15, "camera_distance": 4, "focus": 3.5,
  "aperture": 0.04, "lens_samples": 8
}
~~~

* Yaw and pitch accept degrees or keyframes. The layer's rotation spins
  the whole result in the image plane. Use scale to change framing.
* Roughness and metallic range from 0 to 1. The renderer evaluates a GGX
  specular lobe, diffuse reflection, sky illumination and a cool rim light.
  Light direction comes from light_x, light_y and light_z. The directional
  key light casts hard shadows within each mesh. Separate layers composite
  as images and cannot occlude or cast shadows onto one another in 3D.
* Set camera_distance above 1. The focus distance is measured from the
  lens and can be animated. Aperture zero selects a pinhole camera.
  A positive radius enables thin-lens sampling with 1 to 64 lens_samples.
  More samples reduce noise and cost more GPU time.
* Each OBJ file can contain up to 500,000 triangles and 64 MiB of text.
  Geometry shares the 128 MiB GPU budget with other layer assets.
  Imported faces use a bounding volume hierarchy for intersection and
  shadow tests. Model data stays on the GPU across the shot.

## Color, grading and HDR

    ./build/smotion render --scene tase --preset preview --color sdr10 --out ten.mp4
    ./build/smotion render --scene tase --preset preview --color hdr10 --encoder libx265 --out pq.mp4

The color field or --color flag selects the output. The default sdr8
keeps the standard delivery format. Both 10-bit paths need Vulkan, the
built-in post shader, a width divisible by four and an even height.

| Mode | Output | Encoder |
| --- | --- | --- |
| sdr8 | 8-bit BT.709 | Default and existing presets |
| sdr10 | 10-bit BT.709 limited-range planar 4:2:0 | libx264 High 10 or libx265 Main 10 |
| hdr10 | 10-bit BT.2020 nonconstant luminance, PQ, limited-range 4:2:0 | libx265 Main 10 |

The post shader packs 10-bit samples directly from floating-point values.
Existing image and video layer inputs are RGBA8 SDR. The procedural
renderer preserves linear highlights through the HDR output transform.
Graphics white is 203 cd/m². The highlight roll-off targets a 1,000 cd/m²
BT.2020 D65 display with 0.005 cd/m² black. The mastering metadata
describes this target. Content light levels are unmeasured. PNG stills
and contact sheets are SDR proofs. The transfer curve and reference
white follow [BT.2100](https://www.itu.int/dms_pubrec/itu-r/rec/bt/R-REC-BT.2100-3-202502-I!!PDF-E.pdf)
and [BT.2408 guidance](https://www.itu.int/dms_pub/itu-r/opb/rep/R-REP-BT.2408-8-2024-PDF-E.pdf#page=15).

Add a grade layer with a lut path to apply a 3D .cube table after
brightness, contrast and saturation. Tables support LUT_3D_SIZE from
2 through 65 with red varying fastest, optional DOMAIN_MIN and DOMAIN_MAX
and trilinear interpolation. Grading operates in normalized display RGB
and clips the graded result to 0..1. Use masks and opacity to isolate
the correction. Each LUT shares the texture and model budget.

~~~json
{"type":"grade", "saturation":0.9, "lut":"warm.cube", "opacity":0.65}
~~~

## Smoke, particles and exposure

    ./build/smotion render --scene-file examples/sweat-motion/ember.json --out ember.mp4

The [Ember project](../../examples/sweat-motion/ember.json) combines a
buoyant plume, two particle emitters and a staggered title. Smoke runs
a two-dimensional fluid simulation on a 96×96 grid in Sweat. It advects
heat, density and velocity, then solves for pressure at 60 fixed steps
per second. The GPU resamples the texture. The edges fade to transparent.
Particles follow ballistic trajectories and are binned spatially for
the GPU. A fixed seed reproduces the same shot at a given time.

| Setting | Meaning |
| --- | --- |
| emitter_x, emitter_y | Source position in normalized layer space. Defaults to (0.5, 0.9). |
| wind, speed, spread | Horizontal drift, upward speed and lateral variation. Speeds use layer extents per second. |
| trim, rate, source_time | Warm up an emitter or remap its local clock. A smoke step can advance by up to 60 seconds at once. |
| seed | Phase of the smoke inflow or the particle sequence |
| count, life, gravity | Number of particles (1..16384), lifetime in seconds and downward acceleration in layer heights per second squared |
| particle_size | Maximum radius in design pixels, capped at 3.1% of the shorter side |

At project level, shutter controls exposure from 0 to 360 degrees. A
180-degree shutter integrates the first half of each frame. The motion_samples field selects 1 to 32 temporal
samples, default 4. Every sample re-evaluates animated layer transforms,
text motion, model orientation and particle positions. The compositor
averages in linear light. Video, fluid textures and the procedural
background update once per output frame. Use a shutter of zero for a
single instantaneous sample.

Use distortion from -1 to 1 for radial distortion, dispersion from -0.25
to 0.25 for chromatic separation and vignette from 0 to 1 for corner
falloff. These affect the layer stack. Dispersion evaluates the stack
once per color channel. Temporal sampling and mesh lens sampling also
multiply shading cost.
