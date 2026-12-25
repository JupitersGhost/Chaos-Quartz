# gpurace: GPU race entropy source (stir only, zero credit)

The daemon runs it as the `gpu-w5500` source: one long-lived `gpurace -S 1000 -b 32` child,
so one burst a second of 32 dispatches (about 5 ms of GPU, 2048 clock samples).

`race.comp` launches 64 workgroups x 64 invocations that race on a few shared words with
unsynchronised `atomicAdd` / `atomicExchange`. Each invocation records:

- its ticket from the first `atomicAdd` (global arrival order), and
- the shader clock cycles (`clock2x32ARB`, VK_KHR_shader_clock) its contended loop took.

`gpurace` turns those into two raw 8-bit streams, with no hashing:

- **ticket**: arrival rank (0..127) of each workgroup's first wave. RADV merges a wave's
  uniform atomic into one, so the race is between waves. That gives 64 samples per dispatch.
- **clock**: the low byte of each workgroup's cycle count (its lanes share a clock). That gives
  64 samples per dispatch. This is the stream the daemon reads.

The device is chosen by name substring (`-d W5500`, `-d "UHD Graphics"`, later `-d 470`).
The program uses the lowest queue priority on a compute-only queue.

**Gate.** It reads `/proc/*/fdinfo` DRM stats (`drm-pdev` = this GPU's PCI address,
`drm-engine-gfx/compute` ns) for every other process, at most 4 times a second. If any other
client's engine time grew, it stops dispatching. It resumes only after 30 s with no growth.
Processes of other users (root) cannot be read; their GPU use is not seen.

Build: `make` (needs `glslc`, `spirv-val`, the Vulkan headers and loader).

Run: `./gpurace -n 1000000 -t ticket.bin -c clock.bin [-r ROUNDS] [-q]`

Debug: `-x raw.bin` writes 64 dispatches of raw (ticket, cycles) uint32 pairs, then exits.
