# GPU race entropy prototype. Needs vulkan-headers/vulkan-loader-devel and glslc.
all: gpurace race.spv
gpurace: gpurace.c
	cc -O2 -Wall -Wextra -Wno-missing-field-initializers -o $@ $< -lvulkan
race.spv: race.comp
	glslc --target-env=vulkan1.2 -O $< -o $@
	spirv-val $@
clean:
	rm -f gpurace race.spv
