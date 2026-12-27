#include <psp2/kernel/modulemgr.h>
#include <taihen.h>

static tai_hook_ref_t watermark_hook, create_picture_hook;

static int place_watermark_hook() {
	return 0;
}

// What SceShell's encoder is given. Only the start of the last two is needed.
typedef struct {
	uint8_t *pixels;
	uint32_t width;
	uint32_t height;
	uint32_t pitch; // in bytes
	uint32_t crop_x;
	uint32_t crop_y;
	uint32_t crop_width;
	uint32_t crop_height;
	int format;
} picture_source_t;

typedef struct {
	const picture_source_t *source;
	const picture_source_t *overlay;
} picture_config_t;

typedef struct {
	const picture_config_t *config;
} picture_input_t;

typedef struct {
	void *buffer;
	uint32_t buffer_size;
	void *work;
	uint32_t work_size;
	const char *path;
} picture_output_t;

typedef struct {
	int width;
	int height;
} image_extent_t;

enum {
	IMAGE_MODE_RGBA8888 = 4,
	FILE_MODE = 6,
};

// paf::image::Image::SaveAsPng. The pitch is in pixels, and 0 is the default allocator.
#define SAVE_AS_PNG_NID 0x236DB045
typedef int (*save_as_png_t)(const char *path, const void *pixels, uint32_t pitch,
	const image_extent_t *extent, int mode, uint32_t file_mode, void *allocator);

// PAF is not loaded yet when the plugin starts, so this looks for it when it is needed.
static save_as_png_t get_save_as_png() {
	static uintptr_t function;

	if (!function && taiGetModuleExportFunc("ScePaf", TAI_ANY_LIBRARY, SAVE_AS_PNG_NID, &function) < 0)
		function = 0;
	return (save_as_png_t)function;
}

static int is_screenshot(const picture_input_t *input, const picture_output_t *output) {
	const picture_source_t *source;

	if (!input || !input->config || !output || !output->path)
		return 0;
	source = input->config->source;
	return source && source->pixels && !input->config->overlay &&
		source->format == IMAGE_MODE_RGBA8888 && source->pitch % 4 == 0 &&
		!source->crop_x && !source->crop_y && !source->crop_width && !source->crop_height;
}

static int create_picture(const picture_input_t *input, picture_output_t *output) {
	save_as_png_t save_as_png = get_save_as_png();

	if (!save_as_png || !is_screenshot(input, output))
		return TAI_CONTINUE(int, create_picture_hook, input, output);

	const picture_source_t *source = input->config->source;
	image_extent_t extent = { source->width, source->height };

	// Apps leave anything in the alpha channel, but a screenshot is opaque
	for (uint32_t y = 0; y < source->height; ++y) {
		uint32_t *row = (uint32_t *)(source->pixels + y * source->pitch);

		for (uint32_t x = 0; x < source->width; ++x)
			row[x] |= 0xFF000000u;
	}

	return save_as_png(output->path, source->pixels, source->pitch / 4, &extent,
		IMAGE_MODE_RGBA8888, FILE_MODE, 0);
}

// Where things are in SceShell. Firmwares with the same code share a line.
typedef struct {
	uint32_t watermark;  // draws the watermark
	uint32_t create;     // creates the picture file
	uint32_t permission; // the branch for an app that disabled screenshots
	uint32_t path;       // the path of the temporary picture
} layout_t;

static const layout_t layouts[] = {
	// retail
	{ 0x247e00, 0x365f46, 0x248840, 0x5148b8 }, // 3.60, 3.61
	{ 0x247e9c, 0x365fe2, 0x2488dc, 0x514978 }, // 3.63
	{ 0x247e9c, 0x36638a, 0x2488dc, 0x514df8 }, // 3.65, 3.67, 3.68
	{ 0x247e9c, 0x36639a, 0x2488dc, 0x514e38 }, // 3.69 - 3.74
	// testkit
	{ 0x240234, 0x35c98e, 0x240c74, 0x508b18 }, // 3.60, 3.61
	{ 0x2402d0, 0x35ca2a, 0x240d10, 0x508bd8 }, // 3.63
	{ 0x2402d0, 0x35cdd2, 0x240d10, 0x509018 }, // 3.65, 3.67, 3.68
	{ 0x2402d0, 0x35cde2, 0x240d10, 0x509098 }, // 3.72
	// devkit
	{ 0x23b8a8, 0x35809a, 0x23c2e8, 0x503868 }, // 3.60, 3.61
	{ 0x23b944, 0x358136, 0x23c384, 0x503928 }, // 3.63
	{ 0x23b944, 0x358506, 0x23c384, 0x503da8 }, // 3.65, 3.67, 3.68
	{ 0x23b944, 0x358516, 0x23c384, 0x503e28 }, // 3.71 - 3.73
	// internal "cex_for_tool"
	{ 0x247f68, 0x3661a6, 0x2489a8, 0x514cc0 }, // 3.600.011
	{ 0x248004, 0x3665d2, 0x248a44, 0x5151c0 }, // 3.650.000
	{ 0x248004, 0x3665ee, 0x248a44, 0x5151c0 }, // 3.650.011
};

static const char jpg_path[] = "ur0:temp/screenshot/capture.jpg";
static const char png_path[] = "ur0:temp/screenshot/capture.png";

static int is_equal(const uint8_t *a, const uint8_t *b, uint32_t size) {
	while (size--) {
		if (*a++ != *b++)
			return 0;
	}
	return 1;
}

// Compares the code and not the module's NID, so that a firmware that is not listed works
// if it has the same code as one that is, and SceShell is left alone if it does not.
static const layout_t *find_layout(const uint8_t *text, uint32_t size) {
	// push.w {r4-r11, lr}; sub sp, #0xcc
	static const uint8_t create_start[] = { 0x2d, 0xe9, 0xf0, 0x4f, 0xb3, 0xb0 };

	for (unsigned i = 0; i < sizeof(layouts) / sizeof(layouts[0]); ++i) {
		const layout_t *layout = &layouts[i];

		if (layout->path + sizeof(jpg_path) <= size &&
			is_equal(text + layout->path, (const uint8_t *)jpg_path, sizeof(jpg_path)) &&
			is_equal(text + layout->create, create_start, sizeof(create_start)))
			return layout;
	}
	return 0;
}

int module_start() {
	static const uint16_t enabled = 0x3b;
	SceKernelModuleInfo module;
	const layout_t *layout;
	tai_module_info_t info;

	info.size = sizeof(info);
	if (taiGetModuleInfo("SceShell", &info) < 0)
		return 0;
	module.size = sizeof(module);
	if (sceKernelGetModuleInfo(info.modid, &module) < 0)
		return 0;
	layout = find_layout(module.segments[0].vaddr, module.segments[0].memsz);
	if (!layout)
		return 0;

	// disable watermark
	taiHookFunctionOffset(&watermark_hook, info.modid, 0, layout->watermark, 1, place_watermark_hook);

	// write screenshots as png
	taiHookFunctionOffset(&create_picture_hook, info.modid, 0, layout->create, 1, create_picture);

	// change branch for 0x34560004 (screenshot disable) to 0x34560003 (screenshot enable)
	taiInjectData(info.modid, 0, layout->permission, &enabled, sizeof(enabled));

	// change extension from jpg to png
	taiInjectData(info.modid, 0, layout->path, png_path, sizeof(png_path));

	return 0;
}

int module_stop() {
	return 0;
}
