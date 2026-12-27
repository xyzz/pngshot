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

static void patch_shell(SceUID modid, uint32_t watermark, uint32_t create, uint32_t disabled, uint32_t path) {
	static const uint16_t enabled = 0x3b;
	static const char png_path[] = "ur0:temp/screenshot/capture.png";

	// disable watermark
	taiHookFunctionOffset(&watermark_hook, modid, 0, watermark, 1, place_watermark_hook);

	// write screenshots as png
	taiHookFunctionOffset(&create_picture_hook, modid, 0, create, 1, create_picture);

	// change branch for 0x34560004 (screenshot disable) to 0x34560003 (screenshot enable)
	taiInjectData(modid, 0, disabled, &enabled, sizeof(enabled));

	// change extension from jpg to png
	taiInjectData(modid, 0, path, png_path, sizeof(png_path));
}

int module_start() {
	tai_module_info_t info;
	info.size = sizeof(info);
	if (taiGetModuleInfo(TAI_MAIN_MODULE, &info) < 0)
		return 0;

	switch (info.module_nid) {
	case 0x0552F692: // 3.60 retail
		patch_shell(info.modid, 0x247e00, 0x365f46, 0x248840, 0x5148b8);
		break;
	case 0xEAB89D5C: // 3.60 testkit
		patch_shell(info.modid, 0x240234, 0x35c98e, 0x240C74, 0x508B18);
		break;
	case 0x5549BF1F: // 3.65 retail
	case 0x34B4D82E: // 3.67 retail
	case 0x12DAC0F3: // 3.68 retail
		patch_shell(info.modid, 0x247e9c, 0x36638a, 0x2488dc, 0x514df8);
		break;
	}

	return 0;
}

int module_stop() {
	return 0;
}
