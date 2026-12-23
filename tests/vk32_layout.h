/* test_vk32_layout_1440: the patterns both sides share. The program (Windows layout, tests/test_vk32_layout_1440.c) fills
 * structures field by field, the driver (the host's layout, tests/vk32_layout_icd.c) looks at the same fields with the
 * layout its own compiler gives them, and the other way round for output structures. */
#include <stdint.h>
#include <string.h>

/* byte i of field number `field` in the structure numbered `seed`: never 0, neighbours always differ */
static inline unsigned char vkl_byte(unsigned seed, unsigned field, unsigned i) { return (unsigned char)(1 + (seed * 53 + field * 29 + i * 11) % 251); }
static inline void vkl_put(void *p, size_t n, unsigned seed, unsigned field)
{
    for (size_t i = 0; i < n; i++) ((unsigned char *)p)[i] = vkl_byte(seed, field, (unsigned)i);
}
static inline int vkl_same(const void *p, size_t n, unsigned seed, unsigned field)
{
    for (size_t i = 0; i < n; i++) if (((const unsigned char *)p)[i] != vkl_byte(seed, field, (unsigned)i)) return 0;
    return 1;
}
/* VKL_FILL(LIST, structure, seed); VKL_CHECK(LIST, structure, seed) calls vkl_bad(#field) for each field that differs */
#define VKL_PUT1(m) vkl_put(&vkl_s->m, sizeof vkl_s->m, vkl_seed, vkl_f++);
#define VKL_CMP1(m) if (!vkl_same(&vkl_s->m, sizeof vkl_s->m, vkl_seed, vkl_f++)) vkl_bad(vkl_what, #m, vkl_seed);
#define VKL_FILL(LIST, p, seed) do { __typeof__(p) vkl_s = (p); unsigned vkl_seed = (seed), vkl_f = 0; LIST(VKL_PUT1) } while (0)
#define VKL_CHECK(LIST, p, seed) do { __typeof__(p) vkl_s = (p); unsigned vkl_seed = (seed), vkl_f = 0; const char *vkl_what = #LIST; LIST(VKL_CMP1) } while (0)

/* every field but sType, pNext, counts and pointers to structures */
#define MEMORY_BARRIER(F) F(srcStageMask) F(srcAccessMask) F(dstStageMask) F(dstAccessMask)
#define BUFFER_BARRIER(F) MEMORY_BARRIER(F) F(srcQueueFamilyIndex) F(dstQueueFamilyIndex) F(buffer) F(offset) F(size)
#define IMAGE_BARRIER(F) MEMORY_BARRIER(F) F(oldLayout) F(newLayout) F(srcQueueFamilyIndex) F(dstQueueFamilyIndex) F(image) F(subresourceRange)
#define ACCESS3(F) F(srcAccessMask3) F(dstAccessMask3)
#define DEPENDENCY(F) F(dependencyFlags)
#define WRITE(F) F(dstSet) F(dstBinding) F(dstArrayElement)
#define IMAGE_INFO(F) F(sampler) F(imageView) F(imageLayout)
#define BUFFER_INFO(F) F(buffer) F(offset) F(range)
#define RENDERING(F) F(flags) F(renderArea) F(layerCount) F(viewMask)
#define ATTACHMENT(F) F(imageView) F(imageLayout) F(resolveMode) F(resolveImageView) F(resolveImageLayout) F(loadOp) F(storeOp) F(clearValue)
#define SEMAPHORE_SUBMIT(F) F(semaphore) F(value) F(stageMask) F(deviceIndex)
#define COPY_BUFFER(F) F(srcBuffer) F(dstBuffer)
#define COPY_REGION(F) F(srcOffset) F(dstOffset) F(size)
#define COPY_TO_IMAGE(F) F(srcBuffer) F(dstImage) F(dstImageLayout)
#define IMAGE_REGION(F) F(bufferOffset) F(bufferRowLength) F(bufferImageHeight) F(imageSubresource) F(imageOffset) F(imageExtent)
#define BUILD_INFO(F) F(type) F(flags) F(mode) F(srcAccelerationStructure) F(dstAccelerationStructure) F(scratchData)
#define TRIANGLES(F) F(vertexFormat) F(vertexData) F(vertexStride) F(maxVertex) F(indexType) F(indexData) F(transformData)
#define AABBS(F) F(data) F(stride)
#define INSTANCES(F) F(arrayOfPointers) F(data)
#define GEOMETRY(F) F(flags)
#define ADDRESS_INFO(F) F(address) F(range) F(format)
#define PUSH_DATA(F) F(offset) F(data.address) F(data.size)
#define IMAGE_DESCRIPTOR(F) F(layout)
#define IMAGE_VIEW(F) F(flags) F(image) F(viewType) F(format) F(components) F(subresourceRange)
#define STAGE(F) F(flags) F(stage) F(module)
#define COMPUTE(F) F(flags) F(layout) F(basePipelineHandle) F(basePipelineIndex)
#define GRAPHICS(F) F(layout) F(renderPass) F(subpass) F(basePipelineHandle) F(basePipelineIndex)
#define RASTER(F) F(flags) F(depthClampEnable) F(polygonMode) F(cullMode) F(frontFace) F(depthBiasEnable) F(depthBiasConstantFactor) F(depthBiasClamp) F(depthBiasSlopeFactor) F(lineWidth)
#define LINE_STATE(F) F(lineRasterizationMode) F(stippledLineEnable) F(lineStippleFactor) F(lineStipplePattern)
#define REQUIREMENTS(F) F(memoryRequirements.size) F(memoryRequirements.alignment) F(memoryRequirements.memoryTypeBits)
#define DEDICATED(F) F(prefersDedicatedAllocation) F(requiresDedicatedAllocation)
#define FRAME_REPORT(F) F(presentID) F(inputSampleTimeUs) F(simStartTimeUs) F(simEndTimeUs) F(renderSubmitStartTimeUs) F(renderSubmitEndTimeUs) \
    F(presentStartTimeUs) F(presentEndTimeUs) F(driverStartTimeUs) F(driverEndTimeUs) F(osRenderQueueStartTimeUs) F(osRenderQueueEndTimeUs) \
    F(gpuRenderStartTimeUs) F(gpuRenderEndTimeUs)
#define HEAP(F) F(size) F(flags)
#define SPARSE(F) F(memoryRequirements)
#define COUNTER(F) F(unit) F(scope) F(storage) F(uuid)
#define FAULT_ADDRESS(F) F(addressType) F(reportedAddress) F(addressPrecision)
#define FAULT(F) F(flags) F(groupId) F(description)
#define COUNTER_TEXT(F) F(flags) F(name) F(category) F(description)

/* VkGraphicsPipelineCreateInfo.subpass: what the driver looks at instead of the patterns */
enum { VKL_CHANGING = 0x1440, VKL_LIBRARY, VKL_LINKED };

/* vkGetSemaphoreCounterValue's semaphore: what the driver reports. VKL_WORD_AT: the value pointer is a word of the program that
 * the driver changes while it is called, as another thread of the program could just then. */
enum { VKL_ASK_FAILURES = 1, VKL_ASK_COMMANDS, VKL_ASK_COST, VKL_COUNT_ONLY, VKL_CHECK_AGAIN, VKL_WORD_AT };
