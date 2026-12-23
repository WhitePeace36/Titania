/* A Vulkan driver for tests/test_vk32_layout_1440.c: looks at what arrives (see tests/vk32_layout.h), answers with patterns
 * and counts this thread's user-mode instructions (or its time, where the computer has no counter). Loaded by the host's Vulkan loader through VK_DRIVER_FILES. */
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <vulkan/vulkan_core.h>
#include "vk32_layout.h"

#define EXPORT __attribute__((visibility("default")))
static uint64_t failures, commands;
static int count_only;   /* the instruction measurement: arrive and return */
static uint32_t *program_word;   /* VKL_WORD_AT */
static void vkl_bad(const char *what, const char *field, unsigned seed)
{
    if (failures++ < 40) fprintf(stderr, "driver: %s.%s (structure %u) is not what the program wrote\n", what, field, seed);
}
#define WANT(c) do { if (!(c)) vkl_bad(__func__, #c, 0); } while (0)
#define ARRIVED() do { commands++; if (count_only) return; } while (0)

typedef struct { uintptr_t loader; } handle;   /* a dispatchable handle: the loader writes its table here */
static handle the_pd = { 0x01CDC0DE }, the_queue = { 0x01CDC0DE }, the_cb = { 0x01CDC0DE };

static VKAPI_ATTR void VKAPI_CALL CmdPipelineBarrier2(VkCommandBuffer cb, const VkDependencyInfo *d)
{
    ARRIVED();
    (void)cb;
    WANT(d->sType == VK_STRUCTURE_TYPE_DEPENDENCY_INFO && !d->pNext);
    VKL_CHECK(DEPENDENCY, d, 1);
    WANT(d->memoryBarrierCount == 2 && d->bufferMemoryBarrierCount == 3 && d->imageMemoryBarrierCount == 4);
    for (uint32_t i = 0; i < d->memoryBarrierCount; i++) {
        WANT(d->pMemoryBarriers[i].sType == VK_STRUCTURE_TYPE_MEMORY_BARRIER_2 && !d->pMemoryBarriers[i].pNext);
        VKL_CHECK(MEMORY_BARRIER, &d->pMemoryBarriers[i], 10 + i);
    }
    for (uint32_t i = 0; i < d->bufferMemoryBarrierCount; i++) {
        WANT(d->pBufferMemoryBarriers[i].sType == VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2);
        VKL_CHECK(BUFFER_BARRIER, &d->pBufferMemoryBarriers[i], 20 + i);
        /* a chain of two known nodes and, on i386, none of the unknown one between them */
        const VkMemoryBarrierAccessFlags3KHR *c = d->pBufferMemoryBarriers[i].pNext;
        WANT(c && c->sType == VK_STRUCTURE_TYPE_MEMORY_BARRIER_ACCESS_FLAGS_3_KHR);
        if (!c) continue;
        VKL_CHECK(ACCESS3, c, 30 + i);
        const VkBaseInStructure *n = c->pNext;
#ifdef __x86_64__
        WANT(n && n->sType == (VkStructureType)0x7fff0001);
        n = n ? n->pNext : n;
#endif
        c = (const void *)n;
        WANT(c && c->sType == VK_STRUCTURE_TYPE_MEMORY_BARRIER_ACCESS_FLAGS_3_KHR && !c->pNext);
        if (c) VKL_CHECK(ACCESS3, c, 40 + i);
    }
    for (uint32_t i = 0; i < d->imageMemoryBarrierCount; i++) {
        WANT(d->pImageMemoryBarriers[i].sType == VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2 && !d->pImageMemoryBarriers[i].pNext);
        VKL_CHECK(IMAGE_BARRIER, &d->pImageMemoryBarriers[i], 50 + i);
    }
}
static VKAPI_ATTR void VKAPI_CALL UpdateDescriptorSets(VkDevice dev, uint32_t n, const VkWriteDescriptorSet *w, uint32_t nc, const VkCopyDescriptorSet *c)
{
    ARRIVED();
    (void)dev; (void)c;
    WANT(n == 3 && nc == 0);
    for (uint32_t i = 0; i < n; i++) {
        WANT(w[i].sType == VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET && !w[i].pNext && w[i].descriptorCount == 2);
        VKL_CHECK(WRITE, &w[i], 60 + i);
#ifndef __x86_64__   /* the pointers the type does not use are uninitialised in the program: never handed on */
        WANT(!w[i].pImageInfo == (i != 0) && !w[i].pBufferInfo == (i != 1) && !w[i].pTexelBufferView == (i != 2));
#endif
        for (unsigned k = 0; k < 2; k++) {
            if (i == 0) VKL_CHECK(IMAGE_INFO, &w[i].pImageInfo[k], 70 + k);
            if (i == 1) VKL_CHECK(BUFFER_INFO, &w[i].pBufferInfo[k], 80 + k);
            if (i == 2) WANT(vkl_same(&w[i].pTexelBufferView[k], sizeof(VkBufferView), 90, k));
        }
    }
}
static VKAPI_ATTR void VKAPI_CALL CmdBeginRendering(VkCommandBuffer cb, const VkRenderingInfo *r)
{
    ARRIVED();
    (void)cb;
    WANT(r->sType == VK_STRUCTURE_TYPE_RENDERING_INFO && !r->pNext && r->colorAttachmentCount == 2 && r->pDepthAttachment && !r->pStencilAttachment);
    VKL_CHECK(RENDERING, r, 100);
    for (unsigned i = 0; i < 2; i++) VKL_CHECK(ATTACHMENT, &r->pColorAttachments[i], 101 + i);
    VKL_CHECK(ATTACHMENT, r->pDepthAttachment, 103);
}
static VKAPI_ATTR VkResult VKAPI_CALL QueueSubmit2(VkQueue q, uint32_t n, const VkSubmitInfo2 *s, VkFence f)
{
    commands++;
    if (count_only) return VK_SUCCESS;
    (void)q; (void)f;
    WANT(n == 2);
    for (unsigned i = 0; i < n; i++) {
        WANT(s[i].sType == VK_STRUCTURE_TYPE_SUBMIT_INFO_2 && !s[i].pNext && !s[i].flags);
        WANT(s[i].waitSemaphoreInfoCount == 2 && s[i].commandBufferInfoCount == 1 && s[i].signalSemaphoreInfoCount == 1);
        VKL_CHECK(SEMAPHORE_SUBMIT, &s[i].pWaitSemaphoreInfos[0], 110 + i);
        VKL_CHECK(SEMAPHORE_SUBMIT, &s[i].pWaitSemaphoreInfos[1], 120 + i);
        VKL_CHECK(SEMAPHORE_SUBMIT, &s[i].pSignalSemaphoreInfos[0], 130 + i);
        WANT(s[i].pCommandBufferInfos[0].commandBuffer == (VkCommandBuffer)&the_cb && s[i].pCommandBufferInfos[0].deviceMask == 0x12345678);
    }
    return VK_SUCCESS;
}
static VKAPI_ATTR void VKAPI_CALL CmdCopyBuffer2(VkCommandBuffer cb, const VkCopyBufferInfo2 *c)
{
    ARRIVED();
    (void)cb;
    WANT(c->sType == VK_STRUCTURE_TYPE_COPY_BUFFER_INFO_2 && c->regionCount == 2);
    VKL_CHECK(COPY_BUFFER, c, 140);
    for (unsigned i = 0; i < 2; i++) VKL_CHECK(COPY_REGION, &c->pRegions[i], 141 + i);
}
static VKAPI_ATTR void VKAPI_CALL CmdCopyBufferToImage2(VkCommandBuffer cb, const VkCopyBufferToImageInfo2 *c)
{
    ARRIVED();
    (void)cb;
    WANT(c->sType == VK_STRUCTURE_TYPE_COPY_BUFFER_TO_IMAGE_INFO_2 && !c->pNext && c->regionCount == 2);
    VKL_CHECK(COPY_TO_IMAGE, c, 145);
    for (unsigned i = 0; i < 2; i++) {
        WANT(c->pRegions[i].sType == VK_STRUCTURE_TYPE_BUFFER_IMAGE_COPY_2 && !c->pRegions[i].pNext);
        VKL_CHECK(IMAGE_REGION, &c->pRegions[i], 146 + i);
    }
}
/* another thread changes the count of the two arrays meanwhile: as many arrive as the count says */
static VKAPI_ATTR VkResult VKAPI_CALL CreateRenderPass2(VkDevice dev, const VkRenderPassCreateInfo2 *c, const VkAllocationCallbacks *a, VkRenderPass *out)
{
    (void)dev; (void)a; (void)out;
    const VkSubpassDescription2 *s = c->pSubpasses;
    uint32_t good = 0;
    while (good < s->colorAttachmentCount && s->pColorAttachments[good].sType == VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2 && s->pColorAttachments[good].attachment == good &&
           s->pResolveAttachments[good].sType == VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2 && s->pResolveAttachments[good].attachment == 100 + good) good++;
    if (good < s->colorAttachmentCount) failures++;
    return VK_SUCCESS;
}
/* another thread changes the type of the structure in the chain meanwhile: one of the two arrives, whole */
static VKAPI_ATTR VkResult VKAPI_CALL CreateSampler(VkDevice dev, const VkSamplerCreateInfo *c, const VkAllocationCallbacks *a, VkSampler *out)
{
    (void)dev; (void)a; (void)out;
    const VkSamplerCustomBorderColorCreateInfoEXT *b = c->pNext;
    const VkSamplerReductionModeCreateInfo *r = c->pNext;
    if (!(b->sType == VK_STRUCTURE_TYPE_SAMPLER_CUSTOM_BORDER_COLOR_CREATE_INFO_EXT ? (uint32_t)b->format == c->flags && b->customBorderColor.uint32[0] == c->flags
          : r->sType == VK_STRUCTURE_TYPE_SAMPLER_REDUCTION_MODE_CREATE_INFO && (uint32_t)r->reductionMode == c->flags)) failures++;
    return VK_SUCCESS;
}
/* pointers to pointers and a union in all three forms */
static VKAPI_ATTR void VKAPI_CALL CmdBuildAccelerationStructuresKHR(VkCommandBuffer cb, uint32_t n, const VkAccelerationStructureBuildGeometryInfoKHR *b, const VkAccelerationStructureBuildRangeInfoKHR *const *ranges)
{
    ARRIVED();
    (void)cb; (void)ranges;
    WANT(n == 1 && b->geometryCount == 3 && !b->pGeometries && b->ppGeometries);
    VKL_CHECK(BUILD_INFO, b, 150);
    for (unsigned i = 0; i < 3; i++) {
        const VkAccelerationStructureGeometryKHR *g = b->ppGeometries[i];
        WANT(g->sType == VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR && !g->pNext && g->geometryType == (VkGeometryTypeKHR)i);
        VKL_CHECK(GEOMETRY, g, 151 + i);
        size_t used = sizeof g->geometry.triangles;
        if (i == 0) VKL_CHECK(TRIANGLES, &g->geometry.triangles, 160);
        if (i == 1) { VKL_CHECK(AABBS, &g->geometry.aabbs, 161); used = sizeof g->geometry.aabbs; }
        if (i == 2) { VKL_CHECK(INSTANCES, &g->geometry.instances, 162); used = sizeof g->geometry.instances; }
#ifndef __x86_64__   /* what the arm leaves of the union is cleared, not left over from an earlier call */
        for (size_t k = used; k < sizeof g->geometry; k++) if (((const char *)&g->geometry)[k]) { vkl_bad("geometry", "rest", i); break; }
#endif
        (void)used;
    }
}
static VKAPI_ATTR void VKAPI_CALL GetDescriptorEXT(VkDevice dev, const VkDescriptorGetInfoEXT *i, size_t size, void *out)
{
    ARRIVED();
    (void)dev; (void)out;
    WANT(i->type == VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER && size == 16);
    VKL_CHECK(ADDRESS_INFO, i->data.pUniformBuffer, 170);
}
/* what a DXVK frame consists of most, with VK_EXT_descriptor_heap */
static VKAPI_ATTR void VKAPI_CALL CmdPushDataEXT(VkCommandBuffer cb, const VkPushDataInfoEXT *p)
{
    ARRIVED();
    (void)cb;
    WANT(p->sType == VK_STRUCTURE_TYPE_PUSH_DATA_INFO_EXT && !p->pNext);
    VKL_CHECK(PUSH_DATA, p, 173);
}
static VKAPI_ATTR VkResult VKAPI_CALL WriteResourceDescriptorsEXT(VkDevice dev, uint32_t n, const VkResourceDescriptorInfoEXT *r, const VkHostAddressRangeEXT *to)
{
    (void)dev; (void)to;
    commands++;
    WANT(n == 2);
    for (unsigned i = 0; i < n; i++) {
        WANT(r[i].sType == VK_STRUCTURE_TYPE_RESOURCE_DESCRIPTOR_INFO_EXT && !r[i].pNext && r[i].type == VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE);
        const VkImageDescriptorInfoEXT *d = r[i].data.pImage;
        WANT(d->sType == VK_STRUCTURE_TYPE_IMAGE_DESCRIPTOR_INFO_EXT && !d->pNext && d->pView->sType == VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO && !d->pView->pNext);
        VKL_CHECK(IMAGE_DESCRIPTOR, d, 174 + i);
        VKL_CHECK(IMAGE_VIEW, d->pView, 176 + i);
    }
    return VK_SUCCESS;
}
static VKAPI_ATTR VkResult VKAPI_CALL CreateComputePipelines(VkDevice dev, VkPipelineCache pc, uint32_t n, const VkComputePipelineCreateInfo *c, const VkAllocationCallbacks *a, VkPipeline *out)
{
    (void)dev; (void)pc; (void)a;
    commands++;
    WANT(n == 2);
    for (unsigned i = 0; i < n; i++) {
        WANT(c[i].sType == VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO && c[i].stage.sType == VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO && !strcmp(c[i].stage.pName, "main"));
        VKL_CHECK(COMPUTE, &c[i], 180 + i);
        VKL_CHECK(STAGE, &c[i].stage, 190 + i);
        out[i] = (VkPipeline)(uintptr_t)(0x100 + i);
    }
    return VK_SUCCESS;
}
static VKAPI_ATTR VkResult VKAPI_CALL CreateGraphicsPipelines(VkDevice dev, VkPipelineCache pc, uint32_t n, const VkGraphicsPipelineCreateInfo *c, const VkAllocationCallbacks *a, VkPipeline *out)
{
    (void)dev; (void)pc; (void)a;
    if (c->subpass >= VKL_CHANGING && c->subpass <= VKL_LINKED) {
#ifndef __x86_64__   /* which state pointers arrive fits what arrives of the states they depend on */
        const VkPipelineRasterizationStateCreateInfo *raster = c->pRasterizationState;
        if (c->subpass == VKL_CHANGING && (!c->pViewportState != !!raster->rasterizerDiscardEnable ||
                                           !c->pDepthStencilState != (raster->rasterizerDiscardEnable || !c->renderPass))) failures++;
        if (c->subpass == VKL_LIBRARY) WANT(c->pVertexInputState && c->pInputAssemblyState && !c->pViewportState && !c->pRasterizationState && !c->stageCount && !c->pStages);
        if (c->subpass == VKL_LINKED) WANT(!c->pVertexInputState && !c->pInputAssemblyState && c->pViewportState && c->pRasterizationState && c->stageCount == 1 && c->pStages);
#endif
        if (c->subpass == VKL_LIBRARY) *program_word = 0;
        out[0] = (VkPipeline)(uintptr_t)(0x300 + c->subpass);
        return VK_SUCCESS;
    }
    commands++;
    WANT(n == 1 && c->sType == VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO && c->stageCount == 1 && !strcmp(c->pStages[0].pName, "main"));
    VKL_CHECK(GRAPHICS, c, 200);
    const VkPipelineRasterizationStateCreateInfo *r = c->pRasterizationState;
    WANT(r && r->rasterizerDiscardEnable);
    if (r) {
        VKL_CHECK(RASTER, r, 201);
        const VkPipelineRasterizationLineStateCreateInfo *l = r->pNext;
        WANT(l && l->sType == VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_LINE_STATE_CREATE_INFO && !l->pNext);
        if (l) VKL_CHECK(LINE_STATE, l, 202);
#ifndef __x86_64__   /* the one structure with an alignment gap in the host's layout */
        if (l) WANT(!((const char *)l)[22] && !((const char *)l)[23]);
#endif
    }
#ifndef __x86_64__   /* states a pipeline that discards everything ignores: uninitialised in the program */
    WANT(!c->pTessellationState && !c->pViewportState && !c->pMultisampleState && !c->pDepthStencilState && !c->pColorBlendState);
#endif
    out[0] = (VkPipeline)(uintptr_t)0x200;
    return VK_SUCCESS;
}
static VKAPI_ATTR VkResult VKAPI_CALL GetPipelineKeyKHR(VkDevice dev, const VkPipelineCreateInfoKHR *c, VkPipelineBinaryKeyKHR *key)
{
    (void)dev;
    const VkGraphicsPipelineCreateInfo *g = c->pNext;
    WANT(g && g->sType == VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO && g->pColorBlendState && g->pViewportState);
    if (!g) return VK_SUCCESS;
    const VkPipelineRenderingCreateInfo *r = g->pNext;
    WANT(r && r->sType == VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO && r->colorAttachmentCount == 1 && !r->depthAttachmentFormat);
    const VkMemoryBarrierAccessFlags3KHR *last = r ? r->pNext : NULL;
    WANT(last && last->sType == VK_STRUCTURE_TYPE_MEMORY_BARRIER_ACCESS_FLAGS_3_KHR && !last->pNext);
    if (last) VKL_CHECK(ACCESS3, last, 203);
#ifndef __x86_64__   /* no depth format in the node behind it, no render pass: the program left the pointer uninitialised */
    WANT(!g->pDepthStencilState);
#endif
    key->keySize = 4;
    return VK_SUCCESS;
}
/* output structures: with a chain, with a pointer of the program's own, with arrays inside */
static VKAPI_ATTR void VKAPI_CALL GetBufferMemoryRequirements2(VkDevice dev, const VkBufferMemoryRequirementsInfo2 *i, VkMemoryRequirements2 *r)
{
    (void)dev;
    commands++;
    WANT(vkl_same(&i->buffer, sizeof i->buffer, 210, 0));
    VKL_FILL(REQUIREMENTS, r, 211);
    VkMemoryDedicatedRequirements *d = r->pNext;
    WANT(d && d->sType == VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS && !d->pNext);
    if (d) VKL_FILL(DEDICATED, d, 212);
}
static VKAPI_ATTR void VKAPI_CALL GetLatencyTimingsNV(VkDevice dev, VkSwapchainKHR sc, VkGetLatencyMarkerInfoNV *i)
{
    (void)dev; (void)sc;
    commands++;
    WANT(i->timingCount == 3 && i->pTimings);
    if (!i->pTimings) return;
    for (unsigned k = 0; k < 2; k++) VKL_FILL(FRAME_REPORT, &i->pTimings[k], 220 + k);
    i->timingCount = 2;
}
/* The array holds as many structures as the count says, also when the program's own count is raised after the conversion and
 * before this reads it; a second time after the answer: only the two structures written here go back. */
static VKAPI_ATTR void VKAPI_CALL GetImageSparseMemoryRequirements2(VkDevice dev, const VkImageSparseMemoryRequirementsInfo2 *i, uint32_t *n, VkSparseImageMemoryRequirements2 *r)
{
    (void)dev; (void)i;
    *program_word = 16;
    uint32_t good = 0;
    while (good < *n && r[good].sType == VK_STRUCTURE_TYPE_SPARSE_IMAGE_MEMORY_REQUIREMENTS_2 && !r[good].pNext) good++;
    WANT(good == *n);
    for (unsigned k = 0; k < 2; k++) VKL_FILL(SPARSE, &r[k], 240 + k);
    *n = 2;
    *program_word = 16;
}
/* two arrays with one count */
static VKAPI_ATTR VkResult VKAPI_CALL EnumeratePhysicalDeviceQueueFamilyPerformanceQueryCountersKHR(VkPhysicalDevice pd, uint32_t family, uint32_t *n, VkPerformanceCounterKHR *c, VkPerformanceCounterDescriptionKHR *d)
{
    (void)pd;
    WANT(family == 0 && *n == 3);
    for (unsigned k = 0; k < 3; k++) {
        int whole = c[k].sType == VK_STRUCTURE_TYPE_PERFORMANCE_COUNTER_KHR && !c[k].pNext && d[k].sType == VK_STRUCTURE_TYPE_PERFORMANCE_COUNTER_DESCRIPTION_KHR && !d[k].pNext;
        WANT(whole);
        if (!whole) break;
        VKL_FILL(COUNTER, &c[k], 242 + k);
        VKL_FILL(COUNTER_TEXT, &d[k], 245 + k);
    }
    return VK_SUCCESS;
}
/* an array whose count is in another structure, and one whose count has a name of its own */
static VKAPI_ATTR VkResult VKAPI_CALL GetDeviceFaultInfoEXT(VkDevice dev, VkDeviceFaultCountsEXT *n, VkDeviceFaultInfoEXT *f)
{
    (void)dev;
    WANT(n->addressInfoCount == 3 && f->pAddressInfos && !f->pVendorInfos);
    for (unsigned k = 0; k < 2; k++) VKL_FILL(FAULT_ADDRESS, &f->pAddressInfos[k], 248 + k);
    n->addressInfoCount = 2;
    return VK_SUCCESS;
}
static VKAPI_ATTR VkResult VKAPI_CALL GetDeviceFaultReportsKHR(VkDevice dev, uint64_t timeout, uint32_t *n, VkDeviceFaultInfoKHR *f)
{
    (void)dev;
    WANT(*n == 3 && timeout == 0x1122334455667788ull);
    for (unsigned k = 0; k < 3; k++) {
        int whole = f[k].sType == VK_STRUCTURE_TYPE_DEVICE_FAULT_INFO_KHR && !f[k].pNext;
        WANT(whole);
        if (!whole) break;
        VKL_FILL(FAULT, &f[k], 250 + k);
    }
    return VK_SUCCESS;
}
static VKAPI_ATTR void VKAPI_CALL GetPhysicalDeviceMemoryProperties(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties *m)
{
    (void)pd;
    memset(m, 0, sizeof *m);
    m->memoryTypeCount = 1;
    m->memoryHeapCount = VK_MAX_MEMORY_HEAPS;
    m->memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;   /* Titania caps host visible heaps in 2 GB programs */
    for (unsigned i = 0; i < VK_MAX_MEMORY_HEAPS; i++) VKL_FILL(HEAP, &m->memoryHeaps[i], 230 + i);
}
static VKAPI_ATTR void VKAPI_CALL GetPhysicalDeviceMemoryProperties2(VkPhysicalDevice pd, VkPhysicalDeviceMemoryProperties2 *m) { GetPhysicalDeviceMemoryProperties(pd, &m->memoryProperties); }

static VKAPI_ATTR VkResult VKAPI_CALL GetSemaphoreCounterValue(VkDevice dev, VkSemaphore s, uint64_t *v)
{
    static int fd = -2;
    (void)dev;
    switch ((uintptr_t)s) {
    case VKL_ASK_FAILURES: *v = failures; return VK_SUCCESS;
    case VKL_ASK_COMMANDS: *v = commands; return VK_SUCCESS;
    case VKL_COUNT_ONLY: count_only = 1; return VK_SUCCESS;
    case VKL_CHECK_AGAIN: count_only = 0; return VK_SUCCESS;
    case VKL_WORD_AT: program_word = (uint32_t *)v; return VK_SUCCESS;
    }
    if (fd == -2 && getenv("VKL_NO_COUNTER")) fd = -1;   /* to try the other way */
    if (fd == -2) {
        struct perf_event_attr a = { .type = PERF_TYPE_HARDWARE, .size = sizeof a, .config = PERF_COUNT_HW_INSTRUCTIONS, .exclude_kernel = 1, .exclude_hv = 1 };
        fd = (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
    }
    if (fd >= 0 && read(fd, v, sizeof *v) == (ssize_t)sizeof *v) return VK_SUCCESS;
    struct timespec t;   /* no counter on this computer: this thread's time in ns, the same ratio is asked of it */
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    *v = (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
    return VK_NOT_READY;
}

static VKAPI_ATTR VkResult VKAPI_CALL EnumerateExtensions(const VkExtensionProperties *have, uint32_t nhave, uint32_t *n, VkExtensionProperties *out)
{
    if (!out) { *n = nhave; return VK_SUCCESS; }
    if (*n > nhave) *n = nhave;
    memcpy(out, have, *n * sizeof *out);
    return *n < nhave ? VK_INCOMPLETE : VK_SUCCESS;
}
static VKAPI_ATTR VkResult VKAPI_CALL EnumerateInstanceExtensionProperties(const char *l, uint32_t *n, VkExtensionProperties *out)
{
    static const VkExtensionProperties e[] = { { "VK_KHR_get_physical_device_properties2", 2 }, { "VK_EXT_debug_utils", 2 } };
    (void)l;
    return EnumerateExtensions(e, 2, n, out);
}
static VKAPI_ATTR VkResult VKAPI_CALL EnumerateDeviceExtensionProperties(VkPhysicalDevice pd, const char *l, uint32_t *n, VkExtensionProperties *out)
{
    static const VkExtensionProperties e[] = { { "VK_KHR_deferred_host_operations", 4 }, { "VK_KHR_acceleration_structure", 13 }, { "VK_EXT_descriptor_buffer", 1 },
        { "VK_NV_low_latency2", 2 }, { "VK_KHR_maintenance8", 1 }, { "VK_EXT_line_rasterization", 1 }, { "VK_EXT_descriptor_heap", 1 }, { "VK_KHR_performance_query", 1 }, { "VK_EXT_device_fault", 2 }, { "VK_KHR_device_fault", 1 }, { "VK_KHR_pipeline_binary", 1 } };
    (void)pd; (void)l;
    return EnumerateExtensions(e, sizeof e / sizeof *e, n, out);
}
static VKAPI_ATTR VkResult VKAPI_CALL CreateInstance(const VkInstanceCreateInfo *c, const VkAllocationCallbacks *a, VkInstance *out)
{
    (void)c; (void)a;
    handle *h = calloc(1, 256);
    if (!h) return VK_ERROR_OUT_OF_HOST_MEMORY;
    h->loader = 0x01CDC0DE;
    *out = (VkInstance)h;
    return VK_SUCCESS;
}
static VKAPI_ATTR void VKAPI_CALL DestroyInstance(VkInstance i, const VkAllocationCallbacks *a) { (void)a; free(i); }
static VKAPI_ATTR VkResult VKAPI_CALL EnumeratePhysicalDevices(VkInstance i, uint32_t *n, VkPhysicalDevice *out)
{
    (void)i;
    if (out && *n) out[0] = (VkPhysicalDevice)&the_pd;
    *n = 1;
    return VK_SUCCESS;
}
static VKAPI_ATTR void VKAPI_CALL GetPhysicalDeviceProperties(VkPhysicalDevice pd, VkPhysicalDeviceProperties *p)
{
    (void)pd;
    memset(p, 0, sizeof *p);
    p->apiVersion = VK_API_VERSION_1_3;
    p->vendorID = 0x10005;
    p->deviceType = VK_PHYSICAL_DEVICE_TYPE_OTHER;
    strcpy(p->deviceName, "vk32_layout");
}
static VKAPI_ATTR void VKAPI_CALL GetPhysicalDeviceProperties2(VkPhysicalDevice pd, VkPhysicalDeviceProperties2 *p) { GetPhysicalDeviceProperties(pd, &p->properties); }
static VKAPI_ATTR void VKAPI_CALL GetPhysicalDeviceQueueFamilyProperties(VkPhysicalDevice pd, uint32_t *n, VkQueueFamilyProperties *q)
{
    (void)pd;
    if (q && *n) q[0] = (VkQueueFamilyProperties){ VK_QUEUE_GRAPHICS_BIT | VK_QUEUE_COMPUTE_BIT | VK_QUEUE_TRANSFER_BIT, 1, 64, { 1, 1, 1 } };
    *n = 1;
}
static VKAPI_ATTR void VKAPI_CALL GetPhysicalDeviceQueueFamilyProperties2(VkPhysicalDevice pd, uint32_t *n, VkQueueFamilyProperties2 *q) { GetPhysicalDeviceQueueFamilyProperties(pd, n, q ? &q->queueFamilyProperties : NULL); }
static VKAPI_ATTR VkResult VKAPI_CALL CreateDevice(VkPhysicalDevice pd, const VkDeviceCreateInfo *c, const VkAllocationCallbacks *a, VkDevice *out) { (void)pd; return CreateInstance((const void *)c, a, (VkInstance *)out); }
static VKAPI_ATTR void VKAPI_CALL GetDeviceQueue(VkDevice d, uint32_t f, uint32_t i, VkQueue *q) { (void)d; (void)f; (void)i; *q = (VkQueue)&the_queue; }
static VKAPI_ATTR VkResult VKAPI_CALL AllocateCommandBuffers(VkDevice d, const VkCommandBufferAllocateInfo *i, VkCommandBuffer *cb) { (void)d; (void)i; cb[0] = (VkCommandBuffer)&the_cb; return VK_SUCCESS; }
static VKAPI_ATTR VkResult VKAPI_CALL Nothing(void) { return VK_SUCCESS; }   /* everything else the loader or Titania asks for */

static PFN_vkVoidFunction find(const char *name)
{
    static const struct { const char *name; PFN_vkVoidFunction fn; } tab[] = {
#define T(f) { "vk" #f, (PFN_vkVoidFunction)f },
        T(CmdPipelineBarrier2) T(UpdateDescriptorSets) T(CmdBeginRendering) T(QueueSubmit2) T(CmdCopyBuffer2) T(CmdCopyBufferToImage2) T(CreateRenderPass2) T(CreateSampler) T(CmdBuildAccelerationStructuresKHR)
        T(GetDescriptorEXT) T(CmdPushDataEXT) T(WriteResourceDescriptorsEXT) T(CreateComputePipelines) T(CreateGraphicsPipelines) T(GetPipelineKeyKHR) T(GetBufferMemoryRequirements2) T(GetLatencyTimingsNV)
        T(GetImageSparseMemoryRequirements2) T(EnumeratePhysicalDeviceQueueFamilyPerformanceQueryCountersKHR) T(GetDeviceFaultInfoEXT) T(GetDeviceFaultReportsKHR)
        T(GetPhysicalDeviceMemoryProperties) T(GetPhysicalDeviceMemoryProperties2) T(GetSemaphoreCounterValue)
        T(EnumerateInstanceExtensionProperties) T(EnumerateDeviceExtensionProperties) T(CreateInstance) T(DestroyInstance) T(EnumeratePhysicalDevices)
        T(GetPhysicalDeviceProperties) T(GetPhysicalDeviceProperties2) T(GetPhysicalDeviceQueueFamilyProperties) T(GetPhysicalDeviceQueueFamilyProperties2)
        T(CreateDevice) T(GetDeviceQueue) T(AllocateCommandBuffers)
#undef T
        { "vkDestroyDevice", (PFN_vkVoidFunction)DestroyInstance },
    };
    for (size_t i = 0; i < sizeof tab / sizeof *tab; i++) if (!strcmp(tab[i].name, name)) return tab[i].fn;
    return NULL;
}
static VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL GetDeviceProcAddr(VkDevice d, const char *name) { (void)d; PFN_vkVoidFunction f = find(name); return f ? f : (PFN_vkVoidFunction)Nothing; }
EXPORT VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vk_icdGetInstanceProcAddr(VkInstance i, const char *name)
{
    (void)i;
    if (!strcmp(name, "vkGetDeviceProcAddr")) return (PFN_vkVoidFunction)GetDeviceProcAddr;
    PFN_vkVoidFunction f = find(name);
    return f || !i ? f : (PFN_vkVoidFunction)Nothing;
}
EXPORT VKAPI_ATTR VkResult VKAPI_CALL vk_icdNegotiateLoaderICDInterfaceVersion(uint32_t *v) { if (*v > 4) *v = 4; return VK_SUCCESS; }
