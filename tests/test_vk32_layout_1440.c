/* Every kind of structure member of the 32-bit Vulkan conversion (src/vulkan32.h, gen/gen_vulkan32.py) arrives at the driver as
 * its own compiler lays it out: joined fields, alignment gaps, arrays with a count, pointers to pointers, pNext chains, inline
 * structures, unions, output structures, and nothing of what the program left uninitialised. The driver is
 * tests/vk32_layout_icd.c. x64 has one layout on both sides: the same checks, no conversion.
 * Then what the conversion costs: the driver counts the instructions of 8 descriptor writes against those of 1. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"
#include "vk32_layout.h"
#ifndef _WIN64
#include "vk_thunks.inc"   /* here only asserts: this compiler lays out every structure as gen_vulkan32.py says the program does */
#endif

static int failures;
static void vkl_bad(const char *what, const char *field, unsigned seed)
{
    failures++;
    printf("FAIL: %s.%s (structure %u) is not what the driver wrote\n", what, field, seed);
}
#define CHECK(c) do { if (!(c)) { failures++; printf("FAIL: %s (line %d)\n", #c, __LINE__); } } while (0)
#define GARBAGE(x) memset(&(x), 0xA5, sizeof(x))   /* what an uninitialised structure holds */

static VkDevice dev;
static VkQueue queue;
static VkCommandBuffer cb;
static PFN_vkGetSemaphoreCounterValue ask;
static uint64_t ask_driver(unsigned what)
{
    uint64_t v = 0;
    return ask(dev, (VkSemaphore)(uintptr_t)what, &v) == VK_SUCCESS ? v : 0;
}
#define DEV(f) PFN_vk##f f = (PFN_vk##f)gdpa(dev, "vk" #f)

/* every structure starts as garbage: a field nobody sets shows up on the other side */
static void inputs(PFN_vkGetDeviceProcAddr gdpa)
{
    DEV(CmdPipelineBarrier2); DEV(UpdateDescriptorSets); DEV(CmdBeginRendering); DEV(QueueSubmit2); DEV(CmdCopyBuffer2); DEV(CmdCopyBufferToImage2);
    DEV(CmdBuildAccelerationStructuresKHR); DEV(GetDescriptorEXT); DEV(CmdPushDataEXT); DEV(WriteResourceDescriptorsEXT);

    VkMemoryBarrier2 mb[2]; VkBufferMemoryBarrier2 bb[3]; VkImageMemoryBarrier2 ib[4]; VkDependencyInfo d;
    VkMemoryBarrierAccessFlags3KHR c1[3], c2[3]; VkBaseInStructure unknown[3];
    GARBAGE(mb); GARBAGE(bb); GARBAGE(ib); GARBAGE(d); GARBAGE(c1); GARBAGE(c2);
    for (unsigned i = 0; i < 2; i++) {
        mb[i].sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER_2; mb[i].pNext = NULL;
        VKL_FILL(MEMORY_BARRIER, &mb[i], 10 + i);
    }
    for (unsigned i = 0; i < 3; i++) {
        c2[i].sType = c1[i].sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER_ACCESS_FLAGS_3_KHR;
        unknown[i].sType = (VkStructureType)0x7fff0001;
        c1[i].pNext = &unknown[i]; unknown[i].pNext = (const void *)&c2[i]; c2[i].pNext = NULL;
        VKL_FILL(ACCESS3, &c1[i], 30 + i);
        VKL_FILL(ACCESS3, &c2[i], 40 + i);
        bb[i].sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_BARRIER_2; bb[i].pNext = &c1[i];
        VKL_FILL(BUFFER_BARRIER, &bb[i], 20 + i);
    }
    for (unsigned i = 0; i < 4; i++) {
        ib[i].sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER_2; ib[i].pNext = NULL;
        VKL_FILL(IMAGE_BARRIER, &ib[i], 50 + i);
    }
    d.sType = VK_STRUCTURE_TYPE_DEPENDENCY_INFO; d.pNext = NULL;
    VKL_FILL(DEPENDENCY, &d, 1);
    d.memoryBarrierCount = 2; d.pMemoryBarriers = mb;
    d.bufferMemoryBarrierCount = 3; d.pBufferMemoryBarriers = bb;
    d.imageMemoryBarrierCount = 4; d.pImageMemoryBarriers = ib;
    CmdPipelineBarrier2(cb, &d);

    VkWriteDescriptorSet w[3]; VkDescriptorImageInfo ii[2]; VkDescriptorBufferInfo bi[2]; VkBufferView bv[2];
    GARBAGE(w); GARBAGE(ii); GARBAGE(bi);
    for (unsigned i = 0; i < 3; i++) {
        w[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[i].pNext = NULL; w[i].descriptorCount = 2;
        VKL_FILL(WRITE, &w[i], 60 + i);
    }
    for (unsigned k = 0; k < 2; k++) {
        VKL_FILL(IMAGE_INFO, &ii[k], 70 + k);
        VKL_FILL(BUFFER_INFO, &bi[k], 80 + k);
        vkl_put(&bv[k], sizeof bv[k], 90, k);
    }
    w[0].descriptorType = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE; w[0].pImageInfo = ii;
    w[1].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER; w[1].pBufferInfo = bi;
    w[2].descriptorType = VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER; w[2].pTexelBufferView = bv;
    UpdateDescriptorSets(dev, 3, w, 0, NULL);

    VkRenderingAttachmentInfo at[3]; VkRenderingInfo ri;
    GARBAGE(at); GARBAGE(ri);
    for (unsigned i = 0; i < 3; i++) {
        at[i].sType = VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO; at[i].pNext = NULL;
        VKL_FILL(ATTACHMENT, &at[i], 101 + i);
    }
    ri.sType = VK_STRUCTURE_TYPE_RENDERING_INFO; ri.pNext = NULL;
    VKL_FILL(RENDERING, &ri, 100);
    ri.colorAttachmentCount = 2; ri.pColorAttachments = at; ri.pDepthAttachment = &at[2]; ri.pStencilAttachment = NULL;
    CmdBeginRendering(cb, &ri);

    VkSemaphoreSubmitInfo sem[2][3]; VkCommandBufferSubmitInfo cs; VkSubmitInfo2 s[2];
    GARBAGE(sem); GARBAGE(cs); GARBAGE(s);
    cs.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_SUBMIT_INFO; cs.pNext = NULL; cs.commandBuffer = cb; cs.deviceMask = 0x12345678;
    for (unsigned i = 0; i < 2; i++) {
        for (unsigned k = 0; k < 3; k++) {
            sem[i][k].sType = VK_STRUCTURE_TYPE_SEMAPHORE_SUBMIT_INFO; sem[i][k].pNext = NULL;
            VKL_FILL(SEMAPHORE_SUBMIT, &sem[i][k], 110 + 10 * k + i);
        }
        s[i].sType = VK_STRUCTURE_TYPE_SUBMIT_INFO_2; s[i].pNext = NULL; s[i].flags = 0;
        s[i].waitSemaphoreInfoCount = 2; s[i].pWaitSemaphoreInfos = &sem[i][0];
        s[i].commandBufferInfoCount = 1; s[i].pCommandBufferInfos = &cs;
        s[i].signalSemaphoreInfoCount = 1; s[i].pSignalSemaphoreInfos = &sem[i][2];
    }
    CHECK(QueueSubmit2(queue, 2, s, VK_NULL_HANDLE) == VK_SUCCESS);

    VkBufferCopy2 r[2]; VkCopyBufferInfo2 ci;
    GARBAGE(r); GARBAGE(ci);
    for (unsigned i = 0; i < 2; i++) {
        r[i].sType = VK_STRUCTURE_TYPE_BUFFER_COPY_2; r[i].pNext = NULL;
        VKL_FILL(COPY_REGION, &r[i], 141 + i);
    }
    ci.sType = VK_STRUCTURE_TYPE_COPY_BUFFER_INFO_2; ci.pNext = NULL; ci.regionCount = 2; ci.pRegions = r;
    VKL_FILL(COPY_BUFFER, &ci, 140);
    CmdCopyBuffer2(cb, &ci);

    VkBufferImageCopy2 ir[2]; VkCopyBufferToImageInfo2 ti;
    GARBAGE(ir); GARBAGE(ti);
    for (unsigned i = 0; i < 2; i++) {
        ir[i].sType = VK_STRUCTURE_TYPE_BUFFER_IMAGE_COPY_2; ir[i].pNext = NULL;
        VKL_FILL(IMAGE_REGION, &ir[i], 146 + i);
    }
    ti.sType = VK_STRUCTURE_TYPE_COPY_BUFFER_TO_IMAGE_INFO_2; ti.pNext = NULL; ti.regionCount = 2; ti.pRegions = ir;
    VKL_FILL(COPY_TO_IMAGE, &ti, 145);
    CmdCopyBufferToImage2(cb, &ti);

    VkAccelerationStructureGeometryKHR g[3]; const VkAccelerationStructureGeometryKHR *gp[3]; VkAccelerationStructureBuildGeometryInfoKHR b;
    VkAccelerationStructureBuildRangeInfoKHR range[3] = {{0}}; const VkAccelerationStructureBuildRangeInfoKHR *rp = range;
    GARBAGE(g); GARBAGE(b);
    for (unsigned i = 0; i < 3; i++) {
        g[i].sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR; g[i].pNext = NULL; g[i].geometryType = (VkGeometryTypeKHR)i;
        VKL_FILL(GEOMETRY, &g[i], 151 + i);
        gp[i] = &g[i];
    }
    g[0].geometry.triangles.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR; g[0].geometry.triangles.pNext = NULL;
    VKL_FILL(TRIANGLES, &g[0].geometry.triangles, 160);
    g[1].geometry.aabbs.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_AABBS_DATA_KHR; g[1].geometry.aabbs.pNext = NULL;
    VKL_FILL(AABBS, &g[1].geometry.aabbs, 161);
    g[2].geometry.instances.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR; g[2].geometry.instances.pNext = NULL;
    VKL_FILL(INSTANCES, &g[2].geometry.instances, 162);
    b.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR; b.pNext = NULL;
    VKL_FILL(BUILD_INFO, &b, 150);
    b.geometryCount = 3; b.pGeometries = NULL; b.ppGeometries = gp;
    CmdBuildAccelerationStructuresKHR(cb, 1, &b, &rp);

    VkDescriptorAddressInfoEXT ai; VkDescriptorGetInfoEXT gi; char out[16];
    GARBAGE(ai); GARBAGE(gi);
    ai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_ADDRESS_INFO_EXT; ai.pNext = NULL;
    VKL_FILL(ADDRESS_INFO, &ai, 170);
    gi.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_GET_INFO_EXT; gi.pNext = NULL; gi.type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER; gi.data.pUniformBuffer = &ai;
    GetDescriptorEXT(dev, &gi, sizeof out, out);

    VkPushDataInfoEXT pd; VkResourceDescriptorInfoEXT rd[2]; VkImageDescriptorInfoEXT id[2]; VkImageViewCreateInfo vc[2]; VkHostAddressRangeEXT to[2] = {{0}};
    GARBAGE(pd); GARBAGE(rd); GARBAGE(id); GARBAGE(vc);
    pd.sType = VK_STRUCTURE_TYPE_PUSH_DATA_INFO_EXT; pd.pNext = NULL;
    VKL_FILL(PUSH_DATA, &pd, 173);
    CmdPushDataEXT(cb, &pd);
    for (unsigned i = 0; i < 2; i++) {
        vc[i].sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO; vc[i].pNext = NULL;
        VKL_FILL(IMAGE_VIEW, &vc[i], 176 + i);
        id[i].sType = VK_STRUCTURE_TYPE_IMAGE_DESCRIPTOR_INFO_EXT; id[i].pNext = NULL; id[i].pView = &vc[i];
        VKL_FILL(IMAGE_DESCRIPTOR, &id[i], 174 + i);
        rd[i].sType = VK_STRUCTURE_TYPE_RESOURCE_DESCRIPTOR_INFO_EXT; rd[i].pNext = NULL; rd[i].type = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE; rd[i].data.pImage = &id[i];
    }
    CHECK(WriteResourceDescriptorsEXT(dev, 2, rd, to) == VK_SUCCESS);
}

static void pipelines(PFN_vkGetDeviceProcAddr gdpa)
{
    DEV(CreateComputePipelines); DEV(CreateGraphicsPipelines);
    VkComputePipelineCreateInfo c[2]; VkPipeline p[2];
    GARBAGE(c);
    for (unsigned i = 0; i < 2; i++) {
        c[i].sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO; c[i].pNext = NULL;
        c[i].stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO; c[i].stage.pNext = NULL;
        c[i].stage.pName = "main"; c[i].stage.pSpecializationInfo = NULL;
        VKL_FILL(COMPUTE, &c[i], 180 + i);
        VKL_FILL(STAGE, &c[i].stage, 190 + i);
    }
    CHECK(CreateComputePipelines(dev, VK_NULL_HANDLE, 2, c, NULL, p) == VK_SUCCESS && (uintptr_t)p[0] == 0x100 && (uintptr_t)p[1] == 0x101);

    VkGraphicsPipelineCreateInfo g; VkPipelineRasterizationStateCreateInfo r; VkPipelineRasterizationLineStateCreateInfo l;
    GARBAGE(g); GARBAGE(r); GARBAGE(l);
    l.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_LINE_STATE_CREATE_INFO; l.pNext = NULL;
    VKL_FILL(LINE_STATE, &l, 202);
    r.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO; r.pNext = &l; r.rasterizerDiscardEnable = VK_TRUE;
    VKL_FILL(RASTER, &r, 201);
    VkPipelineShaderStageCreateInfo st = { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_VERTEX_BIT, VK_NULL_HANDLE, "main", NULL };
    VkPipelineVertexInputStateCreateInfo vi = { VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO };
    VkPipelineInputAssemblyStateCreateInfo ia = { VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO };
    g.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO; g.pNext = NULL; g.flags = 0; g.stageCount = 1; g.pStages = &st;
    g.pVertexInputState = &vi; g.pInputAssemblyState = &ia; g.pRasterizationState = &r; g.pDynamicState = NULL;
    VKL_FILL(GRAPHICS, &g, 200);
    CHECK(CreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &g, NULL, p) == VK_SUCCESS && (uintptr_t)p[0] == 0x200);

    DEV(GetPipelineKeyKHR);   /* the pipeline as a node of a chain, with nodes behind it */
    VkMemoryBarrierAccessFlags3KHR last = { VK_STRUCTURE_TYPE_MEMORY_BARRIER_ACCESS_FLAGS_3_KHR };
    VKL_FILL(ACCESS3, &last, 203);
    VkPipelineRenderingCreateInfo ri = { VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO, &last, .colorAttachmentCount = 1 };
    VkPipelineViewportStateCreateInfo vp = { VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO };
    VkPipelineMultisampleStateCreateInfo ms = { VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO };
    VkPipelineColorBlendStateCreateInfo bs = { VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO };
    r.rasterizerDiscardEnable = VK_FALSE;
    g.pNext = &ri; g.renderPass = VK_NULL_HANDLE; g.pViewportState = &vp; g.pMultisampleState = &ms; g.pColorBlendState = &bs;
    VkPipelineCreateInfoKHR whole = { VK_STRUCTURE_TYPE_PIPELINE_CREATE_INFO_KHR, &g };
    VkPipelineBinaryKeyKHR key = { VK_STRUCTURE_TYPE_PIPELINE_BINARY_KEY_KHR };
    CHECK(GetPipelineKeyKHR(dev, &whole, &key) == VK_SUCCESS && key.keySize == 4);
}

static void outputs(PFN_vkGetDeviceProcAddr gdpa, VkInstance inst, VkPhysicalDevice pd)
{
    DEV(GetBufferMemoryRequirements2); DEV(GetLatencyTimingsNV);
    LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
    VkBufferMemoryRequirementsInfo2 bi; VkMemoryRequirements2 mr; VkMemoryDedicatedRequirements dr;
    GARBAGE(bi); GARBAGE(mr); GARBAGE(dr);
    bi.sType = VK_STRUCTURE_TYPE_BUFFER_MEMORY_REQUIREMENTS_INFO_2; bi.pNext = NULL;
    vkl_put(&bi.buffer, sizeof bi.buffer, 210, 0);
    dr.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS; dr.pNext = NULL;
    mr.sType = VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2; mr.pNext = &dr;
    GetBufferMemoryRequirements2(dev, &bi, &mr);
    CHECK(mr.sType == VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2 && mr.pNext == &dr && dr.sType == VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS && !dr.pNext);
    VKL_CHECK(REQUIREMENTS, &mr, 211);
    VKL_CHECK(DEDICATED, &dr, 212);

    VkLatencyTimingsFrameReportNV t[3]; VkGetLatencyMarkerInfoNV li = { VK_STRUCTURE_TYPE_GET_LATENCY_MARKER_INFO_NV, NULL, 3, t };
    GARBAGE(t);
    for (unsigned k = 0; k < 3; k++) { t[k].sType = VK_STRUCTURE_TYPE_LATENCY_TIMINGS_FRAME_REPORT_NV; t[k].pNext = NULL; }
    GetLatencyTimingsNV(dev, VK_NULL_HANDLE, &li);
    CHECK(li.timingCount == 2 && li.pTimings == t && t[2].presentID == 0xA5A5A5A5A5A5A5A5ull);
    for (unsigned k = 0; k < 2; k++) VKL_CHECK(FRAME_REPORT, &t[k], 220 + k);

    VkPhysicalDeviceMemoryProperties mp;
    GARBAGE(mp);
    vkGetPhysicalDeviceMemoryProperties(pd, &mp);
    CHECK(mp.memoryTypeCount == 1 && mp.memoryHeapCount == VK_MAX_MEMORY_HEAPS);
    for (unsigned i = 0; i < VK_MAX_MEMORY_HEAPS; i++) VKL_CHECK(HEAP, &mp.memoryHeaps[i], 230 + i);
}

/* The count of an output array comes by pointer. The driver gets a count and an array that belong together, whatever another
 * thread writes into the program's count meanwhile, and what it did not write stays as it was. */
static void count_by_pointer(PFN_vkGetDeviceProcAddr gdpa, VkInstance inst, VkPhysicalDevice pd)
{
    DEV(GetImageSparseMemoryRequirements2);
    LOAD(inst, vkEnumeratePhysicalDeviceQueueFamilyPerformanceQueryCountersKHR);
    VkImageSparseMemoryRequirementsInfo2 i = { VK_STRUCTURE_TYPE_IMAGE_SPARSE_MEMORY_REQUIREMENTS_INFO_2, NULL, VK_NULL_HANDLE };
    VkSparseImageMemoryRequirements2 r[16];
    GARBAGE(r);
    for (unsigned k = 0; k < 16; k++) { r[k].sType = VK_STRUCTURE_TYPE_SPARSE_IMAGE_MEMORY_REQUIREMENTS_2; r[k].pNext = NULL; }
    uint32_t n = 3;
    ask(dev, (VkSemaphore)(uintptr_t)VKL_WORD_AT, (uint64_t *)&n);
    GetImageSparseMemoryRequirements2(dev, &i, &n, r);
#ifndef _WIN64   /* with one memory for both the other thread's count is the last one written */
    CHECK(n == 2);
#endif
    for (unsigned k = 0; k < 2; k++) VKL_CHECK(SPARSE, &r[k], 240 + k);
    unsigned touched = 0;
    for (unsigned k = 2; k < 16; k++) for (unsigned b = 0; b < sizeof r[k].memoryRequirements; b++) touched += ((unsigned char *)&r[k].memoryRequirements)[b] != 0xA5;
    CHECK(touched == 0);

    VkPerformanceCounterKHR c[3]; VkPerformanceCounterDescriptionKHR d[3];
    GARBAGE(c); GARBAGE(d);
    for (unsigned k = 0; k < 3; k++) {
        c[k].sType = VK_STRUCTURE_TYPE_PERFORMANCE_COUNTER_KHR; c[k].pNext = NULL;
        d[k].sType = VK_STRUCTURE_TYPE_PERFORMANCE_COUNTER_DESCRIPTION_KHR; d[k].pNext = NULL;
    }
    n = 3;
    CHECK(vkEnumeratePhysicalDeviceQueueFamilyPerformanceQueryCountersKHR(pd, 0, &n, c, d) == VK_SUCCESS && n == 3);
    for (unsigned k = 0; k < 3; k++) { VKL_CHECK(COUNTER, &c[k], 242 + k); VKL_CHECK(COUNTER_TEXT, &d[k], 245 + k); }

    DEV(GetDeviceFaultInfoEXT); DEV(GetDeviceFaultReportsKHR);
    VkDeviceFaultAddressInfoEXT a[3]; VkDeviceFaultInfoKHR f[3];
    GARBAGE(a); GARBAGE(f);
    VkDeviceFaultCountsEXT fc = { VK_STRUCTURE_TYPE_DEVICE_FAULT_COUNTS_EXT, NULL, 3 };
    VkDeviceFaultInfoEXT fi = { VK_STRUCTURE_TYPE_DEVICE_FAULT_INFO_EXT, .pAddressInfos = a };
    CHECK(GetDeviceFaultInfoEXT(dev, &fc, &fi) == VK_SUCCESS && fc.addressInfoCount == 2 && fi.pAddressInfos == a && a[2].reportedAddress == 0xA5A5A5A5A5A5A5A5ull);
    for (unsigned k = 0; k < 2; k++) VKL_CHECK(FAULT_ADDRESS, &a[k], 248 + k);
    for (unsigned k = 0; k < 3; k++) { f[k].sType = VK_STRUCTURE_TYPE_DEVICE_FAULT_INFO_KHR; f[k].pNext = NULL; }
    n = 3;
    CHECK(GetDeviceFaultReportsKHR(dev, 0x1122334455667788ull, &n, f) == VK_SUCCESS && n == 3);
    for (unsigned k = 0; k < 3; k++) VKL_CHECK(FAULT, &f[k], 250 + k);
}

/* data for a callback of the program: converted to the host's layout by the call and back for the callback */
static int told;
static VkBool32 VKAPI_CALL messenger(VkDebugUtilsMessageSeverityFlagBitsEXT sev, VkDebugUtilsMessageTypeFlagsEXT type, const VkDebugUtilsMessengerCallbackDataEXT *d, void *user)
{
    (void)sev; (void)type;
    if (d->messageIdNumber != 0x1440) return VK_FALSE;   /* the loader's own messages */
    told++;
    CHECK(user == &told && !strcmp(d->pMessage, "layout") && d->objectCount == 2 && d->pObjects[1].objectHandle == 0x1122334455667788ull);
    CHECK(d->pObjects[0].objectType == VK_OBJECT_TYPE_BUFFER && !strcmp(d->pObjects[1].pObjectName, "second"));
    return VK_FALSE;
}
static void callback_data(VkInstance inst)
{
    LOAD(inst, vkCreateDebugUtilsMessengerEXT); LOAD(inst, vkDestroyDebugUtilsMessengerEXT); LOAD(inst, vkSubmitDebugUtilsMessageEXT);
    VkDebugUtilsMessengerCreateInfoEXT ci = { VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CREATE_INFO_EXT, NULL, 0, VK_DEBUG_UTILS_MESSAGE_SEVERITY_INFO_BIT_EXT,
        VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT, messenger, &told };
    VkDebugUtilsMessengerEXT m = VK_NULL_HANDLE;
    CHECK(vkCreateDebugUtilsMessengerEXT(inst, &ci, NULL, &m) == VK_SUCCESS);
    VkDebugUtilsObjectNameInfoEXT o[2] = { { VK_STRUCTURE_TYPE_DEBUG_UTILS_OBJECT_NAME_INFO_EXT, NULL, VK_OBJECT_TYPE_BUFFER, 1, "first" },
        { VK_STRUCTURE_TYPE_DEBUG_UTILS_OBJECT_NAME_INFO_EXT, NULL, VK_OBJECT_TYPE_IMAGE, 0x1122334455667788ull, "second" } };
    VkDebugUtilsMessengerCallbackDataEXT d = { VK_STRUCTURE_TYPE_DEBUG_UTILS_MESSENGER_CALLBACK_DATA_EXT, NULL, 0, "id", 0x1440, "layout", 0, NULL, 0, NULL, 2, o };
    vkSubmitDebugUtilsMessageEXT(inst, VK_DEBUG_UTILS_MESSAGE_SEVERITY_INFO_BIT_EXT, VK_DEBUG_UTILS_MESSAGE_TYPE_GENERAL_BIT_EXT, &d);
    CHECK(told == 1);
    vkDestroyDebugUtilsMessengerEXT(inst, m, NULL);
}

/* a count is read once: what the driver sees is as long as what was converted, also while another thread writes the count */
static volatile LONG stop;
static DWORD WINAPI flip(void *count)
{
    while (!stop) *(volatile uint32_t *)count ^= 1 ^ 16;
    return 0;
}
static void changing_count(PFN_vkGetDeviceProcAddr gdpa)
{
    DEV(CreateRenderPass2);
    enum { MANY = 16 };
    VkAttachmentReference2 color[MANY], resolve[MANY];
    for (unsigned i = 0; i < MANY; i++) {
        color[i] = (VkAttachmentReference2){ VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2, NULL, i };
        resolve[i] = (VkAttachmentReference2){ VK_STRUCTURE_TYPE_ATTACHMENT_REFERENCE_2, NULL, 100 + i };
    }
    VkSubpassDescription2 s = { VK_STRUCTURE_TYPE_SUBPASS_DESCRIPTION_2, .colorAttachmentCount = 1, .pColorAttachments = color, .pResolveAttachments = resolve };
    VkRenderPassCreateInfo2 c = { VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO_2, .subpassCount = 1, .pSubpasses = &s };
    VkRenderPass rp;
    HANDLE t = CreateThread(NULL, 0, flip, &s.colorAttachmentCount, 0, NULL);
    CHECK(t != NULL);
    for (DWORD end = GetTickCount() + 100; (LONG)(GetTickCount() - end) < 0; ) for (int i = 0; i < 100; i++) CreateRenderPass2(dev, &c, NULL, &rp);
    stop = 1;
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}

/* Whatever another thread writes meanwhile, what arrives fits together: a structure of a chain is as long as its type says, and
 * the state pointers of a pipeline are the ones the states that arrived with them call for. */
static struct { volatile uint32_t *at; uint32_t bits; } flips[2];
static DWORD WINAPI flip_both(void *u)
{
    (void)u;
    for (unsigned k = 0; !stop; k++) *flips[k & 1].at ^= flips[k & 1].bits;
    return 0;
}
#define WHILE_FLIPPING(call) do { \
    stop = 0; \
    HANDLE thread = CreateThread(NULL, 0, flip_both, NULL, 0, NULL); \
    CHECK(thread != NULL); \
    for (DWORD end = GetTickCount() + 100; (LONG)(GetTickCount() - end) < 0; ) for (int i = 0; i < 100; i++) { call; } \
    stop = 1; \
    WaitForSingleObject(thread, INFINITE); \
    CloseHandle(thread); } while (0)
static void changing_states(PFN_vkGetDeviceProcAddr gdpa)
{
    DEV(CreateSampler); DEV(CreateGraphicsPipelines);
    unsigned before = (unsigned)ask_driver(VKL_ASK_FAILURES);
    VkSamplerCustomBorderColorCreateInfoEXT b = { VK_STRUCTURE_TYPE_SAMPLER_CUSTOM_BORDER_COLOR_CREATE_INFO_EXT };   /* the longer one: 28 bytes, the other 12 */
    VkSamplerCreateInfo sc = { VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO, &b };
    VkSampler sampler;
    uint32_t unused = 0;
    flips[0].at = (volatile uint32_t *)&b.sType; flips[0].bits = VK_STRUCTURE_TYPE_SAMPLER_CUSTOM_BORDER_COLOR_CREATE_INFO_EXT ^ VK_STRUCTURE_TYPE_SAMPLER_REDUCTION_MODE_CREATE_INFO;
    flips[1].at = &unused; flips[1].bits = 1;
    WHILE_FLIPPING(sc.flags++; b.format = (VkFormat)sc.flags; b.customBorderColor.uint32[0] = sc.flags; CreateSampler(dev, &sc, NULL, &sampler));
    unsigned mixed = (unsigned)ask_driver(VKL_ASK_FAILURES);
    if (mixed != before) { failures++; printf("FAIL: %u structures arrived with the type of one and the length of another (type read more than once)\n", mixed - before); }

    VkPipelineShaderStageCreateInfo st = { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_VERTEX_BIT, VK_NULL_HANDLE, "main", NULL };
    VkPipelineVertexInputStateCreateInfo vi = { VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO };
    VkPipelineInputAssemblyStateCreateInfo ia = { VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO };
    VkPipelineViewportStateCreateInfo vp = { VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO };
    VkPipelineRasterizationStateCreateInfo rs = { VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO };
    VkPipelineMultisampleStateCreateInfo ms = { VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO };
    VkPipelineDepthStencilStateCreateInfo ds = { VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO };
    VkPipelineColorBlendStateCreateInfo bs = { VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO };
    VkPipelineRenderingCreateInfo color_only = { VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO, .colorAttachmentCount = 1 };
    VkGraphicsPipelineCreateInfo g = { VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO, &color_only, 0, 1, &st, &vi, &ia, NULL, &vp, &rs, &ms, &ds, &bs, NULL, .subpass = VKL_CHANGING };
    VkPipeline library, linked;
    flips[0].at = &rs.rasterizerDiscardEnable; flips[0].bits = 1;   /* the viewport, depth and blend states depend on it */
    flips[1].at = (volatile uint32_t *)&g.renderPass; flips[1].bits = 0x500;   /* the depth state too, without a depth format */
    WHILE_FLIPPING(CreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &g, NULL, &linked));
    unsigned wrong = (unsigned)ask_driver(VKL_ASK_FAILURES);
    if (wrong != mixed) { failures++; printf("FAIL: %u pipelines arrived with the state pointers of other states (states read more than once)\n", wrong - mixed); }

    /* the driver clears the library's flags while it is called: it is remembered as the library the driver was given */
    VkGraphicsPipelineLibraryCreateInfoEXT part = { VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_LIBRARY_CREATE_INFO_EXT, NULL, VK_GRAPHICS_PIPELINE_LIBRARY_VERTEX_INPUT_INTERFACE_BIT_EXT };
    VkGraphicsPipelineCreateInfo l;
    GARBAGE(l);
    l.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO; l.pNext = &part; l.flags = VK_PIPELINE_CREATE_LIBRARY_BIT_KHR;
    l.pVertexInputState = &vi; l.pInputAssemblyState = &ia; l.pDynamicState = NULL; l.subpass = VKL_LIBRARY;
    ask(dev, (VkSemaphore)(uintptr_t)VKL_WORD_AT, (uint64_t *)&l.flags);
    CHECK(CreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &l, NULL, &library) == VK_SUCCESS && l.flags == 0);
    VkPipelineLibraryCreateInfoKHR parts = { VK_STRUCTURE_TYPE_PIPELINE_LIBRARY_CREATE_INFO_KHR, NULL, 1, &library };
    rs.rasterizerDiscardEnable = VK_FALSE;
    g.pNext = &parts; g.renderPass = VK_NULL_HANDLE; g.subpass = VKL_LINKED;
    memset(&g.pVertexInputState, 0xA5, sizeof g.pVertexInputState); memset(&g.pInputAssemblyState, 0xA5, sizeof g.pInputAssemblyState);   /* the library has them */
    CHECK(CreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &g, NULL, &linked) == VK_SUCCESS);
    CHECK((unsigned)ask_driver(VKL_ASK_FAILURES) == wrong);
}

/* The converter copied every member on its own with a memcpy of variable length (rep movsb): seven descriptor writes more cost 27
 * times the instructions of a loop of 4-byte steps over the same bytes. At most 10 times now (it was 5 when this was written). */
static const char *unit;
static uint64_t meter(void)
{
    uint64_t v = 0;
    unit = ask(dev, (VkSemaphore)(uintptr_t)VKL_ASK_COST, &v) == VK_SUCCESS ? "instructions" : "ns";
    return v;
}
#define CHEAPEST(what) ({ uint64_t best = ~0ull; \
    for (int b = 0; b < 10; b++) { uint64_t a = meter(); for (int k = 0; k < 100; k++) { what; } a = meter() - a; if (a < best) best = a; } \
    (unsigned)(best / 100); })
static uint32_t from[256], to[256];
static __attribute__((noinline)) void copy_words(size_t n)
{
    for (size_t k = 0; k < n; k++) { uint32_t v = from[k]; __asm__ __volatile__("" : "+r"(v) : : "memory"); to[k] = v; }
}
static void price(PFN_vkGetDeviceProcAddr gdpa)
{
    DEV(UpdateDescriptorSets);
    VkWriteDescriptorSet w[8]; VkDescriptorImageInfo ii[8] = {{0}};
    GARBAGE(w);
    for (unsigned i = 0; i < 8; i++) {
        w[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET; w[i].pNext = NULL; w[i].descriptorCount = 1;
        w[i].descriptorType = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE; w[i].pImageInfo = &ii[i];
    }
    ask_driver(VKL_COUNT_ONLY);
    unsigned eight = CHEAPEST(UpdateDescriptorSets(dev, 8, w, 0, NULL)), one = CHEAPEST(UpdateDescriptorSets(dev, 1, w, 0, NULL));
    unsigned copy = CHEAPEST(copy_words(7 * (sizeof w[0] + sizeof ii[0]) / 4));
    ask_driver(VKL_CHECK_AGAIN);
    printf("%s: 1 write %u, 8 writes %u, a copy of the bytes of 7 writes %u\n", unit, one, eight, copy);
    CHECK(eight <= one + 10 * copy);   /* eight - one wraps around where noise makes one write the dearer one */
}

int main(void)
{
    if (!vk_init()) { printf("TEST_VK32_LAYOUT_1440 SKIP (no vulkan)\n"); return 0; }
    LOAD(NULL, vkCreateInstance);
    const char *iext[] = { "VK_EXT_debug_utils" };
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "layout", 1, "t", 1, VK_API_VERSION_1_3 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 1, iext };
    VkInstance inst;
    VkResult r = vkCreateInstance(&ici, NULL, &inst);
    if (r != VK_SUCCESS) { printf("FAIL: vkCreateInstance %d\n", r); return 1; }
    LOAD(inst, vkEnumeratePhysicalDevices); LOAD(inst, vkGetPhysicalDeviceProperties); LOAD(inst, vkCreateDevice); LOAD(inst, vkGetDeviceProcAddr);
    uint32_t n = 1;
    VkPhysicalDevice pd;
    r = vkEnumeratePhysicalDevices(inst, &n, &pd);
    if (r < 0 || n != 1) { printf("FAIL: vkEnumeratePhysicalDevices %d, %u devices\n", r, n); return 1; }
    VkPhysicalDeviceProperties pp;
    vkGetPhysicalDeviceProperties(pd, &pp);
    if (strcmp(pp.deviceName, "vk32_layout")) { printf("FAIL: the driver is %s, not vk32_layout_icd.so (VK_DRIVER_FILES)\n", pp.deviceName); return 1; }
    float prio = 1;
    const char *dext[] = { "VK_KHR_deferred_host_operations", "VK_KHR_acceleration_structure", "VK_EXT_descriptor_buffer", "VK_NV_low_latency2", "VK_KHR_maintenance8", "VK_EXT_line_rasterization", "VK_EXT_descriptor_heap", "VK_KHR_performance_query", "VK_EXT_device_fault", "VK_KHR_device_fault", "VK_KHR_pipeline_binary" };
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, 0, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, NULL, 0, 1, &qci, 0, NULL, sizeof dext / sizeof *dext, dext, NULL };
    r = vkCreateDevice(pd, &dci, NULL, &dev);
    if (r != VK_SUCCESS) { printf("FAIL: vkCreateDevice %d\n", r); return 1; }
    PFN_vkGetDeviceProcAddr gdpa = vkGetDeviceProcAddr;
    DEV(GetDeviceQueue); DEV(AllocateCommandBuffers); DEV(DestroyDevice);
    ask = (PFN_vkGetSemaphoreCounterValue)gdpa(dev, "vkGetSemaphoreCounterValue");
    GetDeviceQueue(dev, 0, 0, &queue);
    VkCommandBufferAllocateInfo cai = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, VK_NULL_HANDLE, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
    CHECK(AllocateCommandBuffers(dev, &cai, &cb) == VK_SUCCESS);

    for (int round = 0; round < 2; round++) {   /* the second time over the leavings of the first */
        inputs(gdpa);
        pipelines(gdpa);
        outputs(gdpa, inst, pd);
    }
    unsigned arrived = (unsigned)ask_driver(VKL_ASK_COMMANDS);
    CHECK(arrived == 2 * 14);
    callback_data(inst);
    count_by_pointer(gdpa, inst, pd);
    unsigned wrong = (unsigned)ask_driver(VKL_ASK_FAILURES);
    if (wrong) { failures++; printf("FAIL: %u fields arrived wrong at the driver\n", wrong); }
    changing_count(gdpa);
    unsigned late = (unsigned)ask_driver(VKL_ASK_FAILURES) - wrong;
    if (late) { failures++; printf("FAIL: %u calls reached the driver with a count larger than its arrays (count read more than once)\n", late); }
    changing_states(gdpa);
    price(gdpa);
    DestroyDevice(dev, NULL);
    printf(failures ? "TEST_VK32_LAYOUT_1440 FAILED (%d)\n" : "TEST_VK32_LAYOUT_1440 OK\n", failures);
    return failures != 0;
}
