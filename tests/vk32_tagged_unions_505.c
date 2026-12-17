/*
 * Topic 505: 32-bit i386 Vulkan discriminated tagged-union struct conversion
 * and un-hiding of the 15 extensions previously blocked by hide32[].
 *
 * Tests compile-time Windows i386 layout expectations, device extension
 * advertisement, and live Vulkan calls across converted tagged-union structs:
 *   - VK_KHR_acceleration_structure (VkAccelerationStructureGeometryKHR +
 *     VkAccelerationStructureGeometryDataKHR, both pGeometries and ppGeometries)
 *   - VK_EXT_descriptor_buffer (VkDescriptorGetInfoEXT + VkDescriptorDataEXT)
 *   - VK_EXT_descriptor_heap (VkResourceDescriptorInfoEXT + VkResourceDescriptorDataEXT,
 *     VkDescriptorSetAndBindingMappingEXT + VkDescriptorMappingSourceDataEXT)
 *   - VK_EXT_device_generated_commands (VkIndirectExecutionSetCreateInfoEXT +
 *     VkIndirectExecutionSetInfoEXT, VkIndirectCommandsLayoutTokenEXT)
 *   - VK_KHR_ray_tracing_pipeline + VK_KHR_deferred_host_operations (VkRayTracingPipelineCreateInfoKHR
 *     arrays, converted parameters kept alive while the operation is deferred)
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "vk_common.h"

#ifndef _WIN64
/* Verify Windows i386 MSVC-compatible 8-byte alignment on 64-bit union/struct members
 * (these differ from Linux i386 4-byte alignment and require VK32_UNION conversion). */
_Static_assert(sizeof(VkAccelerationStructureGeometryTrianglesDataKHR) == 56, "TrianglesData size");
_Static_assert(offsetof(VkAccelerationStructureGeometryTrianglesDataKHR, vertexData) == 16, "TrianglesData.vertexData off");
_Static_assert(sizeof(VkAccelerationStructureGeometryInstancesDataKHR) == 24, "InstancesData size");
_Static_assert(offsetof(VkAccelerationStructureGeometryInstancesDataKHR, data) == 16, "InstancesData.data off");
_Static_assert(sizeof(VkAccelerationStructureGeometryDataKHR) == 56, "GeometryData union size");
_Static_assert(sizeof(VkAccelerationStructureGeometryKHR) == 80, "GeometryKHR size");
_Static_assert(offsetof(VkAccelerationStructureGeometryKHR, geometry) == 16, "GeometryKHR.geometry off");
_Static_assert(offsetof(VkAccelerationStructureGeometryKHR, flags) == 72, "GeometryKHR.flags off");
_Static_assert(sizeof(VkAccelerationStructureBuildGeometryInfoKHR) == 64, "BuildGeometryInfoKHR size");
_Static_assert(offsetof(VkAccelerationStructureBuildGeometryInfoKHR, pGeometries) == 44, "BuildGeometryInfoKHR.pGeometries off");
_Static_assert(offsetof(VkAccelerationStructureBuildGeometryInfoKHR, ppGeometries) == 48, "BuildGeometryInfoKHR.ppGeometries off");
_Static_assert(offsetof(VkAccelerationStructureBuildGeometryInfoKHR, scratchData) == 56, "BuildGeometryInfoKHR.scratchData off");
_Static_assert(sizeof(VkDescriptorGetInfoEXT) == 24, "DescriptorGetInfoEXT size");
_Static_assert(offsetof(VkDescriptorGetInfoEXT, data) == 16, "DescriptorGetInfoEXT.data off");
_Static_assert(sizeof(VkDescriptorImageInfo) == 24, "DescriptorImageInfo size");
_Static_assert(sizeof(VkDescriptorAddressInfoEXT) == 32, "DescriptorAddressInfoEXT size");
_Static_assert(sizeof(VkTexelBufferDescriptorInfoEXT) == 32, "TexelBufferDescriptorInfoEXT size");
_Static_assert(offsetof(VkTexelBufferDescriptorInfoEXT, addressRange) == 16, "TexelBufferDescriptorInfoEXT.addressRange off");
_Static_assert(sizeof(VkIndirectExecutionSetPipelineInfoEXT) == 24, "IndirectExecutionSetPipelineInfoEXT size");
_Static_assert(offsetof(VkIndirectExecutionSetPipelineInfoEXT, initialPipeline) == 8, "IndirectExecutionSetPipelineInfoEXT.initialPipeline off");
_Static_assert(sizeof(VkTensorViewCreateInfoARM) == 32, "TensorViewCreateInfoARM size");
_Static_assert(offsetof(VkTensorViewCreateInfoARM, tensor) == 16, "TensorViewCreateInfoARM.tensor off");
/* ray tracing pipelines, deferred host copies, descriptor heaps (Linux i386: 64 / 28 / 20 bytes) */
_Static_assert(sizeof(VkRayTracingPipelineCreateInfoKHR) == 72, "RayTracingPipelineCreateInfoKHR size");
_Static_assert(offsetof(VkRayTracingPipelineCreateInfoKHR, layout) == 48, "RayTracingPipelineCreateInfoKHR.layout off");
_Static_assert(offsetof(VkRayTracingPipelineCreateInfoKHR, basePipelineHandle) == 56, "RayTracingPipelineCreateInfoKHR.basePipelineHandle off");
_Static_assert(offsetof(VkRayTracingPipelineCreateInfoKHR, basePipelineIndex) == 64, "RayTracingPipelineCreateInfoKHR.basePipelineIndex off");
_Static_assert(sizeof(VkRayTracingShaderGroupCreateInfoKHR) == 32, "RayTracingShaderGroupCreateInfoKHR size");
_Static_assert(sizeof(VkCopyAccelerationStructureInfoKHR) == 32, "CopyAccelerationStructureInfoKHR size");
_Static_assert(sizeof(VkCopyAccelerationStructureToMemoryInfoKHR) == 32, "CopyAccelerationStructureToMemoryInfoKHR size");
_Static_assert(offsetof(VkCopyAccelerationStructureToMemoryInfoKHR, dst) == 16, "CopyAccelerationStructureToMemoryInfoKHR.dst off");
_Static_assert(sizeof(VkCopyMemoryToAccelerationStructureInfoKHR) == 32, "CopyMemoryToAccelerationStructureInfoKHR size");
_Static_assert(sizeof(VkDeviceOrHostAddressKHR) == 8 && _Alignof(VkDeviceOrHostAddressKHR) == 8, "DeviceOrHostAddressKHR");
_Static_assert(sizeof(VkAccelerationStructureCreateInfoKHR) == 56, "AccelerationStructureCreateInfoKHR size");
_Static_assert(sizeof(VkDescriptorBufferBindingInfoEXT) == 24, "DescriptorBufferBindingInfoEXT size");
_Static_assert(sizeof(VkDescriptorSetAndBindingMappingEXT) == 76, "DescriptorSetAndBindingMappingEXT size");
_Static_assert(offsetof(VkDescriptorSetAndBindingMappingEXT, sourceData) == 28, "DescriptorSetAndBindingMappingEXT.sourceData off");
_Static_assert(sizeof(VkBindHeapInfoEXT) == 40, "BindHeapInfoEXT size");
#endif

static int fail(const char *msg)
{
    printf("FAIL: %s\n", msg);
    return 1;
}

static int has_ext(const VkExtensionProperties *exts, uint32_t n, const char *name)
{
    for (uint32_t i = 0; i < n; i++)
        if (!strcmp(exts[i].extensionName, name)) return 1;
    return 0;
}

static uint32_t find_mem_type(const VkPhysicalDeviceMemoryProperties *mp, uint32_t bits, VkMemoryPropertyFlags req)
{
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++)
        if ((bits & (1u << i)) && (mp->memoryTypes[i].propertyFlags & req) == req) return i;
    for (uint32_t i = 0; i < mp->memoryTypeCount; i++)
        if (bits & (1u << i)) return i;
    return UINT32_MAX;
}

/* Minimal valid SPIR-V 1.0 compute shader: void main() {} with LocalSize(1,1,1) */
static const uint32_t trivial_cs_spv[] = {
    0x07230203u, 0x00010000u, 0x00000000u, 5u, 0u,
    (2u << 16) | 17u, 1u,                                 /* OpCapability Shader */
    (3u << 16) | 14u, 0u, 1u,                             /* OpMemoryModel Logical GLSL450 */
    (5u << 16) | 15u, 5u, 4u, 0x6e69616du, 0u,            /* OpEntryPoint GLCompute %4 "main" */
    (6u << 16) | 16u, 4u, 17u, 1u, 1u, 1u,                /* OpExecutionMode %4 LocalSize 1 1 1 */
    (2u << 16) | 19u, 1u,                                 /* %1 = OpTypeVoid */
    (3u << 16) | 33u, 2u, 1u,                             /* %2 = OpTypeFunction %1 */
    (5u << 16) | 54u, 1u, 4u, 0u, 2u,                     /* %4 = OpFunction %1 None %2 */
    (2u << 16) | 248u, 3u,                                /* %3 = OpLabel */
    (1u << 16) | 253u,                                    /* OpReturn */
    (1u << 16) | 56u,                                     /* OpFunctionEnd */
};

static int test_acceleration_structure(VkInstance inst, VkPhysicalDevice pd, uint32_t qfi,
                                       const VkExtensionProperties *exts, uint32_t nexts)
{
    if (!has_ext(exts, nexts, VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) ||
        !has_ext(exts, nexts, VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME)) {
        printf("  AS: not advertised on ICD (skip)\n");
        return 0;
    }

    LOAD(inst, vkGetPhysicalDeviceFeatures2);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    VkPhysicalDeviceAccelerationStructureFeaturesKHR as_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR, NULL
    };
    VkPhysicalDeviceBufferDeviceAddressFeatures bda_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &as_feat
    };
    VkPhysicalDeviceFeatures2 feat2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, &bda_feat };
    vkGetPhysicalDeviceFeatures2(pd, &feat2);
    if (!as_feat.accelerationStructure || !bda_feat.bufferDeviceAddress) {
        printf("  AS: feature unsupported on ICD (skip)\n");
        return 0;
    }

    const char *dev_exts[4];
    uint32_t ndev_exts = 0;
    dev_exts[ndev_exts++] = VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME;
    dev_exts[ndev_exts++] = VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME;
    if (has_ext(exts, nexts, VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME))
        dev_exts[ndev_exts++] = VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME;

    VkPhysicalDeviceAccelerationStructureFeaturesKHR en_as = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR, NULL
    };
    en_as.accelerationStructure = VK_TRUE;
    VkPhysicalDeviceBufferDeviceAddressFeatures en_bda = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &en_as
    };
    en_bda.bufferDeviceAddress = VK_TRUE;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qfi, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &en_bda, 0, 1, &qci, 0, NULL, ndev_exts, dev_exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    VkResult r = vkCreateDevice(pd, &dci, NULL, &dev);
    if (r != VK_SUCCESS) return fail("AS: vkCreateDevice failed");

    PFN_vkDestroyDevice pDestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
    PFN_vkGetAccelerationStructureBuildSizesKHR pGetBuildSizes =
        (PFN_vkGetAccelerationStructureBuildSizesKHR)vkGetDeviceProcAddr(dev, "vkGetAccelerationStructureBuildSizesKHR");
    if (!pGetBuildSizes) {
        pDestroyDevice(dev, NULL);
        return fail("AS: vkGetAccelerationStructureBuildSizesKHR missing");
    }

    /* 1. TRIANGLES via pGeometries (count=2, exercises 80->68 array stride & 56->52 union arm) */
    VkAccelerationStructureGeometryKHR tri_geoms[2];
    memset(tri_geoms, 0, sizeof tri_geoms);
    for (int i = 0; i < 2; i++) {
        tri_geoms[i].sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
        tri_geoms[i].geometryType = VK_GEOMETRY_TYPE_TRIANGLES_KHR;
        tri_geoms[i].flags = VK_GEOMETRY_OPAQUE_BIT_KHR;
        tri_geoms[i].geometry.triangles.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_TRIANGLES_DATA_KHR;
        tri_geoms[i].geometry.triangles.vertexFormat = VK_FORMAT_R32G32B32_SFLOAT;
        tri_geoms[i].geometry.triangles.vertexStride = 12;
        tri_geoms[i].geometry.triangles.maxVertex = 32;
        tri_geoms[i].geometry.triangles.indexType = VK_INDEX_TYPE_UINT32;
    }
    uint32_t tri_prims[2] = { 16, 24 };
    VkAccelerationStructureBuildGeometryInfoKHR bgi;
    memset(&bgi, 0, sizeof bgi);
    bgi.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_GEOMETRY_INFO_KHR;
    bgi.type = VK_ACCELERATION_STRUCTURE_TYPE_BOTTOM_LEVEL_KHR;
    bgi.flags = VK_BUILD_ACCELERATION_STRUCTURE_PREFER_FAST_TRACE_BIT_KHR;
    bgi.mode = VK_BUILD_ACCELERATION_STRUCTURE_MODE_BUILD_KHR;
    bgi.geometryCount = 2;
    bgi.pGeometries = tri_geoms;

    VkAccelerationStructureBuildSizesInfoKHR sz_tri = { VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR, NULL };
    pGetBuildSizes(dev, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, tri_prims, &sz_tri);
    if (sz_tri.accelerationStructureSize == 0 || sz_tri.buildScratchSize == 0) {
        pDestroyDevice(dev, NULL);
        return fail("AS: TRIANGLES pGeometries returned zero size");
    }

    /* 2. TRIANGLES via ppGeometries (count=2, exercises COUNT_EXCEPTIONS on ppGeometries) */
    const VkAccelerationStructureGeometryKHR *tri_ptrs[2] = { &tri_geoms[0], &tri_geoms[1] };
    bgi.pGeometries = NULL;
    bgi.ppGeometries = tri_ptrs;
    VkAccelerationStructureBuildSizesInfoKHR sz_tri_pp = { VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR, NULL };
    pGetBuildSizes(dev, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, tri_prims, &sz_tri_pp);
    if (sz_tri_pp.accelerationStructureSize != sz_tri.accelerationStructureSize ||
        sz_tri_pp.buildScratchSize != sz_tri.buildScratchSize) {
        pDestroyDevice(dev, NULL);
        return fail("AS: TRIANGLES ppGeometries size mismatch with pGeometries");
    }

    /* 3. AABBS */
    VkAccelerationStructureGeometryKHR aabb_geom;
    memset(&aabb_geom, 0, sizeof aabb_geom);
    aabb_geom.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    aabb_geom.geometryType = VK_GEOMETRY_TYPE_AABBS_KHR;
    aabb_geom.flags = VK_GEOMETRY_OPAQUE_BIT_KHR;
    aabb_geom.geometry.aabbs.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_AABBS_DATA_KHR;
    aabb_geom.geometry.aabbs.stride = sizeof(VkAabbPositionsKHR);
    uint32_t aabb_prims[1] = { 8 };
    bgi.geometryCount = 1;
    bgi.pGeometries = &aabb_geom;
    bgi.ppGeometries = NULL;
    VkAccelerationStructureBuildSizesInfoKHR sz_aabb = { VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR, NULL };
    pGetBuildSizes(dev, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, aabb_prims, &sz_aabb);
    if (sz_aabb.accelerationStructureSize == 0 || sz_aabb.buildScratchSize == 0) {
        pDestroyDevice(dev, NULL);
        return fail("AS: AABBS returned zero size");
    }

    /* 4. INSTANCES (top-level AS, exercises 24->20 InstancesData arm) */
    VkAccelerationStructureGeometryKHR inst_geom;
    memset(&inst_geom, 0, sizeof inst_geom);
    inst_geom.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_KHR;
    inst_geom.geometryType = VK_GEOMETRY_TYPE_INSTANCES_KHR;
    inst_geom.geometry.instances.sType = VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_GEOMETRY_INSTANCES_DATA_KHR;
    inst_geom.geometry.instances.arrayOfPointers = VK_FALSE;
    uint32_t inst_prims[1] = { 4 };
    bgi.type = VK_ACCELERATION_STRUCTURE_TYPE_TOP_LEVEL_KHR;
    bgi.geometryCount = 1;
    bgi.pGeometries = &inst_geom;
    VkAccelerationStructureBuildSizesInfoKHR sz_inst = { VK_STRUCTURE_TYPE_ACCELERATION_STRUCTURE_BUILD_SIZES_INFO_KHR, NULL };
    pGetBuildSizes(dev, VK_ACCELERATION_STRUCTURE_BUILD_TYPE_DEVICE_KHR, &bgi, inst_prims, &sz_inst);
    if (sz_inst.accelerationStructureSize == 0 || sz_inst.buildScratchSize == 0) {
        pDestroyDevice(dev, NULL);
        return fail("AS: INSTANCES returned zero size");
    }

    printf("  AS: OK (tri=%llu aabb=%llu inst=%llu)\n",
           (unsigned long long)sz_tri.accelerationStructureSize,
           (unsigned long long)sz_aabb.accelerationStructureSize,
           (unsigned long long)sz_inst.accelerationStructureSize);
    pDestroyDevice(dev, NULL);
    return 0;
}

static int test_descriptor_buffer(VkInstance inst, VkPhysicalDevice pd, uint32_t qfi,
                                  const VkExtensionProperties *exts, uint32_t nexts)
{
    if (!has_ext(exts, nexts, VK_EXT_DESCRIPTOR_BUFFER_EXTENSION_NAME)) {
        printf("  DescBuf: not advertised on ICD (skip)\n");
        return 0;
    }

    LOAD(inst, vkGetPhysicalDeviceFeatures2);
    LOAD(inst, vkGetPhysicalDeviceProperties2);
    LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    VkPhysicalDeviceDescriptorBufferFeaturesEXT db_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_BUFFER_FEATURES_EXT, NULL
    };
    VkPhysicalDeviceBufferDeviceAddressFeatures bda_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &db_feat
    };
    VkPhysicalDeviceFeatures2 feat2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, &bda_feat };
    vkGetPhysicalDeviceFeatures2(pd, &feat2);
    if (!db_feat.descriptorBuffer || !bda_feat.bufferDeviceAddress) {
        printf("  DescBuf: feature unsupported on ICD (skip)\n");
        return 0;
    }

    VkPhysicalDeviceDescriptorBufferPropertiesEXT db_props = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_BUFFER_PROPERTIES_EXT, NULL
    };
    VkPhysicalDeviceProperties2 props2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, &db_props };
    vkGetPhysicalDeviceProperties2(pd, &props2);

    const char *dev_exts[3];
    uint32_t ndev_exts = 0;
    dev_exts[ndev_exts++] = VK_EXT_DESCRIPTOR_BUFFER_EXTENSION_NAME;
    if (has_ext(exts, nexts, VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME))
        dev_exts[ndev_exts++] = VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME;

    VkPhysicalDeviceDescriptorBufferFeaturesEXT en_db = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_BUFFER_FEATURES_EXT, NULL
    };
    en_db.descriptorBuffer = VK_TRUE;
    VkPhysicalDeviceBufferDeviceAddressFeatures en_bda = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &en_db
    };
    en_bda.bufferDeviceAddress = VK_TRUE;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qfi, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &en_bda, 0, 1, &qci, 0, NULL, ndev_exts, dev_exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) return fail("DescBuf: vkCreateDevice failed");

    PFN_vkDestroyDevice pDestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
    PFN_vkGetDescriptorEXT pGetDescriptor = (PFN_vkGetDescriptorEXT)vkGetDeviceProcAddr(dev, "vkGetDescriptorEXT");
    PFN_vkCreateSampler pCreateSampler = (PFN_vkCreateSampler)vkGetDeviceProcAddr(dev, "vkCreateSampler");
    PFN_vkDestroySampler pDestroySampler = (PFN_vkDestroySampler)vkGetDeviceProcAddr(dev, "vkDestroySampler");
    PFN_vkCreateBuffer pCreateBuffer = (PFN_vkCreateBuffer)vkGetDeviceProcAddr(dev, "vkCreateBuffer");
    PFN_vkDestroyBuffer pDestroyBuffer = (PFN_vkDestroyBuffer)vkGetDeviceProcAddr(dev, "vkDestroyBuffer");
    PFN_vkGetBufferMemoryRequirements pGetBufReq = (PFN_vkGetBufferMemoryRequirements)vkGetDeviceProcAddr(dev, "vkGetBufferMemoryRequirements");
    PFN_vkBindBufferMemory pBindBufMem = (PFN_vkBindBufferMemory)vkGetDeviceProcAddr(dev, "vkBindBufferMemory");
    PFN_vkGetBufferDeviceAddress pGetBufAddr = (PFN_vkGetBufferDeviceAddress)vkGetDeviceProcAddr(dev, "vkGetBufferDeviceAddress");
    PFN_vkCreateImage pCreateImage = (PFN_vkCreateImage)vkGetDeviceProcAddr(dev, "vkCreateImage");
    PFN_vkDestroyImage pDestroyImage = (PFN_vkDestroyImage)vkGetDeviceProcAddr(dev, "vkDestroyImage");
    PFN_vkGetImageMemoryRequirements pGetImgReq = (PFN_vkGetImageMemoryRequirements)vkGetDeviceProcAddr(dev, "vkGetImageMemoryRequirements");
    PFN_vkBindImageMemory pBindImgMem = (PFN_vkBindImageMemory)vkGetDeviceProcAddr(dev, "vkBindImageMemory");
    PFN_vkCreateImageView pCreateImageView = (PFN_vkCreateImageView)vkGetDeviceProcAddr(dev, "vkCreateImageView");
    PFN_vkDestroyImageView pDestroyImageView = (PFN_vkDestroyImageView)vkGetDeviceProcAddr(dev, "vkDestroyImageView");
    PFN_vkAllocateMemory pAllocMem = (PFN_vkAllocateMemory)vkGetDeviceProcAddr(dev, "vkAllocateMemory");
    PFN_vkFreeMemory pFreeMem = (PFN_vkFreeMemory)vkGetDeviceProcAddr(dev, "vkFreeMemory");
    if (!pGetDescriptor) { pDestroyDevice(dev, NULL); return fail("DescBuf: vkGetDescriptorEXT missing"); }

    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(pd, &mp);

    /* Sampler */
    VkSamplerCreateInfo sci = { VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO, NULL };
    sci.magFilter = VK_FILTER_LINEAR;
    sci.minFilter = VK_FILTER_LINEAR;
    VkSampler sampler = VK_NULL_HANDLE;
    if (pCreateSampler(dev, &sci, NULL, &sampler) != VK_SUCCESS) { pDestroyDevice(dev, NULL); return fail("DescBuf: vkCreateSampler failed"); }

    /* Buffer + device address */
    VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, 256,
        VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT | VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
        VK_BUFFER_USAGE_UNIFORM_TEXEL_BUFFER_BIT | VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
    VkBuffer buf = VK_NULL_HANDLE;
    if (pCreateBuffer(dev, &bci, NULL, &buf) != VK_SUCCESS) return fail("DescBuf: vkCreateBuffer failed");
    VkMemoryRequirements breq;
    pGetBufReq(dev, buf, &breq);
    VkMemoryAllocateFlagsInfo mafi = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO, NULL, VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT, 0 };
    VkMemoryAllocateInfo bmai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &mafi, breq.size, find_mem_type(&mp, breq.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) };
    VkDeviceMemory bmem = VK_NULL_HANDLE;
    if (pAllocMem(dev, &bmai, NULL, &bmem) != VK_SUCCESS) return fail("DescBuf: vkAllocateMemory(buf) failed");
    if (pBindBufMem(dev, buf, bmem, 0) != VK_SUCCESS) return fail("DescBuf: vkBindBufferMemory failed");
    VkBufferDeviceAddressInfo bdai = { VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO, NULL, buf };
    VkDeviceAddress baddr = pGetBufAddr(dev, &bdai);
    if (!baddr) return fail("DescBuf: vkGetBufferDeviceAddress returned 0");

    /* Image + ImageView */
    VkImageCreateInfo ici = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, NULL };
    ici.imageType = VK_IMAGE_TYPE_2D;
    ici.format = VK_FORMAT_R8G8B8A8_UNORM;
    ici.extent.width = 16; ici.extent.height = 16; ici.extent.depth = 1;
    ici.mipLevels = 1; ici.arrayLayers = 1;
    ici.samples = VK_SAMPLE_COUNT_1_BIT;
    ici.tiling = VK_IMAGE_TILING_OPTIMAL;
    ici.usage = VK_IMAGE_USAGE_SAMPLED_BIT;
    ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    VkImage img = VK_NULL_HANDLE;
    if (pCreateImage(dev, &ici, NULL, &img) != VK_SUCCESS) return fail("DescBuf: vkCreateImage failed");
    VkMemoryRequirements ireq;
    pGetImgReq(dev, img, &ireq);
    VkMemoryAllocateInfo imai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, ireq.size, find_mem_type(&mp, ireq.memoryTypeBits, 0) };
    VkDeviceMemory imem = VK_NULL_HANDLE;
    if (pAllocMem(dev, &imai, NULL, &imem) != VK_SUCCESS) return fail("DescBuf: vkAllocateMemory(img) failed");
    if (pBindImgMem(dev, img, imem, 0) != VK_SUCCESS) return fail("DescBuf: vkBindImageMemory failed");
    VkImageViewCreateInfo ivci = { VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, NULL };
    ivci.image = img;
    ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
    ivci.format = VK_FORMAT_R8G8B8A8_UNORM;
    ivci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    ivci.subresourceRange.levelCount = 1;
    ivci.subresourceRange.layerCount = 1;
    VkImageView iv = VK_NULL_HANDLE;
    if (pCreateImageView(dev, &ivci, NULL, &iv) != VK_SUCCESS) return fail("DescBuf: vkCreateImageView failed");

    unsigned char desc[512];
    size_t max_sz = sizeof desc;

    /* 1. SAMPLER */
    if (db_props.samplerDescriptorSize > 0 && db_props.samplerDescriptorSize <= max_sz) {
        VkDescriptorGetInfoEXT gi = { VK_STRUCTURE_TYPE_DESCRIPTOR_GET_INFO_EXT, NULL, VK_DESCRIPTOR_TYPE_SAMPLER };
        gi.data.pSampler = &sampler;
        memset(desc, 0xA5, db_props.samplerDescriptorSize);
        pGetDescriptor(dev, &gi, db_props.samplerDescriptorSize, desc);
    }

    /* 2. UNIFORM_BUFFER (VkDescriptorAddressInfoEXT: 32 Win -> 28 Host) */
    if (db_props.uniformBufferDescriptorSize > 0 && db_props.uniformBufferDescriptorSize <= max_sz) {
        VkDescriptorAddressInfoEXT ai = { VK_STRUCTURE_TYPE_DESCRIPTOR_ADDRESS_INFO_EXT, NULL, baddr, 256, VK_FORMAT_UNDEFINED };
        VkDescriptorGetInfoEXT gi = { VK_STRUCTURE_TYPE_DESCRIPTOR_GET_INFO_EXT, NULL, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER };
        gi.data.pUniformBuffer = &ai;
        memset(desc, 0, db_props.uniformBufferDescriptorSize);
        pGetDescriptor(dev, &gi, db_props.uniformBufferDescriptorSize, desc);
        int nonzero = 0;
        for (size_t k = 0; k < db_props.uniformBufferDescriptorSize; k++) if (desc[k]) nonzero = 1;
        if (!nonzero) return fail("DescBuf: UNIFORM_BUFFER descriptor all zeros");
    }

    /* 3. SAMPLED_IMAGE (VkDescriptorImageInfo: 24 Win -> 20 Host) */
    if (db_props.sampledImageDescriptorSize > 0 && db_props.sampledImageDescriptorSize <= max_sz) {
        VkDescriptorImageInfo ii = { VK_NULL_HANDLE, iv, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL };
        VkDescriptorGetInfoEXT gi = { VK_STRUCTURE_TYPE_DESCRIPTOR_GET_INFO_EXT, NULL, VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE };
        gi.data.pSampledImage = &ii;
        memset(desc, 0, db_props.sampledImageDescriptorSize);
        pGetDescriptor(dev, &gi, db_props.sampledImageDescriptorSize, desc);
        int nonzero = 0;
        for (size_t k = 0; k < db_props.sampledImageDescriptorSize; k++) if (desc[k]) nonzero = 1;
        if (!nonzero) return fail("DescBuf: SAMPLED_IMAGE descriptor all zeros");
    }

    /* 4. COMBINED_IMAGE_SAMPLER */
    if (db_props.combinedImageSamplerDescriptorSize > 0 && db_props.combinedImageSamplerDescriptorSize <= max_sz) {
        VkDescriptorImageInfo ci_img = { sampler, iv, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL };
        VkDescriptorGetInfoEXT gi = { VK_STRUCTURE_TYPE_DESCRIPTOR_GET_INFO_EXT, NULL, VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER };
        gi.data.pCombinedImageSampler = &ci_img;
        memset(desc, 0, db_props.combinedImageSamplerDescriptorSize);
        pGetDescriptor(dev, &gi, db_props.combinedImageSamplerDescriptorSize, desc);
    }

    printf("  DescBuf: OK (sampler=%zu ubo=%zu img=%zu)\n",
           db_props.samplerDescriptorSize, db_props.uniformBufferDescriptorSize, db_props.sampledImageDescriptorSize);

    pDestroyImageView(dev, iv, NULL);
    pDestroyImage(dev, img, NULL);
    pFreeMem(dev, imem, NULL);
    pDestroyBuffer(dev, buf, NULL);
    pFreeMem(dev, bmem, NULL);
    pDestroySampler(dev, sampler, NULL);
    pDestroyDevice(dev, NULL);
    return 0;
}

static int test_descriptor_heap(VkInstance inst, VkPhysicalDevice pd, uint32_t qfi,
                                const VkExtensionProperties *exts, uint32_t nexts)
{
    if (!has_ext(exts, nexts, VK_EXT_DESCRIPTOR_HEAP_EXTENSION_NAME)) {
        printf("  DescHeap: not advertised on ICD (skip)\n");
        return 0;
    }

    LOAD(inst, vkGetPhysicalDeviceFeatures2);
    LOAD(inst, vkGetPhysicalDeviceMemoryProperties);
    LOAD(inst, vkGetPhysicalDeviceDescriptorSizeEXT);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    VkPhysicalDeviceDescriptorHeapFeaturesEXT dh_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_HEAP_FEATURES_EXT, NULL
    };
    VkPhysicalDeviceBufferDeviceAddressFeatures bda_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &dh_feat
    };
    VkPhysicalDeviceFeatures2 feat2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, &bda_feat };
    vkGetPhysicalDeviceFeatures2(pd, &feat2);
    if (!dh_feat.descriptorHeap || !bda_feat.bufferDeviceAddress || !vkGetPhysicalDeviceDescriptorSizeEXT) {
        printf("  DescHeap: feature unsupported on ICD (skip)\n");
        return 0;
    }

    VkDeviceSize samp_sz = vkGetPhysicalDeviceDescriptorSizeEXT(pd, VK_DESCRIPTOR_TYPE_SAMPLER);
    VkDeviceSize ubo_sz = vkGetPhysicalDeviceDescriptorSizeEXT(pd, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER);
    VkDeviceSize tbo_sz = vkGetPhysicalDeviceDescriptorSizeEXT(pd, VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER);
    VkDeviceSize img_sz = vkGetPhysicalDeviceDescriptorSizeEXT(pd, VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE);
    if (!samp_sz || !ubo_sz || !img_sz) return fail("DescHeap: descriptor sizes returned 0");

    const char *dev_exts[3];
    uint32_t ndev_exts = 0;
    dev_exts[ndev_exts++] = VK_EXT_DESCRIPTOR_HEAP_EXTENSION_NAME;
    if (has_ext(exts, nexts, VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME))
        dev_exts[ndev_exts++] = VK_KHR_BUFFER_DEVICE_ADDRESS_EXTENSION_NAME;

    VkPhysicalDeviceDescriptorHeapFeaturesEXT en_dh = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DESCRIPTOR_HEAP_FEATURES_EXT, NULL
    };
    en_dh.descriptorHeap = VK_TRUE;
    VkPhysicalDeviceBufferDeviceAddressFeatures en_bda = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &en_dh
    };
    en_bda.bufferDeviceAddress = VK_TRUE;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qfi, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &en_bda, 0, 1, &qci, 0, NULL, ndev_exts, dev_exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) return fail("DescHeap: vkCreateDevice failed");

    PFN_vkDestroyDevice pDestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
    PFN_vkWriteSamplerDescriptorsEXT pWriteSamplers = (PFN_vkWriteSamplerDescriptorsEXT)vkGetDeviceProcAddr(dev, "vkWriteSamplerDescriptorsEXT");
    PFN_vkWriteResourceDescriptorsEXT pWriteResources = (PFN_vkWriteResourceDescriptorsEXT)vkGetDeviceProcAddr(dev, "vkWriteResourceDescriptorsEXT");
    PFN_vkCreateBuffer pCreateBuffer = (PFN_vkCreateBuffer)vkGetDeviceProcAddr(dev, "vkCreateBuffer");
    PFN_vkDestroyBuffer pDestroyBuffer = (PFN_vkDestroyBuffer)vkGetDeviceProcAddr(dev, "vkDestroyBuffer");
    PFN_vkGetBufferMemoryRequirements pGetBufReq = (PFN_vkGetBufferMemoryRequirements)vkGetDeviceProcAddr(dev, "vkGetBufferMemoryRequirements");
    PFN_vkBindBufferMemory pBindBufMem = (PFN_vkBindBufferMemory)vkGetDeviceProcAddr(dev, "vkBindBufferMemory");
    PFN_vkGetBufferDeviceAddress pGetBufAddr = (PFN_vkGetBufferDeviceAddress)vkGetDeviceProcAddr(dev, "vkGetBufferDeviceAddress");
    PFN_vkCreateImage pCreateImage = (PFN_vkCreateImage)vkGetDeviceProcAddr(dev, "vkCreateImage");
    PFN_vkDestroyImage pDestroyImage = (PFN_vkDestroyImage)vkGetDeviceProcAddr(dev, "vkDestroyImage");
    PFN_vkGetImageMemoryRequirements pGetImgReq = (PFN_vkGetImageMemoryRequirements)vkGetDeviceProcAddr(dev, "vkGetImageMemoryRequirements");
    PFN_vkBindImageMemory pBindImgMem = (PFN_vkBindImageMemory)vkGetDeviceProcAddr(dev, "vkBindImageMemory");
    PFN_vkAllocateMemory pAllocMem = (PFN_vkAllocateMemory)vkGetDeviceProcAddr(dev, "vkAllocateMemory");
    PFN_vkFreeMemory pFreeMem = (PFN_vkFreeMemory)vkGetDeviceProcAddr(dev, "vkFreeMemory");
    PFN_vkCreateShaderModule pCreateSM = (PFN_vkCreateShaderModule)vkGetDeviceProcAddr(dev, "vkCreateShaderModule");
    PFN_vkDestroyShaderModule pDestroySM = (PFN_vkDestroyShaderModule)vkGetDeviceProcAddr(dev, "vkDestroyShaderModule");
    PFN_vkCreateComputePipelines pCreateCP = (PFN_vkCreateComputePipelines)vkGetDeviceProcAddr(dev, "vkCreateComputePipelines");
    PFN_vkDestroyPipeline pDestroyPipe = (PFN_vkDestroyPipeline)vkGetDeviceProcAddr(dev, "vkDestroyPipeline");
    if (!pWriteSamplers || !pWriteResources) { pDestroyDevice(dev, NULL); return fail("DescHeap: write functions missing"); }

    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(pd, &mp);

    /* Write sampler descriptor */
    unsigned char sbuf[512];
    VkSamplerCreateInfo sci = { VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO, NULL };
    sci.magFilter = VK_FILTER_LINEAR; sci.minFilter = VK_FILTER_LINEAR;
    VkHostAddressRangeEXT srange = { sbuf, (size_t)samp_sz };
    if (samp_sz <= sizeof sbuf) {
        if (pWriteSamplers(dev, 1, &sci, &srange) != VK_SUCCESS)
            return fail("DescHeap: vkWriteSamplerDescriptorsEXT failed");
    }

    /* Buffer + Image for vkWriteResourceDescriptorsEXT (tests VkResourceDescriptorDataEXT union arms) */
    VkBufferCreateInfo bci = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, 256,
        VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT | VK_BUFFER_USAGE_UNIFORM_TEXEL_BUFFER_BIT | VK_BUFFER_USAGE_SHADER_DEVICE_ADDRESS_BIT,
        VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
    VkBuffer buf = VK_NULL_HANDLE;
    if (pCreateBuffer(dev, &bci, NULL, &buf) != VK_SUCCESS) return fail("DescHeap: vkCreateBuffer failed");
    VkMemoryRequirements breq;
    pGetBufReq(dev, buf, &breq);
    VkMemoryAllocateFlagsInfo mafi = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO, NULL, VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT, 0 };
    VkMemoryAllocateInfo bmai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, &mafi, breq.size, find_mem_type(&mp, breq.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) };
    VkDeviceMemory bmem = VK_NULL_HANDLE;
    if (pAllocMem(dev, &bmai, NULL, &bmem) != VK_SUCCESS) return fail("DescHeap: vkAllocateMemory(buf) failed");
    if (pBindBufMem(dev, buf, bmem, 0) != VK_SUCCESS) return fail("DescHeap: vkBindBufferMemory failed");
    VkBufferDeviceAddressInfo bdai = { VK_STRUCTURE_TYPE_BUFFER_DEVICE_ADDRESS_INFO, NULL, buf };
    VkDeviceAddress baddr = pGetBufAddr(dev, &bdai);

    VkImageCreateInfo ici = { VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO, NULL };
    ici.imageType = VK_IMAGE_TYPE_2D;
    ici.format = VK_FORMAT_R8G8B8A8_UNORM;
    ici.extent.width = 16; ici.extent.height = 16; ici.extent.depth = 1;
    ici.mipLevels = 1; ici.arrayLayers = 1;
    ici.samples = VK_SAMPLE_COUNT_1_BIT;
    ici.tiling = VK_IMAGE_TILING_OPTIMAL;
    ici.usage = VK_IMAGE_USAGE_SAMPLED_BIT;
    ici.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    VkImage img = VK_NULL_HANDLE;
    if (pCreateImage(dev, &ici, NULL, &img) != VK_SUCCESS) return fail("DescHeap: vkCreateImage failed");
    VkMemoryRequirements ireq;
    pGetImgReq(dev, img, &ireq);
    VkMemoryAllocateInfo imai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, ireq.size, find_mem_type(&mp, ireq.memoryTypeBits, 0) };
    VkDeviceMemory imem = VK_NULL_HANDLE;
    if (pAllocMem(dev, &imai, NULL, &imem) != VK_SUCCESS) return fail("DescHeap: vkAllocateMemory(img) failed");
    if (pBindImgMem(dev, img, imem, 0) != VK_SUCCESS) return fail("DescHeap: vkBindImageMemory failed");

    VkDeviceAddressRangeEXT ar = { baddr, 256 };
    VkTexelBufferDescriptorInfoEXT tbi = { VK_STRUCTURE_TYPE_TEXEL_BUFFER_DESCRIPTOR_INFO_EXT, NULL, VK_FORMAT_R32G32B32A32_SFLOAT, { baddr, 256 } };
    VkImageViewCreateInfo ivci = { VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, NULL };
    ivci.image = img;
    ivci.viewType = VK_IMAGE_VIEW_TYPE_2D;
    ivci.format = VK_FORMAT_R8G8B8A8_UNORM;
    ivci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
    ivci.subresourceRange.levelCount = 1;
    ivci.subresourceRange.layerCount = 1;
    VkImageDescriptorInfoEXT idi = { VK_STRUCTURE_TYPE_IMAGE_DESCRIPTOR_INFO_EXT, NULL, &ivci, VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL };

    unsigned char rbuf0[512], rbuf1[512], rbuf2[512];
    VkResourceDescriptorInfoEXT rdis[3];
    VkHostAddressRangeEXT rdst[3];
    uint32_t nr = 0;
    if (ubo_sz <= sizeof rbuf0) {
        rdis[nr].sType = VK_STRUCTURE_TYPE_RESOURCE_DESCRIPTOR_INFO_EXT;
        rdis[nr].pNext = NULL;
        rdis[nr].type = VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;
        rdis[nr].data.pAddressRange = &ar;
        rdst[nr].address = rbuf0; rdst[nr].size = (size_t)ubo_sz;
        nr++;
    }
    if (tbo_sz > 0 && tbo_sz <= sizeof rbuf1) {
        rdis[nr].sType = VK_STRUCTURE_TYPE_RESOURCE_DESCRIPTOR_INFO_EXT;
        rdis[nr].pNext = NULL;
        rdis[nr].type = VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER;
        rdis[nr].data.pTexelBuffer = &tbi;
        rdst[nr].address = rbuf1; rdst[nr].size = (size_t)tbo_sz;
        nr++;
    }
    if (img_sz <= sizeof rbuf2) {
        rdis[nr].sType = VK_STRUCTURE_TYPE_RESOURCE_DESCRIPTOR_INFO_EXT;
        rdis[nr].pNext = NULL;
        rdis[nr].type = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
        rdis[nr].data.pImage = &idi;
        rdst[nr].address = rbuf2; rdst[nr].size = (size_t)img_sz;
        nr++;
    }
    if (nr > 0) {
        if (pWriteResources(dev, nr, rdis, rdst) != VK_SUCCESS)
            return fail("DescHeap: vkWriteResourceDescriptorsEXT failed");
    }

    /* Also exercise VkDescriptorSetAndBindingMappingEXT (VkDescriptorMappingSourceDataEXT union)
     * via VkShaderDescriptorSetAndBindingMappingInfoEXT in a descriptor-heap compute pipeline pNext. */
    int map_ok = 0;
    VkShaderModuleCreateInfo smci = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof trivial_cs_spv, trivial_cs_spv };
    VkShaderModule sm = VK_NULL_HANDLE;
    if (pCreateSM(dev, &smci, NULL, &sm) == VK_SUCCESS) {
        VkDescriptorSetAndBindingMappingEXT maps[2];
        memset(maps, 0, sizeof maps);
        maps[0].sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_AND_BINDING_MAPPING_EXT;
        maps[0].descriptorSet = 0; maps[0].firstBinding = 0; maps[0].bindingCount = 1;
        maps[0].resourceMask = VK_SPIRV_RESOURCE_TYPE_SAMPLER_BIT_EXT;
        maps[0].source = VK_DESCRIPTOR_MAPPING_SOURCE_HEAP_WITH_CONSTANT_OFFSET_EXT;
        maps[0].sourceData.constantOffset.pEmbeddedSampler = &sci;
        maps[1].sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_AND_BINDING_MAPPING_EXT;
        maps[1].descriptorSet = 0; maps[1].firstBinding = 1; maps[1].bindingCount = 1;
        maps[1].resourceMask = VK_SPIRV_RESOURCE_TYPE_UNIFORM_BUFFER_BIT_EXT;
        maps[1].source = VK_DESCRIPTOR_MAPPING_SOURCE_PUSH_DATA_EXT;
        maps[1].sourceData.pushDataOffset = 0;

        VkShaderDescriptorSetAndBindingMappingInfoEXT map_info = {
            VK_STRUCTURE_TYPE_SHADER_DESCRIPTOR_SET_AND_BINDING_MAPPING_INFO_EXT, NULL, 2, maps
        };
        VkPipelineCreateFlags2CreateInfo pf2 = {
            VK_STRUCTURE_TYPE_PIPELINE_CREATE_FLAGS_2_CREATE_INFO, NULL, VK_PIPELINE_CREATE_2_DESCRIPTOR_HEAP_BIT_EXT
        };
        VkComputePipelineCreateInfo cpci = { VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, &pf2 };
        cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cpci.stage.pNext = &map_info;
        cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cpci.stage.module = sm;
        cpci.stage.pName = "main";
        cpci.layout = VK_NULL_HANDLE;
        VkPipeline pipe = VK_NULL_HANDLE;
        if (pCreateCP(dev, VK_NULL_HANDLE, 1, &cpci, NULL, &pipe) == VK_SUCCESS) {
            pDestroyPipe(dev, pipe, NULL);
            map_ok = 1;
        }
        pDestroySM(dev, sm, NULL);
    }

    printf("  DescHeap: OK (samp=%llu ubo=%llu tbo=%llu img=%llu, wrote=%u, map=%d)\n",
           (unsigned long long)samp_sz, (unsigned long long)ubo_sz,
           (unsigned long long)tbo_sz, (unsigned long long)img_sz, nr, map_ok);

    pDestroyImage(dev, img, NULL);
    pFreeMem(dev, imem, NULL);
    pDestroyBuffer(dev, buf, NULL);
    pFreeMem(dev, bmem, NULL);
    pDestroyDevice(dev, NULL);
    return 0;
}

static int test_device_generated_commands(VkInstance inst, VkPhysicalDevice pd, uint32_t qfi,
                                          const VkExtensionProperties *exts, uint32_t nexts)
{
    if (!has_ext(exts, nexts, VK_EXT_DEVICE_GENERATED_COMMANDS_EXTENSION_NAME)) {
        printf("  DGC: not advertised on ICD (skip)\n");
        return 0;
    }

    LOAD(inst, vkGetPhysicalDeviceFeatures2);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    VkPhysicalDeviceDeviceGeneratedCommandsFeaturesEXT dgc_feat = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEVICE_GENERATED_COMMANDS_FEATURES_EXT, NULL
    };
    VkPhysicalDeviceFeatures2 feat2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, &dgc_feat };
    vkGetPhysicalDeviceFeatures2(pd, &feat2);
    if (!dgc_feat.deviceGeneratedCommands) {
        printf("  DGC: feature unsupported on ICD (skip)\n");
        return 0;
    }

    const char *dev_exts[2];
    uint32_t ndev_exts = 0;
    dev_exts[ndev_exts++] = VK_EXT_DEVICE_GENERATED_COMMANDS_EXTENSION_NAME;
    if (has_ext(exts, nexts, VK_KHR_MAINTENANCE_5_EXTENSION_NAME))
        dev_exts[ndev_exts++] = VK_KHR_MAINTENANCE_5_EXTENSION_NAME;

    VkPhysicalDeviceDeviceGeneratedCommandsFeaturesEXT en_dgc = {
        VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DEVICE_GENERATED_COMMANDS_FEATURES_EXT, NULL
    };
    en_dgc.deviceGeneratedCommands = VK_TRUE;

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qfi, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &en_dgc, 0, 1, &qci, 0, NULL, ndev_exts, dev_exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) return fail("DGC: vkCreateDevice failed");

    PFN_vkDestroyDevice pDestroyDevice = (PFN_vkDestroyDevice)vkGetDeviceProcAddr(dev, "vkDestroyDevice");
    PFN_vkCreatePipelineLayout pCreatePL = (PFN_vkCreatePipelineLayout)vkGetDeviceProcAddr(dev, "vkCreatePipelineLayout");
    PFN_vkDestroyPipelineLayout pDestroyPL = (PFN_vkDestroyPipelineLayout)vkGetDeviceProcAddr(dev, "vkDestroyPipelineLayout");
    PFN_vkCreateShaderModule pCreateSM = (PFN_vkCreateShaderModule)vkGetDeviceProcAddr(dev, "vkCreateShaderModule");
    PFN_vkDestroyShaderModule pDestroySM = (PFN_vkDestroyShaderModule)vkGetDeviceProcAddr(dev, "vkDestroyShaderModule");
    PFN_vkCreateComputePipelines pCreateCP = (PFN_vkCreateComputePipelines)vkGetDeviceProcAddr(dev, "vkCreateComputePipelines");
    PFN_vkDestroyPipeline pDestroyPipe = (PFN_vkDestroyPipeline)vkGetDeviceProcAddr(dev, "vkDestroyPipeline");
    PFN_vkCreateIndirectCommandsLayoutEXT pCreateICL = (PFN_vkCreateIndirectCommandsLayoutEXT)vkGetDeviceProcAddr(dev, "vkCreateIndirectCommandsLayoutEXT");
    PFN_vkDestroyIndirectCommandsLayoutEXT pDestroyICL = (PFN_vkDestroyIndirectCommandsLayoutEXT)vkGetDeviceProcAddr(dev, "vkDestroyIndirectCommandsLayoutEXT");
    PFN_vkCreateIndirectExecutionSetEXT pCreateIES = (PFN_vkCreateIndirectExecutionSetEXT)vkGetDeviceProcAddr(dev, "vkCreateIndirectExecutionSetEXT");
    PFN_vkDestroyIndirectExecutionSetEXT pDestroyIES = (PFN_vkDestroyIndirectExecutionSetEXT)vkGetDeviceProcAddr(dev, "vkDestroyIndirectExecutionSetEXT");
    if (!pCreateICL || !pCreateIES) { pDestroyDevice(dev, NULL); return fail("DGC: entry points missing"); }

    VkPipelineLayoutCreateInfo plci = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL };
    VkPipelineLayout pl = VK_NULL_HANDLE;
    if (pCreatePL(dev, &plci, NULL, &pl) != VK_SUCCESS) return fail("DGC: vkCreatePipelineLayout failed");

    /* 1. vkCreateIndirectCommandsLayoutEXT (VkIndirectCommandsLayoutTokenEXT) */
    VkIndirectCommandsLayoutTokenEXT tok = { VK_STRUCTURE_TYPE_INDIRECT_COMMANDS_LAYOUT_TOKEN_EXT, NULL };
    tok.type = VK_INDIRECT_COMMANDS_TOKEN_TYPE_DISPATCH_EXT;
    tok.offset = 0;
    VkIndirectCommandsLayoutCreateInfoEXT iclci = { VK_STRUCTURE_TYPE_INDIRECT_COMMANDS_LAYOUT_CREATE_INFO_EXT, NULL };
    iclci.shaderStages = VK_SHADER_STAGE_COMPUTE_BIT;
    iclci.indirectStride = sizeof(VkDispatchIndirectCommand);
    iclci.pipelineLayout = pl;
    iclci.tokenCount = 1;
    iclci.pTokens = &tok;
    VkIndirectCommandsLayoutEXT icl = VK_NULL_HANDLE;
    if (pCreateICL(dev, &iclci, NULL, &icl) != VK_SUCCESS) return fail("DGC: vkCreateIndirectCommandsLayoutEXT failed");
    pDestroyICL(dev, icl, NULL);

    /* 2. vkCreateIndirectExecutionSetEXT with PIPELINES arm (VkIndirectExecutionSetPipelineInfoEXT: 24 Win -> 20 Host) */
    int ies_ok = 0;
    VkShaderModuleCreateInfo smci = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof trivial_cs_spv, trivial_cs_spv };
    VkShaderModule sm = VK_NULL_HANDLE;
    if (pCreateSM(dev, &smci, NULL, &sm) == VK_SUCCESS) {
        VkPipelineCreateFlags2CreateInfo pf2 = { VK_STRUCTURE_TYPE_PIPELINE_CREATE_FLAGS_2_CREATE_INFO, NULL,
            VK_PIPELINE_CREATE_2_INDIRECT_BINDABLE_BIT_EXT };
        VkComputePipelineCreateInfo cpci = { VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO, &pf2 };
        cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
        cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
        cpci.stage.module = sm;
        cpci.stage.pName = "main";
        cpci.layout = pl;
        VkPipeline pipe = VK_NULL_HANDLE;
        if (pCreateCP(dev, VK_NULL_HANDLE, 1, &cpci, NULL, &pipe) == VK_SUCCESS) {
            VkIndirectExecutionSetPipelineInfoEXT pinfo = {
                VK_STRUCTURE_TYPE_INDIRECT_EXECUTION_SET_PIPELINE_INFO_EXT, NULL, pipe, 4
            };
            VkIndirectExecutionSetCreateInfoEXT iesci = {
                VK_STRUCTURE_TYPE_INDIRECT_EXECUTION_SET_CREATE_INFO_EXT, NULL,
                VK_INDIRECT_EXECUTION_SET_INFO_TYPE_PIPELINES_EXT
            };
            iesci.info.pPipelineInfo = &pinfo;
            VkIndirectExecutionSetEXT ies = VK_NULL_HANDLE;
            if (pCreateIES(dev, &iesci, NULL, &ies) != VK_SUCCESS) {
                pDestroyPipe(dev, pipe, NULL);
                pDestroySM(dev, sm, NULL);
                pDestroyPL(dev, pl, NULL);
                pDestroyDevice(dev, NULL);
                return fail("DGC: vkCreateIndirectExecutionSetEXT failed");
            }
            pDestroyIES(dev, ies, NULL);
            pDestroyPipe(dev, pipe, NULL);
            ies_ok = 1;
        }
        pDestroySM(dev, sm, NULL);
    }

    printf("  DGC: OK (icl=1 ies=%d)\n", ies_ok);
    pDestroyPL(dev, pl, NULL);
    pDestroyDevice(dev, NULL);
    return 0;
}

/* raygen: OpEntryPoint RayGenerationKHR "main" that only returns (SPIR-V 1.5) */
static const uint32_t trivial_rgen_spv[] = {
    0x07230203, 0x00010500, 0x00070000, 0x00000005, 0x00000000, 0x00020011,
    0x0000117f, 0x0006000a, 0x5f565053, 0x5f52484b, 0x5f796172, 0x63617274,
    0x00676e69, 0x0003000e, 0x00000000, 0x00000001, 0x0005000f, 0x000014c1,
    0x00000001, 0x6e69616d, 0x00000000, 0x00020013, 0x00000002, 0x00030021,
    0x00000003, 0x00000002, 0x00050036, 0x00000002, 0x00000001, 0x00000000,
    0x00000003, 0x000200f8, 0x00000004, 0x000100fd, 0x00010038
};

/* run a deferred operation to completion: join, then wait for the threads still working on it */
static VkResult finish_deferred(VkDevice dev, VkDeferredOperationKHR op, PFN_vkDeferredOperationJoinKHR join,
                                PFN_vkGetDeferredOperationResultKHR result)
{
    VkResult r = join(dev, op);
    for (int i = 0; i < 10000 && (r == VK_THREAD_IDLE_KHR || r == VK_THREAD_DONE_KHR || r == VK_NOT_READY); i++) {
        if (r == VK_THREAD_IDLE_KHR) { r = join(dev, op); continue; }
        Sleep(1);
        r = result(dev, op);
    }
    return r == VK_SUCCESS ? result(dev, op) : r;
}

/* overwrites the stack the previous thunk's per-call conversion arena used */
static __attribute__((noinline)) void scribble_stack(void)
{
    volatile char buf[8192];
    for (unsigned i = 0; i < sizeof buf; i++) buf[i] = (char)0xA5;
}

/* VkRayTracingPipelineCreateInfoKHR (72 -> 64 bytes on i386, two per call) created directly and as a deferred
 * host operation: the implementation may read the converted create infos until the operation completes */
static int test_rt_pipeline_deferred(VkInstance inst, VkPhysicalDevice pd, uint32_t qfi,
                                     const VkExtensionProperties *exts, uint32_t nexts)
{
    if (!has_ext(exts, nexts, VK_KHR_RAY_TRACING_PIPELINE_EXTENSION_NAME) ||
        !has_ext(exts, nexts, VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME) ||
        !has_ext(exts, nexts, VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME)) {
        printf("  RT: not advertised on ICD (skip)\n");
        return 0;
    }
    LOAD(inst, vkGetPhysicalDeviceFeatures2);
    LOAD(inst, vkCreateDevice);
    LOAD(inst, vkGetDeviceProcAddr);

    VkPhysicalDeviceRayTracingPipelineFeaturesKHR rt_feat = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_TRACING_PIPELINE_FEATURES_KHR, NULL };
    VkPhysicalDeviceAccelerationStructureFeaturesKHR as_feat = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR, &rt_feat };
    VkPhysicalDeviceBufferDeviceAddressFeatures bda_feat = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &as_feat };
    VkPhysicalDeviceFeatures2 feat2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2, &bda_feat };
    vkGetPhysicalDeviceFeatures2(pd, &feat2);
    if (!rt_feat.rayTracingPipeline || !as_feat.accelerationStructure || !bda_feat.bufferDeviceAddress) {
        printf("  RT: feature unsupported on ICD (skip)\n");
        return 0;
    }

    /* the raygen shader is SPIR-V 1.5: core since Vulkan 1.2, which main() requires */
    const char *dev_exts[] = { VK_KHR_RAY_TRACING_PIPELINE_EXTENSION_NAME, VK_KHR_ACCELERATION_STRUCTURE_EXTENSION_NAME,
                               VK_KHR_DEFERRED_HOST_OPERATIONS_EXTENSION_NAME };
    uint32_t ndev_exts = 3;
    VkPhysicalDeviceRayTracingPipelineFeaturesKHR en_rt = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_RAY_TRACING_PIPELINE_FEATURES_KHR, NULL };
    en_rt.rayTracingPipeline = VK_TRUE;
    VkPhysicalDeviceAccelerationStructureFeaturesKHR en_as = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ACCELERATION_STRUCTURE_FEATURES_KHR, &en_rt };
    en_as.accelerationStructure = VK_TRUE;
    VkPhysicalDeviceBufferDeviceAddressFeatures en_bda = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_BUFFER_DEVICE_ADDRESS_FEATURES, &en_as };
    en_bda.bufferDeviceAddress = VK_TRUE;
    float prio = 1.0f;
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, NULL, 0, qfi, 1, &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, &en_bda, 0, 1, &qci, 0, NULL, ndev_exts, dev_exts, NULL };
    VkDevice dev = VK_NULL_HANDLE;
    if (vkCreateDevice(pd, &dci, NULL, &dev) != VK_SUCCESS) return fail("RT: vkCreateDevice failed");

#define DLOAD(f) PFN_##f f = (PFN_##f)vkGetDeviceProcAddr(dev, #f)
    DLOAD(vkDestroyDevice);
    DLOAD(vkCreateShaderModule);
    DLOAD(vkDestroyShaderModule);
    DLOAD(vkCreatePipelineLayout);
    DLOAD(vkDestroyPipelineLayout);
    DLOAD(vkDestroyPipeline);
    DLOAD(vkCreateRayTracingPipelinesKHR);
    DLOAD(vkCreateDeferredOperationKHR);
    DLOAD(vkDestroyDeferredOperationKHR);
    DLOAD(vkDeferredOperationJoinKHR);
    DLOAD(vkGetDeferredOperationResultKHR);
#undef DLOAD
    int rc = 0;
    VkShaderModule sm = VK_NULL_HANDLE;
    VkPipelineLayout pl = VK_NULL_HANDLE;
    VkDeferredOperationKHR op = VK_NULL_HANDLE;
    VkPipeline pipes[2] = { VK_NULL_HANDLE, VK_NULL_HANDLE };
    if (!vkCreateShaderModule || !vkCreateRayTracingPipelinesKHR || !vkCreateDeferredOperationKHR || !vkDestroyDeferredOperationKHR ||
        !vkDeferredOperationJoinKHR || !vkGetDeferredOperationResultKHR) { rc = fail("RT: device functions missing"); goto out; }

    /* misuse: destroying the null operation and an operation no command used is valid and must not crash */
    vkDestroyDeferredOperationKHR(dev, VK_NULL_HANDLE, NULL);
    if (vkCreateDeferredOperationKHR(dev, NULL, &op) != VK_SUCCESS || !op) { rc = fail("RT: vkCreateDeferredOperationKHR"); goto out; }
    vkDestroyDeferredOperationKHR(dev, op, NULL);
    op = VK_NULL_HANDLE;

    VkShaderModuleCreateInfo smci = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof trivial_rgen_spv, trivial_rgen_spv };
    VkPipelineLayoutCreateInfo plci = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO };
    if (vkCreateShaderModule(dev, &smci, NULL, &sm) != VK_SUCCESS || vkCreatePipelineLayout(dev, &plci, NULL, &pl) != VK_SUCCESS) {
        rc = fail("RT: shader module / pipeline layout");
        goto out;
    }
    VkPipelineShaderStageCreateInfo stage = { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_RAYGEN_BIT_KHR, sm, "main", NULL };
    VkRayTracingShaderGroupCreateInfoKHR group = { VK_STRUCTURE_TYPE_RAY_TRACING_SHADER_GROUP_CREATE_INFO_KHR, NULL,
        VK_RAY_TRACING_SHADER_GROUP_TYPE_GENERAL_KHR, 0, VK_SHADER_UNUSED_KHR, VK_SHADER_UNUSED_KHR, VK_SHADER_UNUSED_KHR, NULL };
    VkRayTracingPipelineCreateInfoKHR ci[2];
    memset(ci, 0, sizeof ci);
    for (int i = 0; i < 2; i++) {
        ci[i].sType = VK_STRUCTURE_TYPE_RAY_TRACING_PIPELINE_CREATE_INFO_KHR;
        ci[i].stageCount = 1;
        ci[i].pStages = &stage;
        ci[i].groupCount = 1;
        ci[i].pGroups = &group;
        ci[i].maxPipelineRayRecursionDepth = 1;
        ci[i].layout = pl;   /* lands at Linux i386 offset 44: a wrong stride or offset loses it */
        ci[i].basePipelineIndex = -1;
    }

    /* 1. direct */
    VkResult r = vkCreateRayTracingPipelinesKHR(dev, VK_NULL_HANDLE, VK_NULL_HANDLE, 2, ci, NULL, pipes);
    if (r != VK_SUCCESS || !pipes[0] || !pipes[1]) { rc = fail("RT: direct vkCreateRayTracingPipelinesKHR"); goto out; }
    for (int i = 0; i < 2; i++) { vkDestroyPipeline(dev, pipes[i], NULL); pipes[i] = VK_NULL_HANDLE; }

    /* 2./3. deferred twice on one operation (the second use replaces the first command's parameters) */
    if (vkCreateDeferredOperationKHR(dev, NULL, &op) != VK_SUCCESS || !op) { rc = fail("RT: vkCreateDeferredOperationKHR"); goto out; }
    for (int round = 0; round < 2; round++) {
        r = vkCreateRayTracingPipelinesKHR(dev, op, VK_NULL_HANDLE, 2, ci, NULL, pipes);
        if (r == VK_OPERATION_DEFERRED_KHR) {
            scribble_stack();
            r = finish_deferred(dev, op, vkDeferredOperationJoinKHR, vkGetDeferredOperationResultKHR);
        } else if (r == VK_OPERATION_NOT_DEFERRED_KHR) r = VK_SUCCESS;
        printf("  RT: deferred round %d -> %d\n", round, (int)r);
        if (r != VK_SUCCESS || !pipes[0] || !pipes[1]) { rc = fail("RT: deferred vkCreateRayTracingPipelinesKHR"); goto out; }
        for (int i = 0; i < 2; i++) { vkDestroyPipeline(dev, pipes[i], NULL); pipes[i] = VK_NULL_HANDLE; }
    }
    printf("  RT: OK\n");
out:
    for (int i = 0; i < 2; i++) if (pipes[i]) vkDestroyPipeline(dev, pipes[i], NULL);
    if (op) vkDestroyDeferredOperationKHR(dev, op, NULL);
    if (pl) vkDestroyPipelineLayout(dev, pl, NULL);
    if (sm) vkDestroyShaderModule(dev, sm, NULL);
    vkDestroyDevice(dev, NULL);
    return rc;
}

int main(void)
{
    if (!vk_init()) {
        printf("VK32_TAGGED_UNIONS_505 SKIP (no vulkan)\n");
        return 0;
    }
    LOAD(NULL, vkCreateInstance);
    LOAD(NULL, vkEnumerateInstanceVersion);
    uint32_t api_ver = VK_API_VERSION_1_0;
    if (vkEnumerateInstanceVersion) vkEnumerateInstanceVersion(&api_ver);
    if (api_ver < VK_API_VERSION_1_3) api_ver = VK_API_VERSION_1_2;

    VkApplicationInfo ai = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "vk32_tagged_unions_505", 1, "t", 1, api_ver };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &ai, 0, NULL, 0, NULL };
    VkInstance inst = VK_NULL_HANDLE;
    if (vkCreateInstance(&ici, NULL, &inst) != VK_SUCCESS) {
        printf("VK32_TAGGED_UNIONS_505 SKIP (vkCreateInstance failed)\n");
        return 0;
    }

    LOAD(inst, vkDestroyInstance);
    LOAD(inst, vkEnumeratePhysicalDevices);
    LOAD(inst, vkGetPhysicalDeviceProperties);
    LOAD(inst, vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD(inst, vkEnumerateDeviceExtensionProperties);

    uint32_t nd = 0;
    vkEnumeratePhysicalDevices(inst, &nd, NULL);
    if (!nd) {
        vkDestroyInstance(inst, NULL);
        printf("VK32_TAGGED_UNIONS_505 SKIP (no physical devices)\n");
        return 0;
    }
    VkPhysicalDevice *pds = (VkPhysicalDevice *)calloc(nd, sizeof *pds);
    vkEnumeratePhysicalDevices(inst, &nd, pds);

    static const char *const unhidden[] = {
        "VK_EXT_descriptor_heap", "VK_EXT_descriptor_buffer", "VK_ARM_tensors",
        "VK_EXT_device_generated_commands", "VK_NV_cluster_acceleration_structure",
        "VK_KHR_acceleration_structure", "VK_KHR_ray_tracing_pipeline", "VK_KHR_ray_query",
        "VK_KHR_ray_tracing_maintenance1", "VK_KHR_ray_tracing_position_fetch",
        "VK_NV_ray_tracing_motion_blur", "VK_NV_partitioned_acceleration_structure",
        "VK_NV_displacement_micromap", "VK_EXT_opacity_micromap",
        "VK_NV_ray_tracing_linear_swept_spheres", NULL
    };

    int total_unhidden_seen = 0;
    int rc = 0;
    for (uint32_t d = 0; d < nd && !rc; d++) {
        VkPhysicalDeviceProperties props;
        vkGetPhysicalDeviceProperties(pds[d], &props);
        uint32_t nexts = 0;
        vkEnumerateDeviceExtensionProperties(pds[d], NULL, &nexts, NULL);
        VkExtensionProperties *exts = (VkExtensionProperties *)calloc(nexts + 1, sizeof *exts);
        if (nexts) vkEnumerateDeviceExtensionProperties(pds[d], NULL, &nexts, exts);

        int seen = 0;
        printf("device[%u]: %s (api=%u.%u, exts=%u):", d, props.deviceName,
               VK_API_VERSION_MAJOR(props.apiVersion), VK_API_VERSION_MINOR(props.apiVersion), nexts);
        for (int i = 0; unhidden[i]; i++) {
            if (has_ext(exts, nexts, unhidden[i])) {
                printf(" %s", unhidden[i]);
                seen++;
            }
        }
        printf("\n");
        total_unhidden_seen += seen;

        uint32_t nqf = 0;
        vkGetPhysicalDeviceQueueFamilyProperties(pds[d], &nqf, NULL);
        if (nqf && props.apiVersion >= VK_API_VERSION_1_2) {
            rc |= test_acceleration_structure(inst, pds[d], 0, exts, nexts);
            rc |= test_descriptor_buffer(inst, pds[d], 0, exts, nexts);
            rc |= test_descriptor_heap(inst, pds[d], 0, exts, nexts);
            rc |= test_device_generated_commands(inst, pds[d], 0, exts, nexts);
            rc |= test_rt_pipeline_deferred(inst, pds[d], 0, exts, nexts);
        }
        free(exts);
    }

    free(pds);
    vkDestroyInstance(inst, NULL);
    if (rc) return rc;
    printf("total_unhidden_seen=%d\n", total_unhidden_seen);
    printf("VK32_TAGGED_UNIONS_505 OK\n");
    return 0;
}
