/* The gamma ramp on the images of a swapchain (gamma.h). One triangle over the image: the shader reads the pixel as input attachment and
 * writes it back through the ramp (gamma.frag), so there is no second image, and sRGB formats work, which a storage image cannot have.
 * Everything is made at the first present with a ramp; a swapchain without one never comes here. */
#include "titania.h"
#include "vk_gamma.h"
#include "gamma_shaders.h"
#include "util/io_threads.h"
#include "util/try_alloc.h"
#include <new>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
extern unsigned tt_gamma_gen;   /* gdi_misc.cpp: bumped under gamma_lock with RELEASE */
extern bool tt_process_only_exiter(void);   /* process_thread.cpp */

#define FUNCS(X) X(GetDeviceQueue) X(GetSwapchainImagesKHR) X(CreateRenderPass) X(DestroyRenderPass) X(CreateDescriptorSetLayout) \
    X(DestroyDescriptorSetLayout) X(CreateDescriptorPool) X(DestroyDescriptorPool) X(AllocateDescriptorSets) X(UpdateDescriptorSets) \
    X(CreatePipelineLayout) X(DestroyPipelineLayout) X(CreateShaderModule) X(DestroyShaderModule) X(CreateGraphicsPipelines) X(DestroyPipeline) \
    X(CreateBuffer) X(DestroyBuffer) X(GetBufferMemoryRequirements) X(AllocateMemory) X(FreeMemory) X(BindBufferMemory) X(MapMemory) \
    X(CreateCommandPool) X(DestroyCommandPool) X(AllocateCommandBuffers) X(BeginCommandBuffer) X(EndCommandBuffer) X(CmdBeginRenderPass) \
    X(CmdEndRenderPass) X(CmdBindPipeline) X(CmdBindDescriptorSets) X(CmdDraw) X(CreateImageView) X(DestroyImageView) X(CreateFramebuffer) \
    X(DestroyFramebuffer) X(CreateSemaphore) X(DestroySemaphore) X(CreateFence) X(DestroyFence) X(WaitForFences) X(ResetFences) X(QueueSubmit)

struct gamma_image {
    VkImageView view; VkFramebuffer fb; VkSemaphore done; VkFence fence;
    VkCommandBuffer cb;      /* recorded once */
    unsigned ramp;           /* the number of the ramp in its table */
    bool broken_fence;       /* never wait on an unsignaled fence after QueueSubmit failure */
};
struct vk_gamma {
    int refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t wait_cv = PTHREAD_COND_INITIALIZER;
    tt_io_threads waiters;
    bool dead = false;
    VkDevice dev; PFN_vkGetDeviceProcAddr gdpa; VkPhysicalDeviceMemoryProperties mem; std::vector<vk_queue_family> families;
    VkSwapchainKHR sc; VkFormat format; VkExtent2D extent;
    VkQueue queue; uint32_t family;
    bool ready, broken;
    VkRenderPass pass; VkDescriptorSetLayout set_layout; VkDescriptorPool sets; VkPipelineLayout layout; VkPipeline pipeline;
    VkBuffer buffer; VkDeviceMemory memory; VkCommandPool commands;
    float (*tables)[256][4];   /* one for each image */
    std::vector<gamma_image> images;
#define X(n) PFN_vk##n n;
    FUNCS(X)
#undef X
};

vk_gamma *vk_gamma_new(VkDevice dev, PFN_vkGetDeviceProcAddr gdpa, const VkPhysicalDeviceMemoryProperties &mem, std::vector<vk_queue_family> families,
                       const VkSwapchainCreateInfoKHR *ci, VkSwapchainKHR sc)
{
    vk_gamma *g = new (std::nothrow) vk_gamma();
    if (!g) return nullptr;
    g->dev = dev; g->gdpa = gdpa; g->mem = mem; g->families = std::move(families);
    g->sc = sc; g->format = ci->imageFormat; g->extent = ci->imageExtent;
    return g;
}
static bool find_queue(vk_gamma *g, VkQueue q)
{
    if (q == g->queue) return true;
    for (const vk_queue_family &f : g->families)
        for (uint32_t i = 0; i < f.count; i++) {
            VkQueue is = VK_NULL_HANDLE;
            g->GetDeviceQueue(g->dev, f.index, i, &is);
            if (is != q || (g->commands && f.index != g->family)) continue;
            g->queue = q; g->family = f.index;
            return true;
        }
    return false;
}
/* Wait on a fence outside g->mu and outside tt_nosuspend so SuspendThread parks promptly and teardown can wake early. */
static VkResult vk_gamma_wait_fence(PFN_vkWaitForFences wait_fn, VkDevice dev, VkFence fence, const bool *stop_flag)
{
    constexpr uint64_t SLICE_NS = 50000000ull;   /* 50 ms */
    constexpr uint64_t TOTAL_NS = 10000000000ull;
    for (uint64_t waited = 0; waited < TOTAL_NS; waited += SLICE_NS) {
        if (stop_flag && __atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) return VK_TIMEOUT;
        VkResult r = wait_fn(dev, 1, &fence, VK_TRUE, SLICE_NS);
        if (r != VK_TIMEOUT) return r;
    }
    return VK_TIMEOUT;
}
static void vk_gamma_release_gpu_nowait(vk_gamma *g)
{
    if (!g->QueueSubmit) return;
    const VkDevice dev = g->dev;
    for (gamma_image &m : g->images) {
        g->DestroyFence(dev, m.fence, NULL); g->DestroySemaphore(dev, m.done, NULL); g->DestroyFramebuffer(dev, m.fb, NULL); g->DestroyImageView(dev, m.view, NULL);
    }
    g->images.clear();
    g->DestroyCommandPool(dev, g->commands, NULL); g->commands = VK_NULL_HANDLE;
    g->DestroyDescriptorPool(dev, g->sets, NULL); g->sets = VK_NULL_HANDLE;
    g->DestroyBuffer(dev, g->buffer, NULL); g->buffer = VK_NULL_HANDLE;
    g->FreeMemory(dev, g->memory, NULL); g->memory = VK_NULL_HANDLE; g->tables = NULL;
    g->DestroyPipeline(dev, g->pipeline, NULL); g->pipeline = VK_NULL_HANDLE;
    g->DestroyPipelineLayout(dev, g->layout, NULL); g->layout = VK_NULL_HANDLE;
    g->DestroyDescriptorSetLayout(dev, g->set_layout, NULL); g->set_layout = VK_NULL_HANDLE;
    g->DestroyRenderPass(dev, g->pass, NULL); g->pass = VK_NULL_HANDLE;
}
static bool make(vk_gamma *g, VkQueue q)
{
#define X(n) if (!(g->n = (PFN_vk##n)g->gdpa(g->dev, "vk" #n))) return false;
    FUNCS(X)
#undef X
    if (!find_queue(g, q)) return false;
    const VkDevice dev = g->dev;
    uint32_t n = 0;
    if (g->GetSwapchainImagesKHR(dev, g->sc, &n, NULL) != VK_SUCCESS || !n) return false;
    std::vector<VkImage> imgs;
    if (!tt::try_vec_grow(imgs, n)) return false;
    imgs.resize(n);
    if (g->GetSwapchainImagesKHR(dev, g->sc, &n, imgs.data()) != VK_SUCCESS) return false;

    const VkAttachmentDescription at = { 0, g->format, VK_SAMPLE_COUNT_1_BIT, VK_ATTACHMENT_LOAD_OP_LOAD, VK_ATTACHMENT_STORE_OP_STORE,
        VK_ATTACHMENT_LOAD_OP_DONT_CARE, VK_ATTACHMENT_STORE_OP_DONT_CARE, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR, VK_IMAGE_LAYOUT_PRESENT_SRC_KHR };
    const VkAttachmentReference ref = { 0, VK_IMAGE_LAYOUT_GENERAL };
    VkSubpassDescription sub = {};
    sub.inputAttachmentCount = sub.colorAttachmentCount = 1;
    sub.pInputAttachments = sub.pColorAttachments = &ref;
    const VkSubpassDependency deps[] = {
        { VK_SUBPASS_EXTERNAL, 0, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT, VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT | VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,
          VK_ACCESS_MEMORY_WRITE_BIT, VK_ACCESS_INPUT_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, 0 },
        { 0, VK_SUBPASS_EXTERNAL, VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT, 0, 0 } };
    const VkRenderPassCreateInfo rp = { VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO, NULL, 0, 1, &at, 1, &sub, 2, deps };
    if (g->CreateRenderPass(dev, &rp, NULL, &g->pass) != VK_SUCCESS) return false;

    const VkDescriptorSetLayoutBinding binds[] = { { 0, VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT, 1, VK_SHADER_STAGE_FRAGMENT_BIT, NULL },
        { 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 1, VK_SHADER_STAGE_FRAGMENT_BIT, NULL } };
    const VkDescriptorSetLayoutCreateInfo sl = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, NULL, 0, 2, binds };
    if (g->CreateDescriptorSetLayout(dev, &sl, NULL, &g->set_layout) != VK_SUCCESS) return false;
    const VkPipelineLayoutCreateInfo pl = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, NULL, 0, 1, &g->set_layout, 0, NULL };
    if (g->CreatePipelineLayout(dev, &pl, NULL, &g->layout) != VK_SUCCESS) return false;

    const VkBool32 srgb = g->format == VK_FORMAT_B8G8R8A8_SRGB || g->format == VK_FORMAT_R8G8B8A8_SRGB || g->format == VK_FORMAT_A8B8G8R8_SRGB_PACK32;
    const VkSpecializationMapEntry entry = { 0, 0, sizeof srgb };
    const VkSpecializationInfo spec = { 1, &entry, sizeof srgb, &srgb };
    const VkShaderModuleCreateInfo sm[] = { { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof gamma_vert, gamma_vert },
        { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, NULL, 0, sizeof gamma_frag, gamma_frag } };
    VkShaderModule vs = VK_NULL_HANDLE, fs = VK_NULL_HANDLE;
    bool ok = g->CreateShaderModule(dev, &sm[0], NULL, &vs) == VK_SUCCESS && g->CreateShaderModule(dev, &sm[1], NULL, &fs) == VK_SUCCESS;
    const VkPipelineShaderStageCreateInfo stages[] = { { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_VERTEX_BIT, vs, "main", NULL },
        { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, NULL, 0, VK_SHADER_STAGE_FRAGMENT_BIT, fs, "main", &spec } };
    const VkPipelineVertexInputStateCreateInfo vi = { VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO, NULL, 0, 0, NULL, 0, NULL };
    const VkPipelineInputAssemblyStateCreateInfo ia = { VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO, NULL, 0, VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST, VK_FALSE };
    const VkViewport view = { 0, 0, (float)g->extent.width, (float)g->extent.height, 0, 1 };
    const VkRect2D all = { { 0, 0 }, g->extent };
    const VkPipelineViewportStateCreateInfo vp = { VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO, NULL, 0, 1, &view, 1, &all };
    VkPipelineRasterizationStateCreateInfo rs = { VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO };
    rs.lineWidth = 1;
    VkPipelineMultisampleStateCreateInfo ms = { VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO };
    ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;
    VkPipelineColorBlendAttachmentState ba = {};
    ba.colorWriteMask = 15;
    VkPipelineColorBlendStateCreateInfo bs = { VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO };
    bs.attachmentCount = 1; bs.pAttachments = &ba;
    VkGraphicsPipelineCreateInfo gp = { VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO };
    gp.stageCount = 2; gp.pStages = stages; gp.pVertexInputState = &vi; gp.pInputAssemblyState = &ia; gp.pViewportState = &vp;
    gp.pRasterizationState = &rs; gp.pMultisampleState = &ms; gp.pColorBlendState = &bs; gp.layout = g->layout; gp.renderPass = g->pass;
    ok = ok && g->CreateGraphicsPipelines(dev, VK_NULL_HANDLE, 1, &gp, NULL, &g->pipeline) == VK_SUCCESS;
    g->DestroyShaderModule(dev, vs, NULL); g->DestroyShaderModule(dev, fs, NULL);
    if (!ok) return false;

    const VkDeviceSize table = sizeof g->tables[0];
    const VkBufferCreateInfo bc = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, NULL, 0, n * table, VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT, VK_SHARING_MODE_EXCLUSIVE, 0, NULL };
    if (g->CreateBuffer(dev, &bc, NULL, &g->buffer) != VK_SUCCESS) return false;
    VkMemoryRequirements mr;
    g->GetBufferMemoryRequirements(dev, g->buffer, &mr);
    const VkMemoryPropertyFlags need = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    uint32_t type = 0;
    while (type < g->mem.memoryTypeCount && (!(mr.memoryTypeBits >> type & 1) || (g->mem.memoryTypes[type].propertyFlags & need) != need)) type++;
    const VkMemoryAllocateInfo ma = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, NULL, mr.size, type };
    if (type == g->mem.memoryTypeCount || g->AllocateMemory(dev, &ma, NULL, &g->memory) != VK_SUCCESS || g->BindBufferMemory(dev, g->buffer, g->memory, 0) != VK_SUCCESS ||
        g->MapMemory(dev, g->memory, 0, VK_WHOLE_SIZE, 0, (void **)&g->tables) != VK_SUCCESS) return false;

    const VkDescriptorPoolSize ps[] = { { VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT, n }, { VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, n } };
    const VkDescriptorPoolCreateInfo dp = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, NULL, 0, n, 2, ps };
    const VkCommandPoolCreateInfo cp = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, NULL, 0, g->family };
    if (g->CreateDescriptorPool(dev, &dp, NULL, &g->sets) != VK_SUCCESS || g->CreateCommandPool(dev, &cp, NULL, &g->commands) != VK_SUCCESS) return false;
    if (!tt::try_vec_grow(g->images, n)) return false;
    g->images.resize(n);
    for (uint32_t i = 0; i < n; i++) {
        gamma_image &m = g->images[i];
        const VkImageViewCreateInfo iv = { VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO, NULL, 0, imgs[i], VK_IMAGE_VIEW_TYPE_2D, g->format, {}, { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 } };
        if (g->CreateImageView(dev, &iv, NULL, &m.view) != VK_SUCCESS) return false;
        const VkFramebufferCreateInfo fc = { VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO, NULL, 0, g->pass, 1, &m.view, g->extent.width, g->extent.height, 1 };
        const VkSemaphoreCreateInfo sc = { VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO, NULL, 0 };
        const VkFenceCreateInfo fe = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, NULL, VK_FENCE_CREATE_SIGNALED_BIT };
        const VkDescriptorSetAllocateInfo da = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, NULL, g->sets, 1, &g->set_layout };
        const VkCommandBufferAllocateInfo ca = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, NULL, g->commands, VK_COMMAND_BUFFER_LEVEL_PRIMARY, 1 };
        VkDescriptorSet set;
        if (g->CreateFramebuffer(dev, &fc, NULL, &m.fb) != VK_SUCCESS || g->CreateSemaphore(dev, &sc, NULL, &m.done) != VK_SUCCESS ||
            g->CreateFence(dev, &fe, NULL, &m.fence) != VK_SUCCESS || g->AllocateDescriptorSets(dev, &da, &set) != VK_SUCCESS ||
            g->AllocateCommandBuffers(dev, &ca, &m.cb) != VK_SUCCESS) return false;
        const VkDescriptorImageInfo di = { VK_NULL_HANDLE, m.view, VK_IMAGE_LAYOUT_GENERAL };
        const VkDescriptorBufferInfo db = { g->buffer, i * table, table };
        const VkWriteDescriptorSet w[] = { { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, set, 0, 0, 1, VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT, &di, NULL, NULL },
            { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, NULL, set, 1, 0, 1, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, NULL, &db, NULL } };
        g->UpdateDescriptorSets(dev, 2, w, 0, NULL);
        const VkCommandBufferBeginInfo bi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, NULL, 0, NULL };
        const VkRenderPassBeginInfo rb = { VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO, NULL, g->pass, m.fb, all, 0, NULL };
        if (g->BeginCommandBuffer(m.cb, &bi) != VK_SUCCESS) return false;
        g->CmdBeginRenderPass(m.cb, &rb, VK_SUBPASS_CONTENTS_INLINE);
        g->CmdBindPipeline(m.cb, VK_PIPELINE_BIND_POINT_GRAPHICS, g->pipeline);
        g->CmdBindDescriptorSets(m.cb, VK_PIPELINE_BIND_POINT_GRAPHICS, g->layout, 0, 1, &set, 0, NULL);
        g->CmdDraw(m.cb, 3, 1, 0, 0);
        g->CmdEndRenderPass(m.cb);
        if (g->EndCommandBuffer(m.cb) != VK_SUCCESS) return false;
    }
    return true;
}
bool vk_gamma_draw(vk_gamma *g, VkQueue q, uint32_t image, uint32_t nwaits, const VkSemaphore *waits, VkSemaphore *done)
{
    VkFence fence = VK_NULL_HANDLE;
    PFN_vkWaitForFences wait_fn = nullptr;
    VkDevice dev = VK_NULL_HANDLE;
    pid_t self_tid = 0;
    {
        tt::ScopedLock l(g->mu);
        if (g->dead || g->broken) return false;
        if (!g->ready) {
            tt_nosuspend_enter();
            g->ready = make(g, q);
            if (!g->ready) {
                vk_gamma_release_gpu_nowait(g);
                tt_nosuspend_leave();
                g->broken = true;
                tt_log("vulkan: no gamma ramp on this swapchain (format %d)\n", (int)g->format);
                return false;
            }
            tt_nosuspend_leave();
        }
        if (image >= g->images.size() || !find_queue(g, q)) return false;
        fence = g->images[image].fence;
        wait_fn = g->WaitForFences;
        dev = g->dev;
        if (fence) {
            g->waiters.drop_ended([](pid_t) {});
            if (!tt::try_vec_grow(g->waiters.tids, g->waiters.tids.size() + 1u)) return false;
            self_tid = tt_thread_has_teb() ? tt_current()->tid : (pid_t)syscall(SYS_gettid);
            g->waiters.tids.push_back(self_tid);
        }
    }
    /* the image is the program's again since its last present: wait outside g->mu and tt_nosuspend */
    VkResult wr = fence ? vk_gamma_wait_fence(wait_fn, dev, fence, &g->dead) : VK_SUCCESS;
    tt::ScopedLock l(g->mu);
    if (fence) {
        g->waiters.leave(self_tid);
        g->waiters.drop_ended([](pid_t) {});
        if (g->waiters.idle()) pthread_cond_broadcast(&g->wait_cv);
    }
    if (wr != VK_SUCCESS || g->dead || g->broken || image >= g->images.size()) return false;
    gamma_image &m = g->images[image];
    const unsigned cur = __atomic_load_n(&tt_gamma_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!cur || m.ramp != cur, 0)) {
        uint8_t levels[3 * 256];
        const unsigned ramp = tt_gamma_table(levels);
        if (m.ramp != ramp || !ramp) {
            for (int i = 0; i < 256; i++) for (int c = 0; c < 3; c++) g->tables[image][i][c] = (float)levels[c * 256 + i] / 255.0f;
            m.ramp = ramp;
        }
    }
    VkPipelineStageFlags stages_stack[16];
    std::vector<VkPipelineStageFlags> stages_heap;
    VkPipelineStageFlags *stages = stages_stack;
    if (nwaits > 16) {
        if (!tt::try_vec_grow(stages_heap, nwaits)) return false;
        stages_heap.assign(nwaits, VK_PIPELINE_STAGE_ALL_COMMANDS_BIT);
        stages = stages_heap.data();
    } else {
        for (uint32_t i = 0; i < nwaits; i++) stages_stack[i] = VK_PIPELINE_STAGE_ALL_COMMANDS_BIT;
    }
    const VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, NULL, nwaits, waits, stages, 1, &m.cb, 1, &m.done };
    tt_nosuspend_enter();
    bool sub_ok = g->ResetFences(g->dev, 1, &m.fence) == VK_SUCCESS && g->QueueSubmit(q, 1, &si, m.fence) == VK_SUCCESS;
    if (!sub_ok) {
        g->waiters.drop_ended([](pid_t) {});
        if (g->waiters.idle()) {
            g->DestroyFence(g->dev, m.fence, NULL);
            m.fence = VK_NULL_HANDLE;   /* (nothing would ever signal it) */
        } else {
            m.broken_fence = true;
        }
        tt_nosuspend_leave();
        g->broken = true;
        return false;
    }
    tt_nosuspend_leave();
    *done = m.done;
    return true;
}
void vk_gamma_ref(vk_gamma *g) { if (g) __atomic_add_fetch(&g->refs, 1, __ATOMIC_RELAXED); }
void vk_gamma_unref(vk_gamma *g)
{
    if (g && __atomic_sub_fetch(&g->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        pthread_cond_destroy(&g->wait_cv);
        pthread_mutex_destroy(&g->mu);
        delete g;
    }
}
void vk_gamma_free(vk_gamma *g)
{
    if (!g) return;
    size_t next_idx = 0;
    for (;;) {
        PFN_vkWaitForFences wait_fn = nullptr;
        VkDevice dev = VK_NULL_HANDLE;
        VkFence stack_fences[16];
        size_t nf = 0;
        {
            tt::ScopedLock l(g->mu);
            if (next_idx == 0) {
                __atomic_store_n(&g->dead, true, __ATOMIC_RELEASE);
                while (!g->waiters.idle() && !tt_process_only_exiter()) {
                    g->waiters.drop_ended([](pid_t) {});
                    if (g->waiters.idle()) break;
                    tt_cond_wait_look(&g->wait_cv, &g->mu);
                }
            }
            if (!tt_process_only_exiter() && g->QueueSubmit && g->WaitForFences) {
                wait_fn = g->WaitForFences;
                dev = g->dev;
                while (next_idx < g->images.size() && nf < 16) {
                    const gamma_image &m = g->images[next_idx++];
                    if (m.fence && !m.broken_fence) stack_fences[nf++] = m.fence;
                }
            }
            if (nf == 0) {
                tt_nosuspend_enter();
                vk_gamma_release_gpu_nowait(g);
                tt_nosuspend_leave();
                break;
            }
        }
        for (size_t i = 0; i < nf; i++)
            vk_gamma_wait_fence(wait_fn, dev, stack_fences[i], nullptr);
    }
    vk_gamma_unref(g);
}
