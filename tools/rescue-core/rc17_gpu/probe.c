// Fixed, short-lived Vulkan probe. No user arguments, path input or persistent state.
// The process owns the driver resources until exit (also on abort or timeout).
#define _GNU_SOURCE
#include <grp.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
#include <vulkan/vulkan.h>
#include "shader.h"

#define MIB (1024u * 1024u)
#define WAIT_NS 5000000000ull
#define LOCAL VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT
#define HOST (VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)
#define STORAGE VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
#define INFO(kind) .sType = VK_STRUCTURE_TYPE_##kind
enum { UNSUPPORTED = 20, LOW_MEMORY, MISMATCH, TIMEOUT, FAILED, CPU_ONLY = 42 };

static VkDevice dev;
static VkPhysicalDeviceMemoryProperties mem;
static VkQueue queue;
static VkCommandBuffer cmd;
static VkFence fence;

static void stop(int unused) {
    (void)unused;
    _exit(TIMEOUT);
}

static void check(VkResult rc) {
    if (rc == VK_TIMEOUT) _exit(TIMEOUT);
    if (rc == VK_ERROR_OUT_OF_DEVICE_MEMORY || rc == VK_ERROR_OUT_OF_HOST_MEMORY)
        _exit(LOW_MEMORY);
    if (rc != VK_SUCCESS) _exit(FAILED);
}

static int eligible(const VkPhysicalDeviceProperties *p) {
#ifdef KA_LAB_SOFTWARE
    return p->deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU ? 1 : 0;
#else
    if ((p->vendorID != 0x8086 && p->vendorID != 0x1002) || p->deviceID > 0xffff)
        return 0;
    if (p->deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) return 2;
    if (p->deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) return 1;
    return 0;
#endif
}

static uint32_t compute_queue(VkPhysicalDevice gpu) {
    VkQueueFamilyProperties families[32];
    uint32_t n = 32;
    vkGetPhysicalDeviceQueueFamilyProperties(gpu, &n, families);
    for (uint32_t i = 0; i < n; ++i)
        if ((families[i].queueFlags & VK_QUEUE_COMPUTE_BIT) && families[i].queueCount)
            return i;
    return UINT32_MAX;
}

static VkPhysicalDevice select_gpu(VkInstance instance, VkPhysicalDeviceProperties *props,
                                   uint32_t *family, uint32_t *count) {
    VkPhysicalDevice gpus[16], best = VK_NULL_HANDLE;
    int score = 0;
    *count = 16;
    if (vkEnumeratePhysicalDevices(instance, count, gpus) != VK_SUCCESS)
        _exit(UNSUPPORTED);
    for (uint32_t i = 0; i < *count; i++) {
        VkPhysicalDeviceProperties p;
        vkGetPhysicalDeviceProperties(gpus[i], &p);
        int rank = eligible(&p);
        if (rank <= score) continue;
        uint32_t q = compute_queue(gpus[i]);
        if (q == UINT32_MAX) continue;
        *props = p;
        *family = q;
        best = gpus[i];
        score = rank;
    }
    if (!best) _exit(UNSUPPORTED);
    vkGetPhysicalDeviceMemoryProperties(best, &mem);
    return best;
}

static void create_device(VkPhysicalDevice gpu, uint32_t family) {
    float const priority = 0.25f;
    VkDeviceQueueCreateInfo q = {
        INFO(DEVICE_QUEUE_CREATE_INFO), .queueFamilyIndex = family,
        .queueCount = 1, .pQueuePriorities = &priority
    };
    VkDeviceCreateInfo d = {
        INFO(DEVICE_CREATE_INFO), .queueCreateInfoCount = 1, .pQueueCreateInfos = &q
    };
    check(vkCreateDevice(gpu, &d, NULL, &dev));
    // No disk access required. Mesa has opened its render node.
    if (geteuid() == 0 && (setgroups(0, NULL) || setgid(65534) || setuid(65534)))
        _exit(FAILED);
    vkGetDeviceQueue(dev, family, 0, &queue);
    VkCommandPoolCreateInfo poolinfo = {
        INFO(COMMAND_POOL_CREATE_INFO), .queueFamilyIndex = family,
        .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT
    };
    VkCommandPool pool;
    check(vkCreateCommandPool(dev, &poolinfo, NULL, &pool));
    VkCommandBufferAllocateInfo alloc = {
        INFO(COMMAND_BUFFER_ALLOCATE_INFO), .commandPool = pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1
    };
    check(vkAllocateCommandBuffers(dev, &alloc, &cmd));
    VkFenceCreateInfo flags = { INFO(FENCE_CREATE_INFO) };
    check(vkCreateFence(dev, &flags, NULL, &fence));
}

static uint32_t sample_size(const VkPhysicalDeviceLimits *limits) {
#ifdef KA_LAB_SOFTWARE
    (void)limits;
    return MIB;
#else
    // At most an eighth of a local heap. Permit no oversize storage descriptor.
    VkDeviceSize heap = 0;
    for (uint32_t i = 0; i < mem.memoryHeapCount; i++) {
        VkMemoryHeap h = mem.memoryHeaps[i];
        if ((h.flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) && h.size > heap)
            heap = h.size;
    }
    for (uint32_t s = 128 * MIB; s >= 8 * MIB; s /= 2)
        if (s <= limits->maxStorageBufferRange && s <= heap / 8)
            return s;
    _exit(LOW_MEMORY);
#endif
}

static VkBuffer allocate(uint32_t size, VkBufferUsageFlags usage, void **mapped) {
    VkBufferCreateInfo info = {
        INFO(BUFFER_CREATE_INFO), .size = size, .usage = usage,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE
    };
    VkBuffer buf;
    check(vkCreateBuffer(dev, &info, NULL, &buf));
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(dev, buf, &req);
    VkMemoryPropertyFlags want = mapped ? HOST : LOCAL;
    uint32_t type = UINT32_MAX;
    for (uint32_t i = 0; i < mem.memoryTypeCount; ++i) {
        VkMemoryType t = mem.memoryTypes[i];
        if (!(req.memoryTypeBits & (1u << i)) || (t.propertyFlags & want) != want)
            continue;
        VkMemoryHeap h = mem.memoryHeaps[t.heapIndex];
        if (!mapped && (!(h.flags & VK_MEMORY_HEAP_DEVICE_LOCAL_BIT) ||
                        req.size > h.size / 8)) continue;
        type = i;
        if (mapped ? (t.propertyFlags & VK_MEMORY_PROPERTY_HOST_CACHED_BIT) :
                !(t.propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)) break;
    }
    if (type == UINT32_MAX) _exit(LOW_MEMORY);
    VkMemoryAllocateInfo allocation = {
        INFO(MEMORY_ALLOCATE_INFO), .allocationSize = req.size, .memoryTypeIndex = type
    };
    VkDeviceMemory memory;
    check(vkAllocateMemory(dev, &allocation, NULL, &memory));
    check(vkBindBufferMemory(dev, buf, memory, 0));
    if (mapped) check(vkMapMemory(dev, memory, 0, size, 0, mapped));
    return buf;
}

static VkPipeline pipeline_for(VkBuffer buffer, uint32_t bytes, VkPipelineLayout *layout,
                               VkDescriptorSet *set) {
    VkDescriptorSetLayoutBinding binding = {
        .binding = 0, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1, .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT
    };
    VkDescriptorSetLayoutCreateInfo descriptors = {
        INFO(DESCRIPTOR_SET_LAYOUT_CREATE_INFO), .bindingCount = 1, .pBindings = &binding
    };
    VkDescriptorSetLayout desc;
    check(vkCreateDescriptorSetLayout(dev, &descriptors, NULL, &desc));
    VkDescriptorPoolSize size = { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1 };
    VkDescriptorPoolCreateInfo pools = {
        INFO(DESCRIPTOR_POOL_CREATE_INFO), .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &size
    };
    VkDescriptorPool pool;
    check(vkCreateDescriptorPool(dev, &pools, NULL, &pool));
    VkDescriptorSetAllocateInfo alloc = {
        INFO(DESCRIPTOR_SET_ALLOCATE_INFO), .descriptorPool = pool,
        .descriptorSetCount = 1, .pSetLayouts = &desc
    };
    check(vkAllocateDescriptorSets(dev, &alloc, set));
    VkDescriptorBufferInfo target = { buffer, 0, bytes };
    VkWriteDescriptorSet write = {
        INFO(WRITE_DESCRIPTOR_SET), .dstSet = *set, .descriptorCount = 1,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &target
    };
    vkUpdateDescriptorSets(dev, 1, &write, 0, NULL);
    VkPushConstantRange range = { VK_SHADER_STAGE_COMPUTE_BIT, 0, 8 };
    VkPipelineLayoutCreateInfo li = {
        INFO(PIPELINE_LAYOUT_CREATE_INFO), .setLayoutCount = 1, .pSetLayouts = &desc,
        .pushConstantRangeCount = 1, .pPushConstantRanges = &range
    };
    check(vkCreatePipelineLayout(dev, &li, NULL, layout));
    VkShaderModuleCreateInfo si = {
        INFO(SHADER_MODULE_CREATE_INFO), .codeSize = sizeof(shader), .pCode = shader
    };
    VkShaderModule module;
    check(vkCreateShaderModule(dev, &si, NULL, &module));
    VkComputePipelineCreateInfo ci = {
        INFO(COMPUTE_PIPELINE_CREATE_INFO), .layout = *layout,
        .stage = {
            INFO(PIPELINE_SHADER_STAGE_CREATE_INFO), .stage = VK_SHADER_STAGE_COMPUTE_BIT,
            .module = module, .pName = "main"
        }
    };
    VkPipeline pipeline;
    check(vkCreateComputePipelines(dev, VK_NULL_HANDLE, 1, &ci, NULL, &pipeline));
    return pipeline;
}

static void begin(void) {
    VkCommandBufferBeginInfo info = {
        INFO(COMMAND_BUFFER_BEGIN_INFO), .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT
    };
    check(vkResetCommandBuffer(cmd, 0));
    check(vkBeginCommandBuffer(cmd, &info));
}

static void barrier(VkPipelineStageFlags src, VkAccessFlags read,
                    VkPipelineStageFlags dst, VkAccessFlags write) {
    VkMemoryBarrier memory = {
        INFO(MEMORY_BARRIER), .srcAccessMask = read, .dstAccessMask = write
    };
    vkCmdPipelineBarrier(cmd, src, dst, 0, 1, &memory, 0, NULL, 0, NULL);
}

static void finish(void) {
    VkSubmitInfo submit = {
        INFO(SUBMIT_INFO), .commandBufferCount = 1, .pCommandBuffers = &cmd
    };
    check(vkEndCommandBuffer(cmd));
    check(vkResetFences(dev, 1, &fence));
    check(vkQueueSubmit(queue, 1, &submit, fence));
    check(vkWaitForFences(dev, 1, &fence, VK_TRUE, WAIT_NS));
}

static uint32_t expected(uint32_t index, uint32_t phase) {
    uint32_t v = 0xaaaaaaaau;
    if (phase >= 2) {
        v = index ^ 0x9e3779b9u;
        for (uint32_t j = 0; j < 8; ++j) {
            v = (v ^ (v >> 16)) * 0x7feb352du + j;
            v ^= v << 11;
        }
    }
    return phase % 2 ? ~v : v;
}

static uint64_t run(uint32_t bytes) {
    const uint32_t chunk = bytes < 4 * MIB ? bytes : 4 * MIB;
    void *mapped;
    VkBuffer local = allocate(bytes, STORAGE | VK_BUFFER_USAGE_TRANSFER_SRC_BIT, NULL);
    VkBuffer readback = allocate(chunk, VK_BUFFER_USAGE_TRANSFER_DST_BIT, &mapped);
    VkPipelineLayout layout;
    VkDescriptorSet set;
    VkPipeline pipeline = pipeline_for(local, bytes, &layout, &set);
    uint64_t errors = 0;
    for (uint32_t phase = 0; phase < 4; ++phase) {
        begin();
        vkCmdBindPipeline(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
        vkCmdBindDescriptorSets(cmd, VK_PIPELINE_BIND_POINT_COMPUTE, layout, 0, 1, &set, 0, NULL);
        // Keep the entire pattern resident before reading back any subrange.
        for (uint32_t start = 0; start < bytes; start += chunk) {
            uint32_t constants[2] = { start / 4, phase };
            vkCmdPushConstants(cmd, layout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(constants), constants);
            vkCmdDispatch(cmd, chunk / (4 * 64), 1, 1);
        }
        barrier(VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, VK_ACCESS_SHADER_WRITE_BIT,
                VK_PIPELINE_STAGE_TRANSFER_BIT, VK_ACCESS_TRANSFER_READ_BIT);
        finish();
        for (uint32_t start = 0; start < bytes; start += chunk) {
            begin();
            VkBufferCopy copy = {start, 0, chunk};
            vkCmdCopyBuffer(cmd, local, readback, 1, &copy);
            barrier(VK_PIPELINE_STAGE_TRANSFER_BIT, VK_ACCESS_TRANSFER_WRITE_BIT,
                    VK_PIPELINE_STAGE_HOST_BIT, VK_ACCESS_HOST_READ_BIT);
            finish();
            const uint32_t *words = mapped;
            for (uint32_t i = 0; i < chunk / 4; ++i) {
                uint32_t value = words[i];
#if defined(KA_LAB_MISMATCH) && defined(KA_LAB_SOFTWARE)
                if (!start && !i && phase == 3) value ^= 1;
#endif
                if (value != expected(start / 4 + i, phase)) ++errors;
            }
        }
    }
    return errors;
}

int main(void) {
    struct rlimit zero = {0, 0};
    if (setrlimit(RLIMIT_CORE, &zero) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return FAILED;
    signal(SIGALRM, stop);
    alarm(70);
    VkInstanceCreateInfo info = { INFO(INSTANCE_CREATE_INFO) };
    VkInstance instance;
    if (vkCreateInstance(&info, NULL, &instance) != VK_SUCCESS) return UNSUPPORTED;
    VkPhysicalDeviceProperties props = {0};
    uint32_t family = 0, count = 0;
    VkPhysicalDevice gpu = select_gpu(instance, &props, &family, &count);
    uint32_t bytes = sample_size(&props.limits);
    create_device(gpu, family);
    uint64_t errors = run(bytes);
    // All work has completed. Driver teardown, including on an error path, is
    // left to the kernel at process exit rather than waiting on another ioctl.
#ifdef KA_LAB_SOFTWARE
    printf("KA_CPU_ONLY %u 4 %" PRIu64 "\n", bytes / MIB, errors);
    int rc = errors ? MISMATCH : CPU_ONLY;
#else
    printf("KA_VK_1 %04x %04x %u %u 4 %" PRIu64 " %u\n", props.vendorID,
           props.deviceID, (unsigned)props.deviceType, bytes / MIB, errors, count);
    int rc = errors ? MISMATCH : 0;
#endif
    _exit(fflush(stdout) == 0 ? rc : FAILED);
}
