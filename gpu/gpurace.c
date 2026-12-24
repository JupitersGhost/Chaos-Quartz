/*
 * gpurace: GPU race entropy candidate for the Tessa harvester (prototype, stir-only).
 *
 * Many workgroups race on a few shared words with unsynchronised atomics (race.comp).
 * Each invocation reports (a) the order in which it won the first atomicAdd and (b) the
 * shader clock cycles its contended loop took. Those raw values become 8-bit samples:
 *   ticket stream: arrival rank (0..127) of each workgroup's first wave in the first race
 *   clock stream:  low 8 bits of each workgroup's cycle count (its lanes share a clock),
 *                  after dropping low bits that never change on this GPU (Polaris counts in
 *                  4s, so there it is bits 2..9; on the W5500 nothing is dropped)
 * Nothing is hashed or mixed here: SP 800-90B assesses these as they are.
 *
 * Never in anyone's way: before each burst it reads DRM fdinfo of every other process
 * that has the chosen GPU open. If any of them used gfx or compute in the last few
 * seconds, it backs off and waits until the GPU has been idle for 30 s.
 *
 * usage: gpurace [-d NAME] [-n SAMPLES] [-t ticket.bin] [-c clock.bin] [-r ROUNDS] [-q]
 *        gpurace -S PERIOD_MS [-d NAME] [-b DISPATCHES] [-q]
 *   -S  harvester mode: forever, one gated burst of -b dispatches (default 32, about 5 ms of
 *       GPU) every PERIOD_MS, clock samples (64 per dispatch) written raw to stdout. Exits when
 *       stdout closes or its parent dies.
 *   -d  substring of the Vulkan device name (default "W5500")
 *   -n  samples per stream (default 1000000)
 *   -r  race-loop rounds per invocation (default 32)
 * Build: see Makefile (needs vulkan headers + glslc).
 */
#define _GNU_SOURCE
#include <vulkan/vulkan.h>
#include <dirent.h>
#include <signal.h>
#include <sys/prctl.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define LOCAL      64
#define GROUPS     64                 /* 4096 invocations per dispatch */
#define INVOC      (LOCAL * GROUPS)
#define SUBGROUP   32                 /* RADV wave32 on Navi; samples one lane per this many */
#define IDLE_NEED  30.0               /* s of other-client GPU idleness before resuming */
#define BUSY_LOOK  3.0                /* s between gate checks while backing off */

#define CK(x) do { VkResult r_ = (x); if (r_ != VK_SUCCESS) { \
    fprintf(stderr, "gpurace: %s failed (%d)\n", #x, r_); exit(1); } } while (0)

static unsigned g_shift;          /* clock bits that are always 0 on this GPU (probe_shift) */

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* ── gate: other processes' DRM engine time on our PCI device ───────────────────────── */
#define MAXC 512
static struct { int pid; unsigned id; unsigned long long ns; } g_seen[MAXC];
static int g_nseen;

/* Sum of gfx+compute engine ns for every (pid, client) on pdev, excluding ourselves.
 * Returns 1 if any client's counter grew since the previous call (or is new and nonzero). */
static int others_active(const char *pdev, int *unreadable)
{
    static int first = 1;
    int grew = 0, self = getpid();
    *unreadable = 0;
    DIR *pd = opendir("/proc");
    if (!pd) return 1;
    struct dirent *pe;
    typeof(g_seen) cur;
    int ncur = 0;
    while ((pe = readdir(pd))) {
        int pid = atoi(pe->d_name);
        if (pid <= 0 || pid == self) continue;
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/fdinfo", pid);
        DIR *fd = opendir(path);
        if (!fd) { if (errno == EACCES) (*unreadable)++; continue; }
        struct dirent *fe;
        while ((fe = readdir(fd))) {
            if (fe->d_name[0] == '.') continue;
            char fp[300], line[256];
            snprintf(fp, sizeof fp, "/proc/%d/fdinfo/%s", pid, fe->d_name);
            FILE *f = fopen(fp, "r");
            if (!f) continue;
            int ours = 0;
            unsigned id = 0;
            unsigned long long ns = 0, v;
            while (fgets(line, sizeof line, f)) {
                if (!strncmp(line, "drm-pdev:", 9) && strstr(line, pdev)) ours = 1;
                else if (sscanf(line, "drm-client-id: %u", &id) == 1) {}
                else if (sscanf(line, "drm-engine-gfx: %llu ns", &v) == 1) ns += v;
                else if (sscanf(line, "drm-engine-compute: %llu ns", &v) == 1) ns += v;
            }
            fclose(f);
            if (!ours || ncur >= MAXC) continue;
            int dup = 0;
            for (int i = 0; i < ncur; i++)
                if (cur[i].pid == pid && cur[i].id == id) dup = 1;   /* dup'd fds share a client */
            if (dup) continue;
            cur[ncur].pid = pid; cur[ncur].id = id; cur[ncur].ns = ns; ncur++;
            int known = 0;
            for (int i = 0; i < g_nseen; i++)
                if (g_seen[i].pid == pid && g_seen[i].id == id) {
                    known = 1;
                    if (ns > g_seen[i].ns) grew = 1;
                }
            if (!known && !first && ns > 0) grew = 1;
        }
        closedir(fd);
    }
    closedir(pd);
    memcpy(g_seen, cur, sizeof(cur[0]) * ncur);
    g_nseen = ncur;
    first = 0;
    return grew;
}

/* ── Vulkan setup ───────────────────────────────────────────────────────────────────── */
typedef struct {
    VkInstance inst; VkPhysicalDevice pd; VkDevice dev; VkQueue q; uint32_t qf;
    VkBuffer buf[2]; VkDeviceMemory mem[2]; void *map[2];
    VkPipeline pipe; VkPipelineLayout pl; VkDescriptorSet ds; VkCommandPool cp; VkCommandBuffer cb;
    VkFence fence; char name[256]; char pdev[32];
} gpu_t;

static uint32_t memtype(VkPhysicalDevice pd, uint32_t bits, VkMemoryPropertyFlags want)
{
    VkPhysicalDeviceMemoryProperties mp;
    vkGetPhysicalDeviceMemoryProperties(pd, &mp);
    for (uint32_t i = 0; i < mp.memoryTypeCount; i++)
        if ((bits & (1u << i)) && (mp.memoryTypes[i].propertyFlags & want) == want) return i;
    fprintf(stderr, "gpurace: no host-visible memory type\n");
    exit(1);
}

static void mkbuf(gpu_t *g, int i, VkDeviceSize size)
{
    VkBufferCreateInfo bi = { VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .size = size,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT, .sharingMode = VK_SHARING_MODE_EXCLUSIVE };
    CK(vkCreateBuffer(g->dev, &bi, NULL, &g->buf[i]));
    VkMemoryRequirements mr;
    vkGetBufferMemoryRequirements(g->dev, g->buf[i], &mr);
    VkMemoryAllocateInfo ai = { VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = mr.size,
        .memoryTypeIndex = memtype(g->pd, mr.memoryTypeBits,
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) };
    CK(vkAllocateMemory(g->dev, &ai, NULL, &g->mem[i]));
    CK(vkBindBufferMemory(g->dev, g->buf[i], g->mem[i], 0));
    CK(vkMapMemory(g->dev, g->mem[i], 0, size, 0, &g->map[i]));
}

static void gpu_init(gpu_t *g, const char *want, const char *spv_path, uint32_t rounds)
{
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, .pApplicationName = "gpurace",
                              .apiVersion = VK_API_VERSION_1_2 };
    VkInstanceCreateInfo ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app };
    CK(vkCreateInstance(&ici, NULL, &g->inst));
    uint32_t n = 0;
    vkEnumeratePhysicalDevices(g->inst, &n, NULL);
    VkPhysicalDevice pds[16];
    if (n > 16) n = 16;
    vkEnumeratePhysicalDevices(g->inst, &n, pds);
    g->pd = VK_NULL_HANDLE;
    for (uint32_t i = 0; i < n; i++) {
        VkPhysicalDeviceProperties p;
        vkGetPhysicalDeviceProperties(pds[i], &p);
        if (strstr(p.deviceName, want)) { g->pd = pds[i]; snprintf(g->name, sizeof g->name, "%s", p.deviceName); break; }
    }
    if (!g->pd) { fprintf(stderr, "gpurace: no Vulkan device matching \"%s\"\n", want); exit(1); }

    /* PCI address for the gate (VK_EXT_pci_bus_info) */
    VkPhysicalDevicePCIBusInfoPropertiesEXT pci = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT };
    VkPhysicalDeviceProperties2 p2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, .pNext = &pci };
    vkGetPhysicalDeviceProperties2(g->pd, &p2);
    snprintf(g->pdev, sizeof g->pdev, "%04x:%02x:%02x.%x", pci.pciDomain, pci.pciBus, pci.pciDevice, pci.pciFunction);

    VkQueueFamilyProperties qp[16];
    uint32_t nq = 16;
    vkGetPhysicalDeviceQueueFamilyProperties(g->pd, &nq, qp);
    g->qf = UINT32_MAX;
    for (uint32_t i = 0; i < nq; i++)                       /* prefer a compute-only queue */
        if ((qp[i].queueFlags & VK_QUEUE_COMPUTE_BIT) && !(qp[i].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { g->qf = i; break; }
    if (g->qf == UINT32_MAX)
        for (uint32_t i = 0; i < nq; i++) if (qp[i].queueFlags & VK_QUEUE_COMPUTE_BIT) { g->qf = i; break; }

    VkPhysicalDeviceShaderClockFeaturesKHR clk = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_CLOCK_FEATURES_KHR,
                                                   .shaderSubgroupClock = VK_TRUE };
    const char *ext[] = { VK_KHR_SHADER_CLOCK_EXTENSION_NAME };
    float prio = 0.0f;                                      /* lowest priority we can ask for */
    VkDeviceQueueCreateInfo qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = g->qf,
                                    .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .pNext = &clk, .queueCreateInfoCount = 1,
                               .pQueueCreateInfos = &qci, .enabledExtensionCount = 1, .ppEnabledExtensionNames = ext };
    CK(vkCreateDevice(g->pd, &dci, NULL, &g->dev));
    vkGetDeviceQueue(g->dev, g->qf, 0, &g->q);

    mkbuf(g, 0, (16 + 1024) * 4);
    mkbuf(g, 1, (VkDeviceSize)INVOC * 8);

    FILE *f = fopen(spv_path, "rb");
    if (!f) { fprintf(stderr, "gpurace: cannot open %s\n", spv_path); exit(1); }
    static uint32_t code[16384];
    size_t len = fread(code, 1, sizeof code, f);
    fclose(f);
    VkShaderModuleCreateInfo smi = { VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO, .codeSize = len, .pCode = code };
    VkShaderModule sm;
    CK(vkCreateShaderModule(g->dev, &smi, NULL, &sm));

    VkDescriptorSetLayoutBinding b[2] = {
        { 0, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL },
        { 1, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 1, VK_SHADER_STAGE_COMPUTE_BIT, NULL } };
    VkDescriptorSetLayoutCreateInfo dli = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO, .bindingCount = 2, .pBindings = b };
    VkDescriptorSetLayout dl;
    CK(vkCreateDescriptorSetLayout(g->dev, &dli, NULL, &dl));
    VkPushConstantRange pr = { VK_SHADER_STAGE_COMPUTE_BIT, 0, 4 };
    VkPipelineLayoutCreateInfo pli = { VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO, .setLayoutCount = 1,
                                       .pSetLayouts = &dl, .pushConstantRangeCount = 1, .pPushConstantRanges = &pr };
    CK(vkCreatePipelineLayout(g->dev, &pli, NULL, &g->pl));
    VkComputePipelineCreateInfo cpi = { VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .stage = { VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO, .stage = VK_SHADER_STAGE_COMPUTE_BIT,
                   .module = sm, .pName = "main" }, .layout = g->pl };
    CK(vkCreateComputePipelines(g->dev, VK_NULL_HANDLE, 1, &cpi, NULL, &g->pipe));

    VkDescriptorPoolSize ps = { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 2 };
    VkDescriptorPoolCreateInfo dpi = { VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO, .maxSets = 1, .poolSizeCount = 1, .pPoolSizes = &ps };
    VkDescriptorPool dp;
    CK(vkCreateDescriptorPool(g->dev, &dpi, NULL, &dp));
    VkDescriptorSetAllocateInfo dai = { VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO, .descriptorPool = dp,
                                        .descriptorSetCount = 1, .pSetLayouts = &dl };
    CK(vkAllocateDescriptorSets(g->dev, &dai, &g->ds));
    VkDescriptorBufferInfo dbi[2] = { { g->buf[0], 0, VK_WHOLE_SIZE }, { g->buf[1], 0, VK_WHOLE_SIZE } };
    VkWriteDescriptorSet w[2];
    for (int i = 0; i < 2; i++)
        w[i] = (VkWriteDescriptorSet){ VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET, .dstSet = g->ds, .dstBinding = i,
            .descriptorCount = 1, .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, .pBufferInfo = &dbi[i] };
    vkUpdateDescriptorSets(g->dev, 2, w, 0, NULL);

    VkCommandPoolCreateInfo cpci = { VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO, .queueFamilyIndex = g->qf };
    CK(vkCreateCommandPool(g->dev, &cpci, NULL, &g->cp));
    VkCommandBufferAllocateInfo cbi = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = g->cp,
                                        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1 };
    CK(vkAllocateCommandBuffers(g->dev, &cbi, &g->cb));
    VkCommandBufferBeginInfo bb = { VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
    CK(vkBeginCommandBuffer(g->cb, &bb));
    vkCmdBindPipeline(g->cb, VK_PIPELINE_BIND_POINT_COMPUTE, g->pipe);
    vkCmdBindDescriptorSets(g->cb, VK_PIPELINE_BIND_POINT_COMPUTE, g->pl, 0, 1, &g->ds, 0, NULL);
    vkCmdPushConstants(g->cb, g->pl, VK_SHADER_STAGE_COMPUTE_BIT, 0, 4, &rounds);
    vkCmdDispatch(g->cb, GROUPS, 1, 1);
    CK(vkEndCommandBuffer(g->cb));
    VkFenceCreateInfo fi = { VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    CK(vkCreateFence(g->dev, &fi, NULL, &g->fence));
}

static void dispatch(gpu_t *g)
{
    memset(g->map[0], 0, (16 + 1024) * 4);
    VkSubmitInfo si = { VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &g->cb };
    CK(vkQueueSubmit(g->q, 1, &si, g->fence));
    CK(vkWaitForFences(g->dev, 1, &g->fence, VK_TRUE, 5000000000ull));
    CK(vkResetFences(g->dev, 1, &g->fence));
}

/* Some GPUs' shader clock never sets its lowest bits (the RX 470's counts in steps of 4), so
 * the low byte would carry only 6 bits. Four probe dispatches (16384 cycle counts) find the
 * low bits that are 0 in every one; samples then start above them. On a GPU whose clock uses
 * all bits (the W5500) the shift is 0 and the samples are exactly as before. */
static void probe_shift(gpu_t *g)
{
    uint32_t any = 0;
    for (int k = 0; k < 4; k++) {
        dispatch(g);
        const uint32_t *o = g->map[1];
        for (uint32_t i = 0; i < INVOC; i++) any |= o[2 * i + 1];
    }
    g_shift = 0;
    while (g_shift < 4 && !(any & (1u << g_shift))) g_shift++;
}

int main(int argc, char **argv)
{
    const char *want = "W5500", *tpath = "ticket.bin", *cpath = "clock.bin";
    long nwant = 1000000;
    uint32_t rounds = 32;
    int quiet = 0, opt;
    const char *rawpath = NULL;
    int nogate = 0;
    long period_ms = 0, burst = 32;                   /* -S, -b: harvester stream mode */                                   /* -G: lab only, for tests under load */                       /* -x: raw (ticket, cycles) pairs, for study */
    char spv[4096];
    snprintf(spv, sizeof spv, "%s", argv[0]);
    char *slash = strrchr(spv, '/');
    snprintf(slash ? slash + 1 : spv, sizeof spv - (slash ? (size_t)(slash + 1 - spv) : 0), "race.spv");
    while ((opt = getopt(argc, argv, "d:n:t:c:r:s:x:qGS:b:")) != -1) {
        switch (opt) {
        case 'd': want = optarg; break;
        case 'n': nwant = atol(optarg); break;
        case 't': tpath = optarg; break;
        case 'c': cpath = optarg; break;
        case 'r': rounds = (uint32_t)atoi(optarg); break;
        case 's': snprintf(spv, sizeof spv, "%s", optarg); break;
        case 'q': quiet = 1; break;
        case 'x': rawpath = optarg; break;
        case 'G': nogate = 1; break;
        case 'S': period_ms = atol(optarg); break;
        case 'b': burst = atol(optarg); break;
        default: fprintf(stderr, "usage: gpurace [-d NAME] [-n N] [-t ticket.bin] [-c clock.bin] [-r ROUNDS] [-s race.spv] [-q]\n"); return 2;
        }
    }
    gpu_t g;
    memset(&g, 0, sizeof g);
    gpu_init(&g, want, spv, rounds);
    int unread = 0;
    others_active(g.pdev, &unread);
    if (!rawpath) probe_shift(&g);
    if (!quiet || period_ms == 0) fprintf(stderr, "gpurace: %s at %s, queue family %u, %d invocations/dispatch, %u rounds, clock shift %u%s\n",
            g.name, g.pdev, g.qf, INVOC, rounds, g_shift,
            unread ? " (some processes' fdinfo unreadable: not ours to watch)" : "");

    if (rawpath) {                                     /* a few dispatches of raw output, then exit */
        FILE *fr = fopen(rawpath, "wb");
        for (int k = 0; k < 64 && fr; k++) { dispatch(&g); fwrite(g.map[1], 8, INVOC, fr); }
        if (fr) fclose(fr);
        return 0;
    }
    if (period_ms > 0) {                               /* harvester stream mode */
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        signal(SIGPIPE, SIG_DFL);
        static uint8_t sb[GROUPS * 1024];
        if (burst < 1) burst = 1;
        if (burst > 1024) burst = 1024;
        for (;;) {
            if (getppid() == 1) return 0;
            int busy = 0;
            if (!nogate && others_active(g.pdev, &unread)) {
                busy = 1;
                if (!quiet) fprintf(stderr, "gpurace: another process is using the GPU, backing off\n");
                double idle_since = now_s();
                while (now_s() - idle_since < IDLE_NEED) {
                    sleep((unsigned)BUSY_LOOK);
                    if (getppid() == 1) return 0;
                    if (others_active(g.pdev, &unread)) idle_since = now_s();
                }
                if (!quiet) fprintf(stderr, "gpurace: GPU idle %.0f s, resuming\n", IDLE_NEED);
            }
            (void)busy;
            long n = 0;
            for (long k = 0; k < burst; k++) {
                dispatch(&g);
                const uint32_t *o = g.map[1];
                for (uint32_t w = 0; w < GROUPS; w++) sb[n++] = (uint8_t)(o[2 * (w * LOCAL) + 1] >> g_shift);
            }
            if (fwrite(sb, 1, n, stdout) != (size_t)n || fflush(stdout) != 0) return 0;
            usleep((useconds_t)(period_ms * 1000));
        }
    }
    FILE *ft = fopen(tpath, "wb"), *fc = fopen(cpath, "wb");
    if (!ft || !fc) { perror("gpurace: output"); return 1; }
    static uint8_t tb[GROUPS], cbuf[GROUPS];
    long nt = 0, nc = 0, dispatches = 0, backoffs = 0;
    double t0 = now_s(), busy_s = 0, last_check = 0;
    while (nt < nwant || nc < nwant) {
        double t = now_s();
        if (!nogate && t - last_check > 0.25) {                       /* gate check, at most 4 per second */
            last_check = t;
            if (others_active(g.pdev, &unread)) {
                backoffs++;
                if (!quiet) fprintf(stderr, "gpurace: another process is using the GPU, backing off\n");
                double idle_since = now_s();
                while (now_s() - idle_since < IDLE_NEED) {
                    sleep((unsigned)BUSY_LOOK);
                    if (others_active(g.pdev, &unread)) idle_since = now_s();
                }
                if (!quiet) fprintf(stderr, "gpurace: GPU idle %.0f s, resuming\n", IDLE_NEED);
            }
        }
        double d0 = now_s();
        dispatch(&g);
        busy_s += now_s() - d0;
        dispatches++;
        const uint32_t *o = g.map[1];
        /* RADV folds a wave's uniform atomicAdd into one atomic, so a wave's lanes get
         * consecutive tickets: the race is between waves. Ticket sample = the arrival rank of
         * each workgroup's first wave (ticket / 32). Clock sample = low byte of the cycle count
         * of each wave (all lanes of a wave read the same clock). */
        for (uint32_t w = 0; w < GROUPS; w++) tb[w] = (uint8_t)(o[2 * (w * LOCAL)] / SUBGROUP);
        /* Both halves of a workgroup report the same cycle count (RADV runs it as one wave64),
         * so one clock sample per workgroup: the first 1M-sample run with one per 32 lanes had
         * every second sample a copy of the one before. */
        for (uint32_t w = 0; w < GROUPS; w++) cbuf[w] = (uint8_t)(o[2 * (w * LOCAL) + 1] >> g_shift);
        if (nt < nwant) { long k = nwant - nt < GROUPS ? nwant - nt : GROUPS; fwrite(tb, 1, k, ft); nt += k; }
        if (nc < nwant) { long k = nwant - nc < GROUPS ? nwant - nc : GROUPS; fwrite(cbuf, 1, k, fc); nc += k; }
        if (!quiet && dispatches % 2000 == 0)
            fprintf(stderr, "  %ld dispatches, ticket %ld, clock %ld samples, %.0f s\n", dispatches, nt, nc, now_s() - t0);
    }
    fclose(ft); fclose(fc);
    double el = now_s() - t0;
    fprintf(stderr, "gpurace: %ld dispatches in %.1f s (GPU busy %.1f s, %.2f ms per dispatch), backoffs %ld\n"
                    "  ticket: %ld samples (%.0f/s)  clock: %ld samples (%.0f/s, while generating)\n",
            dispatches, el, busy_s, 1000 * busy_s / dispatches, backoffs, nt, nt / el, nc, nc / el);
    return 0;
}
