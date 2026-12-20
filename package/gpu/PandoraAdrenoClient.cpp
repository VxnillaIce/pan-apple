// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora Adreno user client: AGXDeviceUserClient, the NativeAdreno wire ABI v2 over osfmk/arm64/pandora_gpu.c (see
// PandoraAdreno.cpp). A native IOUserClient (nothing original is bound here); created by pandora_adreno_new_client for the
// AGXAccelerator that a process opened with type 0x4147.

#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <stddef.h>
#include <sys/errno.h>
#include "NativeAdrenoABI.h"

extern "C" IOUserClient *pandora_adreno_new_client(IOService *owner, task_t task, void *securityID, UInt32 type, int client);

extern "C" {
int pandora_gpu_open(void);
// k278 GPU hand-off (fb-gpu=1): UniXNU GopFramebuffer NativeGOPPresenter.cpp's entry points for a client reached through an
// admitted connection (ops NGP_METHOD_MODE 0 / WAIT_SWAP 2 / COMPLETE_SWAP 3; the scanout as a retained descriptor).
IOReturn native_gop_handoff_call(uint32_t op, task_t task, const void *in, size_t inSize, void *out, size_t outSize);
IOMemoryDescriptor *native_gop_handoff_memory(void);
int pandora_gpu_owned_coherent(void);   // k277: boot-arg pandora_gpu_coherent=1 took effect (pandora_gpu.c)
void pandora_gpu_close(int client);
void pandora_gpu_window(int client, uint64_t *start, uint64_t *size);
int pandora_gpu_bo_alloc(int client, uint64_t bytes, uint32_t align_log2, uint64_t *handle);
int pandora_gpu_bo_map(int client, uint64_t handle, uint64_t iova, uint32_t perm);
int pandora_gpu_bo_free(int client, uint64_t handle);
int pandora_gpu_bo_lease(int client, uint64_t handle, int delta, uint32_t *token, uint64_t *bytes, uint32_t *leases);
int pandora_gpu_token_phys(int client, uint32_t token, uint64_t *pa, uint64_t *bytes);
int pandora_gpu_bo_meta(int client, uint64_t handle, bool set, char *text, uint32_t *len);
int pandora_gpu_submit(int client, const uint64_t *iova, const uint64_t *bytes, unsigned n, uint64_t *fence);
int pandora_gpu_wait(uint64_t fence, uint64_t timeout_ns);
uint64_t pandora_gpu_timestamp(void);
uint32_t pandora_gpu_chip_id(void);
int pandora_gpu_bo_import(int client, const uint64_t *pages, uint32_t n, void *ref, bool readonly, uint64_t *handle);
}


namespace {
constexpr uint32_t kTunnel = 0x4e544e4c;      // 'NTNL'
constexpr uint32_t kProbe = 0xffffffff;
// A hand-off connection (open type 0x4148, AdrenoMetal GpuScanoutClient.h): no GPU client; only the tunnel's 0x7000 + NGP op
// methods and memory type 0x5343 (the scanout) are served.
constexpr int kHandoffClient = -2;
constexpr uint32_t kHandoffMethodBase = 0x7000, kHandoffScanout = 0x5343;
constexpr unsigned kTokens = 16384;
constexpr unsigned kMaxBoBytesShift = 28;     // 256 MiB per object, as on iOS 16
// The upstream 16-buffer submission (416 bytes); NativeAdrenoAbiMaxBuffers is 128 (3104 bytes).
constexpr size_t kSubmit16 = offsetof(NativeAdrenoAbiSubmit, buffers) + 16 * sizeof(NativeAdrenoAbiSubmitBuffer);
static_assert(NativeAdrenoAbiVersion == 2 && sizeof(NativeAdrenoAbiSubmit) == 3104, "NativeAdreno ABI v2 layout");

IOReturn ret(int err)
{
  switch (err) {
  case 0: return kIOReturnSuccess;
  case EINVAL: return kIOReturnBadArgument;
  case ENOMEM: return kIOReturnNoMemory;
  case EBUSY: return kIOReturnBusy;
  case ETIMEDOUT: return kIOReturnTimeout;
  case ENXIO: return kIOReturnNotReady;
  default: return kIOReturnError;
  }
}

// Exact input and output sizes per method 0..16; 0xffff = not supported.
const uint16_t kSizes[17][2] = {
  {0xffff, 0xffff},
  {0, sizeof(NativeAdrenoAbiParams)},
  {sizeof(NativeAdrenoAbiBoAlloc), sizeof(NativeAdrenoAbiBoAllocReply)},
  {sizeof(NativeAdrenoAbiBoMap), sizeof(NativeAdrenoAbiBoMapReply)},
  {sizeof(NativeAdrenoAbiBoFree), 0},
  {sizeof(NativeAdrenoAbiSubmit), sizeof(NativeAdrenoAbiSubmitReply)},
  {sizeof(NativeAdrenoAbiWaitFence), 0},
  {0, sizeof(NativeAdrenoAbiTimestamp)},
  {0, sizeof(NativeAdrenoAbiStatus)},
  {sizeof(NativeAdrenoAbiMetadata), 0},
  {sizeof(NativeAdrenoAbiMetadata), sizeof(NativeAdrenoAbiMetadata)},
  {0xffff, 0xffff},
  {0xffff, 0xffff},
  {sizeof(NativeAdrenoAbiBoCpuMap), sizeof(NativeAdrenoAbiBoCpuMapReply)},
  {sizeof(NativeAdrenoAbiBoCpuUnmap), 0},
  {0, sizeof(NativeAdrenoAbiDeviceInfo)},
  {sizeof(NativeAdrenoAbiBoImport), sizeof(NativeAdrenoAbiBoAllocReply)},
};

}  // namespace


class AGXDeviceUserClient : public IOUserClient {
  OSDeclareDefaultStructors(AGXDeviceUserClient)

 public:
  int client_ = -1;
  task_t task_ = TASK_NULL;                   // the opening task: BoImport pins its pages
  IOMemoryDescriptor **views_ = nullptr;      // per CPU-view token, kept until its last lease

  void free(void) override;
  IOReturn clientClose(void) override;
  IOReturn clientMemoryForType(UInt32 type, IOOptionBits *options, IOMemoryDescriptor **memory) override;
  IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *dispatch,
                          OSObject *target, void *reference) override;
  IOReturn method(uint32_t m, const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len);
  IOReturn import(const uint8_t *in, uint8_t *out);
  IOReturn handoff(IOExternalMethodArguments *args);
};

OSDefineMetaClassAndStructors(AGXDeviceUserClient, IOUserClient)

void AGXDeviceUserClient::free(void)
{
  if (views_) {
    for (unsigned i = 0; i < kTokens; i++) {
      if (views_[i]) views_[i]->release();
    }
    IOFree(views_, kTokens * sizeof(views_[0]));
  }
  IOUserClient::free();
}

IOReturn AGXDeviceUserClient::clientClose(void)
{
  if (client_ >= 0) {
    pandora_gpu_close(client_);
    client_ = -1;
  }
  terminate();
  return kIOReturnSuccess;
}

// TYPE is a token from BoCpuMap: the buffer's physical range (pool pages, wired for good).
IOReturn AGXDeviceUserClient::clientMemoryForType(UInt32 type, IOOptionBits *, IOMemoryDescriptor **memory)
{
  if (client_ == kHandoffClient) {
    if (type != kHandoffScanout) return kIOReturnBadArgument;
    IOMemoryDescriptor *scanout = native_gop_handoff_memory();   // retained; the mapping code releases it
    if (!scanout) return kIOReturnNotReady;
    *memory = scanout;
    return kIOReturnSuccess;
  }
  uint64_t pa = 0, bytes = 0;
  if (client_ < 0 || type < 1 || type > kTokens || pandora_gpu_token_phys(client_, type, &pa, &bytes)) {
    return kIOReturnBadArgument;
  }
  IOMemoryDescriptor *md = views_[type - 1];
  if (!md) {
    md = IOMemoryDescriptor::withPhysicalAddress((IOPhysicalAddress)pa, (IOByteCount)bytes, kIODirectionInOut);
    if (!md) return kIOReturnNoMemory;
    views_[type - 1] = md;
  }
  md->retain();
  *memory = md;
  return kIOReturnSuccess;
}

// The caller's own pages [address, address + bytes), wired by a descriptor that stays prepared until the buffer is freed
// (pandora_gpu_release_ref_hook); a read-only mapping is pinned for the device to read and mapped read-only for the GPU.
IOReturn AGXDeviceUserClient::import(const uint8_t *in, uint8_t *out)
{
  NativeAdrenoAbiBoImport a;
  NativeAdrenoAbiBoAllocReply r = {0};
  __builtin_memcpy(&a, in, sizeof(a));
  if (!a.bytes || ((a.address | a.bytes) & 0xfff) || a.bytes > (1ull << kMaxBoBytesShift)) return kIOReturnBadArgument;
  IOMemoryDescriptor *md = IOMemoryDescriptor::withAddressRange((mach_vm_address_t)a.address, (mach_vm_size_t)a.bytes,
                                                                kIODirectionInOut, task_);
  if (!md) return kIOReturnNoMemory;
  IOReturn status = md->prepare();
  bool readonly = false;
  if (status == KERN_PROTECTION_FAILURE) {
    md->release();
    md = IOMemoryDescriptor::withAddressRange((mach_vm_address_t)a.address, (mach_vm_size_t)a.bytes, kIODirectionOut, task_);
    if (!md) return kIOReturnNoMemory;
    status = md->prepare();
    readonly = true;
  }
  // k279: why an import fails (the display hand-off imports the panel framebuffer, device memory, through the caller's mapping).
  static uint32_t importFailures;
  if (status != kIOReturnSuccess) {
    if (++importFailures <= 20) {
      IOLog("PANDORA GPU UC: client %d import %#llx+%#llx: prepare %#x (readonly retry %d)\n", client_,
            (unsigned long long)a.address, (unsigned long long)a.bytes, status, readonly);
    }
    md->release();
    return status;
  }
  const uint32_t n = (uint32_t)(a.bytes >> 12);
  uint64_t *pages = static_cast<uint64_t *>(IOMallocData(n * sizeof(uint64_t)));
  bool whole = pages != nullptr;
  for (uint32_t i = 0; whole && i < n; i++) {
    IOByteCount len = 0;
    pages[i] = md->getPhysicalSegment((IOByteCount)i << 12, &len, kIOMemoryMapperNone);
    whole = pages[i] && !(pages[i] & 0xfff) && len >= 0x1000;
  }
  const int err = whole ? pandora_gpu_bo_import(client_, pages, n, md, readonly, &r.handle) : EINVAL;
  if (err && ++importFailures <= 20) {
    IOLog("PANDORA GPU UC: client %d import %#llx+%#llx: %s, error %d\n", client_, (unsigned long long)a.address,
          (unsigned long long)a.bytes, whole ? "kernel import refused" : "a page has no physical address", err);
  }
  if (pages) IOFreeData(pages, n * sizeof(uint64_t));
  if (err) {
    md->complete();
    md->release();
  }
  __builtin_memcpy(out, &r, sizeof(r));
  return ret(err);
}

IOReturn AGXDeviceUserClient::method(uint32_t m, const uint8_t *in, uint32_t in_len, uint8_t *out, uint32_t out_len)
{
  if (m > 16 || kSizes[m][0] == 0xffff) return kIOReturnUnsupported;
  const bool submit16 = m == NativeAdrenoMethodSubmit && in_len == kSubmit16;
  if ((in_len != kSizes[m][0] && !submit16) || out_len != kSizes[m][1]) return kIOReturnBadArgument;
  switch (m) {
  case NativeAdrenoMethodQuery: {
    // OwnedCoherent (k277) when the kernel maps owned BOs write-back inner shareable for the GPU: Turnip then maps them
    // kIOMapCopybackCache and lists the HOST_VISIBLE|HOST_COHERENT|HOST_CACHED type metal2vulkan's floor requires for
    // Shared storage (k276c: "runtime floor: BelowFloor { missing: [MemoryType ...HOST_CACHED_BIT] }").
    const uint32_t flags = NativeAdrenoParamsHostImport | (pandora_gpu_owned_coherent() ? NativeAdrenoParamsOwnedCoherent : 0u);
    NativeAdrenoAbiParams p = {NativeAdrenoAbiVersion, 32, 36, flags, 1ull << kMaxBoBytesShift};
    __builtin_memcpy(out, &p, sizeof(p));
    return kIOReturnSuccess;
  }
  case NativeAdrenoMethodBoAlloc: {
    NativeAdrenoAbiBoAlloc a;
    NativeAdrenoAbiBoAllocReply r = {0};
    __builtin_memcpy(&a, in, sizeof(a));
    if (a.contiguous > 1) return kIOReturnBadArgument;
    const int err = pandora_gpu_bo_alloc(client_, a.bytes, a.align_log2, &r.handle);
    __builtin_memcpy(out, &r, sizeof(r));
    return ret(err);
  }
  case NativeAdrenoMethodBoMap: {
    NativeAdrenoAbiBoMap a;
    __builtin_memcpy(&a, in, sizeof(a));
    // Mapped normal non-cacheable, outer shareable, as Turnip asks (writeback 0, share 2).
    if (a.reserved || a.writeback || a.shareability != 2) return kIOReturnUnsupported;
    NativeAdrenoAbiBoMapReply r = {a.iova};
    __builtin_memcpy(out, &r, sizeof(r));
    return ret(pandora_gpu_bo_map(client_, a.handle, a.iova, a.permissions));
  }
  case NativeAdrenoMethodBoFree: {
    NativeAdrenoAbiBoFree a;
    __builtin_memcpy(&a, in, sizeof(a));
    return ret(pandora_gpu_bo_free(client_, a.handle));
  }
  case NativeAdrenoMethodSubmit: {
    // The header, then each buffer straight from the input: the 128-buffer submission stays off the kernel stack.
    NativeAdrenoAbiSubmit a;
    const size_t head = offsetof(NativeAdrenoAbiSubmit, buffers);
    __builtin_memcpy(&a, in, head);
    const uint32_t max = (uint32_t)((in_len - head) / sizeof(NativeAdrenoAbiSubmitBuffer));
    if (!a.buffer_count || a.buffer_count > max || a.reserved || a.queue) return kIOReturnBadArgument;
    if (a.wait_fence && pandora_gpu_wait(a.wait_fence, a.wait_timeout_ns)) return kIOReturnTimeout;
    const vm_size_t list = a.buffer_count * sizeof(uint64_t);
    uint64_t *iova = static_cast<uint64_t *>(IOMallocData(list)), *bytes = static_cast<uint64_t *>(IOMallocData(list));
    int err = ENOMEM;
    NativeAdrenoAbiSubmitReply r = {0};
    if (iova && bytes) {
      for (unsigned i = 0; i < a.buffer_count; i++) {
        NativeAdrenoAbiSubmitBuffer b;
        __builtin_memcpy(&b, in + head + i * sizeof(b), sizeof(b));
        iova[i] = b.iova;
        bytes[i] = b.bytes;
      }
      err = pandora_gpu_submit(client_, iova, bytes, a.buffer_count, &r.fence);
    }
    if (iova) IOFreeData(iova, list);
    if (bytes) IOFreeData(bytes, list);
    __builtin_memcpy(out, &r, sizeof(r));
    return ret(err);
  }
  case NativeAdrenoMethodWaitFence: {
    NativeAdrenoAbiWaitFence a;
    __builtin_memcpy(&a, in, sizeof(a));
    return ret(pandora_gpu_wait(a.fence, a.timeout_ns));
  }
  case NativeAdrenoMethodGetStatus: {
    // No GPU fault or suspend is counted yet: both 0, which Turnip reads as "context intact".
    NativeAdrenoAbiStatus r = {0, 0};
    __builtin_memcpy(out, &r, sizeof(r));
    return kIOReturnSuccess;
  }
  case NativeAdrenoMethodGetTimestamp: {
    NativeAdrenoAbiTimestamp r = {pandora_gpu_timestamp()};
    __builtin_memcpy(out, &r, sizeof(r));
    return kIOReturnSuccess;
  }
  case NativeAdrenoMethodSetMetadata:
  case NativeAdrenoMethodGetMetadata: {
    NativeAdrenoAbiMetadata a;
    __builtin_memcpy(&a, in, sizeof(a));
    const bool set = m == NativeAdrenoMethodSetMetadata;
    if (a.reserved || (set && a.bytes > NativeAdrenoAbiMetadataBytes)) return kIOReturnBadArgument;
    uint32_t len = set ? a.bytes : 0;
    const int err = pandora_gpu_bo_meta(client_, a.handle, set, a.text, &len);
    if (!set && !err) {
      if (len > a.bytes) return kIOReturnNoSpace;
      a.bytes = len;
      __builtin_memcpy(out, &a, sizeof(a));
    }
    return ret(err);
  }
  case NativeAdrenoMethodBoCpuMap: {
    NativeAdrenoAbiBoCpuMap a;
    NativeAdrenoAbiBoCpuMapReply r = {0, 0, 0};
    uint32_t leases;
    __builtin_memcpy(&a, in, sizeof(a));
    const int err = pandora_gpu_bo_lease(client_, a.handle, 1, &r.token, &r.bytes, &leases);
    __builtin_memcpy(out, &r, sizeof(r));
    return ret(err);
  }
  case NativeAdrenoMethodBoCpuUnmap: {
    NativeAdrenoAbiBoCpuUnmap a;
    uint32_t token, leases;
    uint64_t bytes;
    __builtin_memcpy(&a, in, sizeof(a));
    if (a.reserved || pandora_gpu_bo_lease(client_, a.handle, 0, &token, &bytes, &leases) || token != a.token || !token ||
        token > kTokens || !leases) {
      return kIOReturnBadArgument;
    }
    const int err = pandora_gpu_bo_lease(client_, a.handle, -1, &token, &bytes, &leases);
    if (!err && !leases && views_[token - 1]) {
      views_[token - 1]->release();
      views_[token - 1] = nullptr;
    }
    return ret(err);
  }
  case NativeAdrenoMethodBoImport:
    return import(in, out);
  case NativeAdrenoMethodGetDeviceInfo: {
    // Linux a6xx_catalog (A840: chip 0x44050a01, 18 MiB GMEM), a8xx_hw_init (GMEM at 64 MiB), a6xx uche_trap_base,
    // ubwc_config kaanapali (UBWC 6.0, highest bank bit 16, swizzle 6, macrotiling): the iOS 16 values.
    NativeAdrenoAbiDeviceInfo d = {};
    d.chip_id = pandora_gpu_chip_id();
    d.gmem_bytes = 18u << 20;
    d.gmem_base = 64ull << 20;
    d.uche_trap_base = 0x1fffffffff000ull;
    pandora_gpu_window(client_, &d.va_start, &d.va_size);
    d.highest_bank_bit = 16;
    d.ubwc_swizzle = 6;
    d.macrotile_mode = 1;
    d.ubwc_version = 6;
    d.flags = NativeAdrenoDeviceClientIova;
    __builtin_memcpy(out, &d, sizeof(d));
    return kIOReturnSuccess;
  }
  }
  return kIOReturnUnsupported;
}

IOReturn AGXDeviceUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *,
                                             OSObject *, void *)
{
  if (client_ == kHandoffClient) return handoff(args);
  if (client_ < 0 || args->scalarInputCount || args->scalarOutputCount || args->structureInputDescriptor ||
      args->structureOutputDescriptor) {
    return kIOReturnBadArgument;
  }
  const uint8_t *in = static_cast<const uint8_t *>(args->structureInput);
  uint32_t in_len = args->structureInputSize, m = selector, magic = 0;
  if (in_len >= 8) __builtin_memcpy(&magic, in, 4);
  if (magic == kTunnel) {
    __builtin_memcpy(&m, in + 4, 4);
    in += 8;
    in_len -= 8;
    if (m == kProbe) {
      args->structureOutputSize = 0;
      return kIOReturnSuccess;
    }
  }
  uint8_t out[sizeof(NativeAdrenoAbiDeviceInfo) > sizeof(NativeAdrenoAbiMetadata) ? sizeof(NativeAdrenoAbiDeviceInfo)
                                                                                  : sizeof(NativeAdrenoAbiMetadata)];
  const uint32_t out_len = args->structureOutputSize;
  if (out_len > sizeof(out)) return kIOReturnBadArgument;
  const IOReturn status = method(m, in, in_len, out, out_len);
  if (status == kIOReturnSuccess && out_len) __builtin_memcpy(args->structureOutput, out, out_len);
  if (status == kIOReturnTimeout && m == NativeAdrenoMethodWaitFence) {
    // Turnip polls fences with short timeouts: counted, a line per 1000; a wait given more than 2 ms that still timed out is
    // work that did not finish, logged more often.
    NativeAdrenoAbiWaitFence w = {0, 0};
    if (in_len >= sizeof(w)) __builtin_memcpy(&w, in, sizeof(w));
    static uint32_t polls, waits;
    if (w.timeout_ns <= 2000000ull) {
      if ((++polls % 1000) == 1) IOLog("PANDORA GPU UC: client %d short fence polls timed out %u times\n", client_, polls);
    } else if (++waits <= 20 || (waits % 100) == 0) {
      IOLog("PANDORA GPU UC: client %d fence %llu not reached within %llu ms (%u long waits so far)\n", client_, w.fence,
            w.timeout_ns / 1000000ull, waits);
    }
  } else if (status != kIOReturnSuccess) {
    IOLog("PANDORA GPU UC: client %d method %u in %u out %u -> 0x%x\n", client_, m, in_len, out_len, status);
  }
  return status;
}


// A hand-off connection's methods: the tunnel header, then probe or 0x7000 + NGP op with the wire records (NativeGOPWire.h).
// WAIT_SWAP blocks up to the client's timeout (the presenter caps it at 1 s).
IOReturn AGXDeviceUserClient::handoff(IOExternalMethodArguments *args)
{
  if (args->scalarInputCount || args->scalarOutputCount || args->structureInputDescriptor || args->structureOutputDescriptor) {
    return kIOReturnBadArgument;
  }
  const uint8_t *in = static_cast<const uint8_t *>(args->structureInput);
  const uint32_t in_len = args->structureInputSize;
  uint32_t magic = 0, m = 0;
  if (!in || in_len < 8) return kIOReturnBadArgument;
  __builtin_memcpy(&magic, in, 4);
  __builtin_memcpy(&m, in + 4, 4);
  if (magic != kTunnel) return kIOReturnUnsupported;
  if (m == kProbe) {
    args->structureOutputSize = 0;
    return kIOReturnSuccess;
  }
  if (m < kHandoffMethodBase || m > kHandoffMethodBase + 3) return kIOReturnUnsupported;
  uint8_t out[64];
  const uint32_t out_len = args->structureOutputSize;
  if (out_len > sizeof(out) || (out_len && !args->structureOutput)) return kIOReturnBadArgument;
  const IOReturn status = native_gop_handoff_call(m - kHandoffMethodBase, task_, in_len > 8 ? in + 8 : nullptr, in_len - 8,
                                                  out_len ? out : nullptr, out_len);
  if (status == kIOReturnSuccess && out_len) __builtin_memcpy(args->structureOutput, out, out_len);
  static uint32_t calls[4], failures;
  const uint32_t op = m - kHandoffMethodBase;
  if (++calls[op] == 1 || (calls[op] % 1000) == 0) {
    IOLog("PANDORA GPU HANDOFF: op %u call %u -> %#x\n", op, calls[op], status);
  }
  if (status != kIOReturnSuccess && status != kIOReturnTimeout && (++failures <= 20 || (failures % 100) == 0)) {
    IOLog("PANDORA GPU HANDOFF: op %u failed %#x (%u failures)\n", op, status, failures);
  }
  return status;
}

// The client for OWNER: GPU client CLIENT (pandora_gpu_open), its token table, attached and started; nullptr on failure
// (the caller closes CLIENT).
extern "C" IOUserClient *pandora_adreno_new_client(IOService *owner, task_t task, void *securityID, UInt32 type, int client)
{
  AGXDeviceUserClient *uc = OSTypeAlloc(AGXDeviceUserClient);
  void *views = IOMallocZero(kTokens * sizeof(IOMemoryDescriptor *));
  if (!uc || !views || !uc->initWithTask(task, securityID, type)) {
    if (views) IOFree(views, kTokens * sizeof(IOMemoryDescriptor *));
    if (uc) uc->release();
    return nullptr;
  }
  uc->client_ = client;
  uc->task_ = task;
  uc->views_ = static_cast<IOMemoryDescriptor **>(views);
  if (!uc->attach(owner) || !uc->start(owner)) {
    uc->detach(owner);
    uc->client_ = -1;      // the caller closes the GPU client
    uc->release();
    return nullptr;
  }
  return uc;
}
