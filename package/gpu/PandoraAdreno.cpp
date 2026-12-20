// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora Adreno: the Adreno 840's user interface on iOS 27 (docs/PANDORA_IOS27_PLAN.md, stage 5 G2b).
//
// The iOS 16 driver's IOKit half (pan-apple out/bt56/xnu iokit/Kernel/arm/PandoraAdrenoGpu.cpp) for the 24B156 kernel:
//   - AGXDeviceUserClient (PandoraAdrenoClient.cpp, a native IOUserClient): UniXNU NativeAdreno's user-client wire ABI
//     (NativeAdrenoABI.h, MIT), answered as version 2 with flags HostImport only; methods 1-16 as on iOS 16, 17-20 refused
//     (Turnip ignores a refused SetPriority, Note only reports, 19/20 are behind flags not offered); the NTNL tunnel and
//     Turnip's probe. Buffers, mappings, submissions and fences are osfmk/arm64/pandora_gpu.c's pandora_gpu_* functions.
//   - AGXAccelerator : IOAcceleratorES (this file): Metal's discovery (IOServiceMatching("IOAcceleratorES") ->
//     MetalPluginName) and Turnip's open (type 0x4147). IOAcceleratorES is the original IOGPUFamily class (24B156: 136
//     bytes, 168 slots, no virtual of its own), so AGXAccelerator is a compiled subclass bound like PandoraTouchDriver: its
//     vtable is checked by build-pandora-storage.py against package/gpu/accelerator-24B156.json, and the base constructor,
//     destructor, metaclass and vtable are the original addresses. Named after Apple's class: the stock sandbox profiles
//     admit opens of it; Apple's AGX kext is never loaded here.
//
// pandora_adreno_start (from pandora_storage_start, after pandora_gpu_init): with boot-arg pandora_gpu_metal=1 it loads
// IOGPUFamily, registers both classes and publishes one AGXAccelerator on the platform expert; otherwise nothing. Opens are
// refused until the GPU driver's level 14 has run (pandora_gpu=14 or more). With k280 the GPU's interrupt wakes fence waits (pandora_gpu_irq_attach).

#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSData.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern kmod_info_t g_kernel_kmod_info;

extern "C" {
void pandora_adreno_start(void);
void pandora_adreno_class_init(void) __asm__("__GLOBAL__sub_I_PandoraAdreno.cpp");
void pandora_adreno_client_class_init(void) __asm__("__GLOBAL__sub_I_PandoraAdrenoClient.cpp");
IOUserClient *pandora_adreno_new_client(IOService *owner, task_t task, void *securityID, UInt32 type, int client);
int pandora_gpu_open(void);
void pandora_gpu_close(int client);
uint32_t pandora_gpu_chip_id(void);
extern void (*volatile pandora_gpu_release_ref_hook)(void *ref);
void proc_selfname(char *buf, int size);
// k280: the GPU's interrupt (pandora_gpu.c) through UniXNU ArmCpu's GICv3 SPI interface (drivers/ArmCpu, in the kernel).
int pandora_gpu_irq(void);
void pandora_gpu_irq_attach(int (*enable)(void));
IOReturn armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context, uint32_t *readback,
                           uint64_t *router);
IOReturn armcpu_spi_mask(uint32_t intid, bool masked);
}

// Refused open types, counted per type (AGXAccelerator::newUserClient). At file scope since k296 so that
// pandora_adreno_start can show it before first use.
static struct { uint32_t type, count; } gTypeSeen[16];
static bool gTypeSeenDumped;

static void dumpTypeSeen(const char *when)
{
  uint32_t w[32];
  __builtin_memcpy(w, (const void *)gTypeSeen, sizeof(w));
  bool zero = true;
  for (unsigned i = 0; i < 32; i++) zero = zero && !w[i];
  IOLog("PANDORA GPU UC: type table %s at %p: %s\n", when, (void *)gTypeSeen, zero ? "all zero" : "NOT ZERO");
  if (zero) return;
  for (unsigned i = 0; i < 32; i += 8) {
    IOLog("PANDORA GPU UC: type table [%2u] %08x %08x %08x %08x %08x %08x %08x %08x\n", i, w[i], w[i + 1], w[i + 2],
          w[i + 3], w[i + 4], w[i + 5], w[i + 6], w[i + 7]);
  }
}

namespace {
constexpr uint32_t kOpenType = 0x4147;   // 'AG'
constexpr uint32_t kHandoffType = 0x4148;   // the plug-in's display hand-off connection (no GPU slot), k278
constexpr int kHandoffClient = -2;          // PandoraAdrenoClient.cpp: serves only the hand-off

// For pandora_gpu.c: unpin an imported buffer (its BoImport descriptor).
void releaseRef(void *ref)
{
  IOMemoryDescriptor *md = static_cast<IOMemoryDescriptor *>(ref);
  if (md) {
    md->complete();
    md->release();
  }
}

// The Adreno 840's line: DT kgsl_3d0_irq, SPI 300 (GIC INTID 332), level (docs/GPU_PORT_MAP.md, from the phone's device tree).
constexpr uint32_t kGpuIntid = 332;

// Primary interrupt context, before the EOI: pandora_gpu_irq clears the GPU's interrupt status (the level source) and wakes
// the fence waiters; after 64 interrupts in a row with nothing in the status it asks for the line to be masked.
void gpuInterrupt(void *)
{
  if (pandora_gpu_irq() != 0) armcpu_spi_mask(kGpuIntid, true);
}

// Called by pandora_gpu.c once the GPU is up (gpu_irq_start): route the line to the boot CPU and enable it.
int gpuInterruptEnable(void)
{
  uint32_t readback = 0;
  uint64_t router = 0;
  const IOReturn status = armcpu_spi_attach(kGpuIntid, false, gpuInterrupt, nullptr, &readback, &router);
  printf("PANDORA GPU UC: interrupt INTID %u attach -> %#x (readback %#x: group1 %u enabled %u edge %u priority %#x; "
         "router %#llx)\n", kGpuIntid, status, readback, readback & 1, (readback >> 1) & 1, (readback >> 2) & 1,
         (readback >> 8) & 0xff, router);
  return status == kIOReturnSuccess ? 0 : (int)status;
}
}  // namespace

// The original IOGPUFamily base (no virtual of its own; bound to the 24B156 addresses).
class IOAcceleratorES : public IOService {
  OSDeclareDefaultStructors(IOAcceleratorES)
};
static_assert(sizeof(IOAcceleratorES) == 0x88, "IOAcceleratorES must match the original 24B156 instance size");

class AGXAccelerator : public IOAcceleratorES {
  OSDeclareDefaultStructors(AGXAccelerator)

 public:
  IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
                         IOUserClient **handler) override;
};

OSDefineMetaClassAndStructors(AGXAccelerator, IOAcceleratorES)

// Type 0x4147 makes an AGXDeviceUserClient on this accelerator; type 0x4148 (backboardd only) a display hand-off client with no
// GPU slot (k278, boot-arg fb-gpu=1); any other type (the original IOGPU library's, the plug-in's markers) is refused.
IOReturn AGXAccelerator::newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *, IOUserClient **handler)
{
  char name[32];
  proc_selfname(name, sizeof(name));
  if (type == kHandoffType) {
    // Only the render server serves frames to the panel: the hand-off maps the scanout writable into the caller.
    if (strcmp(name, "backboardd") != 0) {
      IOLog("PANDORA GPU UC: hand-off open by %s refused (backboardd only)\n", name);
      return kIOReturnNotPermitted;
    }
    IOUserClient *uc = pandora_adreno_new_client(this, owningTask, securityID, type, kHandoffClient);
    if (!uc) return kIOReturnNoMemory;
    IOLog("PANDORA GPU UC: hand-off client opened by %s\n", name);
    *handler = uc;
    return kIOReturnSuccess;
  }
  if (type != kOpenType) {
    // backboardd polls several AGX types ~10/s each (k292a2: 38,524 lines, most of the log): logged the first time per type,
    // then every 1000th refusal of that type.
    uint32_t n = 0;
    for (unsigned i = 0; i < 16; i++) {
      if (gTypeSeen[i].type == (uint32_t)type || gTypeSeen[i].count == 0) {
        gTypeSeen[i].type = (uint32_t)type;
        n = __atomic_add_fetch(&gTypeSeen[i].count, 1U, __ATOMIC_RELAXED);
        break;
      }
    }
    if (!n && !gTypeSeenDumped) {
      // k295a: every refusal found all 16 slots taken ("0 times"), though the table is zero in the kernel file.
      gTypeSeenDumped = true;
      dumpTypeSeen("no free slot");
    }
    if (n == 1 || (n && n % 1000 == 0)) {
      IOLog("PANDORA GPU UC: open type %#x by %s refused (only 0x4147), %u times\n", (unsigned)type, name, n);
    }
    return kIOReturnUnsupported;
  }
  const int c = pandora_gpu_open();
  if (c < 0) {
    IOLog("PANDORA GPU UC: open by %s refused (GPU not up or no free window)\n", name);
    return kIOReturnNotReady;
  }
  IOUserClient *uc = pandora_adreno_new_client(this, owningTask, securityID, type, c);
  if (!uc) {
    pandora_gpu_close(c);
    IOLog("PANDORA GPU UC: client for %s not created\n", name);
    return kIOReturnNoMemory;
  }
  IOLog("PANDORA GPU UC: client %d opened by %s\n", c, name);
  *handler = uc;
  return kIOReturnSuccess;
}

extern "C" void pandora_adreno_start(void)
{
  dumpTypeSeen("at start");
  uint32_t metal = 0;
  PE_parse_boot_argn("pandora_gpu_metal", &metal, sizeof(metal));
  if (!metal) {
    printf("PANDORA GPU UC: off (pandora_gpu_metal=0): no accelerator published\n");
    return;
  }
  OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOGPUFamily");
  if (status != kOSReturnSuccess) {
    printf("PANDORA GPU UC: IOGPUFamily load failed 0x%x\n", status);
    return;
  }
  const OSSymbol *name = OSSymbol::withCString("IOAcceleratorES");
  const OSMetaClass *parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
  OSSafeReleaseNULL(name);
  if (parent != &IOAcceleratorES::gMetaClass || parent->getClassSize() != sizeof(IOAcceleratorES)) {
    printf("PANDORA GPU UC: original IOAcceleratorES %p size %u, bound %p size %lu: not registering\n", parent,
           parent ? parent->getClassSize() : 0, &IOAcceleratorES::gMetaClass, sizeof(IOAcceleratorES));
    return;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA GPU UC: cannot begin class registration\n");
    return;
  }
  pandora_adreno_class_init();
  pandora_adreno_client_class_init();
  status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA GPU UC: class registration failed 0x%x\n", status);
    return;
  }
  pandora_gpu_release_ref_hook = releaseRef;
  AGXAccelerator *accel = OSTypeAlloc(AGXAccelerator);
  IOService *platform = IOService::getPlatform();
  if (!accel || !platform || !accel->init() || !accel->attach(platform)) {
    printf("PANDORA GPU UC: accelerator not created\n");
    OSSafeReleaseNULL(accel);
    return;
  }
  if (!accel->start(platform)) {
    printf("PANDORA GPU UC: accelerator did not start\n");
    accel->detach(platform);
    accel->release();
    return;
  }
  const uint32_t vendor = 0x5143, device = pandora_gpu_chip_id();   // Qualcomm; the chip id as the device id
  if (OSData *v = OSData::withBytes(&vendor, sizeof(vendor))) {
    accel->setProperty("vendor-id", v);
    v->release();
  }
  if (OSData *d = OSData::withBytes(&device, sizeof(device))) {
    accel->setProperty("device-id", d);
    d->release();
  }
  accel->setProperty("MetalPluginName", "NativeAdrenoMetal");
  accel->setProperty("MetalPluginClassName", "NativeAdrenoMetalDevice");
  // UniXNU zzw-native-adreno-sandbox-grant.patch (in our kernel): the named processes open this service's user client
  // past mac_iokit_check_open_service / mac_iokit_check_open. backboardd's original profile names no class of this
  // driver (k276a: "IOUC AGXDeviceUserClient failed MACF in process pid 65, backboardd" on every 0x4147 open). Only the
  // render server is named; newUserClient still serves type 0x4147 alone.
  accel->setProperty("NativeSandboxGrantProcess", "backboardd");
  accel->setName("NativeAdrenoGpu");
  accel->registerService();   // the registry keeps it: published for the life of the system
  // k280: fence waits sleep until the GPU's interrupt (boot-arg pandora_gpu_irq=0 keeps the polling).
  pandora_gpu_irq_attach(gpuInterruptEnable);
  printf("PANDORA GPU UC: AGXAccelerator (IOAcceleratorES) registered on %s, plugin NativeAdrenoMetal, open type 0x4147\n",
         platform->getName());
}
