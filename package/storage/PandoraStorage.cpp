// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora storage, step 3: unixnu (UFS LUN 0 partition sda35) as an IOBlockStorageDevice for the original IOStorageFamily.
//
// The pattern is UniXNU sheng's source storage (UniXNU-sheng package/SourceStorage.cpp, ShengUfs NativeUfsBlock): the public
// IOBlockStorageDevice.cpp of IOStorageFamily 337.100.1 is compiled into the kernel with its metaclass renamed and parented
// on the original prelinked IOBlockStorageDevice class, and its static initializers (and this file's) run only after the
// original family has loaded, so the original IOBlockStorageDriver matches this device and IOMedia appears above it.
//
// The transport is the UFS path of osfmk/arm64/pandora_log.c (pandora_unixnu_read): READ(10) only, bounded to unixnu.
// This step publishes the whole partition as one read-only disk; the root windows (OS and SystemOS containers at fixed
// offsets inside unixnu) come later. Boot-arg pandora_storage=0 turns it off. Nothing here panics: a failure prints a
// PANDORA STORAGE line and the boot goes on to the root wait as before.
#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <IOKit/storage/IOStorageDeviceCharacteristics.h>
#include <IOKit/storage/IOStorageProtocolCharacteristics.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_storage_base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void pandora_storage_block_init(void) __asm__("__GLOBAL__sub_I_PandoraStorage.cpp");
extern "C" uint64_t pandora_unixnu_blocks(void);
extern "C" int pandora_unixnu_read(uint64_t lba, uint32_t count, void *out);
extern "C" void pandora_storage_start(void);
extern "C" const OSMetaClass *native_source_storage_parent(void);

static const OSMetaClass *storageParent;

// Called only by the deferred metaclass constructor of the source IOBlockStorageDevice (see build-pandora-storage.py).
extern "C" const OSMetaClass *native_source_storage_parent(void)
{
  if (!storageParent) panic("PANDORA STORAGE: source metaclass initialized before the original family");
  return storageParent;
}

namespace {
constexpr uint32_t kBlock = 4096;
constexpr uint32_t kChunkBlocks = 32;   // 128 KiB per transport call
}

class PandoraUfsBlock : public IOBlockStorageDevice {
  OSDeclareDefaultStructors(PandoraUfsBlock)
  uint64_t blocks = 0;
  uint8_t *bounce = nullptr;
  IOLock *lock = nullptr;
  bool online = false;
public:
  bool configure(uint64_t count);
  bool start(IOService *provider) override;
  void free() override;
  IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
  IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
  UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
  char *getVendorString() override { return const_cast<char *>("Pandora"); }
  char *getProductString() override { return const_cast<char *>("unixnu"); }
  char *getRevisionString() override { return const_cast<char *>("1.0"); }
  char *getAdditionalDeviceInfoString() override { return const_cast<char *>("UFS LUN 0 partition unixnu, read-only"); }
  IOReturn reportBlockSize(UInt64 *value) override { *value = kBlock; return kIOReturnSuccess; }
  IOReturn reportEjectability(bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn reportMaxValidBlock(UInt64 *value) override { *value = blocks - 1; return kIOReturnSuccess; }
  IOReturn reportMediaState(bool *present, bool *changed) override
  {
    *present = online;
    if (changed) *changed = false;
    return kIOReturnSuccess;
  }
  IOReturn reportRemovability(bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn reportWriteProtection(bool *value) override { *value = true; return kIOReturnSuccess; }
  IOReturn doSynchronizeCache() override { return online ? kIOReturnSuccess : kIOReturnNotReady; }
  IOReturn doSynchronize(UInt64, UInt64, IOOptionBits) override { return doSynchronizeCache(); }
  IOReturn getWriteCacheState(bool *value) override { *value = false; return kIOReturnSuccess; }
  IOReturn setWriteCacheState(bool) override { return kIOReturnUnsupported; }
  IOReturn doAsyncReadWrite(IOMemoryDescriptor *, UInt64, UInt64, IOStorageAttributes *, IOStorageCompletion *) override;
};
OSDefineMetaClassAndStructors(PandoraUfsBlock, IOBlockStorageDevice)

bool PandoraUfsBlock::configure(uint64_t count)
{
  blocks = count;
  bounce = static_cast<uint8_t *>(IOMallocAligned(kChunkBlocks * kBlock, kBlock));
  lock = IOLockAlloc();
  return blocks && bounce && lock;
}

void PandoraUfsBlock::free()
{
  if (bounce) IOFreeAligned(bounce, kChunkBlocks * kBlock);
  if (lock) IOLockFree(lock);
  IOBlockStorageDevice::free();
}

bool PandoraUfsBlock::start(IOService *provider)
{
  if (!bounce || !lock || !IOBlockStorageDevice::start(provider)) return false;
  // Internal flash, as sheng's windows: Disk Arbitration otherwise treats the disk as external, and XNU as rotating.
  OSDictionary *protocol = OSDictionary::withCapacity(2);
  OSString *location = OSString::withCString(kIOPropertyInternalKey);
  OSString *interconnect = OSString::withCString(kIOPropertyPhysicalInterconnectTypeVirtual);
  if (protocol && location && interconnect) {
    protocol->setObject(kIOPropertyPhysicalInterconnectLocationKey, location);
    protocol->setObject(kIOPropertyPhysicalInterconnectTypeKey, interconnect);
    setProperty(kIOPropertyProtocolCharacteristicsKey, protocol);
  }
  OSSafeReleaseNULL(interconnect);
  OSSafeReleaseNULL(location);
  OSSafeReleaseNULL(protocol);
  OSDictionary *characteristics = OSDictionary::withCapacity(1);
  OSString *medium = OSString::withCString(kIOPropertyMediumTypeSolidStateKey);
  if (characteristics && medium) {
    characteristics->setObject(kIOPropertyMediumTypeKey, medium);
    setProperty(kIOPropertyDeviceCharacteristicsKey, characteristics);
  }
  OSSafeReleaseNULL(medium);
  OSSafeReleaseNULL(characteristics);
  online = true;
  registerService();
  return true;
}

IOReturn PandoraUfsBlock::doAsyncReadWrite(IOMemoryDescriptor *buffer, UInt64 block, UInt64 count, IOStorageAttributes *,
                                           IOStorageCompletion *completion)
{
  if (!buffer || !completion || !completion->action || !count || block >= blocks || count > blocks - block ||
      buffer->getLength() < count * kBlock) {
    return kIOReturnBadArgument;
  }
  if (buffer->getDirection() != kIODirectionIn) return kIOReturnNotWritable;
  if (!online) return kIOReturnNotReady;
  IOReturn result = kIOReturnSuccess;
  uint64_t done = 0;
  IOLockLock(lock);
  for (uint64_t i = 0; i < count && result == kIOReturnSuccess;) {
    const uint32_t n = static_cast<uint32_t>(count - i < kChunkBlocks ? count - i : kChunkBlocks);
    if (pandora_unixnu_read(block + i, n, bounce) != 0) {
      result = kIOReturnIOError;
      break;
    }
    const uint64_t bytes = static_cast<uint64_t>(n) * kBlock;
    if (buffer->writeBytes(i * kBlock, bounce, bytes) != bytes) {
      result = kIOReturnUnderrun;
      break;
    }
    done += bytes;
    i += n;
  }
  IOLockUnlock(lock);
  completion->action(completion->target, completion->parameter, result, done);
  return kIOReturnSuccess;
}

extern "C" void pandora_storage_start(void)
{
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_storage", &on, sizeof(on));
  if (!on) {
    printf("PANDORA STORAGE: off (pandora_storage=0)\n");
    return;
  }
  const uint64_t blocks = pandora_unixnu_blocks();
  if (!blocks) {
    printf("PANDORA STORAGE: unixnu not available (UFS log path or unixnu probe not up)\n");
    return;
  }
  OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
  if (status != kOSReturnSuccess) {
    printf("PANDORA STORAGE: IOStorageFamily load failed 0x%x\n", status);
    return;
  }
  const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
  storageParent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
  OSSafeReleaseNULL(name);
  if (!storageParent || storageParent->getClassSize() != sizeof(IOBlockStorageDevice)) {
    printf("PANDORA STORAGE: original IOBlockStorageDevice size %u, source %lu: not registering\n",
           storageParent ? storageParent->getClassSize() : 0, sizeof(IOBlockStorageDevice));
    storageParent = nullptr;
    return;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA STORAGE: cannot begin class registration\n");
    return;
  }
  pandora_storage_base_init();
  pandora_storage_block_init();
  status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA STORAGE: class registration failed 0x%x\n", status);
    return;
  }
  OSDictionary *matching = IOService::serviceMatching("IOPlatformExpertDevice");
  IOService *provider = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
  OSSafeReleaseNULL(matching);
  if (!provider) {
    printf("PANDORA STORAGE: no platform expert device\n");
    return;
  }
  PandoraUfsBlock *disk = new PandoraUfsBlock;
  const char *step = !disk ? "alloc" : !disk->init(nullptr) ? "init" : !disk->configure(blocks) ? "configure" :
                     !disk->attach(provider) ? "attach" : !disk->start(provider) ? "start" : nullptr;
  if (step) {
    printf("PANDORA STORAGE: unixnu disk %s failed\n", step);
    if (disk && step[0] == 's') disk->detach(provider);
    OSSafeReleaseNULL(disk);
    provider->release();
    return;
  }
  disk->setName("pandora-unixnu");
  provider->release();
  printf("PANDORA STORAGE: unixnu published as IOBlockStorageDevice, %llu blocks of 4 KiB, read-only\n", blocks);
}
