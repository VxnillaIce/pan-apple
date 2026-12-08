// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora storage, step 5: the iOS 27 APFS containers inside unixnu (UFS LUN 0 partition sda35), each published as its own
// IOBlockStorageDevice ("window") for the original IOStorageFamily, so APFS finds the root volume by UUID.
//
// The pattern is UniXNU sheng's source storage (UniXNU-sheng package/SourceStorage.cpp, ShengUfs NativeUfsBlock): the public
// IOBlockStorageDevice.cpp of IOStorageFamily 337.100.1 is compiled into the kernel with its metaclass renamed and parented
// on the original prelinked IOBlockStorageDevice class, and its static initializers (and this file's) run only after the
// original family has loaded, so the original IOBlockStorageDriver matches this device and IOMedia appears above it.
//
// The transport is the UFS path of osfmk/arm64/pandora_log.c (pandora_unixnu_read): READ(10) only, bounded to unixnu.
// Windows (written 2026-12-08, out/ios27/unixnu-write-2026-12-08.log): OS container 043-68786-664 (root volume EC9BF0DA-...)
// at unixnu block 0, 2533376 blocks; SystemOS container 043-69814-710 at block 4194304, 1503232 blocks. A window is published
// only when its first block is an APFS container superblock (NXSB, 4 KiB blocks, block count equal to the window), so an
// empty or different unixnu publishes nothing. All windows are read-only. Boot-arg pandora_storage=0 turns this off and
// pandora_storage=2 publishes the whole partition instead (step 3, unverified). Nothing here panics: a failure prints a
// PANDORA STORAGE line and the boot goes on to the root wait as before.
//
// Owner-verified root (UniXNU offline-owner-root-binding-audit.patch, XNU_OWNER_ROOT_AUDIT/TRUST): without iBoot there is
// no signed manifest, so APFS's seal check (FSIOC_KERNEL_ROOTAUTH) fails on Apple's unchanged OS image. bsd_init then
// accepts the root only if native_verified_block_root_authorized() says so: the root is mounted read-only and its media
// sits on the OS window here, which checks every read against a SHA-256 of each 64 KiB piece of the image. The table
// comes in the ADT (/chosen pandora-root-hashes, out/ios27/root-hashes/mk_root_hashes.py); the SHA-256 of the whole table
// is compiled in below, so a different table is refused and no window is published. A piece whose hash differs is
// never returned (I/O error). This is owner verification of an image, not Apple's sealed-volume security.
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
#include <pexpert/device_tree.h>
#include <libkern/crypto/sha2.h>
#include <IOKit/IOBSD.h>
#include <IOKit/IODeviceTreeSupport.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_storage_base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void pandora_storage_block_init(void) __asm__("__GLOBAL__sub_I_PandoraStorage.cpp");
// UniXNU RamBlock (NativeRamBlock.cpp, in this archive): the RAM Data disk, registered with these classes.
extern "C" void pandora_storage_ram_init(void) __asm__("__GLOBAL__sub_I_NativeRamBlock.cpp");
extern "C" uint64_t pandora_unixnu_blocks(void);
extern "C" int pandora_unixnu_read(uint64_t lba, uint32_t count, void *out);
extern "C" void pandora_storage_start(void);
extern "C" const OSMetaClass *native_source_storage_parent(void);
extern "C" int native_verified_block_root_authorized(dev_t device);
extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size);
extern "C" int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48]);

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
constexpr uint32_t kPieceBlocks = 16;   // 64 KiB per hashed piece
constexpr uint32_t kCacheSlots = 32;    // verified pieces kept (2 MiB)
// SHA-256 of /chosen pandora-root-hashes (7227568 bytes; out/ios26/root-hashes/mk_root_hashes.py over the iOS 26.4.1
// 23E254 images).
constexpr uint8_t kTableDigest[32] = {
  0x52, 0xa8, 0xe9, 0x0b, 0x73, 0x2e, 0xe6, 0x1e, 0x2e, 0x8c, 0x0b, 0xf9, 0x52, 0x2c, 0x7c, 0x62,
  0xd0, 0x84, 0x22, 0x70, 0xb2, 0x57, 0x15, 0xe5, 0x6b, 0xc0, 0xd9, 0x82, 0xab, 0x80, 0x4b, 0x68,
};
struct Window { const char *name; uint64_t first, blocks; };
constexpr Window kWindows[] = {
  { "OS", 0, 2336256 },             // 23E254 043-02324-354, 9569304576 bytes
  { "SystemOS", 4194304, 1277440 }, // 23E254 043-01729-371, 5232394240 bytes
};
}

class PandoraUfsBlock : public IOBlockStorageDevice {
  OSDeclareDefaultStructors(PandoraUfsBlock)
  uint64_t first = 0, blocks = 0;
  const char *product = "unixnu";
  const uint8_t *hashes = nullptr;   // one SHA-256 per 64 KiB piece, or null (unverified, pandora_storage=2)
  uint8_t *cache = nullptr;
  uint64_t cacheTag[kCacheSlots];
  bool reportedMismatch = false;
  IOReturn readPiece(uint64_t piece, const uint8_t **data);
  uint8_t *bounce = nullptr;
  IOLock *lock = nullptr;
  bool online = false;
public:
  bool configure(uint64_t base, uint64_t count, const char *name, const uint8_t *table);
  bool isVerified() const { return hashes != nullptr; }
  // SHA-384 identity of this window's verified content (see native_verified_block_manifest_sha384).
  void identity(const char *uuid, uint8_t digest[48]) const;
  bool start(IOService *provider) override;
  void free() override;
  IOReturn doEjectMedia() override { return kIOReturnUnsupported; }
  IOReturn doFormatMedia(UInt64) override { return kIOReturnNotWritable; }
  UInt32 doGetFormatCapacities(UInt64 *, UInt32) const override { return 0; }
  char *getVendorString() override { return const_cast<char *>("Pandora"); }
  char *getProductString() override { return const_cast<char *>(product); }
  char *getRevisionString() override { return const_cast<char *>("1.0"); }
  char *getAdditionalDeviceInfoString() override { return const_cast<char *>("window in UFS partition unixnu, read-only"); }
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

bool PandoraUfsBlock::configure(uint64_t base, uint64_t count, const char *name, const uint8_t *table)
{
  first = base;
  blocks = count;
  product = name;
  hashes = table;
  if (hashes) {
    if (count % kPieceBlocks) return false;
    cache = static_cast<uint8_t *>(IOMallocAligned(kCacheSlots * kPieceBlocks * kBlock, kBlock));
    if (!cache) return false;
    for (uint32_t i = 0; i < kCacheSlots; i++) cacheTag[i] = ~0ULL;
  }
  bounce = static_cast<uint8_t *>(IOMallocAligned(kChunkBlocks * kBlock, kBlock));
  lock = IOLockAlloc();
  return blocks && bounce && lock;
}

void PandoraUfsBlock::free()
{
  if (bounce) IOFreeAligned(bounce, kChunkBlocks * kBlock);
  if (cache) IOFreeAligned(cache, kCacheSlots * kPieceBlocks * kBlock);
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
  for (uint64_t i = 0; hashes && i < count && result == kIOReturnSuccess;) {
    const uint64_t at = block + i, piece = at / kPieceBlocks, skip = at % kPieceBlocks;
    const uint64_t n = count - i < kPieceBlocks - skip ? count - i : kPieceBlocks - skip;
    const uint8_t *data = nullptr;
    result = readPiece(piece, &data);
    if (result != kIOReturnSuccess) break;
    const uint64_t bytes = n * kBlock;
    if (buffer->writeBytes(i * kBlock, data + skip * kBlock, bytes) != bytes) {
      result = kIOReturnUnderrun;
      break;
    }
    done += bytes;
    i += n;
  }
  for (uint64_t i = 0; !hashes && i < count && result == kIOReturnSuccess;) {
    const uint32_t n = static_cast<uint32_t>(count - i < kChunkBlocks ? count - i : kChunkBlocks);
    if (pandora_unixnu_read(first + block + i, n, bounce) != 0) {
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

// One 64 KiB piece of the window, read and checked against its SHA-256 unless already cached. Called under lock.
IOReturn PandoraUfsBlock::readPiece(uint64_t piece, const uint8_t **data)
{
  const uint32_t slot = static_cast<uint32_t>(piece % kCacheSlots);
  uint8_t *where = cache + static_cast<uint64_t>(slot) * kPieceBlocks * kBlock;
  if (cacheTag[slot] != piece) {
    cacheTag[slot] = ~0ULL;
    for (uint32_t done = 0; done < kPieceBlocks; done += kChunkBlocks < kPieceBlocks ? kChunkBlocks : kPieceBlocks) {
      const uint32_t n = kChunkBlocks < kPieceBlocks ? kChunkBlocks : kPieceBlocks;
      if (pandora_unixnu_read(first + piece * kPieceBlocks + done, n, where + static_cast<uint64_t>(done) * kBlock) != 0) {
        return kIOReturnIOError;
      }
    }
    uint8_t digest[32];
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, where, kPieceBlocks * kBlock);
    SHA256_Final(digest, &ctx);
    if (__builtin_memcmp(digest, hashes + piece * 32, 32) != 0) {
      if (!reportedMismatch) {
        reportedMismatch = true;
        printf("PANDORA STORAGE: %s piece %llu (block %llu) does not match its hash: refused\n", product, piece,
               piece * kPieceBlocks);
      }
      return kIOReturnIOError;
    }
    cacheTag[slot] = piece;
  }
  *data = where;
  return kIOReturnSuccess;
}

// The hash table for window `win` from /chosen pandora-root-hashes, after the whole table matched kTableDigest.
static const uint8_t *window_hashes(const uint8_t *table, unsigned size, const Window &win)
{
  uint32_t chunk, count;
  __builtin_memcpy(&chunk, table + 8, 4);
  __builtin_memcpy(&count, table + 12, 4);
  if (chunk != kPieceBlocks || count > 8 || size < 16 + 80ULL * count) return nullptr;
  for (uint32_t i = 0; i < count; i++) {
    const uint8_t *e = table + 16 + 80 * i;
    uint64_t first, blocks, offset, hashes;
    __builtin_memcpy(&first, e + 16, 8);
    __builtin_memcpy(&blocks, e + 24, 8);
    __builtin_memcpy(&offset, e + 64, 8);
    __builtin_memcpy(&hashes, e + 72, 8);
    if (__builtin_strncmp(reinterpret_cast<const char *>(e), win.name, 16) != 0) continue;
    if (first != win.first || blocks != win.blocks || hashes != blocks / kPieceBlocks || offset > size ||
        hashes * 32 > size - offset) {
      return nullptr;
    }
    return table + offset;
  }
  return nullptr;
}

// Domain, window name (16 bytes), first block, block count, the whole verified SHA-256 piece list and the volume UUID:
// the exact content every read of the window is checked against. An owner identity, not an Apple-signed manifest.
void PandoraUfsBlock::identity(const char *uuid, uint8_t digest[48]) const
{
  static const char domain[] = "PandoraStorage.VerifiedWindow.v1";
  char name[16] = {};
  strlcpy(name, product, sizeof(name));
  SHA384_CTX context;
  SHA384_Init(&context);
  SHA384_Update(&context, domain, sizeof(domain));
  SHA384_Update(&context, name, sizeof(name));
  SHA384_Update(&context, &first, sizeof(first));
  SHA384_Update(&context, &blocks, sizeof(blocks));
  SHA384_Update(&context, hashes, (blocks / kPieceBlocks) * 32);
  SHA384_Update(&context, uuid, strlen(uuid));
  SHA384_Final(digest, &context);
}

// The verified window under an IOMedia (walking providers), or null.
static PandoraUfsBlock *verified_window_of(IOService *media)
{
  for (int depth = 0; media && depth < 16; depth++, media = media->getProvider()) {
    PandoraUfsBlock *disk = OSDynamicCast(PandoraUfsBlock, media);
    if (disk) return disk->isVerified() ? disk : nullptr;
  }
  return nullptr;
}

// offline-owner-systemos-mount.patch (XNU_OWNER_CACHE_MOUNT): the APFS volume `uuid` on a verified window, as its
// dev_t and /dev path, for the kernel's read-only SystemOS mount before launchd.
extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size)
{
  OSDictionary *matching = IOService::serviceMatching("IOMedia");
  OSIterator *iterator = matching ? IOService::getMatchingServices(matching) : nullptr;
  OSSafeReleaseNULL(matching);
  int found = 0;
  IOService *media = nullptr;
  while (!found && iterator && (media = OSDynamicCast(IOService, iterator->getNextObject()))) {
    OSString *id = OSDynamicCast(OSString, media->getProperty("UUID"));
    OSString *bsd = OSDynamicCast(OSString, media->getProperty(kIOBSDNameKey));
    OSNumber *bmaj = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
    OSNumber *bmin = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
    if (!id || !bsd || !bmaj || !bmin || !id->isEqualTo(uuid) || !verified_window_of(media)) continue;
    *device = makedev(bmaj->unsigned32BitValue(), bmin->unsigned32BitValue());
    snprintf(path, size, "/dev/%s", bsd->getCStringNoCopy());
    found = 1;
  }
  OSSafeReleaseNULL(iterator);
  printf("PANDORA STORAGE: volume %s %s%s\n", uuid, found ? "on a verified window at " : "not found on a verified window",
         found ? path : "");
  return found;
}

// offline-owner-boot-manifest.patch (XNU_OWNER_BOOT_MANIFEST): the SHA-384 identity of the verified window holding
// `device`, when that device is the only IOMedia with its BSD number and carries volume `uuid`; 0 (digest zeroed) otherwise.
extern "C" int native_verified_block_manifest_sha384(dev_t device, const char *uuid, uint8_t digest[48])
{
  if (!digest) return 0;
  bzero(digest, 48);
  if (!uuid || strlen(uuid) != 36) return 0;
  OSDictionary *matching = IOService::serviceMatching("IOMedia");
  OSIterator *iterator = matching ? IOService::getMatchingServices(matching) : nullptr;
  OSSafeReleaseNULL(matching);
  unsigned matches = 0;
  PandoraUfsBlock *window = nullptr;
  while (iterator) {
    IOService *media = OSDynamicCast(IOService, iterator->getNextObject());
    if (!media) break;
    OSNumber *bmaj = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
    OSNumber *bmin = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
    if (!bmaj || !bmin || makedev(bmaj->unsigned32BitValue(), bmin->unsigned32BitValue()) != device) continue;
    matches++;
    OSString *id = OSDynamicCast(OSString, media->getProperty("UUID"));
    window = id && id->isEqualTo(uuid) ? verified_window_of(media) : nullptr;
  }
  OSSafeReleaseNULL(iterator);
  int ok = matches == 1 && window;
  if (ok) window->identity(uuid, digest);
  printf("PANDORA STORAGE: manifest identity of device %d,%d (%s): %s\n", major(device), minor(device), uuid,
         ok ? "from its verified window" : "refused");
  return ok;
}

// bsd_init (offline-owner-root-binding-audit.patch, XNU_OWNER_ROOT_TRUST) and the SystemOS mount: 1 when `device` is a
// media object on a verified window (every read SHA-256 checked). bsd_init and the SystemOS mount also require the
// mount to be read-only; bsd_init picks the root by its volume UUID (EC9BF0DA, the OS window).
extern "C" int native_verified_block_root_authorized(dev_t device)
{
  OSDictionary *matching = IOService::serviceMatching("IOMedia");
  OSIterator *iterator = matching ? IOService::getMatchingServices(matching) : nullptr;
  OSSafeReleaseNULL(matching);
  int verdict = 0;
  IOService *media = nullptr;
  while (iterator && (media = OSDynamicCast(IOService, iterator->getNextObject()))) {
    OSNumber *bmaj = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMajorKey));
    OSNumber *bmin = OSDynamicCast(OSNumber, media->getProperty(kIOBSDMinorKey));
    if (!bmaj || !bmin || bmaj->unsigned32BitValue() != (uint32_t)major(device) ||
        bmin->unsigned32BitValue() != (uint32_t)minor(device)) {
      continue;
    }
    verdict = verified_window_of(media) ? 1 : 0;
    break;
  }
  OSSafeReleaseNULL(iterator);
  printf("PANDORA STORAGE: device %d,%d %s\n", major(device), minor(device),
         verdict ? "is on a verified window: owner binding accepts it (if mounted read-only)" :
                   "is not on a verified window: owner binding refuses it");
  return verdict;
}

// RamBlock's persistent-store interface (PersistOverlay.h). Pandora has no Data store: native_ufs_store_mode() is 0, so
// RamBlock's attachStore() never opens one and Data stays in RAM. The kernel is linked statically, so every hook needs a
// definition; all of them refuse, and nothing is ever read from or written to the phone's storage through them.
extern "C" unsigned native_ufs_store_mode(void) { return 0; }
extern "C" int native_ufs_store_open(uint64_t, uint64_t *first, const char **why)
{
  if (first) *first = 0;
  if (why) *why = "Pandora has no persistent Data store";
  return 0;
}
extern "C" int native_ufs_store_read(uint64_t, uint32_t, void *) { return 0; }
extern "C" int native_ufs_store_write(uint64_t, uint32_t, const void *) { return 0; }
extern "C" int native_ufs_store_write_cached(uint64_t, uint32_t, const void *) { return 0; }
extern "C" int native_ufs_store_sync(void) { return 0; }
extern "C" unsigned native_ufs_store_gpt_check(void) { return 0xff; }
// RamBlock returns the loader's copy of a packed seed to the VM with boot-payload-release=1 through this (weak) hook,
// which this kernel lacks. Pandora keeps that copy (1.1 MiB): false = not released.
extern "C" bool ml_static_mfree_prepare(vm_offset_t, vm_size_t) { return false; }

// zzz-boot-progress.patch calls this after the scratch Data mount (sheng's BootWatchdogPolicy.c edits launchd jobs there:
// disable-watchdogd, lite, disable-jobs). Pandora applies no launchd job policy: every job runs as the OS defines it.
extern "C" int sheng_boot_watchdog_policy(void *, uint64_t)
{
  printf("PANDORA STORAGE: no launchd job policy (all jobs as shipped)\n");
  return 0;
}

// The Data seed the image builder placed in /chosen/memory-map (PackedRAMDisk): UniXNU's NativeRamBlock serves it from RAM
// for the scratch Data mount (offline-owner-systemos-mount.patch, XNU_OWNER_DATA_MOUNT). Volatile: no store hooks
// (native_ufs_store_*) are defined, so nothing is written to the phone's storage. No seed, no disk.
static void start_data_disk(IOService *provider)
{
  IORegistryEntry *map = IORegistryEntry::fromPath("/chosen/memory-map", gIODTPlane);
  const bool seed = map && (map->getProperty("PackedRAMDisk") || map->getProperty("RAMDisk"));
  OSSafeReleaseNULL(map);
  if (!seed) {
    printf("PANDORA STORAGE: no Data seed in /chosen/memory-map\n");
    return;
  }
  IOService *disk = OSDynamicCast(IOService, OSMetaClass::allocClassWithName("NativeRamBlock"));
  const char *step = !disk ? "alloc" : !disk->init() ? "init" : !disk->attach(provider) ? "attach" :
                     !disk->start(provider) ? "start" : nullptr;
  if (step) {
    printf("PANDORA STORAGE: Data disk %s failed\n", step);
    if (disk && step[0] == 's') disk->detach(provider);
    OSSafeReleaseNULL(disk);
    return;
  }
  printf("PANDORA STORAGE: Data disk started (RAM, volatile)\n");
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
  pandora_storage_ram_init();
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
  const uint8_t *table = nullptr;
  unsigned tableSize = 0;
  if (on != 2) {
    DTEntry chosen;
    const void *prop = nullptr;
    if (SecureDTLookupEntry(nullptr, "/chosen", &chosen) != kSuccess ||
        SecureDTGetProperty(chosen, "pandora-root-hashes", &prop, &tableSize) != kSuccess || tableSize < 16 ||
        __builtin_memcmp(prop, "PNDRHSH1", 8) != 0) {
      printf("PANDORA STORAGE: no /chosen pandora-root-hashes: no window published\n");
      provider->release();
      return;
    }
    uint8_t digest[32];
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx, prop, tableSize);
    SHA256_Final(digest, &ctx);
    if (__builtin_memcmp(digest, kTableDigest, 32) != 0) {
      printf("PANDORA STORAGE: pandora-root-hashes (%u bytes) is not the table this kernel was built for: no window published\n",
             tableSize);
      provider->release();
      return;
    }
    table = static_cast<const uint8_t *>(prop);
    printf("PANDORA STORAGE: root hash table verified (%u bytes)\n", tableSize);
  }
  Window whole = { "unixnu", 0, blocks };
  const Window *list = on == 2 ? &whole : kWindows;
  const unsigned count = on == 2 ? 1 : sizeof(kWindows) / sizeof(kWindows[0]);
  uint8_t *sb = static_cast<uint8_t *>(IOMallocAligned(kBlock, kBlock));
  unsigned published = 0;
  for (unsigned w = 0; sb && w < count; w++) {
    const Window &win = list[w];
    if (win.first + win.blocks > blocks || !win.blocks) {
      printf("PANDORA STORAGE: window %s outside unixnu\n", win.name);
      continue;
    }
    if (on != 2) {
      if (pandora_unixnu_read(win.first, 1, sb) != 0) {
        printf("PANDORA STORAGE: window %s: superblock read failed\n", win.name);
        continue;
      }
      uint32_t magic, bsize;
      uint64_t nblocks;
      __builtin_memcpy(&magic, sb + 32, 4);
      __builtin_memcpy(&bsize, sb + 36, 4);
      __builtin_memcpy(&nblocks, sb + 40, 8);
      if (magic != 0x4253584e || bsize != kBlock || nblocks != win.blocks) {
        printf("PANDORA STORAGE: window %s: no APFS container (magic %08x, block size %u, blocks %llu)\n", win.name,
               magic, bsize, nblocks);
        continue;
      }
    }
    const uint8_t *hashes = table ? window_hashes(table, tableSize, win) : nullptr;
    if (on != 2 && !hashes) {
      printf("PANDORA STORAGE: window %s: no hashes in the table\n", win.name);
      continue;
    }
    PandoraUfsBlock *disk = new PandoraUfsBlock;
    const char *step = !disk ? "alloc" : !disk->init(nullptr) ? "init" :
                       !disk->configure(win.first, win.blocks, win.name, hashes) ? "configure" :
                       !disk->attach(provider) ? "attach" : !disk->start(provider) ? "start" : nullptr;
    if (step) {
      printf("PANDORA STORAGE: window %s %s failed\n", win.name, step);
      if (disk && step[0] == 's') disk->detach(provider);
      OSSafeReleaseNULL(disk);
      continue;
    }
    char diskName[32];
    snprintf(diskName, sizeof(diskName), "pandora-%s", win.name);
    disk->setName(diskName);
    published++;
    printf("PANDORA STORAGE: %s published at unixnu block %llu, %llu blocks of 4 KiB, read-only%s\n", win.name, win.first,
           win.blocks, hashes ? ", every read SHA-256 checked" : "");
  }
  if (sb) IOFreeAligned(sb, kBlock);
  start_data_disk(provider);
  provider->release();
  printf("PANDORA STORAGE: %u of %u windows published\n", published, count);
}
