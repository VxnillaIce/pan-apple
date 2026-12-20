// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora storage: the iOS 27 APFS containers, each a pinned file on userdata (ADT /chosen pandora-images), each published
// as its own IOBlockStorageDevice ("window") for the original IOStorageFamily, so APFS finds the root volume by UUID.
//
// The pattern is UniXNU sheng's source storage (UniXNU-sheng package/SourceStorage.cpp, ShengUfs NativeUfsBlock): the public
// IOBlockStorageDevice.cpp of IOStorageFamily 337.100.1 is compiled into the kernel with its metaclass renamed and parented
// on the original prelinked IOBlockStorageDevice class, and its static initializers (and this file's) run only after the
// original family has loaded, so the original IOBlockStorageDriver matches this device and IOMedia appears above it.
//
// The transport is the UFS path of osfmk/arm64/pandora_log.c (pandora_image_read): READ(10) only, bounded to each image's
// extents. Since iOS 27.2.1 (iPhone12,1 24B156, 2026-12-19; the unixnu partition was removed on 2026-12-10) the images are
// pinned userdata files whose extents the loader puts in the ADT: OS container 141-08279-223 (root volume A37859E3-...),
// 2263552 blocks, and SystemOS container 141-10128-235, 1508352 blocks. A window is published only when the image of that
// name has exactly that size and its first block is an APFS container superblock (NXSB, 4 KiB blocks, block count equal to
// the window). All windows are read-only. Boot-arg pandora_storage=0 turns this off and pandora_storage=2 publishes every
// image unverified (diagnostics only; the owner binding refuses it). Nothing here panics: a failure prints a PANDORA
// STORAGE line and the boot goes on to the root wait as before.
//
// Owner-verified root (UniXNU offline-owner-root-binding-audit.patch, XNU_OWNER_ROOT_AUDIT/TRUST): without iBoot there is
// no signed manifest, so APFS's seal check (FSIOC_KERNEL_ROOTAUTH) fails on Apple's unchanged OS image. bsd_init then
// accepts the root only if native_verified_block_root_authorized() says so: the root is mounted read-only and its media
// sits on the OS window here, which checks every read against a SHA-256 of each 64 KiB piece of the image. The table
// comes in the ADT (/chosen pandora-root-hashes, out/ios27.2.1/root-hashes/mk_root_hashes.py); the SHA-256 of the whole table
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
#include <kern/clock.h>
#include <kern/thread_call.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_storage_base_init(void) __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void pandora_storage_block_init(void) __asm__("__GLOBAL__sub_I_PandoraStorage.cpp");
// UniXNU RamBlock (NativeRamBlock.cpp, in this archive): the RAM Data disk, registered with these classes.
extern "C" void pandora_storage_ram_init(void) __asm__("__GLOBAL__sub_I_NativeRamBlock.cpp");
extern "C" unsigned pandora_image_count(void);
extern "C" int pandora_image_info(unsigned index, char name[16], uint64_t *blocks);
extern "C" int pandora_image_read(unsigned index, uint64_t lba, uint32_t count, void *out);
// pandora-dsu-write.patch (k292): the one writable image (only "DSU", only with pandora_data_store=2).
extern "C" int pandora_image_enable_write(unsigned index);
extern "C" int pandora_image_write(unsigned index, uint64_t lba, uint32_t count, const void *src, int fua);
extern "C" int pandora_image_sync(void);
extern "C" unsigned pandora_ufs_gpt_check(void);
extern "C" volatile uint64_t pandora_dsu_written_blocks, pandora_dsu_write_errors, pandora_dsu_verify_errors, pandora_dsu_syncs;
extern "C" void pandora_storage_start(void);
// package/watchdog/PandoraWatchdog.cpp (same archive): the IOWatchdog service for watchdogd.
extern "C" void pandora_watchdog_start(void);
// package/keystore/PandoraKeyStore.cpp (same archive): software AppleKeyStore (no SEP / no passcode).
extern "C" void pandora_keystore_start(void);
// package/backlight/PandoraBacklight.cpp (same archive): software AppleARMBacklight for CoreBrightness/BLS.
extern "C" void pandora_backlight_start(void);
// Power and volume keys: IOHIDDevice for the original IOHIDFamily (package/input/PandoraButtons.cpp).
extern "C" void pandora_buttons_start(void);
// Main screen touch transport (osfmk/arm64/pandora_touch.c, patches/xnu-12377/pandora-touch.patch): its own polling thread.
extern "C" void pandora_touch_init(void);
// Its iOS side: an IOHIDDevice for the original IOHIDFamily (package/input/PandoraTouch.cpp), the transport's sink.
extern "C" void pandora_touch_hid_start(void);
extern "C" void pandora_cpu_init(void);  // pandora-cpu.patch: CPU clock, boot-arg pandora_cpu (absent: nothing)
extern "C" void pandora_gpu_init(void);  // pandora-gpu.patch: Adreno bring-up, boot-arg pandora_gpu=N (absent: nothing)
extern "C" void pandora_adreno_start(void);  // package/gpu: AGXAccelerator + user client, boot-arg pandora_gpu_metal=1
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
// SHA-256 of /chosen pandora-root-hashes (7543984 bytes; out/ios27.2.1/root-hashes/mk_root_hashes.py over the iOS 27.2.1
// 24B156 iPhone12,1 images).
constexpr uint8_t kTableDigest[32] = {
  0x15, 0x0a, 0x43, 0xe1, 0x1e, 0xaa, 0x84, 0x20, 0xa6, 0x02, 0x0e, 0x99, 0x5b, 0xbc, 0xbe, 0x48,
  0xb0, 0x84, 0xdd, 0x81, 0x79, 0xc4, 0x74, 0xf3, 0xf0, 0x14, 0x66, 0x52, 0xc0, 0x1b, 0x60, 0x25,
};
struct Window { const char *name; uint64_t first, blocks; };
// first is 0: each window is a whole image file (it stays in the table and in the identity digest).
constexpr Window kWindows[] = {
  { "OS", 0, 2263552 },             // 24B156 141-08279-223, 9271508992 bytes
  { "SystemOS", 0, 1508352 },       // 24B156 141-10128-235, 6178209792 bytes
};
}

class PandoraUfsBlock : public IOBlockStorageDevice {
  OSDeclareDefaultStructors(PandoraUfsBlock)
  uint64_t first = 0, blocks = 0;
  unsigned image = 0;                // index in pandora-images
  const char *product = "image";
  const uint8_t *hashes = nullptr;   // one SHA-256 per 64 KiB piece, or null (unverified, pandora_storage=2)
  uint8_t *cache = nullptr;
  uint64_t cacheTag[kCacheSlots];
  bool reportedMismatch = false;
  IOReturn readPiece(uint64_t piece, const uint8_t **data);
  uint8_t *bounce = nullptr;
  IOLock *lock = nullptr;
  bool online = false;
public:
  bool configure(unsigned index, uint64_t count, const char *name, const uint8_t *table);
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
  char *getAdditionalDeviceInfoString() override { return const_cast<char *>("pinned userdata image, read-only"); }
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

bool PandoraUfsBlock::configure(unsigned index, uint64_t count, const char *name, const uint8_t *table)
{
  image = index;
  first = 0;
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
    if (pandora_image_read(image, block + i, n, bounce) != 0) {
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
      if (pandora_image_read(image, piece * kPieceBlocks + done, n, where + static_cast<uint64_t>(done) * kBlock) != 0) {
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
// Wait up to 2 s for SystemOS APFS container mount / IOMediaBSDClient publication to complete (k272r raced by ~1 ms).
extern "C" int native_verified_block_volume_device(const char *uuid, dev_t *device, char *path, size_t size)
{
  int found = 0;
  for (int attempt = 0; attempt < 100 && !found; ++attempt) {
    if (attempt > 0) IOSleep(20);
    OSDictionary *matching = IOService::serviceMatching("IOMedia");
    OSIterator *iterator = matching ? IOService::getMatchingServices(matching) : nullptr;
    OSSafeReleaseNULL(matching);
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
  }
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

// RamBlock's persistent-store interface (PersistOverlay.h), k292 (DSU step 4). The store window is the Android DSU file
// (pandora-images "DSU", 15,625,000 blocks): block 0 the overlay header ("SHNGDATA", bound to the SHA-256 of the Data
// seed), then the presence bitmap, then one block per Data page. Boot-arg pandora_data_store: 0 or absent = no store
// (Data in RAM, nothing written: the default); 1 = read only (the window is read, never written); 2 = read-write.
// The window is made anew only with data-reset=1 (RamBlock: any other boot keeps a window it does not recognise
// untouched). Writes reach only the DSU's extents (pandora-dsu-write.patch), every chunk read back unless
// pandora_dsu_verify=0. RamBlock writes back (cached writes, its synchronize or a 5 s timer flushes) unless data-fua=1.
namespace {
unsigned dsuIndex = ~0u;
unsigned storeMode = 0;
uint64_t storeWindow = 0;
}
extern "C" unsigned native_ufs_store_mode(void) { return storeMode; }
extern "C" int native_ufs_store_open(uint64_t blocks, uint64_t *first, const char **why)
{
  if (first) *first = 0;
  const char *refusal = !storeMode ? "no pandora_data_store" : blocks > 15625000ULL ? "window larger than the DSU" :
                        pandora_ufs_gpt_check() != 0 ? "userdata GPT entry changed or unreadable" : nullptr;
  if (refusal) {
    if (why) *why = refusal;
    printf("PANDORA DSU: store refused: %s""" + N + """", refusal);
    if (storeMode == 2) storeMode = 1;
    return 0;
  }
  storeWindow = blocks;
  printf("PANDORA DSU: store open: window %llu of 15625000 blocks, %s""" + N + """", blocks, storeMode == 2 ? "read-write" : "read only");
  return 1;
}
extern "C" int native_ufs_store_read(uint64_t block, uint32_t count, void *out)
{
  if (!storeWindow || block >= storeWindow || count > storeWindow - block) return 0;
  return pandora_image_read(dsuIndex, block, count, out) == 0;
}
static int store_write(uint64_t block, uint32_t count, const void *in, int fua)
{
  if (storeMode != 2 || !storeWindow || block >= storeWindow || count > storeWindow - block) return 0;
  return pandora_image_write(dsuIndex, block, count, in, fua) == 0;
}
extern "C" int native_ufs_store_write(uint64_t block, uint32_t count, const void *in) { return store_write(block, count, in, 1); }
extern "C" int native_ufs_store_write_cached(uint64_t block, uint32_t count, const void *in)
{
  return store_write(block, count, in, 0);
}
extern "C" int native_ufs_store_sync(void) { return storeMode == 2 && pandora_image_sync() == 0; }
extern "C" unsigned native_ufs_store_gpt_check(void) { return storeMode ? pandora_ufs_gpt_check() : 0xff; }

// Every 30 s while a store is configured: RamBlock's persistence state and the DSU transport counters.
extern "C" volatile uint32_t native_data_persist_state, native_data_persist_header, native_data_write_back;
extern "C" volatile uint64_t native_data_persist_present, native_data_persist_errors, native_data_flushes,
    native_data_io_writes, native_data_io_write_bytes, native_data_io_reads, native_data_io_read_bytes;
static void store_report(thread_call_param_t, thread_call_param_t call)
{
  printf("PANDORA DSU: data state %u header %u write-back %u, %llu pages present; io %llu reads %llu MiB, %llu writes %llu MiB,"
         " %llu flushes, %llu errors; dsu %llu blocks written, %llu syncs, write errors %llu, verify errors %llu""" + N + """",
         native_data_persist_state, native_data_persist_header, native_data_write_back, native_data_persist_present,
         native_data_io_reads, native_data_io_read_bytes >> 20, native_data_io_writes, native_data_io_write_bytes >> 20,
         native_data_flushes, native_data_persist_errors, pandora_dsu_written_blocks, pandora_dsu_syncs,
         pandora_dsu_write_errors, pandora_dsu_verify_errors);
  uint64_t deadline;
  clock_interval_to_deadline(30, NSEC_PER_SEC, &deadline);
  thread_call_enter1_delayed(static_cast<thread_call_t>(call), call, deadline);
}

// Picks the DSU image for the store from boot-arg pandora_data_store before the Data disk starts.
static void setup_data_store(unsigned images)
{
  uint32_t mode = 0;
  PE_parse_boot_argn("pandora_data_store", &mode, sizeof(mode));
  if (mode != 1 && mode != 2) return;
  for (unsigned i = 0; i < images; i++) {
    char name[16];
    uint64_t n = 0;
    if (pandora_image_info(i, name, &n) == 0 && __builtin_strncmp(name, "DSU", 16) == 0) {
      if (n == 15625000ULL) dsuIndex = i;
      break;
    }
  }
  if (dsuIndex == ~0u) {
    printf("PANDORA DSU: pandora_data_store=%u but no 15625000-block image DSU: no store""" + N + """", mode);
    return;
  }
  if (mode == 2 && pandora_image_enable_write(dsuIndex) != 0) mode = 1;
  storeMode = mode;
  printf("PANDORA DSU: Data store on image %u, %s""" + N + """", dsuIndex, mode == 2 ? "read-write" : "read only");
  thread_call_t call = thread_call_allocate(store_report, nullptr);
  if (call) {
    uint64_t deadline;
    clock_interval_to_deadline(30, NSEC_PER_SEC, &deadline);
    thread_call_enter1_delayed(call, call, deadline);
  }
}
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
// for the scratch Data mount (offline-owner-systemos-mount.patch, XNU_OWNER_DATA_MOUNT). Volatile unless boot-arg
// pandora_data_store selects the DSU store (native_ufs_store_* above). No seed, no disk.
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

// DSU read probe (2026-12-20, plan "DSU storage like ios-hyper", step 3): the Android DSU system_gsi file holds the 64 GB
// persistent Data container (out/ios27.2.1/dsu, container 911043D2, volume C77E9C5B "Data"). The loader passes its
// extents as pandora-images "DSU"; here it is only read, never published or written: the container superblock is
// checked and the SHA-256 of each of the four nonzero pieces (manifest.json s0-s3) and the read rate are logged.
// Boot-arg pandora_dsu=0 skips it.
extern "C" void clock_get_uptime(uint64_t *result);
extern "C" void absolutetime_to_nanoseconds(uint64_t abstime, uint64_t *result);
namespace {
constexpr uint64_t kDsuBlocks = 15625000;   // 64,000,000,000 bytes
struct DsuPiece { uint64_t lba; uint32_t blocks; };
constexpr DsuPiece kDsuPieces[] = {          // manifest.json: offset / 4096, length / 4096
  { 0, 297 }, { 27953, 37 }, { 29422, 7320 }, { 15597568, 59 },
};
void hex32(const uint8_t *d, char out[65])
{
  static const char digits[] = "0123456789abcdef";
  for (unsigned i = 0; i < 32; i++) { out[2 * i] = digits[d[i] >> 4]; out[2 * i + 1] = digits[d[i] & 15]; }
  out[64] = 0;
}
void probe_dsu(unsigned images)
{
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_dsu", &on, sizeof(on));
  if (!on) { printf("PANDORA DSU: off (pandora_dsu=0)\n"); return; }
  unsigned index = images;
  uint64_t blocks = 0;
  for (unsigned i = 0; i < images; i++) {
    char name[16];
    uint64_t n = 0;
    if (pandora_image_info(i, name, &n) == 0 && __builtin_strncmp(name, "DSU", 16) == 0) { index = i; blocks = n; break; }
  }
  if (index == images) { printf("PANDORA DSU: no image DSU in pandora-images\n"); return; }
  if (blocks != kDsuBlocks) { printf("PANDORA DSU: image %u has %llu blocks, expected %llu: not read\n", index, blocks, kDsuBlocks); return; }
  constexpr uint32_t kChunk = 512;           // 2 MiB per read call
  uint8_t *buf = static_cast<uint8_t *>(IOMallocAligned(kChunk * kBlock, kBlock));
  if (!buf) { printf("PANDORA DSU: no buffer\n"); return; }
  if (pandora_image_read(index, 0, 1, buf) != 0) {
    printf("PANDORA DSU: superblock read failed\n");
    IOFreeAligned(buf, kChunk * kBlock);
    return;
  }
  uint32_t magic, bsize;
  uint64_t nblocks;
  __builtin_memcpy(&magic, buf + 32, 4);
  __builtin_memcpy(&bsize, buf + 36, 4);
  __builtin_memcpy(&nblocks, buf + 40, 8);
  const uint8_t *u = buf + 72;
  printf("PANDORA DSU: image %u, %llu blocks; superblock magic %08x block size %u blocks %llu container "
         "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X\n", index, blocks, magic, bsize, nblocks,
         u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
  uint64_t t0, t1, total = 0;
  clock_get_uptime(&t0);
  for (unsigned p = 0; p < sizeof(kDsuPieces) / sizeof(kDsuPieces[0]); p++) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    int error = 0;
    for (uint32_t done = 0; done < kDsuPieces[p].blocks && !error;) {
      const uint32_t n = kDsuPieces[p].blocks - done < kChunk ? kDsuPieces[p].blocks - done : kChunk;
      error = pandora_image_read(index, kDsuPieces[p].lba + done, n, buf);
      if (!error) { SHA256_Update(&ctx, buf, n * kBlock); done += n; total += n; }
    }
    uint8_t digest[32];
    char text[65];
    SHA256_Final(digest, &ctx);
    hex32(digest, text);
    if (error) printf("PANDORA DSU: s%u (block %llu, %u blocks) read error %d\n", p, kDsuPieces[p].lba, kDsuPieces[p].blocks, error);
    else printf("PANDORA DSU: s%u (block %llu, %u blocks) sha256 %s\n", p, kDsuPieces[p].lba, kDsuPieces[p].blocks, text);
  }
  clock_get_uptime(&t1);
  uint64_t ns = 0;
  absolutetime_to_nanoseconds(t1 - t0, &ns);
  printf("PANDORA DSU: read %llu KiB in %llu us (%llu KiB/s), read-only, not published\n", total * 4, ns / 1000,
         ns ? total * 4 * 1000000000ULL / ns : 0);
  IOFreeAligned(buf, kChunk * kBlock);
}
}

extern "C" void pandora_storage_start(void)
{
  pandora_watchdog_start();   // independent of everything below
  pandora_keystore_start();   // independent of everything below
  pandora_backlight_start();  // independent of everything below
  pandora_buttons_start();    // independent of everything below
  pandora_touch_init();       // independent of everything below
  pandora_touch_hid_start();  // independent of everything below (after the buttons: IOHIDFamily loaded)
  pandora_cpu_init();         // k281: CPU clock (boot-arg pandora_cpu; osfmk/arm64/pandora_cpu.c, its own thread)
  pandora_gpu_init();         // after the images are offered: its firmware is the GPUFW image
  pandora_adreno_start();     // after pandora_gpu_init (its hook and functions); opens wait for level 14
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_storage", &on, sizeof(on));
  if (!on) {
    printf("PANDORA STORAGE: off (pandora_storage=0)\n");
    return;
  }
  const unsigned images = pandora_image_count();
  if (!images) {
    printf("PANDORA STORAGE: no pinned images (UFS log path not up, or no valid /chosen pandora-images)\n");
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
  // pandora_storage=2: every image as it is, unverified. Otherwise the windows of kWindows, each the image of its name.
  static char names[4][16];
  Window all[4];
  unsigned allCount = 0;
  for (unsigned i = 0; on == 2 && i < images && i < 4; i++) {
    uint64_t n = 0;
    if (pandora_image_info(i, names[i], &n) == 0) all[allCount++] = { names[i], 0, n };
  }
  const Window *list = on == 2 ? all : kWindows;
  const unsigned count = on == 2 ? allCount : sizeof(kWindows) / sizeof(kWindows[0]);
  uint8_t *sb = static_cast<uint8_t *>(IOMallocAligned(kBlock, kBlock));
  unsigned published = 0;
  for (unsigned w = 0; sb && w < count; w++) {
    const Window &win = list[w];
    unsigned index = images;
    for (unsigned i = 0; i < images; i++) {
      char name[16];
      uint64_t n = 0;
      if (pandora_image_info(i, name, &n) == 0 && __builtin_strncmp(name, win.name, 16) == 0) {
        index = i;
        if (n != win.blocks) index = images + 1;
        break;
      }
    }
    if (index >= images || !win.blocks) {
      printf("PANDORA STORAGE: window %s: %s\n", win.name, index == images ? "no image of that name" : "image size differs");
      continue;
    }
    if (on != 2) {
      if (pandora_image_read(index, 0, 1, sb) != 0) {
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
                       !disk->configure(index, win.blocks, win.name, hashes) ? "configure" :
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
    printf("PANDORA STORAGE: %s published from pinned image %u, %llu blocks of 4 KiB, read-only%s\n", win.name, index,
           win.blocks, hashes ? ", every read SHA-256 checked" : "");
  }
  if (sb) IOFreeAligned(sb, kBlock);
  setup_data_store(images);
  if (!storeMode) probe_dsu(images);   // the read probe of step 3 only while the DSU is not the store
  start_data_disk(provider);
  provider->release();
  printf("PANDORA STORAGE: %u of %u windows published\n", published, count);
}
