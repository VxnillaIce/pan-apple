// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora Backlight: software AppleARMBacklight service for iOS 27.2.1 (24B156).
//
// Why needed (k272q, 2026-12-19):
//   - With PandoraKeyStore live, liveactivitiesd stopped crashing, backboardd stayed healthy (16/16 check-ins),
//     and SpringBoard reached UI presentation (32+ framebuffer copies, 1/1 watchdog check-in).
//   - SpringBoard then aborted (ns 32 code 0xb) on "BLS CB_DM watchdog: OSDI:...:LCD
//     transitionToDisplayMode:ActiveOn/Off withDuration:0.185000s" because CoreBrightness had no
//     AppleARMBacklight (backlight-control=true) service to drive display-mode transitions.
//
// Design (aligned with UniXNU ShengBacklight / AppleARMBacklight.cpp and n104ap 24B156 calibration):
//   - AppleARMPlatform is prelinked and already defines AppleARMBacklight, so this class registers as
//     PandoraBacklight and (on arm64e) overrides getMetaClass() to answer AppleARMBacklight's OSMetaClass once
//     impersonate() succeeds. CoreBrightness (CBDisplayContaineriOS findBacklight) and the sandbox both check
//     conformance through getMetaClass().
//   - Publishes backlight-control=true, NativeSandboxGrantProcess="backboardd,SpringBoard", IODisplayParameters
//     (brightness + BrightnessMilliNits), backlight-marketing-table, Lmin/Lmid/LmaxProduct, and
//     backlight-calibration-parameters (lMin/lMid/lMax Product/Panel in 16.16 nits, preventing CoreBrightness
//     CBBrightDotMitigation NULL-deref).
//   - Software state only (no SM8850 DSI DCS 0x51 hardware control yet): tracks brightness/brightness-nits in
//     IODisplayParameters and logs mode/brightness transitions.
//   - Boot-arg pandora_backlight=0 publishes nothing.

#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_backlight_class_init(void) __asm__("__GLOBAL__sub_I_PandoraBacklight.cpp");
extern "C" void pandora_backlight_start(void);
extern "C" void proc_selfname(char *buf, int size);
extern "C" int proc_selfpid(void);

namespace {
// Range matching n104ap (24B156): Lmin ~2 nits, Lmid 155 nits, Lmax 650 nits.
// Software state only: sets CoreBrightness's scale, not calibrated panel hardware output.
constexpr uint32_t kMinNits  = 2;
constexpr uint32_t kMidNits  = 155;
constexpr uint32_t kMaxNits  = 650;
constexpr uint32_t kMaxLevel = 2047;
constexpr uint32_t kInitLevel = 1024;
} // namespace

class PandoraBacklight : public IOService {
  OSDeclareDefaultStructors(PandoraBacklight);

  IOLock *lock = nullptr;
  uint32_t level = kInitLevel;
  uint64_t requests = 0;
  bool wasLit = true;
  bool loggedFirst = false;

  static inline const OSMetaClass *gAppleClass = nullptr;
  static inline bool gImpersonating = false;

  static uint32_t levelForNits(int32_t fixed)
  {
    if (fixed <= 0) return 0;
    const uint64_t scale = static_cast<uint64_t>(kMaxNits) << 16;
    const uint64_t scaled = (static_cast<uint64_t>(fixed) * kMaxLevel + scale / 2) / scale;
    return scaled < 1 ? 1 : scaled > kMaxLevel ? kMaxLevel : static_cast<uint32_t>(scaled);
  }

  void publishLevel(uint32_t value)
  {
    OSDictionary *brightness = OSDictionary::withCapacity(3);
    OSDictionary *milliNits = OSDictionary::withCapacity(3);
    OSDictionary *parameters = OSDictionary::withCapacity(2);
    OSNumber *min = OSNumber::withNumber(0ULL, 32);
    OSNumber *max = OSNumber::withNumber(kMaxLevel, 32);
    OSNumber *current = OSNumber::withNumber(value, 32);
    OSNumber *minMilli = OSNumber::withNumber(static_cast<uint64_t>(kMinNits) * 1000ULL, 32);
    OSNumber *maxMilli = OSNumber::withNumber(static_cast<uint64_t>(kMaxNits) * 1000ULL, 32);
    OSNumber *currentMilli = OSNumber::withNumber(
        static_cast<uint64_t>(value) * kMaxNits * 1000ULL / kMaxLevel, 32);
    if (brightness && milliNits && parameters && min && max && current &&
        minMilli && maxMilli && currentMilli) {
      brightness->setObject("min", min);
      brightness->setObject("max", max);
      brightness->setObject("value", current);
      milliNits->setObject("min", minMilli);
      milliNits->setObject("max", maxMilli);
      milliNits->setObject("value", currentMilli);
      parameters->setObject("brightness", brightness);
      parameters->setObject("BrightnessMilliNits", milliNits);
      setProperty("IODisplayParameters", parameters);
    }
    OSSafeReleaseNULL(min);
    OSSafeReleaseNULL(max);
    OSSafeReleaseNULL(current);
    OSSafeReleaseNULL(minMilli);
    OSSafeReleaseNULL(maxMilli);
    OSSafeReleaseNULL(currentMilli);
    OSSafeReleaseNULL(brightness);
    OSSafeReleaseNULL(milliNits);
    OSSafeReleaseNULL(parameters);
  }

  void publishCalibration()
  {
    const int32_t table[3] = {
      static_cast<int32_t>(kMinNits << 16),
      static_cast<int32_t>(kMidNits << 16),
      static_cast<int32_t>(kMaxNits << 16),
    };
    if (OSData *marketing = OSData::withBytes(table, sizeof(table))) {
      setProperty("backlight-marketing-table", marketing);
      marketing->release();
    }
    if (OSData *lmax = OSData::withBytes(&table[2], sizeof(table[2]))) {
      setProperty("LmaxProduct", lmax);
      lmax->release();
    }
    const struct { const char *key; uint32_t nits; } products[] = {
      { "LminProduct", kMinNits },
      { "LmidProduct", kMidNits },
    };
    for (const auto &p : products) {
      if (OSNumber *num = OSNumber::withNumber(p.nits, 32)) {
        setProperty(p.key, num);
        num->release();
      }
    }
    OSDictionary *cal = OSDictionary::withCapacity(6);
    if (!cal) return;
    const struct { const char *key; uint32_t nits; } fields[] = {
      { "lMinProduct", kMinNits }, { "lMidProduct", kMidNits }, { "lMaxProduct", kMaxNits },
      { "lMinPanel",   kMinNits }, { "lMidPanel",   kMidNits }, { "lMaxPanel",   kMaxNits },
    };
    for (const auto &f : fields) {
      if (OSNumber *num = OSNumber::withNumber(static_cast<uint64_t>(f.nits) << 16, 32)) {
        cal->setObject(f.key, num);
        num->release();
      }
    }
    setProperty("backlight-calibration-parameters", cal);
    cal->release();
  }

  bool impersonate()
  {
    const OSSymbol *sym = OSSymbol::withCString("AppleARMBacklight");
    gAppleClass = sym ? OSMetaClass::getMetaClassWithName(sym) : nullptr;
    if (!gAppleClass) {
      OSKextLoadKextWithIdentifier("com.apple.driver.AppleARMPlatform");
      gAppleClass = sym ? OSMetaClass::getMetaClassWithName(sym) : nullptr;
    }
    OSSafeReleaseNULL(sym);
    if (!gAppleClass) return false;
#if __has_feature(ptrauth_calls)
    __atomic_store_n(&gImpersonating, true, __ATOMIC_RELEASE);
    return true;
#else
    return false;
#endif
  }

public:
  bool start(IOService *provider) APPLE_KEXT_OVERRIDE
  {
    if (!IOService::start(provider)) return false;
    lock = IOLockAlloc();
    if (!lock) return false;
    setName("backlight");
    const bool imp = impersonate();
    if (imp) {
      setProperty("NativeSandboxGrantProcess", "backboardd,SpringBoard");
      setProperty("backlight-control", true);
      const uint8_t force = 1;
      if (OSData *data = OSData::withBytes(&force, sizeof(force))) {
        setProperty("force-brightness-control", data);
        data->release();
      }
    }
    publishCalibration();
    publishLevel(level);
    registerService();
    printf("PANDORA BACKLIGHT: AppleARMBacklight published (software state only, no DSI backlight control; %u..%u nits, imp=%d)\n",
           kMinNits, kMaxNits, imp ? 1 : 0);
    return true;
  }

  void free(void) APPLE_KEXT_OVERRIDE
  {
    if (lock) {
      IOLockFree(lock);
      lock = nullptr;
    }
    IOService::free();
  }

  IOReturn setProperties(OSObject *properties) APPLE_KEXT_OVERRIDE
  {
    OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
    if (!dict) return kIOReturnBadArgument;

    uint32_t goal = 0;
    bool hasBrightness = false;
    const char *kind = "other";

    if (OSNumber *nits = OSDynamicCast(OSNumber, dict->getObject("brightness-nits"))) {
      goal = levelForNits(static_cast<int32_t>(nits->unsigned32BitValue()));
      hasBrightness = true;
      kind = "brightness-nits";
    } else if (OSNumber *brt = OSDynamicCast(OSNumber, dict->getObject("brightness"))) {
      const int32_t req = static_cast<int32_t>(brt->unsigned32BitValue());
      goal = req < 0 ? 0 : static_cast<uint32_t>(req) > kMaxLevel ? kMaxLevel : static_cast<uint32_t>(req);
      hasBrightness = true;
      kind = "brightness";
    }

    if (!hasBrightness) {
      return kIOReturnSuccess;
    }

    bool logNow = false;
    bool litChanged = false;
    uint64_t count = 0;
    IOLockLock(lock);
    level = goal;
    count = ++requests;
    const bool lit = goal > 0;
    if (!loggedFirst) {
      loggedFirst = true;
      logNow = true;
    }
    if (lit != wasLit) {
      wasLit = lit;
      litChanged = true;
    }
    IOLockUnlock(lock);

    publishLevel(goal);

    if (logNow || litChanged) {
      char name[32] = {};
      proc_selfname(name, static_cast<int>(sizeof(name)));
      printf("PANDORA BACKLIGHT: %s[%d] %s -> level %u/%u (%s, req #%llu)\n",
             name, proc_selfpid(), kind, goal, kMaxLevel, goal > 0 ? "on" : "off",
             static_cast<unsigned long long>(count));
    }
    return kIOReturnSuccess;
  }
};

#if __has_feature(ptrauth_calls)
PandoraBacklight::MetaClass PandoraBacklight::gMetaClass;
const OSMetaClass * const PandoraBacklight::metaClass = &PandoraBacklight::gMetaClass;
const OSMetaClass * const PandoraBacklight::superClass = &IOService::gMetaClass;
PandoraBacklight::PandoraBacklight(const OSMetaClass *meta) : IOService(meta) {}
PandoraBacklight::~PandoraBacklight() {}
const OSMetaClass *PandoraBacklight::getMetaClass() const
{
  return __atomic_load_n(&gImpersonating, __ATOMIC_ACQUIRE) && gAppleClass ? gAppleClass : &gMetaClass;
}
OSMetaClassConstructorInit(PandoraBacklight, IOService, )
OSDefineDefaultStructors(PandoraBacklight, IOService)
#else
OSDefineMetaClassAndStructors(PandoraBacklight, IOService)
#endif

extern "C" void pandora_backlight_start(void)
{
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_backlight", &on, sizeof(on));
  if (!on) {
    printf("PANDORA BACKLIGHT: off (pandora_backlight=0)\n");
    return;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA BACKLIGHT: cannot begin class registration\n");
    return;
  }
  pandora_backlight_class_init();
  OSReturn status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA BACKLIGHT: class registration failed 0x%x\n", status);
    return;
  }
  IOService *provider = IOService::getPlatform();
  if (!provider) provider = IOService::getResourceService();
  PandoraBacklight *bl = OSTypeAlloc(PandoraBacklight);
  const char *step = !provider ? "provider" : !bl ? "alloc" : !bl->init() ? "init" :
                     !bl->attach(provider) ? "attach" : !bl->start(provider) ? "start" : nullptr;
  if (step) {
    printf("PANDORA BACKLIGHT: %s failed\n", step);
    if (bl && step[0] == 's') bl->detach(provider);
  }
  OSSafeReleaseNULL(bl);
}
