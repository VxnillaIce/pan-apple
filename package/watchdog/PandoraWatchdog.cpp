// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora watchdog: an IOWatchdog service for watchdogd on a phone without Apple watchdog hardware.
//
// watchdogd (iOS 27.2.1 24B156, /usr/libexec/watchdogd) opens IOServiceMatching("IOWatchdog") and traps (brk #1, launchd
// critical exit, kernel panic) when no such service exists; its only other way out is a virtual-machine check, which
// Pandora does not fake. On iPhones the service is AppleARMWatchdogTimer (IONameMatch "wdt,s5l8960x", Apple WDT
// registers); the SM8850 has no such device and the Pandora ADT no wdt node, so nothing published it (k272d, 2026-12-19).
//
// This class is registered as a subclass of the original prelinked IOWatchdog class (the metaclass parent is looked up at
// run time, as PandoraStorage.cpp does for IOBlockStorageDevice), so watchdogd and APFS find it by that class name. Its
// user client implements the ten selectors of the 24B156 IOWatchdogUserClient dispatch table with the same argument
// shapes, and requires the same entitlement (com.apple.private.iowatchdog.user-access):
//   0 userspace monitoring enabled (scalar out)    5 defanged (scalar out)
//   1 check-in                                     6, 7 (1 scalar in), 8 test methods: kIOReturnNotPermitted, as Apple's
//   2 panic with a message (0x800-byte struct in)  9 IOKit monitoring flags (2-byte struct out)
//   3 disable userspace monitoring                 4 re-enable userspace monitoring
// Check-ins are counted; 90 s without one (AppleARMWatchdogTimer's window) while monitoring is enabled prints a PANDORA
// WATCHDOG line. There is no watchdog hardware, so nothing ever resets the phone (manual reboot control). With boot-arg
// wdt=-1 the service reports itself defanged (Apple's driver's own state when the watchdog is off), so watchdogd does
// not act on hung services, and a panic request is refused with kIOReturnNotPermitted; without it a panic request
// panics with Apple's message. Kernel IOKit-quiesce monitoring is not implemented and is reported as off (selector 9).
// Boot-arg pandora_watchdog=0 publishes nothing.
//
// Sandbox: watchdogd's profile admits only the user-client classes its entitlement com.apple.security.iokit-user-client-
// class names (IOWatchdogUserClient for the watchdog), and the class name is that of the original driver, which this one
// cannot reuse. So the service names watchdogd in NativeSandboxGrantProcess (the UniXNU kernel's grant, as the native GPU
// driver's: it stands in for the sandbox's verdict on that process's open of this service only). The entitlement check of
// the user client (kIOUserClientEntitlementsKey, Apple's com.apple.private.iowatchdog.user-access) still applies.
// k272e (2026-12-19): without the grant, IOServiceOpen failed before the user client was created and watchdogd trapped.
//
// Boot stage (PandoraBootStage, same file): after connecting, watchdogd matches IOPropertyMatch {IOPMUPrimary = 1} (the
// Apple PMU) and aborts (brk #1) when nothing matches, k272f. It then sets IOPMUBootStage (a number) and IOPMUBootAppName
// (the foreground application) there, which the PMU keeps across a panic. Its -wdt_no_pmu boot-arg and the ADT no-pmu
// property are honoured only on internal builds (os_variant_has_internal_diagnostics), k272g. This service carries
// IOPMUPrimary = 1 and records exactly those two properties: each is kept as a registry property and printed to the
// Pandora log, the pinned file that survives a panic. Any other property is refused (kIOReturnUnsupported) and logged.
// It has no user client and drives no hardware.
//
// APFS also looks IOWatchdog up (PFK transcription only), passes it to AppleARMWatchdogTimer's exported message function
// (which returns an error when that driver has no instance) and releases it; no code outside that driver calls the
// IOWatchdog virtual methods. IOWatchdog's own fields (after IOService, up to its 248-byte size) are kept zero here.
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <kern/clock.h>
#include <kern/thread_call.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_watchdog_class_init(void) __asm__("__GLOBAL__sub_I_PandoraWatchdog.cpp");
extern "C" void pandora_watchdog_start(void);

static const OSMetaClass *watchdogParent;

// Called only by the deferred metaclass constructor below (see build-pandora-storage.py).
static const OSMetaClass *pandora_watchdog_parent(void)
{
  if (!watchdogParent) panic("PANDORA WATCHDOG: metaclass initialized before IOWatchdog");
  return watchdogParent;
}

namespace {
constexpr uint32_t kCheckinSeconds = 90;       // AppleARMWatchdogTimer selectors 1 and 4: deadline now + 90 s
constexpr uint32_t kPanicMessageSize = 0x800;  // selector 2 structure input
constexpr const char *kEntitlement = "com.apple.private.iowatchdog.user-access";

uint64_t seconds(uint64_t abs)
{
  uint64_t ns = 0;
  absolutetime_to_nanoseconds(abs, &ns);
  return ns / NSEC_PER_SEC;
}
}

class PandoraWatchdog : public IOService {
  OSDeclareDefaultStructors(PandoraWatchdog);

  uint8_t ioWatchdogFields[128] __attribute__((unused));   // IOWatchdog's own state: zero (see above)
  IOLock *lock;
  thread_call_t missCall;
  bool enabled, defanged, missReported;
  uint64_t checkins, enabledAt, lastCheckin, deadline;

  static void missed(thread_call_param_t self, thread_call_param_t);
  void arm(void);

public:
  bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
  void free(void) APPLE_KEXT_OVERRIDE;
  bool monitoringEnabled();
  bool isDefanged() const { return defanged; }
  void checkin();
  void setMonitoring(bool on);
  IOReturn panicRequest(const char *message);
};

OSDefineMetaClassWithInit(PandoraWatchdog, IOService, )
PandoraWatchdog::MetaClass::MetaClass()
  : OSMetaClass("PandoraWatchdog", pandora_watchdog_parent(), sizeof(PandoraWatchdog)) {}
OSDefineDefaultStructors(PandoraWatchdog, IOService)

bool PandoraWatchdog::start(IOService *provider)
{
  if (!IOService::start(provider)) return false;
  lock = IOLockAlloc();
  missCall = thread_call_allocate(&PandoraWatchdog::missed, this);
  if (!lock || !missCall) return false;
  int32_t wdt = 0;
  PE_parse_boot_argn("wdt", &wdt, sizeof(wdt));
  defanged = wdt == -1;
  enabled = true;
  enabledAt = mach_absolute_time();
  setProperty(kIOUserClientClassKey, "PandoraWatchdogUserClient");
  setProperty("NativeSandboxGrantProcess", "watchdogd");
  setProperty("PandoraWatchdogDefanged", defanged);
  registerService();
  printf("PANDORA WATCHDOG: IOWatchdog published (no watchdog hardware: missed check-ins are logged, never enforced%s)\n",
         defanged ? "; wdt=-1: defanged" : "");
  return true;
}

void PandoraWatchdog::free(void)
{
  if (missCall) {
    thread_call_cancel_wait(missCall);
    thread_call_free(missCall);
    missCall = nullptr;
  }
  if (lock) {
    IOLockFree(lock);
    lock = nullptr;
  }
  IOService::free();
}

// With the lock held.
void PandoraWatchdog::arm(void)
{
  clock_interval_to_deadline(kCheckinSeconds, NSEC_PER_SEC, &deadline);
  thread_call_enter_delayed(missCall, deadline);
}

void PandoraWatchdog::missed(thread_call_param_t param, thread_call_param_t)
{
  PandoraWatchdog *self = static_cast<PandoraWatchdog *>(param);
  const uint64_t now = mach_absolute_time();
  IOLockLock(self->lock);
  const bool report = self->enabled && !self->missReported && now >= self->deadline;
  const uint64_t since = now - (self->lastCheckin ? self->lastCheckin : self->enabledAt);
  const uint64_t total = self->checkins;
  if (report) self->missReported = true;
  IOLockUnlock(self->lock);
  if (report) {
    printf("PANDORA WATCHDOG: no check-in from watchdogd in %llu s (%llu since monitoring was enabled); logged only\n",
           seconds(since), total);
  }
}

bool PandoraWatchdog::monitoringEnabled()
{
  IOLockLock(lock);
  const bool on = enabled;
  IOLockUnlock(lock);
  return on;
}

void PandoraWatchdog::checkin()
{
  const uint64_t now = mach_absolute_time();
  IOLockLock(lock);
  const bool first = checkins == 0 && lastCheckin == 0;
  const bool resumed = missReported;
  const uint64_t gap = lastCheckin ? now - lastCheckin : now - enabledAt;
  checkins++;
  lastCheckin = now;
  missReported = false;
  if (enabled) arm();
  const uint64_t total = checkins;
  IOLockUnlock(lock);
  if (first) printf("PANDORA WATCHDOG: first check-in from watchdogd\n");
  if (resumed) printf("PANDORA WATCHDOG: check-ins resumed after %llu s (%llu total)\n", seconds(gap), total);
}

void PandoraWatchdog::setMonitoring(bool on)
{
  const uint64_t now = mach_absolute_time();
  IOLockLock(lock);
  enabled = on;
  checkins = 0;
  lastCheckin = 0;
  missReported = false;
  if (on) {
    enabledAt = now;
    arm();
  } else {
    thread_call_cancel(missCall);
  }
  IOLockUnlock(lock);
  printf("PANDORA WATCHDOG: userspace monitoring %s by watchdogd\n", on ? "re-enabled" : "disabled");
}

IOReturn PandoraWatchdog::panicRequest(const char *message)
{
  printf("PANDORA WATCHDOG: watchdogd requests a panic: %s\n", message);
  if (defanged) {
    printf("PANDORA WATCHDOG: panic request refused: defanged (wdt=-1)\n");
    return kIOReturnNotPermitted;
  }
  panic("userspace watchdog timeout: %s", message);
}

class PandoraWatchdogUserClient : public IOUserClient2022 {
  OSDeclareDefaultStructors(PandoraWatchdogUserClient);

  static IOReturn sMonitoring(OSObject *, void *, IOExternalMethodArguments *);
  static IOReturn sCheckin(OSObject *, void *, IOExternalMethodArguments *);
  static IOReturn sPanic(OSObject *, void *, IOExternalMethodArguments *);
  static IOReturn sDisable(OSObject *, void *, IOExternalMethodArguments *);
  static IOReturn sEnable(OSObject *, void *, IOExternalMethodArguments *);
  static IOReturn sDefanged(OSObject *, void *, IOExternalMethodArguments *);
  static IOReturn sTest(OSObject *, void *, IOExternalMethodArguments *);
  static IOReturn sIOKitMonitoring(OSObject *, void *, IOExternalMethodArguments *);
  static const IOExternalMethodDispatch2022 kMethods[10];

public:
  bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
  IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
  IOReturn externalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(PandoraWatchdogUserClient, IOUserClient2022)

const IOExternalMethodDispatch2022 PandoraWatchdogUserClient::kMethods[10] = {
  { &PandoraWatchdogUserClient::sMonitoring, 0, 0, 1, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sCheckin, 0, 0, 0, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sPanic, 0, kPanicMessageSize, 0, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sDisable, 0, 0, 0, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sEnable, 0, 0, 0, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sDefanged, 0, 0, 1, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sTest, 0, 0, 0, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sTest, 1, 0, 0, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sTest, 0, 0, 0, 0, false, nullptr },
  { &PandoraWatchdogUserClient::sIOKitMonitoring, 0, 0, 0, 2, false, nullptr },
};

bool PandoraWatchdogUserClient::start(IOService *provider)
{
  if (!OSDynamicCast(PandoraWatchdog, provider) || !IOUserClient2022::start(provider)) return false;
  setProperty(kIOUserClientEntitlementsKey, kEntitlement);
  setProperty(kIOUserClientDefaultLockingKey, kOSBooleanTrue);
  setProperty(kIOUserClientDefaultLockingSetPropertiesKey, kOSBooleanTrue);
  setProperty(kIOUserClientDefaultLockingSingleThreadExternalMethodKey, kOSBooleanTrue);
  printf("PANDORA WATCHDOG: client connected\n");
  return true;
}

IOReturn PandoraWatchdogUserClient::clientClose(void)
{
  printf("PANDORA WATCHDOG: client closed\n");
  terminate();
  return kIOReturnSuccess;
}

IOReturn PandoraWatchdogUserClient::externalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments)
{
  return dispatchExternalMethod(selector, arguments, kMethods, sizeof(kMethods) / sizeof(kMethods[0]), this, nullptr);
}

static PandoraWatchdog *owner_of(OSObject *target)
{
  PandoraWatchdogUserClient *client = OSDynamicCast(PandoraWatchdogUserClient, target);
  return client ? OSDynamicCast(PandoraWatchdog, client->getProvider()) : nullptr;
}

IOReturn PandoraWatchdogUserClient::sMonitoring(OSObject *target, void *, IOExternalMethodArguments *args)
{
  PandoraWatchdog *w = owner_of(target);
  if (!w) return kIOReturnNotAttached;
  args->scalarOutput[0] = w->monitoringEnabled() ? 1 : 0;
  return kIOReturnSuccess;
}

IOReturn PandoraWatchdogUserClient::sCheckin(OSObject *target, void *, IOExternalMethodArguments *)
{
  PandoraWatchdog *w = owner_of(target);
  if (!w) return kIOReturnNotAttached;
  w->checkin();
  return kIOReturnSuccess;
}

IOReturn PandoraWatchdogUserClient::sPanic(OSObject *target, void *, IOExternalMethodArguments *args)
{
  PandoraWatchdog *w = owner_of(target);
  if (!w) return kIOReturnNotAttached;
  if (!args->structureInput || args->structureInputSize != kPanicMessageSize) return kIOReturnBadArgument;
  char message[kPanicMessageSize + 1];
  __builtin_memcpy(message, args->structureInput, kPanicMessageSize);
  message[kPanicMessageSize] = 0;
  return w->panicRequest(message);
}

IOReturn PandoraWatchdogUserClient::sDisable(OSObject *target, void *, IOExternalMethodArguments *)
{
  PandoraWatchdog *w = owner_of(target);
  if (!w) return kIOReturnNotAttached;
  w->setMonitoring(false);
  return kIOReturnSuccess;
}

IOReturn PandoraWatchdogUserClient::sEnable(OSObject *target, void *, IOExternalMethodArguments *)
{
  PandoraWatchdog *w = owner_of(target);
  if (!w) return kIOReturnNotAttached;
  w->setMonitoring(true);
  return kIOReturnSuccess;
}

IOReturn PandoraWatchdogUserClient::sDefanged(OSObject *target, void *, IOExternalMethodArguments *args)
{
  PandoraWatchdog *w = owner_of(target);
  if (!w) return kIOReturnNotAttached;
  args->scalarOutput[0] = w->isDefanged() ? 1 : 0;
  return kIOReturnSuccess;
}

// Selectors 6-8 (test CPU hang / SoC watchdog): Apple's driver returns kIOReturnNotPermitted for them too.
IOReturn PandoraWatchdogUserClient::sTest(OSObject *, void *, IOExternalMethodArguments *args)
{
  printf("PANDORA WATCHDOG: test selector refused (%u scalar inputs)\n", args->scalarInputCount);
  return kIOReturnNotPermitted;
}

// Kernel IOKit-quiesce monitoring is not implemented: both flags are reported off.
IOReturn PandoraWatchdogUserClient::sIOKitMonitoring(OSObject *target, void *, IOExternalMethodArguments *args)
{
  if (!owner_of(target)) return kIOReturnNotAttached;
  if (!args->structureOutput || args->structureOutputSize < 2) return kIOReturnBadArgument;
  uint8_t *flags = static_cast<uint8_t *>(args->structureOutput);
  flags[0] = 0;
  flags[1] = 0;
  args->structureOutputSize = 2;
  return kIOReturnSuccess;
}

class PandoraBootStage : public IOService {
  OSDeclareDefaultStructors(PandoraBootStage);

public:
  bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
  IOReturn setProperties(OSObject *properties) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(PandoraBootStage, IOService)

bool PandoraBootStage::start(IOService *provider)
{
  if (!IOService::start(provider)) return false;
  setProperty("IOPMUPrimary", 1ULL, 32);
  registerService();
  printf("PANDORA BOOTSTAGE: published (IOPMUPrimary; boot stage and foreground app are recorded in this log)\n");
  return true;
}

IOReturn PandoraBootStage::setProperties(OSObject *properties)
{
  OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
  if (!dict) return kIOReturnBadArgument;
  IOReturn result = kIOReturnSuccess;
  OSCollectionIterator *keys = OSCollectionIterator::withCollection(dict);
  if (!keys) return kIOReturnNoMemory;
  while (OSSymbol *key = OSDynamicCast(OSSymbol, keys->getNextObject())) {
    OSObject *value = dict->getObject(key);
    OSNumber *number = OSDynamicCast(OSNumber, value);
    OSString *string = OSDynamicCast(OSString, value);
    OSData *data = OSDynamicCast(OSData, value);
    if (key->isEqualTo("IOPMUBootStage") && number) {
      setProperty(key, number);
      printf("PANDORA BOOTSTAGE: stage 0x%llx\n", number->unsigned64BitValue());
    } else if (key->isEqualTo("IOPMUBootAppName") && (string || data)) {
      char name[64] = {};
      if (string) {
        strlcpy(name, string->getCStringNoCopy(), sizeof(name));
      } else {
        __builtin_memcpy(name, data->getBytesNoCopy(), (data->getLength() < sizeof(name) - 1 ? data->getLength() : sizeof(name) - 1));
      }
      setProperty(key, value);
      printf("PANDORA BOOTSTAGE: foreground app %s\n", name);
    } else {
      printf("PANDORA BOOTSTAGE: property %s refused\n", key->getCStringNoCopy());
      result = kIOReturnUnsupported;
    }
  }
  keys->release();
  return result;
}

extern "C" void pandora_watchdog_start(void)
{
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_watchdog", &on, sizeof(on));
  if (!on) {
    printf("PANDORA WATCHDOG: off (pandora_watchdog=0)\n");
    return;
  }
  OSReturn status = OSKextLoadKextWithIdentifier("com.apple.driver.AppleARMWatchdogTimer");
  if (status != kOSReturnSuccess) {
    printf("PANDORA WATCHDOG: AppleARMWatchdogTimer load failed 0x%x\n", status);
    return;
  }
  const OSSymbol *name = OSSymbol::withCString("IOWatchdog");
  watchdogParent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
  OSSafeReleaseNULL(name);
  if (!watchdogParent || watchdogParent->getSuperClass() != IOService::metaClass ||
      watchdogParent->getClassSize() > sizeof(PandoraWatchdog)) {
    printf("PANDORA WATCHDOG: IOWatchdog class missing or unexpected (size %u, ours %lu): not registering\n",
           watchdogParent ? watchdogParent->getClassSize() : 0, sizeof(PandoraWatchdog));
    watchdogParent = nullptr;
    return;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA WATCHDOG: cannot begin class registration\n");
    return;
  }
  pandora_watchdog_class_init();
  status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA WATCHDOG: class registration failed 0x%x\n", status);
    return;
  }
  OSDictionary *matching = IOService::serviceMatching("IOPlatformExpertDevice");
  IOService *provider = matching ? IOService::waitForMatchingService(matching, 5000000000ULL) : nullptr;
  OSSafeReleaseNULL(matching);
  if (!provider) {
    printf("PANDORA WATCHDOG: no platform expert device\n");
    return;
  }
  PandoraWatchdog *watchdog = OSTypeAlloc(PandoraWatchdog);
  const char *step = !watchdog ? "alloc" : !watchdog->init() ? "init" : !watchdog->attach(provider) ? "attach" :
                     !watchdog->start(provider) ? "start" : nullptr;
  if (step) {
    printf("PANDORA WATCHDOG: %s failed\n", step);
    if (watchdog && step[0] == 's') watchdog->detach(provider);
  }
  OSSafeReleaseNULL(watchdog);
  PandoraBootStage *stage = OSTypeAlloc(PandoraBootStage);
  step = !stage ? "alloc" : !stage->init() ? "init" : !stage->attach(provider) ? "attach" :
         !stage->start(provider) ? "start" : nullptr;
  if (step) {
    printf("PANDORA BOOTSTAGE: %s failed\n", step);
    if (stage && step[0] == 's') stage->detach(provider);
  }
  OSSafeReleaseNULL(stage);
  provider->release();
}
