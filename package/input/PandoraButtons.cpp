// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora Buttons: Power, Volume Up and Volume Down as an IOHIDDevice for the original IOHIDFamily of iOS 27.2.1 (24B156).
//
// UniXNU input method (docs/porting/input.md), as PaganiInput (UniXNU-Pagani-Drivers, SM8750) and ShengHidInput:
//   - A subclass of the original prelinked IOHIDDevice, compiled against the public IOHIDDevice.h of the pinned
//     IOHIDFamily-2238.120.5 (its 39 IOHIDDevice virtuals carry the original diversities of the 24B156 vtable, checked by
//     build-pandora-storage.py against package/input/hid-device-24B156.json). Apple's own report parser, IOHIDInterface and
//     IOHIDEventDriver turn its reports into keyboard events; nothing of IOHIDFamily is replaced.
//   - Report descriptor and report 2 layout: PaganiInput's buttons descriptor (Reports.h, from UniXNU/NativeHidInput,
//     BSD-2-Clause-Patent). Keyboard application collection (1/6: matches IOHIDEventDriver's "HID Keyboard Driver"
//     personality), report 2 = Consumer Menu/Power/Volume Increment/Volume Decrement in bits 0..3 and Telephony Ring Select
//     in bit 4. This phone has no ring/silent switch: bit 4 is held at 1 (ring), so the system never goes silent.
//   - Debounce as PaganiInput Buttons.h: a key changes after its raw level held for its stable time (PON 16 ms, GPIO 32 ms),
//     and a PON key is not pressed again within 32 ms of its release. 8 ms poll.
//
// Hardware (our iOS 16 drivers for this phone, xnu/patches 0128/0130; proven on this phone: arbiter version 0x80000001,
// 2048 bus-0 APIDs, PON PPID 0x013 -> APID 465 owned by EE 0, type 0x1 subtype 0x9, RT idle 0x10; gpio101 ctl 0x3 io 0x1):
//   - PMK8850 (SID 0) pon_hlos@1300, RT_STS 0x1310: bit 7 Power, bit 6 RESIN = Volume Down. Read through the SPMI PMIC
//     arbiter v8 observer channel of EE 0 (0x0c4c0000 + 0x20 * APID; CMD, STATUS +8, RDATA0 +0x18). APID from the
//     chnl_map table (0x0c403000 + 4n, PPID bits 0-12) and the bus-0 owner table (0x0c42a000 + 4n, owner bits 0-2).
//   - Volume Up: gpio-keys on TLMM GPIO 101, active low, GPIO_IN_OUT bit 0 at 0x0f100000 + 0x1000 * 101 + 4
//     (0x0f065000, the DT base, hangs the bus).
//   - Read only: the only stores are observer EXT_READL commands. No PMIC or pin configuration is written.
//
// Matching: IOHIDEventDriver is a class of the prelinked IOHIDFamily, but its personalities ("HID Keyboard Driver") live in
// the codeless bundle com.apple.iokit.IOHIDEventDriver, which the prelinked kernel does not carry (its prelink entry has
// sentinel executable addresses that XnuPrelink's codeless check refuses). As PaganiInput does for its touchscreen, the
// driver adds that personality to the IOCatalogue before it starts: Apple's IOHIDEventDriver on IOHIDInterface with
// HIDDefaultBehavior and DeviceUsagePairs 1/6, narrowed by IOPropertyMatch to this device's Product and Transport.
//
// Boot-arg pandora_buttons: 0 publishes nothing; bit 0 PMIC keys (Power, Volume Down), bit 1 Volume Up. Default 3.

#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOCatalogue.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/clock.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSUnserialize.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

static_assert(sizeof(IOHIDDevice) == 0xd0, "Public IOHIDDevice layout must match the original 24B156 instance size");

extern kmod_info_t g_kernel_kmod_info;
extern "C" vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern "C" void pandora_buttons_class_init(void) __asm__("__GLOBAL__sub_I_PandoraButtons.cpp");
extern "C" void pandora_buttons_start(void);

namespace {
constexpr uint32_t kSpmiCore = 0x0c400000u;      // FEATURES +4: bus 0 APID count (13 bits)
constexpr uint32_t kSpmiMap = 0x0c403000u;       // APID -> PPID
constexpr uint32_t kSpmiOwner = 0x0c42a000u;     // bus 0 APID owner
constexpr uint32_t kSpmiObserver = 0x0c4c0000u;  // EE 0 observer channels, 0x20 each
constexpr uint32_t kTlmmGpio101 = 0x0f165000u;   // 0x0f100000 + 0x1000 * 101
constexpr uint32_t kMaxApids = 8192u;
constexpr uint16_t kPonPpid = 0x013u;            // SID 0, 0x13xx
constexpr uint16_t kNoApid = 0xffffu;
constexpr uint8_t kPonRtSts = 0x10u, kPonPower = 0x80u, kPonResin = 0x40u;

enum : uint8_t {
  KEY_POWER = 2, KEY_VOLUME_UP = 4, KEY_VOLUME_DOWN = 8, REPORT_RING = 16,
  KEYS_PON = KEY_POWER | KEY_VOLUME_DOWN, KEYS_ALL = KEYS_PON | KEY_VOLUME_UP,
};
enum : unsigned { POLL_MS = 8, PON_STABLE_MS = 16, PON_RELOCK_MS = 32, GPIO_STABLE_MS = 32 };

// PaganiInput Reports.h buttons descriptor, unchanged.
const uint8_t buttonsDescriptor[] = {
    5, 1, 9, 6, 0xa1, 1, 0x85, 1, 5, 7, 0x19, 0xe0, 0x29, 0xe7, 0x15, 0, 0x25, 1,
    0x75, 1, 0x95, 8, 0x81, 2, 0x75, 8, 0x95, 1, 0x81, 3, 0x19, 0, 0x29, 0x65,
    0x15, 0, 0x25, 0x65, 0x75, 8, 0x95, 6, 0x81, 0,
    0x85, 2, 5, 0x0c, 9, 0x40, 9, 0x30, 9, 0xe9, 9, 0xea, 0x15, 0, 0x25, 1,
    0x75, 1, 0x95, 4, 0x81, 2, 5, 0x0b, 9, 0x2e, 0x95, 1, 0x81, 2, 0x75, 3, 0x81, 3, 0xc0};

// Apple's "HID Keyboard Driver" personality (com.apple.iokit.IOHIDEventDriver, 24B156), matched to this device only.
const char personalityXml[] =
    "<array><dict>"
    "<key>IOClass</key><string>IOHIDEventDriver</string>"
    "<key>IOProviderClass</key><string>IOHIDInterface</string>"
    "<key>CFBundleIdentifier</key><string>com.apple.iokit.IOHIDFamily</string>"
    "<key>HIDDefaultBehavior</key><string></string>"
    "<key>Transport</key><string>SPMI</string>"
    "<key>IOPropertyMatch</key><dict><key>Product</key><string>Pandora buttons</string></dict>"
    "<key>DeviceUsagePairs</key><array><dict>"
    "<key>DeviceUsagePage</key><integer>1</integer>"
    "<key>DeviceUsage</key><integer>6</integer></dict></array>"
    "</dict></array>";

bool installPersonality() {
  OSObject *object = OSUnserializeXML(personalityXml);
  OSArray *personalities = OSDynamicCast(OSArray, object);
  const bool ok = personalities && gIOCatalogue && gIOCatalogue->addDrivers(personalities, false);
  OSSafeReleaseNULL(object);
  return ok;
}

inline uint32_t rd32(vm_offset_t base, uint32_t off) { return *(volatile uint32_t *)(base + off); }
uint64_t nowMs() {
  uint64_t ns = 0;
  absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
  return ns / 1000000u;
}
}  // namespace

class PandoraButtons : public IOHIDDevice {
  OSDeclareDefaultStructors(PandoraButtons)

  IOWorkLoop *loop;
  IOTimerEventSource *timer;
  bool timerAdded;
  bool running;
  uint32_t mask;
  vm_offset_t observer, tlmm;
  uint16_t ponApid;
  uint32_t lastStatus;
  // Debounce state by key bit number 1..3.
  uint8_t candidate, stable, seen;
  uint64_t since[4], until[4];
  uint8_t lastReport;
  uint32_t polls, reports, readErrors, treeDumps;

  // Diagnostic (k272x): the service plane below this device, to see whether backboardd opened the IOHIDEventDriver
  // service (its user clients carry IOUserClientCreator) and what the driver published.
  static uint32_t number(IORegistryEntry *entry, const char *key) {
    OSNumber *value = OSDynamicCast(OSNumber, entry->getProperty(key));
    return value ? value->unsigned32BitValue() : 0xffffffffu;
  }
  static void dumpEntry(IORegistryEntry *entry, unsigned depth) {
    if (depth > 5) return;
    OSString *creator = OSDynamicCast(OSString, entry->getProperty("IOUserClientCreator"));
    OSArray *pairs = OSDynamicCast(OSArray, entry->getProperty("DeviceUsagePairs"));
    printf("PANDORA BUTTONS: tree %u %s 0x%llx usage %#x/%#x pairs %u creator %s\n", depth,
           entry->getMetaClass()->getClassName(), entry->getRegistryEntryID(), number(entry, "PrimaryUsagePage"),
           number(entry, "PrimaryUsage"), pairs ? pairs->getCount() : 0, creator ? creator->getCStringNoCopy() : "-");
    OSIterator *children = entry->getChildIterator(gIOServicePlane);
    if (!children) return;
    while (OSObject *child = children->getNextObject()) {
      IORegistryEntry *next = OSDynamicCast(IORegistryEntry, child);
      if (next) dumpEntry(next, depth + 1);
    }
    children->release();
  }
  void dumpTree(const char *why) {
    printf("PANDORA BUTTONS: tree dump %u (%s, %u reports)\n", ++treeDumps, why, reports);
    dumpEntry(this, 0);
  }

  bool spmiRead(uint16_t apid, uint8_t reg, uint8_t *out) {
    if (apid == kNoApid || !observer) return false;
    const uint32_t off = 0x20u * apid;
    __asm__ volatile("dmb oshst" ::: "memory");
    *(volatile uint32_t *)(observer + off) = (1u << 27) | ((uint32_t)reg << 4);  // EXT_READL, 1 byte
    __asm__ volatile("dsb osh" ::: "memory");
    for (unsigned i = 0; i < 1000; ++i) {
      lastStatus = rd32(observer, off + 0x08u);
      if (lastStatus & 1u) {
        if (lastStatus & 0x0eu) return false;
        *out = (uint8_t)rd32(observer, off + 0x18u);
        return true;
      }
      IODelay(1);
    }
    return false;
  }

  bool setupHardware() {
    if (mask & 1u) {
      vm_offset_t core = ml_io_map(kSpmiCore, 0x1000), map = ml_io_map(kSpmiMap, 0x8000);
      vm_offset_t own = ml_io_map(kSpmiOwner, 0x8000);
      observer = ml_io_map(kSpmiObserver, 0x40000);
      if (!core || !map || !own || !observer) {
        printf("PANDORA BUTTONS: SPMI mapping failed\n");
        observer = 0;
      } else {
        const uint32_t version = rd32(core, 0), count = rd32(core, 4) & 0x1fffu;
        printf("PANDORA BUTTONS: SPMI arbiter version %#x, bus 0 APIDs %u\n", version, count);
        if (version >= 0x80000000u && count && count <= kMaxApids) {
          unsigned owner = 7;
          for (uint32_t i = 0; i < count; ++i) {
            const uint32_t entry = rd32(map, 4u * i);
            if (!entry || (entry & 0x1fffu) != kPonPpid) continue;
            const unsigned o = rd32(own, 4u * i) & 7u;
            if (ponApid == kNoApid || o == 0) {
              ponApid = (uint16_t)i;
              owner = o;
            }
          }
          uint8_t type = 0, subtype = 0, rt = 0;
          const bool ok = spmiRead(ponApid, 0x04, &type) && spmiRead(ponApid, 0x05, &subtype) &&
                          spmiRead(ponApid, kPonRtSts, &rt);
          printf("PANDORA BUTTONS: PON PPID 0x013 -> APID %u (owner ee%u) read %d type %#x subtype %#x rt %#x status %#x\n",
                 ponApid, owner, ok, type, subtype, rt, lastStatus);
          // PON GEN3 HLOS (type 1, subtype 9) owned by EE 0, as recorded on this phone.
          if (!ok || owner != 0 || type != 1 || subtype != 9) ponApid = kNoApid;
        } else {
          printf("PANDORA BUTTONS: not an SPMI arbiter v8; Power and Volume Down withheld\n");
        }
      }
    }
    if (mask & 2u) {
      tlmm = ml_io_map(kTlmmGpio101, 0x1000);
      if (tlmm) {
        const uint32_t ctl = rd32(tlmm, 0), io = rd32(tlmm, 4);
        printf("PANDORA BUTTONS: gpio101 ctl %#x io %#x\n", ctl, io);
        // A GPIO input: FUNC (bits 2-5) 0 and OE (bit 9) off. The pull is only logged (the board pulls the line up).
        if ((ctl & 0x3cu) || (ctl & 0x200u)) {
          printf("PANDORA BUTTONS: gpio101 is not a GPIO input; Volume Up withheld\n");
          tlmm = 0;
        }
      }
    }
    printf("PANDORA BUTTONS: Power %d, Volume Down %d, Volume Up %d\n", ponApid != kNoApid, ponApid != kNoApid, tlmm != 0);
    return ponApid != kNoApid || tlmm;
  }

  static unsigned stableMs(unsigned bit) { return ((1u << bit) & KEYS_PON) ? PON_STABLE_MS : GPIO_STABLE_MS; }

  // PaganiInput pagani_buttons_filter: per-key stable state on both edges; keys outside `valid` are released at once.
  uint8_t filter(uint8_t valid, uint8_t raw, uint64_t ms) {
    for (unsigned bit = 1; bit <= 3; ++bit) {
      const uint8_t key = (uint8_t)(1u << bit), level = raw & key;
      if (!(valid & key)) {
        stable &= (uint8_t)~key;
        seen &= (uint8_t)~key;
        continue;
      }
      if (!(seen & key) || (candidate & key) != level || ms < since[bit]) {
        seen |= key;
        candidate = (uint8_t)((candidate & ~key) | level);
        since[bit] = ms;
        continue;
      }
      if (ms - since[bit] < stableMs(bit) || (stable & key) == level) continue;
      if (level) {
        if (ms < until[bit]) continue;
        stable |= key;
      } else {
        stable &= (uint8_t)~key;
        until[bit] = (key & KEYS_PON) ? ms + PON_RELOCK_MS : 0;
      }
    }
    return stable;
  }

  IOReturn send(uint8_t report) {
    uint8_t bytes[2] = {2, report};
    IOBufferMemoryDescriptor *buffer = IOBufferMemoryDescriptor::withBytes(bytes, sizeof bytes, kIODirectionNone);
    const IOReturn rc = buffer ? handleReport(buffer, kIOHIDReportTypeInput, 0) : kIOReturnNoMemory;
    OSSafeReleaseNULL(buffer);
    if (rc == kIOReturnSuccess) ++reports;
    return rc;
  }

  void poll() {
    const uint64_t ms = nowMs();
    uint8_t pon = 0;
    const bool ponOk = spmiRead(ponApid, kPonRtSts, &pon);
    if (ponApid != kNoApid && !ponOk && (readErrors++ % 250u) == 0)
      printf("PANDORA BUTTONS: PON read error %u, status %#x\n", readErrors, lastStatus);
    const bool up = tlmm && !(rd32(tlmm, 4) & 1u);
    const uint8_t valid = (uint8_t)((ponOk ? KEYS_PON : 0) | (tlmm ? KEY_VOLUME_UP : 0));
    const uint8_t raw = (uint8_t)(((pon & kPonPower) ? KEY_POWER : 0) | ((pon & kPonResin) ? KEY_VOLUME_DOWN : 0) |
                                  (up ? KEY_VOLUME_UP : 0));
    const uint8_t report = (uint8_t)((filter(valid, raw, ms) & KEYS_ALL) | REPORT_RING);
    if (report != lastReport) {
      const IOReturn rc = send(report);
      printf("PANDORA BUTTONS: power %d volume-up %d volume-down %d (pon %#x) -> report %#x handleReport %#x, %u sent\n",
             !!(report & KEY_POWER), !!(report & KEY_VOLUME_UP), !!(report & KEY_VOLUME_DOWN), pon, report, rc, reports);
      if (rc == kIOReturnSuccess) lastReport = report;
      if ((report & KEYS_ALL) && treeDumps < 7) dumpTree("key down");
    }
    if (polls == 5625u || polls == 11250u || polls == 22500u)  // 45 s, 90 s, 180 s
      dumpTree("timer");
    if (++polls == 3750u || polls % 37500u == 0)  // after 30 s, then every 5 min
      printf("PANDORA BUTTONS: %u polls, %u reports, %u read errors\n", polls, reports, readErrors);
  }

  static void tick(OSObject *owner, IOTimerEventSource *) {
    PandoraButtons *self = static_cast<PandoraButtons *>(owner);
    if (!__atomic_load_n(&self->running, __ATOMIC_ACQUIRE)) return;
    self->poll();
    self->timer->setTimeoutMS(POLL_MS);
  }

  void cleanup() {
    __atomic_store_n(&running, false, __ATOMIC_RELEASE);
    if (timer) {
      timer->cancelTimeout();
      if (timerAdded) loop->removeEventSource(timer);
    }
    timerAdded = false;
    OSSafeReleaseNULL(timer);
    OSSafeReleaseNULL(loop);
  }

 public:
  void configure(uint32_t sources) {
    mask = sources;
    ponApid = kNoApid;
    lastReport = 0xff;
  }
  IOWorkLoop *getWorkLoop() const override { return loop; }
  OSString *newTransportString() const override { return OSString::withCString("SPMI"); }
  OSString *newProductString() const override { return OSString::withCString("Pandora buttons"); }
  IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
    if (!out) return kIOReturnBadArgument;
    *out = IOBufferMemoryDescriptor::withBytes(buttonsDescriptor, sizeof buttonsDescriptor, kIODirectionNone);
    return *out ? kIOReturnSuccess : kIOReturnNoMemory;
  }
  bool start(IOService *provider) override {
    if (!setupHardware()) {
      printf("PANDORA BUTTONS: no readable key\n");
      return false;
    }
    loop = IOWorkLoop::workLoop();
    if (!loop) return false;
    setProperty("HIDDefaultBehavior", true);
    setProperty("Built-In", true);
    if (!IOHIDDevice::start(provider)) {
      printf("PANDORA BUTTONS: IOHIDDevice start failed\n");
      cleanup();
      return false;
    }
    timer = IOTimerEventSource::timerEventSource(this, tick);
    timerAdded = timer && loop->addEventSource(timer) == kIOReturnSuccess;
    if (!timerAdded) {
      printf("PANDORA BUTTONS: timer failed\n");
      IOHIDDevice::stop(provider);
      cleanup();
      return false;
    }
    __atomic_store_n(&running, true, __ATOMIC_RELEASE);
    timer->setTimeoutMS(1);
    printf("PANDORA BUTTONS: started (IOHIDDevice, %u-byte descriptor, %u ms poll)\n",
           (unsigned)sizeof buttonsDescriptor, (unsigned)POLL_MS);
    return true;
  }
  void stop(IOService *provider) override {
    __atomic_store_n(&running, false, __ATOMIC_RELEASE);
    if (timer) timer->cancelTimeout();
    send(REPORT_RING);  // release every key; the ring level stays
    IOHIDDevice::stop(provider);
    cleanup();
  }
  void free() override {
    cleanup();
    IOHIDDevice::free();
  }
};

OSDefineMetaClassAndStructors(PandoraButtons, IOHIDDevice)

extern "C" void pandora_buttons_start(void)
{
  uint32_t sources = 3;
  PE_parse_boot_argn("pandora_buttons", &sources, sizeof(sources));
  if (!(sources & 3u)) {
    printf("PANDORA BUTTONS: off (pandora_buttons=0)\n");
    return;
  }
  OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");
  if (status != kOSReturnSuccess) {
    printf("PANDORA BUTTONS: IOHIDFamily load failed 0x%x\n", status);
    return;
  }
  // The original class this file is bound to: same metaclass object and instance size.
  const OSSymbol *name = OSSymbol::withCString("IOHIDDevice");
  const OSMetaClass *parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
  OSSafeReleaseNULL(name);
  if (parent != &IOHIDDevice::gMetaClass || parent->getClassSize() != sizeof(IOHIDDevice)) {
    printf("PANDORA BUTTONS: original IOHIDDevice %p size %u, bound %p size %lu: not registering\n", parent,
           parent ? parent->getClassSize() : 0, &IOHIDDevice::gMetaClass, sizeof(IOHIDDevice));
    return;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA BUTTONS: cannot begin class registration\n");
    return;
  }
  pandora_buttons_class_init();
  status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA BUTTONS: class registration failed 0x%x\n", status);
    return;
  }
  if (!installPersonality()) {
    printf("PANDORA BUTTONS: IOHIDEventDriver personality not added\n");
    return;
  }
  IOService *provider = IOService::getResourceService();
  PandoraButtons *buttons = OSTypeAlloc(PandoraButtons);
  if (buttons) buttons->configure(sources);
  const char *step = !provider ? "provider" : !buttons ? "alloc" : !buttons->init() ? "init" :
                     !buttons->attach(provider) ? "attach" : !buttons->start(provider) ? "start" : nullptr;
  if (step) {
    printf("PANDORA BUTTONS: %s failed\n", step);
    if (buttons && step[0] == 's') buttons->detach(provider);
  }
  OSSafeReleaseNULL(buttons);
}
