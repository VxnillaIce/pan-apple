// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora Touch: the main screen's fingers as an IOHIDDevice for the original IOHIDFamily of iOS 27.2.1 (24B156).
//
// The transport is osfmk/arm64/pandora_touch.c (patches/xnu-12377/pandora-touch.patch): the Synaptics S3910 over GENI SPI
// and GPI DMA, fingers found in its THP frames (k273a: 0 errors, sane coordinates). It calls pandora_touch_sink for every
// finger down, move and up, in panel pixels (1220 x 2656). This file sets that sink.
//
// As PandoraButtons (same original 207-slot IOHIDDevice, bound by build-pandora-storage.py), after PaganiInput's touchscreen
// (UniXNU-Pagani-Drivers PaganiInput, SM8750):
//   - Descriptor and report 3: PaganiInput Reports.h touchDescriptor (from UniXNU/NativeHidInput, BSD-2-Clause-Patent):
//     Digitizer / Touch Screen (13/4) application collection; ten Finger collections of Tip Switch, Confidence, Contact
//     Identifier 0..9, X and Y 0..32767; then Contact Count. Reports as PaganiInput s3910_hid_report: the active contacts
//     (flags 3) and, once, those released since the last report (flags 2, at their last position).
//   - Personality: PaganiInput's (HidEvents.h), Apple's IOHIDEventDriver on IOHIDInterface for usage 13/4 with Built-In,
//     DisplayIntegrated and DigitizerCollectionDispatch, narrowed to this Product and Transport.
//   - Screen: the loader reports a centred 1206 x 2622 rectangle of the panel (build-image.py --screen, k272z), so a panel
//     pixel maps to x - 7, y - 17 there, then to 0..32767. Since k297 the display pipes scale that rectangle to the whole
//     panel (pandora_dpu_filled): a panel pixel then maps over the whole panel to 0..32767.
// Edge-origin marks (system swipes from the edges): the personality names PandoraTouchDriver (PandoraTouchDriver.cpp),
// a subclass of the original IOHIDEventDriver that adds kIOHIDDigitizerEventFromEdgeTip; Apple's IOHIDEventDriver if it
// could not be registered (or pandora_touch_edge=0).
//
// Boot-arg pandora_touch_hid: 0 publishes nothing (the transport then only logs fingers). Default 1.

#include <IOKit/hid/IOHIDDevice.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOCatalogue.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSUnserialize.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

static_assert(sizeof(IOHIDDevice) == 0xd0, "Public IOHIDDevice layout must match the original 24B156 instance size");

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_touch_class_init(void) __asm__("__GLOBAL__sub_I_PandoraTouch.cpp");
extern "C" void pandora_touch_hid_start(void);
extern "C" bool pandora_touch_driver_register(void);  // PandoraTouchDriver.cpp
// osfmk/arm64/pandora_touch.c
extern "C" void (*volatile pandora_touch_sink)(int finger, int down, int x, int y);
// k297 (pandora-dpu-fill.patch, pexpert/arm/pe_serial.c): 1 once the display pipes scale the screen to the whole panel;
// a panel pixel then maps to the screen over the whole panel, not offset by the centred rectangle.
extern "C" volatile int pandora_dpu_filled;

namespace {
constexpr unsigned kContacts = 10;
constexpr int kPanelW = 1220, kPanelH = 2656, kScreenW = 1206, kScreenH = 2622;
constexpr int kOffsetX = (kPanelW - kScreenW) / 2, kOffsetY = (kPanelH - kScreenH) / 2;
constexpr unsigned kReportBytes = 62;

#define FINGER \
    9, 0x22, 0xa1, 2, 9, 0x42, 0x15, 0, 0x25, 1, 0x75, 1, 0x95, 1, 0x81, 2, 9, 0x47, 0x81, 2, 0x75, 6, 0x95, 1, 0x81, 3, \
    9, 0x51, 0x75, 8, 0x95, 1, 0x15, 0, 0x25, 9, 0x81, 2, 5, 1, 9, 0x30, 0x15, 0, 0x26, 0xff, 0x7f, 0x75, 16, 0x95, 1, \
    0x81, 2, 9, 0x31, 0x81, 2, 5, 0x0d, 0xc0,
// PaganiInput Reports.h touchDescriptor, unchanged.
const uint8_t touchDescriptor[] = {5, 0x0d, 9, 4, 0xa1, 1, 0x85, 3,
    FINGER FINGER FINGER FINGER FINGER FINGER FINGER FINGER FINGER FINGER
    9, 0x54, 0x75, 8, 0x95, 1, 0x15, 0, 0x25, 10, 0x81, 2, 0xc0};
#undef FINGER

// PaganiInput HidEvents.h personality, matched to this device only.
// IOClass %s: PandoraTouchDriver or IOHIDEventDriver.
const char personalityXml[] =
    "<array><dict>"
    "<key>IOClass</key><string>%s</string>"
    "<key>IOProviderClass</key><string>IOHIDInterface</string>"
    "<key>CFBundleIdentifier</key><string>com.apple.iokit.IOHIDFamily</string>"
    "<key>HIDDefaultBehavior</key><string></string>"
    "<key>Transport</key><string>SPI</string>"
    "<key>IOPropertyMatch</key><dict><key>Product</key><string>Pandora touch</string></dict>"
    "<key>DeviceUsagePairs</key><array><dict>"
    "<key>DeviceUsagePage</key><integer>13</integer>"
    "<key>DeviceUsage</key><integer>4</integer></dict></array>"
    "<key>PrimaryUsagePage</key><integer>13</integer>"
    "<key>PrimaryUsage</key><integer>4</integer>"
    "<key>Built-In</key><true/>"
    "<key>DisplayIntegrated</key><true/>"
    "<key>DigitizerCollectionDispatch</key><true/>"
    "</dict></array>";

bool installPersonality(const char *driver) {
  char xml[sizeof personalityXml + 32];
  snprintf(xml, sizeof xml, personalityXml, driver);
  OSObject *object = OSUnserializeXML(xml);
  OSArray *personalities = OSDynamicCast(OSArray, object);
  const bool ok = personalities && gIOCatalogue && gIOCatalogue->addDrivers(personalities, false);
  OSSafeReleaseNULL(object);
  return ok;
}

struct Contact {
  bool active;
  uint16_t x, y;  // 0..32767
};

uint16_t scale(int panel, int offset, int size) {
  int v = panel - offset;
  v = v < 0 ? 0 : (v > size - 1 ? size - 1 : v);
  return (uint16_t)((int64_t)v * 32767 / (size - 1));
}
}  // namespace

class PandoraTouch : public IOHIDDevice {
  OSDeclareDefaultStructors(PandoraTouch)

  IOLock *lock;
  Contact current[kContacts], previous[kContacts];
  uint32_t reports, failures, logged;

  IOReturn sendFrame() {
    uint8_t report[kReportBytes] = {};
    report[0] = 3;
    unsigned count = 0;
    for (unsigned id = 0; id < kContacts; ++id) {
      const Contact &c = current[id], &p = previous[id];
      if (!c.active && !p.active) continue;
      const Contact &at = c.active ? c : p;
      uint8_t *r = report + 1 + 6 * count++;
      r[0] = c.active ? 3 : 2;
      r[1] = (uint8_t)id;
      r[2] = (uint8_t)at.x;
      r[3] = (uint8_t)(at.x >> 8);
      r[4] = (uint8_t)at.y;
      r[5] = (uint8_t)(at.y >> 8);
    }
    report[kReportBytes - 1] = (uint8_t)count;
    IOBufferMemoryDescriptor *buffer = IOBufferMemoryDescriptor::withBytes(report, sizeof report, kIODirectionNone);
    const IOReturn rc = buffer ? handleReport(buffer, kIOHIDReportTypeInput, 0) : kIOReturnNoMemory;
    OSSafeReleaseNULL(buffer);
    if (rc == kIOReturnSuccess) {
      ++reports;
      __builtin_memcpy(previous, current, sizeof previous);
    } else if ((failures++ % 100u) == 0) {
      printf("PANDORA TOUCH HID: handleReport %#x (%u failures)\n", rc, failures);
    }
    return rc;
  }

 public:
  static PandoraTouch *active;

  // pandora_touch_sink: the transport's thread, one call per finger change.
  static void sink(int finger, int down, int x, int y) {
    PandoraTouch *self = active;
    if (!self || finger < 0 || finger >= (int)kContacts) return;
    IOLockLock(self->lock);
    Contact &c = self->current[finger];
    const bool was = c.active;
    c.active = down != 0;
    if (down) {
      if (pandora_dpu_filled) {
        c.x = scale(x, 0, kPanelW);
        c.y = scale(y, 0, kPanelH);
      } else {
        c.x = scale(x, kOffsetX, kScreenW);
        c.y = scale(y, kOffsetY, kScreenH);
      }
    }
    const IOReturn rc = self->sendFrame();
    if (was != c.active && self->logged < 200) {
      self->logged++;
      printf("PANDORA TOUCH HID: finger %d %s panel %d,%d -> %u,%u, handleReport %#x, %u reports\n", finger,
             down ? "down" : "up", x, y, c.x, c.y, rc, self->reports);
    }
    IOLockUnlock(self->lock);
  }

  OSString *newTransportString() const override { return OSString::withCString("SPI"); }
  OSString *newProductString() const override { return OSString::withCString("Pandora touch"); }
  IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
    if (!out) return kIOReturnBadArgument;
    *out = IOBufferMemoryDescriptor::withBytes(touchDescriptor, sizeof touchDescriptor, kIODirectionNone);
    return *out ? kIOReturnSuccess : kIOReturnNoMemory;
  }
  bool start(IOService *provider) override {
    lock = IOLockAlloc();
    if (!lock) return false;
    setProperty("HIDDefaultBehavior", true);
    setProperty("Built-In", true);
    setProperty("DisplayIntegrated", true);
    setProperty("DigitizerCollectionDispatch", true);
    if (!IOHIDDevice::start(provider)) {
      printf("PANDORA TOUCH HID: IOHIDDevice start failed\n");
      return false;
    }
    active = this;
    pandora_touch_sink = sink;
    printf("PANDORA TOUCH HID: started (IOHIDDevice, %u-byte descriptor, screen %dx%d at +%d,+%d of the panel)\n",
           (unsigned)sizeof touchDescriptor, kScreenW, kScreenH, kOffsetX, kOffsetY);
    return true;
  }
  void stop(IOService *provider) override {
    pandora_touch_sink = nullptr;
    if (lock) {
      IOLockLock(lock);
      for (Contact &c : current) c.active = false;
      sendFrame();  // release every finger
      active = nullptr;
      IOLockUnlock(lock);
    }
    IOHIDDevice::stop(provider);
  }
  void free() override {
    if (lock) IOLockFree(lock);
    lock = nullptr;
    IOHIDDevice::free();
  }
};

PandoraTouch *PandoraTouch::active;

OSDefineMetaClassAndStructors(PandoraTouch, IOHIDDevice)

// After pandora_buttons_start (which loads IOHIDFamily) and pandora_touch_init (the transport thread).
extern "C" void pandora_touch_hid_start(void)
{
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_touch_hid", &on, sizeof(on));
  if (!on) {
    printf("PANDORA TOUCH HID: off (pandora_touch_hid=0)\n");
    return;
  }
  OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOHIDFamily");
  if (status != kOSReturnSuccess) {
    printf("PANDORA TOUCH HID: IOHIDFamily load failed 0x%x\n", status);
    return;
  }
  const OSSymbol *name = OSSymbol::withCString("IOHIDDevice");
  const OSMetaClass *parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
  OSSafeReleaseNULL(name);
  if (parent != &IOHIDDevice::gMetaClass || parent->getClassSize() != sizeof(IOHIDDevice)) {
    printf("PANDORA TOUCH HID: original IOHIDDevice %p size %u, bound %p size %lu: not registering\n", parent,
           parent ? parent->getClassSize() : 0, &IOHIDDevice::gMetaClass, sizeof(IOHIDDevice));
    return;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA TOUCH HID: cannot begin class registration\n");
    return;
  }
  pandora_touch_class_init();
  status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA TOUCH HID: class registration failed 0x%x\n", status);
    return;
  }
  const char *driver = pandora_touch_driver_register() ? "PandoraTouchDriver" : "IOHIDEventDriver";
  if (!installPersonality(driver)) {
    printf("PANDORA TOUCH HID: %s personality not added\n", driver);
    return;
  }
  printf("PANDORA TOUCH HID: personality %s\n", driver);
  IOService *provider = IOService::getResourceService();
  PandoraTouch *touch = OSTypeAlloc(PandoraTouch);
  const char *step = !provider ? "provider" : !touch ? "alloc" : !touch->init() ? "init" :
                     !touch->attach(provider) ? "attach" : !touch->start(provider) ? "start" : nullptr;
  if (step) {
    printf("PANDORA TOUCH HID: %s failed\n", step);
    if (touch && step[0] == 's') touch->detach(provider);
  }
  OSSafeReleaseNULL(touch);
}
