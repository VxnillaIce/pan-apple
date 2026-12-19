// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora Touch Driver: Apple's IOHIDEventDriver for the Pandora touch device, plus the edge-origin mark.
//
// UIKit derives a touch's edge type from kIOHIDDigitizerEventFromEdgeTip (_UIEventHIDTouchEdgeTypeForHIDEvent); without
// it there is no home or app-switcher gesture (iOS 16 patch 0071 on this phone). Apple's touch firmware sets it; the
// original IOHIDEventDriver (IOHIDFamily-2238.120.5) never derives it from report data. So, as PaganiInput HidEvents.h and
// ShengHidInput mark it at dispatch, this subclass of the original prelinked IOHIDEventDriver overrides only
// dispatchEvent: a contact that went down within kEdge of a screen edge carries FromEdgeTip until it lifts (also after
// it moves inward), and so does its collection event; then the original IOHIDEventDriver::dispatchEvent runs.
//
// PaganiInput swaps the driver's vtable pointer to a copied table; with pointer authentication enforced on this phone
// that would fail, so this is a compiled subclass instead (UniXNU method, as PandoraTouch on IOHIDDevice). Its 220-slot
// vtable is checked by build-pandora-storage.py against package/input/hid-event-driver-24B156.json (every entry signed
// with the original diversity of its slot); IOHIDEvent's getType/getIntegerValue/setIntegerValue/getFixedValue are slots
// 18/23/24/25 there, each with the diversity of its mangled name, and _children is at +0x18 (gen-hid-event-driver).
//
// Registered by pandora_touch_driver_register (from pandora_touch_hid_start); PandoraTouch's personality then names it as
// IOClass. Boot-arg pandora_touch_edge=0 keeps Apple's IOHIDEventDriver (no marks).

#include <IOKit/hid/IOHIDEventDriver.h>
#include <IOKit/hid/IOHIDEvent.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

static_assert(sizeof(IOHIDEventDriver) == 0x108, "Public IOHIDEventDriver layout must match the original 24B156 instance size");
static_assert(sizeof(IOHIDEvent) == 0x50, "Public IOHIDEvent layout must match the original 24B156 instance size");
static_assert(kIOHIDEventTypeDigitizer == 11 && kIOHIDEventFieldDigitizerX == 0xb0000 && kIOHIDEventFieldDigitizerY == 0xb0001 &&
              kIOHIDEventFieldDigitizerIndex == 0xb0005 && kIOHIDEventFieldDigitizerEventMask == 0xb0007 &&
              kIOHIDEventFieldDigitizerTouch == 0xb0009 && kIOHIDDigitizerEventTouch == 2 &&
              kIOHIDDigitizerEventFromEdgeTip == 0x800, "Digitizer fields as PaganiInput HidEvents.h");

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_touch_driver_class_init(void) __asm__("__GLOBAL__sub_I_PandoraTouchDriver.cpp");
extern "C" bool pandora_touch_driver_register(void);

namespace {
// 48 panel pixels (~3 mm, iOS 16 patch 0071) of the 1206 x 2622 screen, in the event's 0..1 fixed-point coordinates.
constexpr int32_t kEdgeX = 48 * 65536 / 1206, kEdgeY = 48 * 65536 / 2622;
constexpr unsigned kContacts = 16;
constexpr size_t kChildrenOffset = 0x18;  // IOHIDEvent::_children (appendChild, 24B156)

bool fromEdge[kContacts];
uint32_t edgeContacts, logged;

OSArray *children(IOHIDEvent *event) {
  return OSDynamicCast(OSArray, *reinterpret_cast<OSObject **>(reinterpret_cast<uint8_t *>(event) + kChildrenOffset));
}

// One finger: remember on touch-down whether it began at an edge, mark it while it lasts, forget it on lift.
bool mark(IOHIDEvent *event) {
  if (!event || event->getType() != kIOHIDEventTypeDigitizer) return false;
  const uint32_t id = (uint32_t)event->getIntegerValue(kIOHIDEventFieldDigitizerIndex);
  if (id >= kContacts) return false;
  const uint32_t mask = (uint32_t)event->getIntegerValue(kIOHIDEventFieldDigitizerEventMask);
  const bool down = event->getIntegerValue(kIOHIDEventFieldDigitizerTouch) != 0;
  const bool changed = (mask & kIOHIDDigitizerEventTouch) != 0;
  if (changed && down) {
    const int32_t x = event->getFixedValue(kIOHIDEventFieldDigitizerX);
    const int32_t y = event->getFixedValue(kIOHIDEventFieldDigitizerY);
    fromEdge[id] = x < kEdgeX || x > 65536 - kEdgeX || y < kEdgeY || y > 65536 - kEdgeY;
    if (fromEdge[id]) {
      ++edgeContacts;
      if (logged < 100) {
        logged++;
        printf("PANDORA TOUCH EDGE: contact %u starts at the edge, x %d y %d (of 65536), %u edge contacts\n", id, x, y,
               edgeContacts);
      }
    }
  }
  const bool edge = fromEdge[id];
  if (edge) event->setIntegerValue(kIOHIDEventFieldDigitizerEventMask, (SInt32)(mask | kIOHIDDigitizerEventFromEdgeTip));
  if (changed && !down) fromEdge[id] = false;
  return edge;
}
}  // namespace

class PandoraTouchDriver : public IOHIDEventDriver {
  OSDeclareDefaultStructors(PandoraTouchDriver)

 public:
  void dispatchEvent(IOHIDEvent *event, IOOptionBits options) override {
    if (event && event->getType() == kIOHIDEventTypeDigitizer) {
      bool edge = false;
      if (OSArray *list = children(event)) {
        for (unsigned i = 0; i < list->getCount(); ++i) {
          // By name: OSDynamicCast would import IOHIDEvent::gMetaClass, which nothing binds.
          OSObject *child = list->getObject(i);
          if (child && child->metaCast("IOHIDEvent")) edge |= mark(static_cast<IOHIDEvent *>(child));
        }
      } else {
        edge = mark(event);
      }
      if (edge) {
        const uint32_t mask = (uint32_t)event->getIntegerValue(kIOHIDEventFieldDigitizerEventMask);
        event->setIntegerValue(kIOHIDEventFieldDigitizerEventMask, (SInt32)(mask | kIOHIDDigitizerEventFromEdgeTip));
      }
    }
    IOHIDEventDriver::dispatchEvent(event, options);
  }
};

OSDefineMetaClassAndStructors(PandoraTouchDriver, IOHIDEventDriver)

// IOHIDFamily must be loaded (pandora_touch_hid_start loads it first).
extern "C" bool pandora_touch_driver_register(void)
{
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_touch_edge", &on, sizeof(on));
  if (!on) {
    printf("PANDORA TOUCH EDGE: off (pandora_touch_edge=0), Apple's IOHIDEventDriver\n");
    return false;
  }
  const OSSymbol *name = OSSymbol::withCString("IOHIDEventDriver");
  const OSMetaClass *parent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
  OSSafeReleaseNULL(name);
  if (parent != &IOHIDEventDriver::gMetaClass || parent->getClassSize() != sizeof(IOHIDEventDriver)) {
    printf("PANDORA TOUCH EDGE: original IOHIDEventDriver %p size %u, bound %p size %lu: not registering\n", parent,
           parent ? parent->getClassSize() : 0, &IOHIDEventDriver::gMetaClass, sizeof(IOHIDEventDriver));
    return false;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA TOUCH EDGE: cannot begin class registration\n");
    return false;
  }
  pandora_touch_driver_class_init();
  const OSReturn status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA TOUCH EDGE: class registration failed 0x%x\n", status);
    return false;
  }
  printf("PANDORA TOUCH EDGE: PandoraTouchDriver registered (edge %d x %d of 65536)\n", kEdgeX, kEdgeY);
  return true;
}
