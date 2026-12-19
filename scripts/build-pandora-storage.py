#!/usr/bin/env python3
"""Build Pandora's storage archive: unixnu as an IOBlockStorageDevice for the original IOStorageFamily.

As UniXNU's build-sheng-source-storage.py, without its verified-root policies: the public IOBlockStorageDevice.cpp of
IOStorageFamily 337.100.1 is compiled with its metaclass renamed and parented on the original prelinked class
(native_source_storage_parent), and the static initializers of that file and of PandoraStorage.cpp are removed from
__mod_init_func and made global, so pandora_storage_start runs them after the original family has loaded.

The output takes the archive slot that CONFIG_XNU_NATIVE_UFS links (build/sheng-ufs/libShengUfs.a).

Input (UniXNU stage 4): package/input/PandoraButtons.cpp and PandoraTouch.cpp derive from the original prelinked
IOHIDDevice, PandoraTouchDriver.cpp from the original IOHIDEventDriver (hid-event-driver-24B156.json; one shared set of
bindings for all three). Each is compiled
against the public IOHIDDevice.h of the pinned IOHIDFamily-2238.120.5 (whose 39 IOHIDDevice virtuals carry the original
24B156 diversities) and linked like the display backend: every IOHIDDevice symbol it imports is bound to the original slot
it fills (package/input/hid-device-24B156.json), functions through `bti c; b original` stubs, gMetaClass and the vtable as
data addresses. Every vtable entry must be signed with the original diversity of its slot.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
STORAGE_REVISION = '7edb88fbae296fb7c8ce2f64e115e116e566d51c'   # IOStorageFamily-337.100.1
HID_REVISION = 'e31e90a24c27ad6cbe981650d12a1a4124065b03'       # IOHIDFamily-2238.120.5
HID_DATA = {'__ZN11IOHIDDevice10gMetaClassE', '__ZTV11IOHIDDevice',
            '__ZN16IOHIDEventDriver10gMetaClassE', '__ZTV16IOHIDEventDriver',
            '__ZN15IOAcceleratorES10gMetaClassE', '__ZTV15IOAcceleratorES'}


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(path):
    return json.loads(path.read_text().strip().rstrip(','))


def require(value, why):
    if not value:
        raise SystemExit(why)


def discriminator(name):
    """clang ptrauth_string_discriminator: SipHash-2-4 with the fixed key, modulo 0xffff, plus one."""
    mask = (1 << 64) - 1
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & mask  # noqa: E731
    key = bytes([0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79, 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4])
    k0, k1 = struct.unpack('<2Q', key)
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1, 0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]

    def rounds(n):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask; v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask; v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)
    data = name.encode()
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m; rounds(2); v[0] ^= m
    b = len(data) << 56 & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b; rounds(2); v[0] ^= b; v[2] ^= 0xff; rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


def object_symbols(raw):
    """[(name, value, type)] of an arm64e relocatable object."""
    magic, cpu, _, _, count = struct.unpack_from('<5I', raw)
    require(magic == 0xfeedfacf and cpu == 0x100000c, 'arm64 Mach-O object')
    offset, sections = 32, []
    symtab = None
    for _ in range(count):
        command, size = struct.unpack_from('<2I', raw, offset)
        if command == 0x19:
            for i in range(struct.unpack_from('<I', raw, offset + 64)[0]):
                at = offset + 72 + 80 * i
                va, length, fileoff = struct.unpack_from('<QQI', raw, at + 32)
                sections.append(dict(va=va, size=length, fileoff=fileoff, at=at))
        elif command == 2:
            symtab = offset
        offset += size
    sy, nsyms, strings, _ = struct.unpack_from('<4I', raw, symtab + 8)
    found = []
    for i in range(nsyms):
        ix, kind, _, _, va = struct.unpack_from('<IBBHQ', raw, sy + i * 16)
        found.append((raw[strings + ix:raw.index(b'\0', strings + ix)].decode(), va, kind))
    return found, sections


def object_vtable(raw, found, sections, name, count):
    """[(symbol, signed word)] of the first count entries of vtable name (authenticated pointer relocations)."""
    va = next(v for n, v, k in found if n == name and k != 1)
    entries = {}
    for sec in sections:
        if sec['va'] <= va < sec['va'] + sec['size']:
            ro, rc = struct.unpack_from('<2I', raw, sec['at'] + 56)
            for i in range(rc):
                offset, bits = struct.unpack_from('<2I', raw, ro + i * 8)
                if bits >> 27 & 1 and bits >> 25 & 3 == 3 and bits >> 28 == 11:
                    entries[sec['va'] + offset] = (found[bits & 0xffffff][0],
                                                   struct.unpack_from('<Q', raw, sec['fileoff'] + offset)[0])
    return [entries.get(va + 16 + i * 8) for i in range(count)], va + 16 + count * 8 in entries


# Original HID base classes the owned subclasses derive from: slot count, abstract slots, the mangled class names whose
# methods are original (bound to the 24B156 slot targets) and the IOService slots (native below them).
HID_BASES = {
    'IOHIDDevice': dict(slots=207, pure={180}, original=('11IOHIDDevice',)),
    'IOHIDEventDriver': dict(slots=220, pure=set(), original=('16IOHIDEventDriver', '17IOHIDEventService')),
    # IOGPUFamily's IOAcceleratorES: no virtual of its own (all 168 slots are IOService's), only its structors and metaclass.
    'IOAcceleratorES': dict(slots=168, pure=set(), original=('15IOAcceleratorES',)),
}
HID_IOSERVICE_SLOTS = 168


def bind_hid(classes, records, out, triple, sdk):
    """Original HID bindings of the owned subclasses, {class name: (its object, base class)} with records {base: ABI
    record}; one shared set of bindings. Returns the binding objects and the report."""
    bindings, per_class = {}, {}
    for base, record in records.items():
        for name, value in record['bindings'].items():
            va = int(value, 16) + int(record['collection_slide'], 16)
            require(bindings.setdefault(name, va) == va, f'{name}: one original address')
    for cls, (obj, base) in classes.items():
        spec, record = HID_BASES[base], records[base]
        slots = [(int(t, 16), int(d, 16)) for t, d in record['slots']]
        slide = int(record['collection_slide'], 16)
        abstract = {i for i, (t, _) in enumerate(slots) if any(t == slots[j][0] for j in spec['pure'])}
        require(len(slots) == spec['slots'] and abstract == spec['pure'],
                f'Original {spec["slots"]}-slot {base} with abstract slots {sorted(spec["pure"])}')
        by_diversity = {}
        for i, (_, d) in enumerate(slots):
            by_diversity.setdefault(d, []).append(i)
        mangled = f'{len(cls)}{cls}'
        raw = obj.read_bytes()
        found, sections = object_symbols(raw)
        vtables = [n for n, _, k in found if n.startswith('__ZTV') and k != 1 and '9MetaClassE' not in n]
        require(vtables == [f'__ZTV{mangled}'], f'{obj.name}: one owned vtable: {vtables}')
        entries, longer = object_vtable(raw, found, sections, vtables[0], len(slots))
        require(all(entries) and not longer, f'{cls}: exact owned {len(slots)}-entry vtable')
        is_original = lambda name: any(c in name for c in spec['original'])  # noqa: E731
        owned, original, native = [], [], []
        for i, (name, word) in enumerate(entries):
            require(word >> 63 and word >> 48 & 1 and word >> 49 & 3 == 0 and (word >> 32) & 0xffff == slots[i][1],
                    f'{cls} slot {i} ({name}) signed with IA, address diversity and the original diversity {slots[i][1]:#x}')
            if name.startswith((f'__ZN{mangled}', f'__ZNK{mangled}')):
                owned.append(i)
            elif is_original(name):
                require(i not in abstract, f'{cls} slot {i}: no original abstract target')
                require(bindings.setdefault(name, slots[i][0] + slide) == slots[i][0] + slide, f'{name}: one original address')
                original.append(i)
            else:
                require(i < HID_IOSERVICE_SLOTS, f'{cls} slot {i} ({name}): only IOService slots are native')
                native.append(i)
        require(abstract <= set(owned), f'{cls}: every abstract {base} slot is implemented')
        imports = {n for n, _, k in found if k == 1 and is_original(n)}
        for name in sorted(imports - set(bindings)):
            matches = [i for i in by_diversity.get(discriminator(name[1:]), []) if i >= HID_IOSERVICE_SLOTS]
            require(len(matches) == 1 and matches[0] not in abstract, f'{name}: one concrete original {base} slot')
            bindings[name] = slots[matches[0]][0] + slide
        require(imports <= set(bindings), f'{cls}: every original {base} import is bound: ' +
                ', '.join(sorted(imports - set(bindings))))
        per_class[cls] = dict(base=base, owned_slots=owned, original_slots=original, native_slots=native)
        print(f'{cls} ({base}): {len(owned)} owned, {len(original)} original, {len(native)} native slots')
    text, addresses = '.text\n.p2align 2\n', ''
    for name, va in sorted(bindings.items()):
        if name in HID_DATA:
            addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    objects = []
    for stem, body in (('hid-bindings', text), ('hid-addresses', addresses)):
        (out / (stem + '.S')).write_text(body)
        subprocess.run(['xcrun', 'clang', '-target', triple, '-isysroot', sdk, '-c', out / (stem + '.S'),
                        '-o', out / (stem + '.o')], check=True)
        objects.append(out / (stem + '.o'))
    kernelcaches = {r['kernelcache_sha256'] for r in records.values()}
    require(len(kernelcaches) == 1, 'All HID records come from one kernelcache')
    report = dict(bindings={n: hex(v) for n, v in sorted(bindings.items())}, classes=per_class,
                  kernelcache_sha256=kernelcaches.pop())
    print(f'{len(bindings)} original HID bindings for {", ".join(classes)}')
    return objects, report


def main():
    tree = Path.cwd().resolve()
    device = Path(os.environ['UNIXNU_DEVICE']).resolve()
    if os.environ.get('UNIXNU_XNU_ARCH', 'arm64e') != 'arm64e':
        raise SystemExit('Pandora storage needs the arm64e profile')
    build = helper('source_compile', ROOT / 'scripts/build-sheng-source-drivers.py')
    headers = helper('source_headers', ROOT / 'scripts/prepare-storage-headers.py')
    target = helper('source_target', ROOT / 'scripts/kernel_target.py')
    storage = tree / 'refer/IOStorageFamily'
    out = tree / 'build/pandora-storage'
    out.mkdir(parents=True, exist_ok=True)
    header_report = headers.prepare(storage, STORAGE_REVISION, out / 'headers')
    # Public IOHIDFamily headers for the input driver (as build-sheng-source-drivers.py lays them out); the SDK's
    # Kernel.framework supplies the generated HIDDriverKit declarations after XNU's own headers.
    hid = tree / 'refer/IOHIDFamily'
    headers.pinned_source(hid, HID_REVISION)
    # IOHIDEventDriver.h includes <IOKit/hidevent/IOHIDEventService.h> (and that, "IOHIDUtility.h"): the same sources there.
    for source_dir, relative in ((hid / 'IOHIDFamily', 'IOKit/hid'), (hid / 'IOHIDFamily', 'IOKit/hidevent'),
                                 (hid / 'IOHIDSystem/IOKit/hidsystem', 'IOKit/hidsystem')):
        destination = out / 'headers/include' / relative
        destination.mkdir(parents=True, exist_ok=True)
        for path in sorted(source_dir.glob('*.h')):
            shutil.copyfile(path, destination / path.name)
    # IOHIDEventTypes.h / IOHIDEventFieldDefs.h: not in the pinned IOHIDFamily (SDK-only now); APSL copies, see
    # package/input/hid-compat/SOURCE. Only where the pinned tree has no file of that name.
    for path in sorted((device / 'package/input/hid-compat').glob('*.h')):
        destination = out / 'headers/include/IOKit/hid' / path.name
        if not destination.exists():
            shutil.copyfile(path, destination)
    sdk_kernel = Path(header_report['sdk']) / 'System/Library/Frameworks/Kernel.framework/Versions/A/Headers'
    require(sdk_kernel.is_dir(), f'{sdk_kernel} missing')

    base = out / 'IOBlockStorageDevice.cpp'
    original = (storage / 'IOBlockStorageDevice.cpp').read_text()
    macro = 'OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)'
    if original.count(macro) != 1:
        raise SystemExit('Pinned IOBlockStorageDevice registration macro changed')
    base.write_text(original.replace(macro, '''
extern "C" const OSMetaClass *native_source_storage_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("PandoraBlockStorageDevice", native_source_storage_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
'''))
    driver = device / 'package/storage/PandoraStorage.cpp'
    obj = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    cpp = record(obj / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json')
    includes = ['-I', str(out / 'headers/include')]
    objcopy = shutil.which('llvm-objcopy') or 'llvm-objcopy'
    objects, inputs = [], {}
    # UniXNU RamBlock: the RAM Data disk (as build-sheng-source-storage.py); its class registers with these classes.
    # Vendored unchanged at the UniXNU pin (package/storage/RamBlock/SOURCE).
    ram = device / 'package/storage/RamBlock/NativeRamBlock.cpp'
    # The IOWatchdog service for watchdogd (subclass of the prelinked IOWatchdog, registered by pandora_watchdog_start).
    watchdog = device / 'package/watchdog/PandoraWatchdog.cpp'
    # Software AppleKeyStore (no SEP / no passcode, registered by pandora_keystore_start).
    keystore = device / 'package/keystore/PandoraKeyStore.cpp'
    # Software AppleARMBacklight for CoreBrightness/BacklightServices (registered by pandora_backlight_start).
    backlight = device / 'package/backlight/PandoraBacklight.cpp'
    # Power and volume keys as an IOHIDDevice for the original IOHIDFamily (registered by pandora_buttons_start).
    buttons = device / 'package/input/PandoraButtons.cpp'
    # The main screen's fingers as an IOHIDDevice (registered by pandora_touch_hid_start; transport pandora-touch.patch).
    touch = device / 'package/input/PandoraTouch.cpp'
    # Apple's IOHIDEventDriver plus the edge-origin mark for the touch device (registered by pandora_touch_hid_start).
    touch_driver = device / 'package/input/PandoraTouchDriver.cpp'
    # The Adreno's user interface: AGXAccelerator on the original IOAcceleratorES, AGXDeviceUserClient (native); registered
    # by pandora_adreno_start with boot-arg pandora_gpu_metal=1 (GPU driver: pandora-gpu.patch).
    adreno = device / 'package/gpu/PandoraAdreno.cpp'
    adreno_client = device / 'package/gpu/PandoraAdrenoClient.cpp'
    for source in (base, driver, ram, watchdog, keystore, backlight, buttons, touch, touch_driver, adreno, adreno_client):
        output = out / (source.stem + '.o')
        extra = ['-idirafter', str(sdk_kernel)] if source in (buttons, touch, touch_driver) else []
        command = build.compile_command(cpp, source, output, includes, extra)
        if source == base:
            command.append('-Wno-error')
        result = subprocess.run(command, cwd=cpp['directory'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / (source.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(result.stdout[-6000:])
        target.check_object(output.read_bytes(), source.name)
        late = output.with_suffix('.late.o')
        subprocess.run([objcopy, '--remove-section=__DATA,__mod_init_func',
                        f'--globalize-symbol=__GLOBAL__sub_I_{source.name}', output, late], check=True)
        objects.append(late)
        inputs[str(source)] = hashlib.sha256(source.read_bytes()).hexdigest()
    record_paths = {'IOHIDDevice': device / 'package/input/hid-device-24B156.json',
                    'IOHIDEventDriver': device / 'package/input/hid-event-driver-24B156.json',
                    'IOAcceleratorES': device / 'package/gpu/accelerator-24B156.json'}
    hid_objects, hid_report = bind_hid({'PandoraButtons': (out / 'PandoraButtons.o', 'IOHIDDevice'),
                                        'PandoraTouch': (out / 'PandoraTouch.o', 'IOHIDDevice'),
                                        'PandoraTouchDriver': (out / 'PandoraTouchDriver.o', 'IOHIDEventDriver'),
                                        'AGXAccelerator': (out / 'PandoraAdreno.o', 'IOAcceleratorES')},
                                       {base: json.loads(path.read_text()) for base, path in record_paths.items()},
                                       out, target.TRIPLE,
                                       subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'],
                                                               text=True).strip())
    objects += hid_objects
    for path in record_paths.values():
        inputs[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    archive = out / 'libPandoraStorage.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', archive, *objects], check=True)
    slot = tree / 'build/sheng-ufs/libShengUfs.a'
    slot.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive, slot)
    nm = subprocess.run(['xcrun', 'nm', '-g', archive], text=True, stdout=subprocess.PIPE).stdout
    for symbol in ('_pandora_storage_start', '__GLOBAL__sub_I_PandoraStorage.cpp', '__GLOBAL__sub_I_IOBlockStorageDevice.cpp',
                   '__GLOBAL__sub_I_NativeRamBlock.cpp', '__GLOBAL__sub_I_PandoraWatchdog.cpp', '_pandora_watchdog_start',
                   '__GLOBAL__sub_I_PandoraKeyStore.cpp', '_pandora_keystore_start',
                   '__GLOBAL__sub_I_PandoraBacklight.cpp', '_pandora_backlight_start', '_native_ram_block_volume_seed',
                   '__GLOBAL__sub_I_PandoraButtons.cpp', '_pandora_buttons_start',
                   '__GLOBAL__sub_I_PandoraTouch.cpp', '_pandora_touch_hid_start',
                   '__GLOBAL__sub_I_PandoraTouchDriver.cpp', '_pandora_touch_driver_register',
                   '__GLOBAL__sub_I_PandoraAdreno.cpp', '__GLOBAL__sub_I_PandoraAdrenoClient.cpp', '_pandora_adreno_start',
                   '_pandora_adreno_new_client',
                   '_native_ufs_store_write', '_sheng_boot_watchdog_policy'):
        if symbol not in nm:
            raise SystemExit(f'{symbol} missing from {archive}')
    (out / 'report.json').write_text(json.dumps(dict(archive=str(archive), sources=inputs, headers=header_report,
                                                     target=target.TRIPLE, hid=hid_report), indent=2) + '\n')
    print(archive)


if __name__ == '__main__':
    main()
