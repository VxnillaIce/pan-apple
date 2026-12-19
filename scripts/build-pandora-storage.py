#!/usr/bin/env python3
"""Build Pandora's storage archive: unixnu as an IOBlockStorageDevice for the original IOStorageFamily.

As UniXNU's build-sheng-source-storage.py, without its verified-root policies: the public IOBlockStorageDevice.cpp of
IOStorageFamily 337.100.1 is compiled with its metaclass renamed and parented on the original prelinked class
(native_source_storage_parent), and the static initializers of that file and of PandoraStorage.cpp are removed from
__mod_init_func and made global, so pandora_storage_start runs them after the original family has loaded.

The output takes the archive slot that CONFIG_XNU_NATIVE_UFS links (build/sheng-ufs/libShengUfs.a).
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
STORAGE_REVISION = '7edb88fbae296fb7c8ce2f64e115e116e566d51c'   # IOStorageFamily-337.100.1


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def record(path):
    return json.loads(path.read_text().strip().rstrip(','))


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
    for source in (base, driver, ram, watchdog, keystore, backlight):
        output = out / (source.stem + '.o')
        command = build.compile_command(cpp, source, output, includes, [])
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
                   '_native_ufs_store_write', '_sheng_boot_watchdog_policy'):
        if symbol not in nm:
            raise SystemExit(f'{symbol} missing from {archive}')
    (out / 'report.json').write_text(json.dumps(dict(archive=str(archive), sources=inputs, headers=header_report,
                                                     target=target.TRIPLE), indent=2) + '\n')
    print(archive)


if __name__ == '__main__':
    main()
