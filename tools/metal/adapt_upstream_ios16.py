#!/usr/bin/env python3
"""Draft iOS16/Pandora adaptation for AdrenoMetal bfb49d4e; not deployment tooling.

Run against a disposable checkout. The matching runtime and plugin still need
compilation, import/ABI checks, and native scanout validation before packaging.
"""
from pathlib import Path
import sys

root = Path(sys.argv[1])

def edit(name, old, new):
    path = root / name
    text = path.read_text()
    assert text.count(old) == 1, (name, old[:80])
    path.write_text(text.replace(old, new))

edit('NativeBridgeMetalFrontend.mm',
     'const NSUInteger version=options && options.languageVersion?(NSUInteger)options.languageVersion:(NSUInteger)MTLLanguageVersion3_1;',
     '''NSUInteger defaultVersion=(NSUInteger)MTLLanguageVersion3_0;
 if (@available(iOS 17.0, macOS 14.0, *)) defaultVersion=(NSUInteger)MTLLanguageVersion3_1;
 const NSUInteger version=options && options.languageVersion?(NSUInteger)options.languageVersion:defaultVersion;''')
edit('NativeBridgeMetalFrontend.mm',
     'if(u & (MTLTextureUsageRenderTarget | MTLTextureUsageShaderWrite | MTLTextureUsageShaderAtomic))',
     '''MTLTextureUsage writableUsage=MTLTextureUsageRenderTarget | MTLTextureUsageShaderWrite;
  if (@available(iOS 17.0, macOS 14.0, *)) writableUsage |= MTLTextureUsageShaderAtomic;
  if(u & writableUsage)''')

edit('NativeBridgeMetalFrontend.mm',
     'if(!base || class_getInstanceSize(base)!=536)',
     'if(!base || (class_getInstanceSize(base)!=528 && class_getInstanceSize(base)!=536))')

edit('NativeAdrenoMetalPlugin.mm',
     'if (!turnip::libraryPath(turnip, sizeof turnip) || access(turnip, R_OK) != 0) {clientFailure(port, "no-turnip", ""); return nil;}',
     '''if (!turnip::libraryPath(turnip, sizeof turnip) || access(turnip, R_OK) != 0)
        snprintf(turnip, sizeof turnip, "%s", "/usr/lib/libvulkan_freedreno.dylib");
    if (access(turnip, R_OK) != 0) {clientFailure(port, "no-turnip", ""); return nil;}''')

# Discovery must reach the adapted client route without requiring the upstream
# publish marker. Otherwise the public entry point runs the A740 probe path.
edit('NativeAdrenoMetalPlugin.mm',
     'if (publish::requested()) return publish::deviceForPort(port);',
     '''#if TARGET_OS_IOS && __IPHONE_OS_VERSION_MIN_REQUIRED < 170000
    return publish::deviceForPort(port);
#endif
    if (publish::requested()) return publish::deviceForPort(port);''')

edit('NativeAdrenoMetalPlugin.mm',
     'if (!device) clientFailure(port, usable ? "no-device" : "no-cachedir", lastError);',
     '''if (!device) {
        NSLog(@"pandora-adrenometal-open: %s usable caches %u reason %s runtime %s",getprogname(),usable,lastError,nmb_last_error());
        clientFailure(port, usable ? "no-device" : "no-cachedir", lastError);
    }''')

# Preserve exception detail: the upstream catch intentionally reduces it to a
# short metadata row, whose wire format differs from the current Pandora ABI.
path = root / 'NativeAdrenoMetalPlugin.mm'
text = path.read_text()
old = '@catch (NSException *exception) {\n            device = nil;'
assert text.count(old) == 2
text = text.replace(old, '@catch (NSException *exception) {\n            NSLog(@"pandora-adrenometal-exception: %@: %@",exception.name,exception.reason);\n            device = nil;')
path.write_text(text)

# Keep iOS16 out of the newer render-server path with other OS QuartzCore
# addresses and board display setup. Preserve the existing process allowlist.
anchor = '#if TARGET_OS_OSX\n        // macOS: Turnip opens the accelerator'
edit('NativeAdrenoMetalPlugin.mm', anchor, '''#if TARGET_OS_IOS && __IPHONE_OS_VERSION_MIN_REQUIRED < 170000
        {
            bool listed=false;
            if (FILE *clients=fopen("/System/Library/Extensions/NativeAdrenoMetal.clients","r")) {
                char line[256];
                while (fgets(line,sizeof line,clients)) {
                    line[strcspn(line,"\\r\\n")]=0;
                    if (!strcmp(line,getprogname())) listed=true;
                }
                fclose(clients);
            }
            if (!listed) return nil;
            setenv("TU_DARWIN_SERVICE","AGXAccelerator",1);
            setenv("TU_DEBUG","nocb",0);
            device=clientDevice(port);
            NSLog(@"pandora-adrenometal-upgrade: %s device %@",getprogname(),device ? @"opened" : @"unavailable");
            return device;
        }
#endif
''' + anchor)
print('Draft iOS16 ABI/client-path edits applied; compilation and scanout checks pending')

