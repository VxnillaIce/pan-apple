# Pandora UI experiments

`StaticWallpaper.m` is an opt-in SpringBoard image fallback for iOS 16. It draws
inside wallpaper containers, preserving their existing layout methods and leaving
input handling to the system. The class and method names were checked against the
user-provided iOS 16.7.16 shared cache.

After the library has been signed, trusted and loaded into SpringBoard, enable
with `pandora_static_wallpaper=1`. An optional PNG at
`/Library/PandoraUI/wallpaper.png` replaces the built-in CPU-rendered gradient.
The image does not require a PosterBoard-rendered frame. This is not a replacement
for the wallpaper picker, poster data store, live wallpaper or widget services.

The library does nothing in other processes, on other iOS major versions, or
without the boot argument. It validates method availability and ABI before
installing class-local hooks. Remove the boot argument to disable it. Deployment
and visual validation remain required; source/build success alone is not proof
that it displays correctly on the phone.

The screenshot supplied in the chat is a feature target, not implementation
evidence. Other requested features have separate dependencies:

| Feature | Current work / dependency |
| --- | --- |
| USB logs | Pandora CDC ACM backport built; live Windows enumeration remains to test |
| Static wallpaper | Opt-in implementation here; build and deployment validation pending |
| GPU | Existing Metal → metal2vulkan → Turnip path runs; text and edge glitches remain |
| Bluetooth audio | Requires working Pandora power/UART/firmware/HCI transport first; a lower audio bitrate does not replace it |
| Dynamic Island | No code transplanted from the screenshot; requires a compatible iOS 16 aperture implementation and Pandora geometry |
| Button UI effects | Existing hardware-key events are separate from HUD placement and animation; UI adaptation remains |
| Software passcode | Not implemented. Software validation would not provide SEP-backed key storage, data protection or hardware rate limiting |

