// SPDX-License-Identifier: MIT
// Opt-in iOS 16 SpringBoard wallpaper fallback. No daemon or application state is changed.
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>

static IMP originalWallpaperLayout, originalPosterLayout;
static char overlayKey;
static UIImage *wallpaper;

static BOOL enabled(void) {
    char args[1024] = {0};
    size_t length = sizeof(args) - 1;
    if (sysctlbyname("kern.bootargs", args, &length, NULL, 0)) return NO;
    args[sizeof(args) - 1] = 0;
    char *save = NULL;
    for (char *word = strtok_r(args, " ", &save); word; word = strtok_r(NULL, " ", &save))
        if (!strcmp(word, "pandora_static_wallpaper=1")) return YES;
    return NO;
}

static UIImage *loadWallpaper(void) {
    UIImage *image = [UIImage imageWithContentsOfFile:@"/Library/PandoraUI/wallpaper.png"];
    if (image.CGImage) return image;
    // A complete static background even on an installation with no chosen wallpaper.
    size_t width = 1125, height = 2436;
    CGColorSpaceRef rgb = CGColorSpaceCreateDeviceRGB();
    CGContextRef context = CGBitmapContextCreate(NULL, width, height, 8, width * 4, rgb,
        kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
    CGFloat colors[] = {0.05, 0.12, 0.32, 1, 0.23, 0.17, 0.48, 1, 0.04, 0.35, 0.46, 1};
    CGFloat stops[] = {0, 0.5, 1};
    CGGradientRef gradient = CGGradientCreateWithColorComponents(rgb, colors, stops, 3);
    if (context && gradient) {
        CGContextDrawLinearGradient(context, gradient, CGPointZero, CGPointMake(width, height), 0);
        CGImageRef pixels = CGBitmapContextCreateImage(context);
        if (pixels) { image = [UIImage imageWithCGImage:pixels]; CGImageRelease(pixels); }
    }
    if (gradient) CGGradientRelease(gradient);
    if (context) CGContextRelease(context);
    CGColorSpaceRelease(rgb);
    return image;
}

static void showWallpaper(UIView *host) {
    if (!host || !wallpaper || ![NSThread isMainThread]) return;
    UIImageView *overlay = objc_getAssociatedObject(host, &overlayKey);
    if (!overlay) {
        overlay = [[UIImageView alloc] initWithImage:wallpaper];
        overlay.contentMode = UIViewContentModeScaleAspectFill;
        overlay.clipsToBounds = YES;
        overlay.userInteractionEnabled = NO;
        overlay.accessibilityElementsHidden = YES;
        overlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        objc_setAssociatedObject(host, &overlayKey, overlay, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        [host addSubview:overlay];
        NSLog(@"pandora-ui: static wallpaper attached to %@", NSStringFromClass(host.class));
    }
    if (!CGRectEqualToRect(overlay.frame, host.bounds)) overlay.frame = host.bounds;
    if (host.subviews.lastObject != overlay) [host bringSubviewToFront:overlay];
}

static void refreshView(UIView *view, unsigned depth, unsigned *remaining) {
    if (!view || depth > 40 || !*remaining) return;
    (*remaining)--;
    Class legacy = objc_getClass("PBUIWallpaperView");
    Class poster = objc_getClass("PBUIPosterWallpaperRemoteViewController");
    if (legacy && [view isKindOfClass:legacy]) showWallpaper(view);
    UIResponder *owner = view.nextResponder;
    if (poster && [owner isKindOfClass:poster] && ((UIViewController *)owner).viewIfLoaded == view)
        showWallpaper(view);
    for (UIView *child in view.subviews) refreshView(child, depth + 1, remaining);
}

static void refreshExistingHosts(void) {
    // Hosts may already have completed their first layout before the constructor's main-queue block.
    // Limit this bootstrap walk; later layouts are handled by the two class-local hooks.
    unsigned remaining = 4096;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows)
            refreshView(window, 0, &remaining);
    }
}

static void wallpaperLayout(id self, SEL selector) {
    ((void (*)(id, SEL))originalWallpaperLayout)(self, selector);
    showWallpaper((UIView *)self);
}

static void posterLayout(id self, SEL selector) {
    ((void (*)(id, SEL))originalPosterLayout)(self, selector);
    showWallpaper(((UIViewController *)self).view);
}

static BOOL hook(const char *name, const char *selector, IMP replacement, IMP *original) {
    Class cls = objc_getClass(name);
    SEL sel = sel_registerName(selector);
    Method method = cls ? class_getInstanceMethod(cls, sel) : NULL;
    if (!method || method_getNumberOfArguments(method) != 2) return NO;
    char result[16] = {0};
    method_getReturnType(method, result, sizeof(result));
    if (strcmp(result, "v")) return NO;
    *original = method_getImplementation(method);
    // Add a class-local override when the implementation was inherited; never modify UIView globally.
    if (!class_addMethod(cls, sel, replacement, method_getTypeEncoding(method)))
        method_setImplementation(class_getInstanceMethod(cls, sel), replacement);
    NSLog(@"pandora-ui: hooked %s %s", name, selector);
    return YES;
}

__attribute__((constructor)) static void initialize(void) {
    @autoreleasepool {
        if (strcmp(getprogname(), "SpringBoard") || !enabled()) return;
        if (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion != 16) {
            NSLog(@"pandora-ui: static wallpaper disabled: only iOS 16 was inspected");
            return;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            wallpaper = loadWallpaper();
            if (!wallpaper) { NSLog(@"pandora-ui: no static wallpaper image; hooks disabled"); return; }
            BOOL legacy = hook("PBUIWallpaperView", "layoutSubviews", (IMP)wallpaperLayout, &originalWallpaperLayout);
            BOOL poster = hook("PBUIPosterWallpaperRemoteViewController", "viewWillLayoutSubviews",
                (IMP)posterLayout, &originalPosterLayout);
            NSLog(@"pandora-ui: static fallback legacy=%d poster=%d; no PosterBoard frame required", legacy, poster);
            refreshExistingHosts();
            for (NSNumber *delay in @[@1, @3, @8, @15])
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay.longLongValue * NSEC_PER_SEC),
                    dispatch_get_main_queue(), ^{ refreshExistingHosts(); });
            [NSNotificationCenter.defaultCenter addObserverForName:UIWindowDidBecomeVisibleNotification
                object:nil queue:NSOperationQueue.mainQueue usingBlock:^(__unused NSNotification *note) {
                    refreshExistingHosts();
                }];
        });
    }
}

