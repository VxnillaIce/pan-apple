// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Pandora KeyStore: software AppleKeyStore service (no SEP, no passcode) for iOS 27.2.1 (24B156).
//
// Why needed (k272p, 2026-12-19):
//   - MobileKeyBag _MKBEventsRegister looks up IOServiceMatching("AppleKeyStore") and returns NULL when absent,
//     causing SessionSyncEngine (liveactivitiesd) to trap on brk #1 in an infinite respawn loop.
//   - SpringBoard's main thread blocks synchronously in ActivityKit -> BoardServices XPC waiting on liveactivitiesd.
//   - launchd, keybagd (MKB_INIT), and securityd also query AppleKeyStore / AppleKeyStoreUserClient.
//
// Design (aligned with UniXNU AppleKeyStoreState / NativeKeyStoreEvents):
//   - Represents an unlocked device with no passcode and no Secure Enclave (unlocked since boot).
//   - Volatile software keybag for Pandora's RAM-backed Data volume: per-boot 256-bit random class keys (classes 1-4,
//     6-11) drawn from kernel read_random() on first use, wrapped with RFC 3394 AES-256 key wrap over kernel corecrypto
//     AES (self-tested against RFC 3394 section 4.6 before first wrap). Not secure storage: no passcode, no SEP, no
//     persistence across reboots.
//   - Class 12 (akpu, passcode-only) and unknown classes/bags are refused with kIOReturnNotFound.
//   - Failed unwrap integrity returns libaks decode error (0xe007c013) so securityd drops undecryptable items cleanly.
//   - Any unimplemented selector is logged once and refused with kIOReturnUnsupported.
//   - Boot-args: pandora_keystore=0 disables publishing; pandora_keystore_sls=<0..7> overrides DER sls (default 0).

#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <libkern/libkern.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/crypto/aes.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wextern-c-compat"
#include <libkern/crypto/crypto_internal.h>
#pragma clang diagnostic pop
#include <corecrypto/cc.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void pandora_keystore_class_init(void) __asm__("__GLOBAL__sub_I_PandoraKeyStore.cpp");
extern "C" void pandora_keystore_start(void);
extern "C" void read_random(void *buffer, unsigned int numBytes);
extern "C" void proc_selfname(char *buf, int size);
extern "C" int proc_selfpid(void);

namespace {
constexpr uint32_t kSelLockState         = 7;
constexpr uint32_t kSelLockDevice        = 8;
constexpr uint32_t kSelWrapKey           = 10;
constexpr uint32_t kSelUnwrapKey         = 11;
constexpr uint32_t kSelGetSystem         = 14;
constexpr uint32_t kSelDeviceState       = 17;
constexpr uint32_t kSelGetBagUUID        = 23;
constexpr uint32_t kSelGetConfiguration  = 31;
constexpr uint32_t kSelLockDeviceFlag    = 32;
constexpr uint32_t kSelExtendedState     = 35;
constexpr uint32_t kSelGeneration        = 40;
constexpr uint32_t kSelNotifyStateSet    = 102;
constexpr uint32_t kSelNotifyStateIsSet  = 103;

constexpr uint64_t kUnlockedSinceBoot    = 4;
constexpr uint32_t kStateFlags           = 4;
constexpr uint64_t kSystemHandle         = 0;

constexpr IOReturn kAksError             = static_cast<IOReturn>(0xe00002bc);
constexpr IOReturn kAksUnsupported       = static_cast<IOReturn>(0xe00002c7);
constexpr IOReturn kAksBadArgument       = static_cast<IOReturn>(0xe00002c2);
constexpr IOReturn kAksNoSpace           = static_cast<IOReturn>(0xe00002c4);
constexpr IOReturn kAksNotReady          = static_cast<IOReturn>(0xe00002d8);
constexpr IOReturn kAksNotFound          = static_cast<IOReturn>(0xe00002f0);
constexpr IOReturn kAksDecodeError       = static_cast<IOReturn>(0xe007c013);

constexpr size_t kOutOfLineMax           = 1u << 20;
constexpr size_t kClassKeyBytes          = 32;
constexpr size_t kWrapMinKey             = 16;
constexpr size_t kWrapMaxKey             = 512;
constexpr size_t kWrapOverhead           = 8;
constexpr uint8_t kWrapIV[8]             = { 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6 };

constexpr int32_t kKeyedClasses[]        = { 1, 2, 3, 4, 6, 7, 8, 9, 10, 11 };
constexpr size_t kClassSlots             = sizeof(kKeyedClasses) / sizeof(kKeyedClasses[0]);
constexpr int32_t kClassAkpu             = 12;

enum WrapStatus { kWrapOk = 0, kWrapAesFailed = 1, kWrapIntegrity = 2, kWrapBadLength = 3 };
enum KeybagState : uint32_t { kKeysAbsent = 0, kKeysReady = 1, kKeysFailed = 2 };
enum NoteKind : uint32_t {
  kNoteFirstOpen      = 1u << 0,
  kNoteReady          = 1u << 1,
  kNoteFailed         = 1u << 2,
  kNoteFirstWrap      = 1u << 3,
  kNoteFirstUnwrap    = 1u << 4,
  kNotePasscodeClass  = 1u << 5,
  kNoteUnknownClass   = 1u << 6,
  kNoteBag            = 1u << 7,
  kNoteIntegrity      = 1u << 8,
  kNoteSize           = 1u << 9,
  kNoteSpace          = 1u << 10,
  kNoteArguments      = 1u << 11,
  kNoteConfiguration  = 1u << 12,
  kNoteLock           = 1u << 13,
  kNoteOutput         = 1u << 14,
  kNoteAes            = 1u << 15,
  kNoteNotReady       = 1u << 16,
};

struct KeyStoreState {
  uint32_t lockState;
  uint32_t keyState;
  uint32_t noted;
  uint32_t notifySet;
  IOLock *lock;
  uint64_t opens, wraps, unwraps, refusals;
  uint64_t unsupportedLogged[4];
  uint8_t keys[kClassSlots][kClassKeyBytes];
};
KeyStoreState gKS;

struct DerWriter {
  uint8_t *p;
  size_t cap;
  size_t n = 0;
  bool ok = true;
  void put(uint8_t b) { if (n < cap) p[n++] = b; else ok = false; }
  void len(size_t l) { if (l < 0x80) put(static_cast<uint8_t>(l)); else { put(0x81); put(static_cast<uint8_t>(l)); } }
};

size_t derIntegerContent(uint64_t v, uint8_t out[9])
{
  uint8_t raw[8];
  for (int i = 0; i < 8; ++i) raw[i] = static_cast<uint8_t>(v >> (56 - 8 * i));
  size_t start = 0;
  while (start < 7 && raw[start] == 0) ++start;
  size_t n = 0;
  if (raw[start] & 0x80) out[n++] = 0;
  while (start < 8) out[n++] = raw[start++];
  return n;
}

struct DerEntry { const char *key; uint64_t value; };

size_t encodeIntegerSet(const DerEntry *entries, size_t count, uint8_t *out, size_t capacity)
{
  size_t total = 0;
  for (size_t i = 0; i < count; ++i) {
    uint8_t c[9];
    size_t kl = strlen(entries[i].key);
    total += 2 + (2 + kl) + (2 + derIntegerContent(entries[i].value, c));
  }
  DerWriter w{out, capacity};
  w.put(0x31);
  w.len(total);
  for (size_t e = 0; e < count; ++e) {
    uint8_t c[9];
    size_t kl = strlen(entries[e].key);
    size_t il = derIntegerContent(entries[e].value, c);
    w.put(0x30);
    w.len((2 + kl) + (2 + il));
    w.put(0x0c);
    w.put(static_cast<uint8_t>(kl));
    for (size_t i = 0; i < kl; ++i) w.put(static_cast<uint8_t>(entries[e].key[i]));
    w.put(0x02);
    w.put(static_cast<uint8_t>(il));
    for (size_t i = 0; i < il; ++i) w.put(c[i]);
  }
  return w.ok ? w.n : 0;
}

size_t encodeDeviceState(uint8_t *out, size_t capacity, uint32_t lockState)
{
  const DerEntry entries[] = {
    {"ss", kStateFlags}, {"sls", lockState}, {"sb", 0}, {"sfa", 0}, {"sgs", 0},
    {"sas", 0}, {"sgpe", 0}, {"srcd", 0}, {"sms", 0}, {"bh", 0},
  };
  return encodeIntegerSet(entries, sizeof(entries) / sizeof(entries[0]), out, capacity);
}

size_t encodeConfiguration(uint8_t *out, size_t capacity)
{
  const DerEntry entries[] = { {"cf", 0}, {"mua", 10} };
  return encodeIntegerSet(entries, sizeof(entries) / sizeof(entries[0]), out, capacity);
}

bool wrapLengthOk(size_t n) { return n >= kWrapMinKey && n <= kWrapMaxKey && (n % 8) == 0; }

void xorCounter(uint8_t a[8], uint64_t t)
{
  for (int k = 0; k < 8; ++k) a[7 - k] ^= static_cast<uint8_t>(t >> (8 * k));
}

bool kernelAesUsable()
{
  return g_crypto_funcs && g_crypto_funcs->ccaes_cbc_encrypt && g_crypto_funcs->ccaes_cbc_decrypt &&
         g_crypto_funcs->ccaes_cbc_encrypt->block_size == 16 &&
         g_crypto_funcs->ccaes_cbc_decrypt->block_size == 16 &&
         g_crypto_funcs->ccaes_cbc_encrypt->size <= sizeof(aes_encrypt_ctx) &&
         g_crypto_funcs->ccaes_cbc_decrypt->size <= sizeof(aes_decrypt_ctx);
}

WrapStatus rfc3394Wrap(const uint8_t *kek, size_t kekLen, const uint8_t *plain, size_t n, uint8_t *out)
{
  if (!wrapLengthOk(n) || (kekLen != 16 && kekLen != 24 && kekLen != 32)) return kWrapBadLength;
  aes_encrypt_ctx ctx;
  WrapStatus status = aes_encrypt_key(kek, static_cast<int>(kekLen), &ctx) == aes_good ? kWrapOk : kWrapAesFailed;
  uint8_t a[8], in[16], b[16];
  memcpy(a, kWrapIV, 8);
  memcpy(out + 8, plain, n);
  const size_t blocks = n / 8;
  for (unsigned j = 0; j < 6 && status == kWrapOk; ++j) {
    for (size_t i = 1; i <= blocks; ++i) {
      memcpy(in, a, 8);
      memcpy(in + 8, out + 8 * i, 8);
      if (aes_encrypt(in, b, &ctx) != aes_good) { status = kWrapAesFailed; break; }
      memcpy(a, b, 8);
      xorCounter(a, static_cast<uint64_t>(blocks) * j + i);
      memcpy(out + 8 * i, b + 8, 8);
    }
  }
  memcpy(out, a, 8);
  if (status != kWrapOk) cc_clear(n + kWrapOverhead, out);
  cc_clear(sizeof(ctx), &ctx);
  cc_clear(sizeof(in), in);
  cc_clear(sizeof(b), b);
  cc_clear(sizeof(a), a);
  return status;
}

WrapStatus rfc3394Unwrap(const uint8_t *kek, size_t kekLen, const uint8_t *wrapped, size_t m, uint8_t *plain)
{
  if (m < kWrapOverhead || !wrapLengthOk(m - kWrapOverhead) ||
      (kekLen != 16 && kekLen != 24 && kekLen != 32)) return kWrapBadLength;
  aes_decrypt_ctx ctx;
  WrapStatus status = aes_decrypt_key(kek, static_cast<int>(kekLen), &ctx) == aes_good ? kWrapOk : kWrapAesFailed;
  const size_t blocks = m / 8 - 1;
  uint8_t a[8], in[16], b[16];
  memcpy(a, wrapped, 8);
  memcpy(plain, wrapped + 8, m - 8);
  for (int j = 5; j >= 0 && status == kWrapOk; --j) {
    for (size_t i = blocks; i >= 1; --i) {
      memcpy(in, a, 8);
      xorCounter(in, static_cast<uint64_t>(blocks) * static_cast<unsigned>(j) + i);
      memcpy(in + 8, plain + 8 * (i - 1), 8);
      if (aes_decrypt(in, b, &ctx) != aes_good) { status = kWrapAesFailed; break; }
      memcpy(a, b, 8);
      memcpy(plain + 8 * (i - 1), b + 8, 8);
    }
  }
  unsigned diff = 0;
  for (int k = 0; k < 8; ++k) diff |= static_cast<unsigned>(a[k] ^ kWrapIV[k]);
  if (status == kWrapOk && diff) status = kWrapIntegrity;
  if (status != kWrapOk) cc_clear(m - kWrapOverhead, plain);
  cc_clear(sizeof(ctx), &ctx);
  cc_clear(sizeof(in), in);
  cc_clear(sizeof(b), b);
  cc_clear(sizeof(a), a);
  return status;
}

bool selfTest()
{
  static const uint8_t kek[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
  };
  static const uint8_t data[32] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
  };
  static const uint8_t expected[40] = {
    0x28, 0xc9, 0xf4, 0x04, 0xc4, 0xb8, 0x10, 0xf4, 0xcb, 0xcc, 0xb3, 0x5c, 0xfb, 0x87,
    0xf8, 0x26, 0x3f, 0x57, 0x86, 0xe2, 0xd8, 0x0e, 0xd3, 0x26, 0xcb, 0xc7, 0xf0, 0xe7,
    0x1a, 0x99, 0xf4, 0x3b, 0xfb, 0x98, 0x8b, 0x9b, 0x7a, 0x02, 0xdd, 0x21,
  };
  uint8_t wrapped[40], back[32];
  bool ok = rfc3394Wrap(kek, 32, data, 32, wrapped) == kWrapOk && !memcmp(wrapped, expected, 40) &&
            rfc3394Unwrap(kek, 32, wrapped, 40, back) == kWrapOk && !memcmp(back, data, 32);
  wrapped[17] ^= 0x01;
  ok = ok && rfc3394Unwrap(kek, 32, wrapped, 40, back) == kWrapIntegrity;
  cc_clear(sizeof(wrapped), wrapped);
  cc_clear(sizeof(back), back);
  return ok;
}

int classSlot(int32_t keyClass)
{
  for (size_t i = 0; i < kClassSlots; ++i) {
    if (kKeyedClasses[i] == keyClass) return static_cast<int>(i);
  }
  return -1;
}

bool knownBag(int32_t bag) { return bag == 0 || bag == -3 || bag == -6; }

bool scalarInt32(uint64_t v, int32_t *out)
{
  const int32_t s = static_cast<int32_t>(static_cast<uint32_t>(v));
  if (v != static_cast<uint64_t>(static_cast<int64_t>(s)) &&
      v != static_cast<uint64_t>(static_cast<uint32_t>(s))) return false;
  *out = s;
  return true;
}

bool noteOnce(uint32_t kind)
{
  return (__atomic_fetch_or(&gKS.noted, kind, __ATOMIC_RELAXED) & kind) == 0;
}

bool ensureKeys()
{
  uint32_t state = __atomic_load_n(&gKS.keyState, __ATOMIC_ACQUIRE);
  if (state != kKeysAbsent) return state == kKeysReady;
  if (!gKS.lock) return false;
  IOLockLock(gKS.lock);
  state = __atomic_load_n(&gKS.keyState, __ATOMIC_ACQUIRE);
  if (state == kKeysAbsent) {
    const char *why = nullptr;
    if (!kernelAesUsable()) why = "no kernel AES (corecrypto CBC modes not registered)";
    else if (!selfTest()) why = "RFC 3394 self-test failed";
    else {
      read_random(gKS.keys, static_cast<unsigned int>(sizeof(gKS.keys)));
      for (size_t i = 0; i < kClassSlots && !why; ++i) {
        uint8_t any = 0;
        for (size_t k = 0; k < kClassKeyBytes; ++k) any |= gKS.keys[i][k];
        if (!any) why = "random generator returned a zero key";
        for (size_t j = 0; j < i && !why; ++j) {
          if (!memcmp(gKS.keys[i], gKS.keys[j], kClassKeyBytes)) why = "random generator repeated a key";
        }
      }
    }
    if (why) {
      cc_clear(sizeof(gKS.keys), gKS.keys);
      __atomic_store_n(&gKS.keyState, static_cast<uint32_t>(kKeysFailed), __ATOMIC_RELEASE);
      if (noteOnce(kNoteFailed)) printf("PANDORA KEYSTORE: volatile keybag failed: %s\n", why);
    } else {
      __atomic_store_n(&gKS.keyState, static_cast<uint32_t>(kKeysReady), __ATOMIC_RELEASE);
      if (noteOnce(kNoteReady)) {
        printf("PANDORA KEYSTORE: volatile keybag ready (%u class keys, RFC 3394 self-test ok)\n",
               static_cast<unsigned>(kClassSlots));
      }
    }
    state = __atomic_load_n(&gKS.keyState, __ATOMIC_ACQUIRE);
  }
  IOLockUnlock(gKS.lock);
  return state == kKeysReady;
}

size_t outputCapacity(const IOExternalMethodArguments *args)
{
  if (args->structureOutputDescriptor) return args->structureOutputDescriptor->getLength();
  return args->structureOutput ? args->structureOutputSize : 0;
}

IOReturn writeOutput(IOExternalMethodArguments *args, const void *data, size_t n)
{
  if (IOMemoryDescriptor *md = args->structureOutputDescriptor) {
    if (n > md->getLength()) return kAksNoSpace;
    if (md->getLength() > kOutOfLineMax) return kAksBadArgument;
    IOReturn rc = md->prepare();
    if (rc != kIOReturnSuccess) return rc;
    const IOByteCount written = md->writeBytes(0, data, n);
    md->complete();
    if (written != n) return kAksError;
    args->structureOutputDescriptorSize = static_cast<uint32_t>(n);
    return kIOReturnSuccess;
  }
  if (!args->structureOutput || n > args->structureOutputSize) return kAksNoSpace;
  memcpy(args->structureOutput, data, n);
  args->structureOutputSize = static_cast<uint32_t>(n);
  return kIOReturnSuccess;
}
} // namespace

class AppleKeyStoreUserClient final : public IOUserClient {
  OSDeclareDefaultStructors(AppleKeyStoreUserClient);

  static IOReturn refuse(IOReturn rc, uint32_t kind, const char *what, int32_t bag, int32_t keyClass,
                         size_t in, size_t out)
  {
    __atomic_fetch_add(&gKS.refusals, 1, __ATOMIC_RELAXED);
    if (noteOnce(kind)) {
      char name[32] = {};
      proc_selfname(name, static_cast<int>(sizeof(name)));
      printf("PANDORA KEYSTORE: refused %s for %s[%d]: bag %d class %d in %zu out %zu rc 0x%x\n",
             what, name, proc_selfpid(), bag, keyClass, in, out, static_cast<unsigned>(rc));
    }
    return rc;
  }

  IOReturn keyArguments(IOExternalMethodArguments *args, const char *what, int32_t *bag, int32_t *keyClass,
                        const uint8_t **in, size_t *inSize)
  {
    *bag = 0; *keyClass = 0; *in = nullptr; *inSize = 0;
    if (args->scalarInputCount != 2 || !args->scalarInput ||
        !scalarInt32(args->scalarInput[0], bag) || !scalarInt32(args->scalarInput[1], keyClass)) {
      return refuse(kAksBadArgument, kNoteArguments, what, *bag, *keyClass, 0, 0);
    }
    if (!knownBag(*bag)) return refuse(kAksNotFound, kNoteBag, what, *bag, *keyClass, 0, 0);
    if (classSlot(*keyClass) < 0) {
      return refuse(kAksNotFound, *keyClass == kClassAkpu ? kNotePasscodeClass : kNoteUnknownClass,
                    what, *bag, *keyClass, 0, 0);
    }
    if (args->structureInputDescriptor || !args->structureInput) {
      return refuse(kAksBadArgument, kNoteSize, what, *bag, *keyClass,
                    args->structureInputDescriptor ? 4097 : 0, 0);
    }
    *in = static_cast<const uint8_t *>(args->structureInput);
    *inSize = args->structureInputSize;
    return kIOReturnSuccess;
  }

  IOReturn wrapKey(IOExternalMethodArguments *args)
  {
    int32_t bag, keyClass;
    const uint8_t *in;
    size_t n;
    IOReturn rc = keyArguments(args, "wrap", &bag, &keyClass, &in, &n);
    if (rc != kIOReturnSuccess) return rc;
    if (args->scalarOutputCount < 1 || !args->scalarOutput) {
      return refuse(kAksBadArgument, kNoteArguments, "wrap", bag, keyClass, n, 0);
    }
    if (!wrapLengthOk(n)) return refuse(kAksBadArgument, kNoteSize, "wrap", bag, keyClass, n, outputCapacity(args));
    if (outputCapacity(args) < n + kWrapOverhead) {
      return refuse(kAksNoSpace, kNoteSpace, "wrap", bag, keyClass, n, outputCapacity(args));
    }
    if (!ensureKeys()) return refuse(kAksNotReady, kNoteNotReady, "wrap", bag, keyClass, n, 0);
    uint8_t wrapped[kWrapMaxKey + kWrapOverhead];
    if (rfc3394Wrap(gKS.keys[classSlot(keyClass)], kClassKeyBytes, in, n, wrapped) != kWrapOk) {
      cc_clear(sizeof(wrapped), wrapped);
      return refuse(kAksError, kNoteAes, "wrap (AES)", bag, keyClass, n, 0);
    }
    rc = writeOutput(args, wrapped, n + kWrapOverhead);
    cc_clear(sizeof(wrapped), wrapped);
    if (rc != kIOReturnSuccess) return refuse(rc, kNoteOutput, "wrap output", bag, keyClass, n, outputCapacity(args));
    args->scalarOutput[0] = static_cast<uint64_t>(static_cast<int64_t>(keyClass));
    args->scalarOutputCount = 1;
    __atomic_fetch_add(&gKS.wraps, 1, __ATOMIC_RELAXED);
    if (noteOnce(kNoteFirstWrap)) {
      char name[32] = {};
      proc_selfname(name, static_cast<int>(sizeof(name)));
      printf("PANDORA KEYSTORE: first wrap by %s[%d]: bag %d class %d %zu -> %zu bytes\n",
             name, proc_selfpid(), bag, keyClass, n, n + kWrapOverhead);
    }
    return kIOReturnSuccess;
  }

  IOReturn unwrapKey(IOExternalMethodArguments *args)
  {
    int32_t bag, keyClass;
    const uint8_t *in;
    size_t m;
    IOReturn rc = keyArguments(args, "unwrap", &bag, &keyClass, &in, &m);
    if (rc != kIOReturnSuccess) return rc;
    args->scalarOutputCount = 0;
    if (m < kWrapOverhead || !wrapLengthOk(m - kWrapOverhead)) {
      return refuse(kAksDecodeError, kNoteSize, "unwrap", bag, keyClass, m, outputCapacity(args));
    }
    if (outputCapacity(args) < m - kWrapOverhead) {
      return refuse(kAksNoSpace, kNoteSpace, "unwrap", bag, keyClass, m, outputCapacity(args));
    }
    if (!ensureKeys()) return refuse(kAksNotReady, kNoteNotReady, "unwrap", bag, keyClass, m, 0);
    uint8_t plain[kWrapMaxKey];
    const WrapStatus status = rfc3394Unwrap(gKS.keys[classSlot(keyClass)], kClassKeyBytes, in, m, plain);
    if (status != kWrapOk) {
      cc_clear(sizeof(plain), plain);
      return status == kWrapIntegrity ? refuse(kAksDecodeError, kNoteIntegrity, "unwrap (integrity)", bag, keyClass, m, 0)
                                      : refuse(kAksError, kNoteAes, "unwrap (AES)", bag, keyClass, m, 0);
    }
    rc = writeOutput(args, plain, m - kWrapOverhead);
    cc_clear(sizeof(plain), plain);
    if (rc != kIOReturnSuccess) return refuse(rc, kNoteOutput, "unwrap output", bag, keyClass, m, outputCapacity(args));
    __atomic_fetch_add(&gKS.unwraps, 1, __ATOMIC_RELAXED);
    if (noteOnce(kNoteFirstUnwrap)) {
      char name[32] = {};
      proc_selfname(name, static_cast<int>(sizeof(name)));
      printf("PANDORA KEYSTORE: first unwrap by %s[%d]: bag %d class %d %zu -> %zu bytes\n",
             name, proc_selfpid(), bag, keyClass, m, m - kWrapOverhead);
    }
    return kIOReturnSuccess;
  }

  IOReturn bagArgument(IOExternalMethodArguments *args, const char *what)
  {
    int32_t bag = 0;
    if (args->scalarInputCount != 1 || !args->scalarInput || !scalarInt32(args->scalarInput[0], &bag)) {
      return refuse(kAksBadArgument, kNoteArguments, what, bag, 0, 0, 0);
    }
    if (!knownBag(bag)) return refuse(kAksNotFound, kNoteBag, what, bag, 0, 0, 0);
    args->scalarOutputCount = 0;
    return kIOReturnSuccess;
  }

public:
  IOReturn clientClose(void) APPLE_KEXT_OVERRIDE
  {
    if (!isInactive()) terminate();
    return kIOReturnSuccess;
  }

  IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *,
                          OSObject *, void *) APPLE_KEXT_OVERRIDE
  {
    static const uint8_t bagUUID[16] = {
      0x70, 0x61, 0x6e, 0x64, 0x6f, 0x72, 0x61, 0x00,
      0x6b, 0x65, 0x79, 0x62, 0x61, 0x67, 0x00, 0x01,
    };
    if (!args) return kAksError;
    switch (selector) {
    case 0: case 4: case 5: case 9: case 12: case 13: case 26: case 27: case 55:
    case 100: case 101: case 115:
      args->scalarOutputCount = 0;
      return kIOReturnSuccess;

    case kSelNotifyStateSet:
      __atomic_store_n(&gKS.notifySet, 1u, __ATOMIC_RELAXED);
      args->scalarOutputCount = 0;
      return kIOReturnSuccess;

    case kSelNotifyStateIsSet:
      if (args->scalarOutputCount < 1 || !args->scalarOutput) return kAksBadArgument;
      args->scalarOutput[0] = __atomic_load_n(&gKS.notifySet, __ATOMIC_RELAXED);
      args->scalarOutputCount = 1;
      return kIOReturnSuccess;

    case kSelGetSystem:
      if (args->scalarOutputCount < 1 || !args->scalarOutput) return kAksBadArgument;
      args->scalarOutput[0] = kSystemHandle;
      args->scalarOutputCount = 1;
      return kIOReturnSuccess;

    case kSelGeneration:
      if (args->scalarOutputCount >= 1 && args->scalarOutput) {
        args->scalarOutput[0] = 0;
        args->scalarOutputCount = 1;
      }
      return kIOReturnSuccess;

    case kSelLockState:
      if (args->scalarInputCount != 1 || args->scalarOutputCount != 1 || !args->scalarOutput) return kAksBadArgument;
      args->scalarOutput[0] = kUnlockedSinceBoot;
      return kIOReturnSuccess;

    case kSelDeviceState:
    case kSelExtendedState: {
      if (args->scalarInputCount > 1 || args->scalarOutputCount != 0) return kAksBadArgument;
      uint8_t der[160];
      size_t n = encodeDeviceState(der, sizeof(der), gKS.lockState);
      return n ? writeOutput(args, der, n) : kAksNoSpace;
    }

    case kSelGetBagUUID:
      return writeOutput(args, bagUUID, sizeof(bagUUID));

    case kSelGetConfiguration: {
      IOReturn rc = bagArgument(args, "configuration");
      if (rc != kIOReturnSuccess) return rc;
      uint8_t der[32];
      size_t n = encodeConfiguration(der, sizeof(der));
      rc = n ? writeOutput(args, der, n) : kAksError;
      if (rc != kIOReturnSuccess) return refuse(rc, kNoteOutput, "configuration output", 0, 0, 0, outputCapacity(args));
      if (noteOnce(kNoteConfiguration)) printf("PANDORA KEYSTORE: configuration answered (%zu DER bytes)\n", n);
      return kIOReturnSuccess;
    }

    case kSelLockDevice:
    case kSelLockDeviceFlag: {
      IOReturn rc = bagArgument(args, "lock");
      if (rc == kIOReturnSuccess && noteOnce(kNoteLock)) {
        printf("PANDORA KEYSTORE: lock request answered (no passcode, nothing to lock)\n");
      }
      return rc;
    }

    case kSelWrapKey:
      return wrapKey(args);

    case kSelUnwrapKey:
      return unwrapKey(args);

    default:
      break;
    }

    if (selector < 256) {
      const uint64_t bit = 1ULL << (selector % 64);
      if ((__atomic_fetch_or(&gKS.unsupportedLogged[selector / 64], bit, __ATOMIC_RELAXED) & bit) == 0) {
        char name[32] = {};
        proc_selfname(name, static_cast<int>(sizeof(name)));
        printf("PANDORA KEYSTORE: %s[%d] selector %u (0x%x) unsupported (sc %u/%u st %lu/%lu ool %d/%d)\n",
               name, proc_selfpid(), selector, selector,
               static_cast<unsigned>(args->scalarInputCount), static_cast<unsigned>(args->scalarOutputCount),
               static_cast<unsigned long>(args->structureInputSize), static_cast<unsigned long>(args->structureOutputSize),
               args->structureInputDescriptor != nullptr, args->structureOutputDescriptor != nullptr);
      }
    }
    return kAksUnsupported;
  }
};
OSDefineMetaClassAndStructors(AppleKeyStoreUserClient, IOUserClient)

class AppleKeyStore final : public IOService {
  OSDeclareDefaultStructors(AppleKeyStore);

  IOReturn openClient(task_t task, void *security, UInt32 type, OSDictionary *properties, IOUserClient **out)
  {
    if (!out) return kIOReturnBadArgument;
    *out = nullptr;
    AppleKeyStoreUserClient *client = OSTypeAlloc(AppleKeyStoreUserClient);
    if (!client) return kIOReturnNoMemory;
    if (!client->initWithTask(task, security, type, properties) || !client->attach(this)) {
      client->release();
      return kIOReturnError;
    }
    if (!client->start(this)) {
      client->detach(this);
      client->release();
      return kIOReturnError;
    }
    __atomic_fetch_add(&gKS.opens, 1, __ATOMIC_RELAXED);
    if (noteOnce(kNoteFirstOpen)) {
      char name[32] = {};
      proc_selfname(name, static_cast<int>(sizeof(name)));
      printf("PANDORA KEYSTORE: first client opened by %s[%d]\n", name, proc_selfpid());
    }
    *out = client;
    return kIOReturnSuccess;
  }

public:
  bool start(IOService *provider) APPLE_KEXT_OVERRIDE
  {
    if (!IOService::start(provider)) return false;
    uint32_t sls = 0;
    if (PE_parse_boot_argn("pandora_keystore_sls", &sls, sizeof(sls)) && sls <= 7) {
      gKS.lockState = sls;
    } else {
      gKS.lockState = 0;
    }
    if (!gKS.lock) gKS.lock = IOLockAlloc();
    setName("AppleKeyStore");
    setProperty("KeyOperationsAvailable", gKS.lock != nullptr);
    registerService();
    printf("PANDORA KEYSTORE: AppleKeyStore published (no SEP, no passcode; sls=%u, volatile RFC 3394 keybag)\n",
           gKS.lockState);
    return true;
  }

  IOReturn newUserClient(task_t t, void *s, UInt32 type, OSDictionary *p, IOUserClient **out) APPLE_KEXT_OVERRIDE
  {
    return openClient(t, s, type, p, out);
  }

  IOReturn newUserClient(task_t t, void *s, UInt32 type, IOUserClient **out) APPLE_KEXT_OVERRIDE
  {
    return openClient(t, s, type, nullptr, out);
  }
};
OSDefineMetaClassAndStructors(AppleKeyStore, IOService)

extern "C" void pandora_keystore_start(void)
{
  uint32_t on = 1;
  PE_parse_boot_argn("pandora_keystore", &on, sizeof(on));
  if (!on) {
    printf("PANDORA KEYSTORE: off (pandora_keystore=0)\n");
    return;
  }
  const OSSymbol *name = OSSymbol::withCString("AppleKeyStore");
  bool absent = name && !OSMetaClass::getMetaClassWithName(name);
  OSSafeReleaseNULL(name);
  if (!absent) {
    printf("PANDORA KEYSTORE: AppleKeyStore class already present, skipping\n");
    return;
  }
  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) {
    printf("PANDORA KEYSTORE: cannot begin class registration\n");
    return;
  }
  pandora_keystore_class_init();
  OSReturn status = OSMetaClass::postModLoad(handle);
  if (status != kOSReturnSuccess) {
    printf("PANDORA KEYSTORE: class registration failed 0x%x\n", status);
    return;
  }
  IOService *resources = IOService::getResourceService();
  AppleKeyStore *store = OSTypeAlloc(AppleKeyStore);
  const char *step = !resources ? "resources" : !store ? "alloc" : !store->init() ? "init" :
                     !store->attach(resources) ? "attach" : !store->start(resources) ? "start" : nullptr;
  if (step) {
    printf("PANDORA KEYSTORE: %s failed\n", step);
    if (store && step[0] == 's') store->detach(resources);
  }
  OSSafeReleaseNULL(store);
}
