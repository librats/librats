#include <fbjni/fbjni.h>
#include <jni.h>

#include "LibratsRNOnLoad.hpp"

// Registers the HybridObjects listed under "autolinking" in nitro.json
// (NativeNode, NativeLibrary) when Android loads libLibratsRN.so.
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  return facebook::jni::initialize(vm, [] { margelo::nitro::librats::registerAllNatives(); });
}
