package com.librats.rn

import com.facebook.react.ReactPackage
import com.facebook.react.bridge.NativeModule
import com.facebook.react.bridge.ReactApplicationContext
import com.facebook.react.uimanager.ViewManager
import com.margelo.nitro.librats.LibratsRNOnLoad

/**
 * Exports no modules and no views: the HybridObjects reach JS through Nitro's
 * registry, not the React bridge. It exists for two reasons anyway.
 *
 * 1. React Native's Android autolinking looks for a class implementing
 *    ReactPackage and silently skips a dependency that has none, so without it
 *    the Gradle project is never added and the module does not exist on Android.
 * 2. It loads the native library. Nitrogen generates an idempotent
 *    LibratsRNOnLoad.initializeNative() but nothing calls it; doing it here means
 *    libLibratsRN.so is loaded, and JNI_OnLoad has registered every HybridObject,
 *    before any JS asks for one.
 */
class LibratsRNPackage : ReactPackage {
  init {
    LibratsRNOnLoad.initializeNative()
  }

  override fun createNativeModules(reactContext: ReactApplicationContext): List<NativeModule> =
    emptyList()

  override fun createViewManagers(
    reactContext: ReactApplicationContext
  ): List<ViewManager<*, *>> = emptyList()
}
