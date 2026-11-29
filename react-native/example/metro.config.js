const path = require('path');
const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');

// The package under test is one directory up and linked (file:..), not copied,
// so Metro watches it as source.
const moduleRoot = path.resolve(__dirname, '..');

/** @type {import('@react-native/metro-config').MetroConfig} */
const config = {
  watchFolders: [moduleRoot],
  resolver: {
    // Map the package straight to its source rather than through the
    // node_modules link, which Metro does not follow everywhere (a Windows
    // junction, for one).
    extraNodeModules: { 'react-native-librats': moduleRoot },
    // The package has its own node_modules (Nitro, for its codegen). Resolving
    // through the link would bundle that second copy beside the app's, so
    // resolution is pinned to the app's node_modules and the package's blocked.
    nodeModulesPaths: [path.resolve(__dirname, 'node_modules')],
    blockList: [new RegExp(`^${escape(path.join(moduleRoot, 'node_modules'))}[\\/].*$`)],
  },
};

// Escape a path for a RegExp, Windows separators included.
function escape(p) {
  return p.replace(/[/\^$*+?.()|[\]{}]/g, '\$&');
}

module.exports = mergeConfig(getDefaultConfig(__dirname), config);
