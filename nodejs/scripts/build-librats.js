#!/usr/bin/env node

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const os = require('os');

// Determine platform
const isWindows = process.platform === 'win32';
const isMac = process.platform === 'darwin';
const isLinux = process.platform === 'linux';

// Paths
const nodejsRoot = path.resolve(__dirname, '..');
const buildDir = path.resolve(nodejsRoot, 'build-native');

// Determine source location:
// 1. Inside the librats repository: the project root (../../ from scripts). It
//    wins whenever it exists, because native-src/ is only a snapshot of it made
//    by `npm run prepare` and goes stale as soon as the sources change.
// 2. Installed from npm: the bundled snapshot in nodejs/native-src/.
let projectRoot;
let srcDir;
let cmakeLists;

const nativeSrcDir = path.resolve(nodejsRoot, 'native-src');
const devProjectRoot = path.resolve(__dirname, '..', '..');
const isRepoCheckout = fs.existsSync(path.join(devProjectRoot, 'CMakeLists.txt')) &&
    fs.existsSync(path.join(devProjectRoot, 'src', 'librats', 'bindings', 'rats.h'));

if (isRepoCheckout) {
    projectRoot = devProjectRoot;
    srcDir = path.resolve(devProjectRoot, 'src');
    cmakeLists = path.resolve(devProjectRoot, 'CMakeLists.txt');
    console.log('Using source files from project root (development mode)');
} else if (fs.existsSync(path.join(nativeSrcDir, 'CMakeLists.txt'))) {
    projectRoot = nativeSrcDir;
    srcDir = path.resolve(nativeSrcDir, 'src');
    cmakeLists = path.resolve(nativeSrcDir, 'CMakeLists.txt');
    console.log('Using bundled source files from native-src/');
} else {
    console.error('ERROR: Cannot find librats source files.');
    console.error('');
    console.error('Checked locations:');
    console.error(`  - ${nativeSrcDir} (npm install)`);
    console.error(`  - ${devProjectRoot} (development)`);
    console.error('');
    console.error('If you installed from npm, the package may be corrupted.');
    console.error('Try: npm cache clean --force && npm install librats');
    console.error('');
    console.error('If you are developing locally, make sure you are in the librats repository.');
    process.exit(1);
}

console.log('Building librats native library...');
console.log(`Platform: ${process.platform}`);
console.log(`Source root: ${projectRoot}`);
console.log(`Build directory: ${buildDir}`);

// Check if CMake is installed
try {
    execSync('cmake --version', { stdio: 'pipe' });
    console.log('✓ CMake found');
} catch (error) {
    console.error('\n❌ ERROR: CMake is not installed or not in PATH');
    console.error('\nCMake is required to build librats.');
    console.error('Please install CMake:');
    if (isWindows) {
        console.error('  - Download from: https://cmake.org/download/');
        console.error('  - Or use: winget install Kitware.CMake');
        console.error('  - Or use: choco install cmake');
    } else if (isMac) {
        console.error('  - Use Homebrew: brew install cmake');
        console.error('  - Or download from: https://cmake.org/download/');
    } else if (isLinux) {
        console.error('  - Use: sudo apt install cmake');
        console.error('  - Or: sudo yum install cmake');
        console.error('  - Or download from: https://cmake.org/download/');
    }
    console.error('\nAfter installing CMake, run: npm install\n');
    process.exit(1);
}

// Verify CMakeLists.txt exists
if (!fs.existsSync(cmakeLists)) {
    console.error('ERROR: CMakeLists.txt not found.');
    console.error(`Expected at: ${cmakeLists}`);
    process.exit(1);
}

// Verify src directory exists
if (!fs.existsSync(srcDir)) {
    console.error('ERROR: src directory not found.');
    console.error(`Expected at: ${srcDir}`);
    process.exit(1);
}

// Create build directory if it doesn't exist
if (!fs.existsSync(buildDir)) {
    console.log(`Creating build directory: ${buildDir}`);
    fs.mkdirSync(buildDir, { recursive: true });
} else {
    // Clear CMake cache if it exists to avoid source directory mismatch errors
    const cmakeCache = path.join(buildDir, 'CMakeCache.txt');
    if (fs.existsSync(cmakeCache)) {
        console.log('Clearing existing CMake cache...');
        fs.unlinkSync(cmakeCache);
        
        // Also remove CMakeFiles directory for a clean reconfigure
        const cmakeFiles = path.join(buildDir, 'CMakeFiles');
        if (fs.existsSync(cmakeFiles)) {
            fs.rmSync(cmakeFiles, { recursive: true, force: true });
        }
    }
}

// Helper function to execute commands
function exec(command, options = {}) {
    console.log(`> ${command}`);
    try {
        execSync(command, {
            cwd: buildDir,
            stdio: 'inherit',
            ...options
        });
    } catch (error) {
        console.error(`Command failed: ${command}`);
        throw error;
    }
}

try {
    // Configure CMake with appropriate options
    console.log('\nConfiguring CMake...');
    
    let cmakeArgs = [
        '-DRATS_BUILD_TESTS=OFF',
        '-DRATS_BUILD_CLIENT=OFF',
        '-DRATS_BUILD_EXAMPLES=OFF',
        '-DRATS_STATIC_LIBRARY=ON',
        '-DRATS_BINDINGS=ON',
        // The addon links an install prefix (build-native/stage/<config>): the
        // archives of librats and degitx common, their headers, and rats.pc, which
        // binding.gyp reads the link line from (scripts/librats-link.js).
        '-DRATS_INSTALL=ON',
        '-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreadedDLL'
    ];

    // Add platform-specific CMake arguments
    if (isWindows) {
        // MSVC is required: node-gyp links the addon with MSVC, which cannot
        // consume a MinGW archive, and librats needs MSVC 19.44 (Visual Studio
        // 2022 17.14) or newer. vswhere ships with every Visual Studio and Build
        // Tools install, wherever it was installed to. A newer Visual Studio than
        // listed here is left to CMake, which picks the newest one it knows.
        const generators = { '2022': 'Visual Studio 17 2022' };
        let generator = null;
        const vswhere = path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)',
                                  'Microsoft Visual Studio', 'Installer', 'vswhere.exe');
        if (fs.existsSync(vswhere)) {
            try {
                const year = execSync(`"${vswhere}" -latest -products * ` +
                    '-requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 ' +
                    '-property catalog_productLineVersion', { encoding: 'utf8' }).trim();
                generator = generators[year] || null;
            } catch (e) {
                // fall through to CMake's own choice
            }
        }

        if (generator) {
            cmakeArgs.push(`-G "${generator}"`);
            cmakeArgs.push('-A x64');
        }
    } else {
        // Single-configuration Makefiles: the build type is chosen here, and left
        // unset it would be an unoptimised build.
        cmakeArgs.push('-G "Unix Makefiles"');
        cmakeArgs.push('-DCMAKE_BUILD_TYPE=Release');
    }

    // Remove what an earlier build installed, so the check after building can
    // only find a package this run produced.
    const stageDir = path.join(buildDir, 'stage');
    fs.rmSync(stageDir, { recursive: true, force: true });

    // Calculate the relative path from build directory to source root
    const relativePath = path.relative(buildDir, projectRoot);
    const cmakeConfigCmd = `cmake ${cmakeArgs.join(' ')} "${relativePath}"`;
    exec(cmakeConfigCmd);

    // Build the library
    console.log('\nBuilding librats library...');
    
    // Windows builds both configurations binding.gyp can link (node-gyp's
    // Debug and Release); a Makefile build is the one Release configuration.
    // Each is installed into its own prefix: the two have the same file names.
    const configs = isWindows ? ['Debug', 'Release'] : ['Release'];
    for (const config of configs) {
        if (isWindows) {
            exec(`cmake --build . --config ${config} --parallel`);
        } else {
            exec('cmake --build . -- -j4');
        }
        exec(`cmake --install . --config ${config} --prefix "${path.join(stageDir, config)}"`);
    }
    console.log(`\nLibrats built successfully (${configs.join(' and ')})`);
    console.log('\nBuild directory:', buildDir);

    // binding.gyp reads the link line from rats.pc; without it there is nothing
    // to link, so stop here rather than fail later in node-gyp.
    for (const config of configs) {
        const pc = path.join(stageDir, config, 'lib', 'pkgconfig', 'rats.pc');
        if (!fs.existsSync(pc)) {
            throw new Error(`the build installed no ${pc}`);
        }
        console.log(`✓ Installed: ${path.join(stageDir, config)}`);
    }

    console.log('\n✓ Librats build completed successfully!\n');

} catch (error) {
    console.error('\n✗ Failed to build librats library');
    console.error('Error:', error.message);
    
    // Provide helpful error messages
    console.error('\nTroubleshooting:');
    
    if (isWindows) {
        console.error('- Ensure Visual Studio Build Tools or Visual Studio is installed');
        console.error('- Download from: https://visualstudio.microsoft.com/downloads/');
        console.error('- Or run: npm install --global windows-build-tools');
    } else if (isMac) {
        console.error('- Ensure Xcode Command Line Tools are installed');
        console.error('- Run: xcode-select --install');
    } else if (isLinux) {
        console.error('- Ensure build-essential is installed');
        console.error('- Run: sudo apt install build-essential cmake');
    }
    
    console.error('- Ensure CMake is installed and available in PATH');
    console.error('- CMake download: https://cmake.org/download/');
    
    process.exit(1);
}
