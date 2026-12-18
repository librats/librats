#!/usr/bin/env node
//
// Prints what the addon links, for binding.gyp: `<!@(node scripts/librats-link.js <config>)`.
//
// The list comes from the rats.pc that build-librats.js installed into
// build-native/stage/<config>. librats is not one archive: it needs degitx
// libdegitx's archives and their system libraries, in an order a single-pass linker
// accepts, and the librats build is what knows them (cmake/RatsPkgConfig.cmake).
// Reading that file keeps this binding from carrying its own copy of the list.
//
// Archives found in the prefix are printed as full paths, everything else as the
// linker expects it: `ws2_32.lib` for MSVC, `-lpthread` / `-framework X` elsewhere.
// gyp splits the output the way a POSIX shell would, so every item is quoted and
// uses forward slashes.

'use strict';

const fs = require('fs');
const path = require('path');

const config = process.argv[2] || 'Release';
const prefix = path.resolve(__dirname, '..', 'build-native', 'stage', config);
const pcFile = path.join(prefix, 'lib', 'pkgconfig', 'rats.pc');
const msvc = process.platform === 'win32';

if (!fs.existsSync(pcFile)) {
    console.error(`librats-link: ${pcFile} not found; run scripts/build-librats.js first`);
    process.exit(1);
}

// Variables (name=value) and fields (Name: value), with ${var} references.
const vars = { pcfiledir: path.dirname(pcFile) };
let libs = '';
const expand = (value) => value.replace(/\$\{(\w+)\}/g, (_, name) => vars[name] ?? '');
for (const line of fs.readFileSync(pcFile, 'utf8').split(/\r?\n/)) {
    let m;
    if ((m = /^(\w+)=(.*)$/.exec(line))) {
        vars[m[1]] = expand(m[2].trim());
    } else if ((m = /^Libs:\s*(.*)$/.exec(line))) {
        libs = expand(m[1]);
    }
}

const items = [];
const libDirs = [];
const tokens = libs.split(/\s+/).filter(Boolean);
for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.startsWith('-L')) {
        libDirs.push(token.slice(2));
    } else if (token.startsWith('-l')) {
        const name = token.slice(2);
        const file = msvc ? `${name}.lib` : `lib${name}.a`;
        const found = libDirs.map((dir) => path.join(dir, file)).find((p) => fs.existsSync(p));
        items.push(found ? path.resolve(found) : (msvc ? file : token));
    } else if (token === '-framework' && i + 1 < tokens.length) {
        items.push(token, tokens[++i]);
    } else {
        items.push(token);   // a flag such as -pthread, or a full path
    }
}

process.stdout.write(items.map((item) => `"${item.replace(/\\/g, '/')}"`).join(' ') + '\n');
