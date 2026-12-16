{
  "targets": [
    {
      "target_name": "librats",
      "product_name": "librats",
      "sources": [
        "src/librats_node.cpp"
      ],
      "include_dirs": [
        "<!@(node -p \"require('node-addon-api').include\")",
        # The headers scripts/build-librats.js installed, generated ones included,
        # from whichever tree it built (the repository, or native-src/ in an npm
        # install). Both configurations install the same headers; Release always
        # exists.
        "build-native/stage/Release/include"
      ],
      "dependencies": [
        "<!(node -p \"require('node-addon-api').gyp\")"
      ],
      "cflags!": [ "-fno-exceptions" ],
      "cflags_cc!": [ "-fno-exceptions" ],
      "cflags_cc": [ "-std=c++20" ],
      "xcode_settings": {
        "GCC_ENABLE_CPP_EXCEPTIONS": "YES",
        "CLANG_CXX_LIBRARY": "libc++",
        "CLANG_CXX_LANGUAGE_STANDARD": "c++20",
        "MACOSX_DEPLOYMENT_TARGET": "13.3"
      },
      "msvs_settings": {
        "VCCLCompilerTool": {
          "ExceptionHandling": 1,
          "RuntimeLibrary": 2,
          "AdditionalOptions": [ "/std:c++20" ]
        }
      },
      # SWALLOW_UNTHROWABLE: a callback still queued when a Worker or the process
      # is torn down is called into an environment that can no longer run JS; its
      # failure must be dropped, not turned into napi_fatal_error.
      "defines": [ "NAPI_DISABLE_CPP_EXCEPTIONS", "NODE_API_SWALLOW_UNTHROWABLE_EXCEPTIONS" ],
      "conditions": [
        ["OS=='win'", {
          # Link what scripts/build-librats.js installed: rats.lib (built with
          # RATS_BINDINGS=ON, so the rats_* C ABI is inside), degitx common's
          # libraries and the system libraries, as rats.pc lists them.
          "configurations": {
            "Debug": {
              "msvs_settings": {
                "VCCLCompilerTool": {
                  "RuntimeLibrary": 3
                },
                "VCLinkerTool": {
                  "AdditionalDependencies": [
                    "<!@(node scripts/librats-link.js Debug)"
                  ]
                }
              }
            },
            "Release": {
              "msvs_settings": {
                "VCCLCompilerTool": {
                  "RuntimeLibrary": 2
                },
                "VCLinkerTool": {
                  "AdditionalDependencies": [
                    "<!@(node scripts/librats-link.js Release)"
                  ]
                }
              }
            }
          },
          "defines": [
            "WIN32_LEAN_AND_MEAN",
            "_WIN32_WINNT=0x0600"
          ]
        }],
        ["OS=='linux'", {
          # librats, degitx common and the system libraries, in link order, as
          # rats.pc lists them (see scripts/librats-link.js).
          "libraries": [
            "<!@(node scripts/librats-link.js Release)"
          ],
          "libraries!": [
            "-undefined dynamic_lookup"
          ],
          "link_settings": {
            "libraries": [
              "-lpthread"
            ]
          }
        }],
        ["OS=='mac'", {
          "libraries": [
            "<!@(node scripts/librats-link.js Release)"
          ],
          "link_settings": {
            "libraries": [
              "-lpthread"
            ]
          }
        }]
      ]
    }
  ]
}
