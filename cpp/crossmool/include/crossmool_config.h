#ifndef CROSSMOOL_CONFIG_H
#define CROSSMOOL_CONFIG_H

// Library version — keep in sync with project(crossmool-cpp VERSION ...) in
// CMakeLists.txt. Consumers can print it at runtime without linking a symbol.
#define CROSSMOOL_CPP_VERSION "1.10.0"
#define CROSSMOOL_CPP_VERSION_MAJOR 1
#define CROSSMOOL_CPP_VERSION_MINOR 10
#define CROSSMOOL_CPP_VERSION_PATCH 0

// DLL export / import control
#ifdef _MSC_VER
  #ifdef CROSSMOOL_BUILD_DLL
    #define CROSSMOOL_API __declspec(dllexport)
  #else
    #ifdef CROSSMOOL_USE_DLL
      #define CROSSMOOL_API __declspec(dllimport)
    #else
      #define CROSSMOOL_API
    #endif
  #endif
#else
  #define CROSSMOOL_API
#endif

#endif // CROSSMOOL_CONFIG_H
