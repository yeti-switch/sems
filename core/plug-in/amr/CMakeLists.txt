find_package(opencore-amr REQUIRED)

set(amr_SRCS
    amr.cpp
    AmrCodec.cpp
    AmrConfig.cpp
    AmrFmtp.cpp
    AmrModeController.cpp
    AmrNbHoming.cpp
    AmrPacketizer.cpp
)

IF(SEMS_USE_GTEST)
    file(GLOB amr_UNIT_SRCS unit_tests/*.cpp)
ENDIF(SEMS_USE_GTEST)

set(sems_module_name amr)
set(sems_module_libs ${OPENCORE-AMR_LIBRARIES})

include(${CMAKE_SOURCE_DIR}/cmake/module.rules.txt)
