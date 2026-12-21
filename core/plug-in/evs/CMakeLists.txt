# EVS: the RTP payload format, SDP rules and relay conversion are here; the
# codec is an external library with the libevs3gpp C API (evs3gpp.h), which
# the 3GPP reference code (TS 26.443) can be built into (doc/Readme.evs.txt).
# Without it only the unit tests of the codec-independent parts are built.
find_package(Evs3gpp)

set(evs_RTP_SRCS
    EvsAmrwbRelay.cpp
    EvsFmtp.cpp
    EvsPayload.cpp
    EvsRtcpApp.cpp
)

IF(EVS3GPP_FOUND)
    MESSAGE(STATUS "EVS codec library: ${EVS3GPP_LIBRARIES} (${EVS3GPP_INCLUDE_DIR})")
    set(evs_SRCS evs.cpp EvsSession.cpp ${evs_RTP_SRCS})
    IF(SEMS_USE_GTEST)
        file(GLOB evs_UNIT_SRCS unit_tests/*.cpp unit_tests/codec/*.cpp)
    ENDIF(SEMS_USE_GTEST)
    include_directories(${EVS3GPP_INCLUDE_DIR})
    set(sems_module_name evs)
    set(sems_module_libs ${EVS3GPP_LIBRARIES})
    include(${CMAKE_SOURCE_DIR}/cmake/module.rules.txt)
ELSEIF(SEMS_USE_GTEST)
    MESSAGE(STATUS "EVS codec library (libevs3gpp) not found: no evs plug-in, codec-independent tests only")
    file(GLOB evs_UNIT_SRCS unit_tests/*.cpp)
    INCLUDE_DIRECTORIES(${CMAKE_SOURCE_DIR})
    ADD_DEFINITIONS(-DMOD_NAME="evs_unit" -DMODULE_VERSION="${SEMS_VERSION}")
    ADD_DEFINITIONS("-fmacro-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}/=evs:")
    ADD_LIBRARY(sems_evs_unit MODULE ${evs_RTP_SRCS} ${evs_UNIT_SRCS})
    TARGET_LINK_LIBRARIES(sems_evs_unit ${CMAKE_DL_LIBS})
    SET_TARGET_PROPERTIES(sems_evs_unit PROPERTIES OUTPUT_NAME evs_unit PREFIX "")
ENDIF(EVS3GPP_FOUND)
