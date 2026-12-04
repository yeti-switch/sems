FILE(GLOB options_prober_SRCS "*.cpp")

IF(SEMS_USE_GTEST)
    file(GLOB options_prober_UNIT_SRCS unit_tests/*.cpp)
ENDIF(SEMS_USE_GTEST)

SET(sems_module_name options_prober)
INCLUDE(${CMAKE_SOURCE_DIR}/cmake/module.rules.txt)
