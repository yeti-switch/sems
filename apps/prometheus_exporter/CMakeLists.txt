SET(sems_module_name prometheus_exporter)

# CONFIGURE_DEPENDS: a source added later is built in without rerunning cmake by hand.
# not recursive: the module's sources, without unit_tests/
file(GLOB prometheus_exporter_SRCS CONFIGURE_DEPENDS "*.cpp")

if(SEMS_USE_GTEST)
    file(GLOB prometheus_exporter_UNIT_SRCS CONFIGURE_DEPENDS unit_tests/*.cpp)
endif(SEMS_USE_GTEST)

SET(prometheus_exporter_config_files "")
SET(prometheus_exporter_config_dist_files prometheus_exporter)
SET(sems_module_libs event)

INCLUDE(${CMAKE_SOURCE_DIR}/cmake/module.rules.txt)

