SET(sems_module_name prometheus_exporter)

# CONFIGURE_DEPENDS: a source added later is built in without rerunning cmake by hand
file(GLOB_RECURSE prometheus_exporter_SRCS CONFIGURE_DEPENDS "*.cpp")

SET(prometheus_exporter_config_files "")
SET(prometheus_exporter_config_dist_files prometheus_exporter)
SET(sems_module_libs event)

INCLUDE(${CMAKE_SOURCE_DIR}/cmake/module.rules.txt)

