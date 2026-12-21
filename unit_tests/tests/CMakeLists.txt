SET(sems_module_name core_unit)
file(GLOB_RECURSE core_unit_SRCS *.cpp)
# exporter output (1_prometheus_format_test.cpp): its serializer, without the module and its http server
list(APPEND core_unit_SRCS ${CMAKE_SOURCE_DIR}/apps/prometheus_exporter/PrometheusFormat.cpp)
SET(sems_module_libs BOTAN_bundled)

SET(MODULE_VERSION "${SEMS_VERSION}")
ADD_DEFINITIONS(-DMOD_NAME="${sems_module_name}"  -DMODULE_VERSION="${MODULE_VERSION}")

# tests which detect nothing without a sanitizer are skipped if it is disabled
IF(USE_ADDRESS_SANITIZER)
    ADD_DEFINITIONS(-DUSE_ADDRESS_SANITIZER)
ENDIF(USE_ADDRESS_SANITIZER)
IF(USE_UB_SANITIZER)
    ADD_DEFINITIONS(-DUSE_UB_SANITIZER)
ENDIF(USE_UB_SANITIZER)

INCLUDE_DIRECTORIES(${CMAKE_SOURCE_DIR})
ADD_DEFINITIONS("-fmacro-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}/=${sems_module_name}:")
ADD_LIBRARY(sems_${sems_module_name} MODULE ${${sems_module_name}_SRCS})
TARGET_LINK_LIBRARIES(sems_${sems_module_name} ${CMAKE_DL_LIBS} ${sems_module_libs})
SET_TARGET_PROPERTIES(sems_${sems_module_name} PROPERTIES OUTPUT_NAME ${sems_module_name})
SET_TARGET_PROPERTIES(sems_${sems_module_name} PROPERTIES PREFIX "")

# AmciModuleInfo tests (1_amci_module_info_test.cpp): load the test codec modules of ../amci_modules
target_compile_definitions(sems_${sems_module_name} PRIVATE AMCI_TEST_MODULES_DIR="${AMCI_TEST_MODULES_DIR}")
add_dependencies(sems_${sems_module_name} ${AMCI_TEST_MODULES})
