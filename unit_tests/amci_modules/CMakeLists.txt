# Codec (amci) modules for the AmciModuleInfo tests (tests/1_amci_module_info_test.cpp): loaded by
# the tests from this build directory, not installed.
#
#   amci_test_cpp     C++, BEGIN_EXPORTS, AMCI_CONFIGURE and AMCI_DESCRIPTION: version,
#                     configuration and description
#   amci_test_c       C, BEGIN_EXPORTS, no description: version only
#   amci_test_old     C, amci_exports written as modules built before amci_version,
#                     amci_description and amci_configure: none (and it still loads)
#   amci_test_badcfg  C, AMCI_CONFIGURE rejecting a configuration with "invalid" in it

add_library(amci_test_cpp MODULE amci_test_cpp.cpp)
target_compile_definitions(amci_test_cpp PRIVATE MODULE_VERSION="1.2.3-cpp")

add_library(amci_test_c MODULE amci_test_c.c)
target_compile_definitions(amci_test_c PRIVATE MODULE_VERSION="4.5.6-c")

add_library(amci_test_old MODULE amci_test_old.c)

add_library(amci_test_badcfg MODULE amci_test_badcfg.c)
target_compile_definitions(amci_test_badcfg PRIVATE MODULE_VERSION="7.8.9-badcfg")

foreach(m amci_test_cpp amci_test_c amci_test_old amci_test_badcfg)
	target_include_directories(${m} PRIVATE ${CMAKE_SOURCE_DIR}/core)
	set_target_properties(${m} PROPERTIES PREFIX "" LIBRARY_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endforeach()

set(AMCI_TEST_MODULES_DIR ${CMAKE_CURRENT_BINARY_DIR} PARENT_SCOPE)
set(AMCI_TEST_MODULES amci_test_cpp amci_test_c amci_test_old amci_test_badcfg PARENT_SCOPE)
