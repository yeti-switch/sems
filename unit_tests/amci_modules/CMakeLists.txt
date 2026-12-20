# Codec (amci) modules for the AmciModuleInfo tests (tests/1_amci_module_info_test.cpp): loaded by
# the tests from this build directory, not installed.
#
#   amci_test_cpp  C++, BEGIN_EXPORTS and AMCI_DESCRIPTION: version and description
#   amci_test_c    C, BEGIN_EXPORTS, no description: version only
#   amci_test_old  C, amci_exports written as modules built before amci_version and
#                  amci_description: neither (and it still loads)

add_library(amci_test_cpp MODULE amci_test_cpp.cpp)
target_compile_definitions(amci_test_cpp PRIVATE MODULE_VERSION="1.2.3-cpp")

add_library(amci_test_c MODULE amci_test_c.c)
target_compile_definitions(amci_test_c PRIVATE MODULE_VERSION="4.5.6-c")

add_library(amci_test_old MODULE amci_test_old.c)

foreach(m amci_test_cpp amci_test_c amci_test_old)
	target_include_directories(${m} PRIVATE ${CMAKE_SOURCE_DIR}/core)
	set_target_properties(${m} PROPERTIES PREFIX "" LIBRARY_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
endforeach()

set(AMCI_TEST_MODULES_DIR ${CMAKE_CURRENT_BINARY_DIR} PARENT_SCOPE)
set(AMCI_TEST_MODULES amci_test_cpp amci_test_c amci_test_old PARENT_SCOPE)
