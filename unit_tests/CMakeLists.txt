find_package(GTest REQUIRED)

# codec modules for the AmciModuleInfo tests, before tests/ which uses their directory
add_subdirectory(amci_modules)
add_subdirectory(tests)

set(SEMS_UT sems-tester)

include_directories(${BOTAN_BUNDLED_INCLUDE_DIRS}
                    ${SPANDSP_BUNDLED_INCLUDE_DIRS}
                    ${CONFUSE_BUNDLED_INCLUDE_DIRS}
                    ${SRTP_BUNDLED_INCLUDE_DIRS}
                    ${CMAKE_SOURCE_DIR}/unit_tests)

file(GLOB tester_SRCS "*.c*")

add_executable(${SEMS_UT}
    ${tester_SRCS})
set_property(TARGET ${SEMS_UT} PROPERTY ENABLE_EXPORTS ON)
target_link_libraries(${SEMS_UT} libsems event event_pthreads ev GTest::gtest GTest::gtest_main)

install(TARGETS ${SEMS_UT} RUNTIME DESTINATION ${SEMS_EXEC_PREFIX}/bin)

if (BUILD_TESTING)
    set(CMAKE_GTEST_DISCOVER_TESTS_DISCOVERY_MODE PRE_TEST)
    gtest_discover_tests(${SEMS_UT}
        WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        TEST_FILTER "-*.DISABLED_*:FaxTest.*:RTPStream.SingleStreams:ZRTPTest.SingleTest:TransportTest.WebSocket"
    )

    file(MAKE_DIRECTORY
        ${CMAKE_CURRENT_BINARY_DIR}/rsr
        ${CMAKE_CURRENT_BINARY_DIR}/logs
    )
    set(CMAKE_CTEST_ARGUMENTS "--timeout 15" "--repeat after-timeout:3")

    if(ENABLE_LLVM_COVERAGE)
        set(COV_DIR ${CMAKE_BINARY_DIR}/coverage)
        set(COV_AUDIO_PLUGINS adpcm amr codec2 g722 g729 gsm ilbc isac l16 opus silk speex wav)
        string(JOIN "|" COV_AUDIO_REGEX ${COV_AUDIO_PLUGINS})
        string(JOIN "," COV_AUDIO_GLOB ${COV_AUDIO_PLUGINS})
        set(COV_IGNORE
            "/usr/include/"
            "/unit_tests/"
            "^${CMAKE_BINARY_DIR}/"
            "/core/plug-in/(${COV_AUDIO_REGEX})/"
            "/apps/(mp3|monitoring)/"
            "/MonitoringAPI[.]h"
        )
        string(JOIN "|" COV_IGNORE_REGEX ${COV_IGNORE})
        set(COV_ARGS -instr-profile=${COV_DIR}/coverage.profdata
            --ignore-filename-regex='${COV_IGNORE_REGEX}')

        # %m: every instrumented binary (tester, libsems, modules) merges into its own file
        # across the test processes; failed tests do not abort the report
        add_custom_target(coverage
            COMMAND rm -rf ${COV_DIR}
            COMMAND LLVM_PROFILE_FILE=${COV_DIR}/raw/%m.profraw
                    ${CMAKE_CTEST_COMMAND} --test-dir ${CMAKE_BINARY_DIR}
                    --timeout 15 --repeat after-timeout:3 || true
            COMMAND llvm-profdata merge -sparse ${COV_DIR}/raw -o ${COV_DIR}/coverage.profdata
            COMMAND find ${CMAKE_BINARY_DIR} -name '*.so' -printf '--object=%p\\n' > ${COV_DIR}/objects
            COMMAND llvm-cov show $<TARGET_FILE:${SEMS_UT}> @${COV_DIR}/objects ${COV_ARGS}
                    -format=html -output-dir=${COV_DIR}/html
            COMMAND llvm-cov export $<TARGET_FILE:${SEMS_UT}> @${COV_DIR}/objects ${COV_ARGS} |
                    jq '{data: [{files: [.data[0].files[] | del(.segments, .expansions, .branches)],
                    totals: .data[0].totals}]}' > ${COV_DIR}/coverage.json
            # cobertura for gitlab MR diffs; methods are dropped to fit the gitlab report size limit
            COMMAND grcov ${COV_DIR}/coverage.profdata --binary-path ${CMAKE_BINARY_DIR} -s .
                    -o ${COV_DIR}/coverage.cobertura.xml --output-types cobertura
                    --llvm --llvm-path=/usr/bin --ignore-not-existing
                    --ignore '/usr/*' --ignore 'build/*' --ignore '*unit_tests/*'
                    --ignore 'core/plug-in/{${COV_AUDIO_GLOB}}/*'
                    --ignore 'apps/{mp3,monitoring}/*' --ignore 'core/ampi/MonitoringAPI.h'
            COMMAND perl -pi -e 's|<methods>.*?</methods>|<methods/>|g' ${COV_DIR}/coverage.cobertura.xml
            WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
        )
    endif()
endif()

