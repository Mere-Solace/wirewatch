add_executable(sensor_tests)

target_sources(sensor_tests
	PRIVATE
		test_main.cxx
		test_packet.cxx
)

target_link_libraries(sensor_tests
	PRIVATE
		core
		doctest::doctest
)

add_test(NAME sensor_tests COMMAND sensor_tests)
