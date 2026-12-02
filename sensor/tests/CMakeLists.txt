add_executable(sensor_tests)

target_sources(sensor_tests
	PRIVATE
		test_main.cxx
		test_packet.cxx
		test_packet_decode.cxx
)

target_link_libraries(sensor_tests
	PRIVATE
		core
		doctest::doctest
		PcapPlusPlus::Packet++
)

add_test(NAME sensor_tests COMMAND sensor_tests)
