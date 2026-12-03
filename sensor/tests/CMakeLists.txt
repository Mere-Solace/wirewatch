add_executable(sensor_tests)

target_sources(sensor_tests
	PRIVATE
		frames.cxx
		gated_stream.cxx
		test_arp.cxx
		test_arp_decode.cxx
		test_dns.cxx
		test_dns_decode.cxx
		test_dns_tracker.cxx
		test_flow.cxx
		test_flow_table.cxx
		test_frame_check.cxx
		test_main.cxx
		test_packet.cxx
		test_packet_decode.cxx
		test_record_emitter.cxx
		test_record_writer.cxx
		test_stats.cxx
		test_timestamp.cxx
)

target_link_libraries(sensor_tests
	PRIVATE
		capture
		core
		doctest::doctest
		PcapPlusPlus::Packet++
)

target_compile_definitions(sensor_tests
	PRIVATE
		WIREWATCH_TESTDATA_DIR="${PROJECT_SOURCE_DIR}/../testdata"
		# doctest forward-declares std::ostream, which MSVC 14.5x's <string_view> rejects; include the real headers
		DOCTEST_CONFIG_USE_STD_HEADERS
)

add_test(NAME sensor_tests COMMAND sensor_tests)
