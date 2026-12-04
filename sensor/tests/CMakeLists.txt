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
		test_options.cxx
		test_packet.cxx
		test_packet_decode.cxx
		test_pcap_replay.cxx
		test_pcap_saver.cxx
		test_record_emitter.cxx
		test_record_writer.cxx
		test_replay_clock.cxx
		test_stats.cxx
		test_timestamp.cxx
		# options has no dependencies, so the parser is tested without building the sensor executable
		${PROJECT_SOURCE_DIR}/src/app/options.cxx
)

target_include_directories(sensor_tests
	PRIVATE
		${PROJECT_SOURCE_DIR}/src/app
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
