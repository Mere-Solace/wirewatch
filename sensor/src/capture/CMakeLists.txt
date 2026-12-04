add_library(capture)

target_link_libraries(capture
	PUBLIC
		core
		PcapPlusPlus::Pcap++
		nlohmann_json::nlohmann_json
		Threads::Threads
)

target_sources(capture
	PRIVATE
		devices.cxx
		pcap_replay.cxx
		pcap_saver.cxx
		live_capture.cxx
		record_emitter.cxx
		record_writer.cxx
		replay_clock.cxx

	PUBLIC
		FILE_SET HEADERS
		FILES
			devices.hxx
			pcap_replay.hxx
			pcap_saver.hxx
			live_capture.hxx
			record_emitter.hxx
			record_writer.hxx
			replay_clock.hxx
			source.hxx
)
