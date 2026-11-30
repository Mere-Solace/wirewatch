add_library(capture)

target_link_libraries(capture
	PUBLIC
		core
		PcapPlusPlus::Pcap++
		nlohmann_json::nlohmann_json
)

target_sources(capture
	PRIVATE
		devices.cxx
		pcap_replay.cxx
		live_capture.cxx
		packet_writer.cxx

	PUBLIC
		FILE_SET HEADERS
		FILES
			devices.hxx
			pcap_replay.hxx
			live_capture.hxx
			packet_writer.hxx
			source.hxx
)
