add_library(core)

target_link_libraries(core
	PUBLIC
		nlohmann_json::nlohmann_json
	PRIVATE
		PcapPlusPlus::Packet++
)

target_sources(core
	PRIVATE 
		arp.cxx
		arp_decode.cxx
		dns.cxx
		dns_decode.cxx
		dns_tracker.cxx
		flow.cxx
		flow_table.cxx
		frame_check.cxx
		packet.cxx
		packet_decode.cxx
		stats.cxx
		
	PUBLIC
	FILE_SET HEADERS
		FILES
			arp.hxx
			arp_decode.hxx
			dns.hxx
			dns_decode.hxx
			dns_tracker.hxx
			flow.hxx
			flow_table.hxx
			frame_check.hxx
			packet.hxx
			packet_decode.hxx
			stats.hxx
			timestamp.hxx
)
