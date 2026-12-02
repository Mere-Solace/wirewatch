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
		packet.cxx
		packet_decode.cxx
		
	PUBLIC
	FILE_SET HEADERS
		FILES
			arp.hxx
			arp_decode.hxx
			dns.hxx
			dns_decode.hxx
			packet.hxx
			packet_decode.hxx
			timestamp.hxx
)
