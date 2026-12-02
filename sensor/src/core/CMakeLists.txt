add_library(core)

target_link_libraries(core
	PUBLIC
		nlohmann_json::nlohmann_json
	PRIVATE
		PcapPlusPlus::Packet++
)

target_sources(core
	PRIVATE 
		packet.cxx
		packet_decode.cxx
		
	PUBLIC
	FILE_SET HEADERS
		FILES
			packet.hxx
			packet_decode.hxx
			timestamp.hxx
)
