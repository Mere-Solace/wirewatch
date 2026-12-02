add_library(core)

target_link_libraries(core
	PUBLIC
		nlohmann_json::nlohmann_json
)

target_sources(core
	PRIVATE 
		packet.cxx
		
	PUBLIC
	FILE_SET HEADERS
		FILES
			packet.hxx
)
