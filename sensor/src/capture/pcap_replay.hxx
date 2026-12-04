#pragma once

#include <atomic>
#include <filesystem>
#include <optional>
#include <string>

#include "source.hxx"

namespace wirewatch {

	// Reads a .pcapng file as pcapng and any other extension as pcap, passing only packets that match the BPF filter
	// (empty passes every packet). Returns early once stop is set.
	[[nodiscard]] std::optional<CaptureError> replayPcap(const std::filesystem::path &path, const std::string &filter,
		const PacketHandler &onPacket, const std::atomic<bool> &stop);

	// As replayPcap, but holds each packet until it is due at the pace the file was captured, and returns within about
	// 100 ms of stop being set, even inside a long gap between packets. onTick gets the packet time that is due, never
	// decreasing while the file's timestamps don't, at least every 100 ms while waiting and once before each packet,
	// and DropCounters of zero: a file has no capture drops.
	[[nodiscard]] std::optional<CaptureError> replayPcapRealtime(const std::filesystem::path &path,
		const std::string &filter, const PacketHandler &onPacket, const TickHandler &onTick,
		const std::atomic<bool> &stop);

} // namespace wirewatch
