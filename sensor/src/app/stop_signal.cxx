#include "stop_signal.hxx"

#include <atomic>
#include <csignal>
#include <iostream>
#include <limits>
#include <thread>

namespace {

	static_assert(std::atomic<bool>::is_always_lock_free);

	// A signal handler can only reach state with static storage duration.
	std::atomic<bool> stopRequested{false};

} // namespace

extern "C" {
	static void onStopSignal(int /*signal*/) {
		stopRequested.store(true);
	}
}

namespace wirewatch {

	const std::atomic<bool> &installStopHandlers() {
		std::signal(SIGINT, onStopSignal);
		std::signal(SIGTERM, onStopSignal);
		return stopRequested;
	}

	void stopOnStdinClose() {
		// Nothing portable can interrupt a blocked read on stdin, so the thread can't be joined.
		std::thread{[] {
			std::cin.ignore(std::numeric_limits<std::streamsize>::max());
			stopRequested.store(true);
		}}.detach();
	}

} // namespace wirewatch
