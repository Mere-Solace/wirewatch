#include "stop_signal.hxx"

#include <array>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <thread>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

namespace {

	static_assert(std::atomic<bool>::is_always_lock_free);

	// A signal handler can only reach state with static storage duration.
	std::atomic<bool> stopRequested{false};

	// Reads stdin until end of file or an error, discarding what arrives. Reads the file descriptor rather than
	// std::cin: a thread blocked in a stdio read holds the stream's lock, and glibc's exit() takes every stream's lock
	// to flush it, so after Ctrl+C the sensor hung on its way out until the backend closed stdin.
	void drainStdin() {
		std::array<char, 4096> buffer{};
		while (true) {
#ifdef _WIN32
			const int count = _read(0, buffer.data(), static_cast<unsigned>(buffer.size()));
#else
			const ssize_t count = read(STDIN_FILENO, buffer.data(), buffer.size());
#endif
			if (count < 0 && errno == EINTR) {
				continue; // a signal arrived; stdin is still open
			}
			if (count <= 0) {
				return;
			}
		}
	}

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
			drainStdin();
			stopRequested.store(true);
		}}.detach();
	}

} // namespace wirewatch
