#pragma once

#include <atomic>

namespace wirewatch {

	// The returned flag is set on SIGINT or SIGTERM and lives for the whole process.
	[[nodiscard]] const std::atomic<bool> &installStopHandlers();

	// Also sets that flag once stdin reaches EOF. Starts a detached thread that blocks on stdin
	// until the process exits, so call it at most once and only when stdin is meant as a stop signal.
	void stopOnStdinClose();

} // namespace wirewatch
