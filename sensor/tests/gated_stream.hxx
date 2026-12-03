#pragma once

#include <condition_variable>
#include <ios>
#include <mutex>
#include <sstream>
#include <string>

namespace gated {

	// A string buffer whose writes block until open() is called: stands in for a backend that stopped reading.
	class GatedBuffer : public std::stringbuf {
	public:
		// Blocks until a write is waiting on the gate, so the writer thread is known to be stuck.
		void waitUntilBlocked();
		void open();

	protected:
		std::streamsize xsputn(const char *text, std::streamsize count) override;
		int_type overflow(int_type character) override;

	private:
		void waitForGate();

		std::mutex mutex_;
		std::condition_variable changed_;
		bool blocked_{};
		bool open_{};
	};

} // namespace gated
