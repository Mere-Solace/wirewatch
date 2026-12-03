#include "gated_stream.hxx"

#include <ios>
#include <mutex>
#include <sstream>

namespace gated {

	void GatedBuffer::waitUntilBlocked() {
		std::unique_lock lock{mutex_};
		changed_.wait(lock, [this] { return blocked_; });
	}

	void GatedBuffer::open() {
		{
			const std::scoped_lock lock{mutex_};
			open_ = true;
		}
		changed_.notify_all();
	}

	std::streamsize GatedBuffer::xsputn(const char *text, const std::streamsize count) {
		waitForGate();
		return std::stringbuf::xsputn(text, count);
	}

	GatedBuffer::int_type GatedBuffer::overflow(const int_type character) {
		waitForGate();
		return std::stringbuf::overflow(character);
	}

	void GatedBuffer::waitForGate() {
		std::unique_lock lock{mutex_};
		blocked_ = true;
		changed_.notify_all();
		changed_.wait(lock, [this] { return open_; });
	}

} // namespace gated
