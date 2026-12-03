#include "record_writer.hxx"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <ostream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace wirewatch {

	RecordWriter::RecordWriter(std::ostream &out, const WhenFull whenFull, const std::size_t capacity)
		: out_{out}, whenFull_{whenFull}, capacity_{capacity}, ring_(capacity + RESERVED_LINES),
		  thread_{[this] { run(); }} {}

	RecordWriter::~RecordWriter() {
		stop();
	}

	bool RecordWriter::push(std::string line) {
		return enqueue(std::move(line), capacity_);
	}

	bool RecordWriter::pushReserved(std::string line) {
		return enqueue(std::move(line), ring_.size());
	}

	std::uint64_t RecordWriter::dropped() const {
		return dropped_.load();
	}

	void RecordWriter::stop() {
		{
			const std::scoped_lock lock{mutex_};
			stopping_ = true;
		}
		notEmpty_.notify_one();
		notFull_.notify_all(); // a Wait push blocked on a full queue drops its line instead
		if (thread_.joinable()) {
			thread_.join();
		}
	}

	bool RecordWriter::enqueue(std::string line, const std::size_t limit) {
		std::unique_lock lock{mutex_};
		if (whenFull_ == WhenFull::Wait) {
			notFull_.wait(lock, [this, limit] { return count_ < limit || stopping_; });
		}
		if (stopping_ || count_ >= limit) {
			++dropped_;
			return false;
		}
		ring_[(head_ + count_) % ring_.size()] = std::move(line);
		++count_;
		lock.unlock();
		notEmpty_.notify_one();
		return true;
	}

	void RecordWriter::run() {
		// Lines move out of the ring under the lock and are written without it, so a reader that stops reading
		// blocks only this thread; producers keep pushing until the ring fills. Strings are moved, not copied, and
		// batch keeps its capacity, so a steady state does not allocate here.
		std::vector<std::string> batch;
		batch.reserve(ring_.size());
		std::unique_lock lock{mutex_};
		while (true) {
			notEmpty_.wait(lock, [this] { return count_ > 0 || stopping_; });
			if (count_ == 0) {
				return; // stopping, and everything queued is written
			}
			while (count_ > 0) {
				batch.push_back(std::move(ring_[head_]));
				head_ = (head_ + 1) % ring_.size();
				--count_;
			}
			lock.unlock();
			notFull_.notify_all();
			for (const std::string &line : batch) {
				out_ << line << '\n';
			}
			// One flush per batch: the backend sees each record as soon as this thread reaches it, without a
			// system call per line when the queue has backed up.
			out_.flush();
			batch.clear();
			lock.lock();
		}
	}

} // namespace wirewatch
