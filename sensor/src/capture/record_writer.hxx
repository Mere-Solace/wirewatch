#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace wirewatch {

	// What a push does when the queue is full: Drop returns at once and counts the line, Wait blocks until the
	// writer thread makes room.
	enum class WhenFull : std::uint8_t { Drop, Wait };

	// A bounded queue of output lines and the thread that writes them to out, so the thread that produces a line
	// never waits on whoever reads out (with Drop). The thread starts in the constructor and ends in stop() or the
	// destructor, after writing every line already queued. out must outlive the writer, and only the writer thread
	// may use out until stop() returns. Pushing is safe from any number of threads.
	class RecordWriter {
	public:
		// Starting guess: about a second of records at a busy home network's packet rate.
		static constexpr std::size_t DEFAULT_CAPACITY = 10'000;
		// Room kept beyond capacity for pushReserved: ten minutes of one-second stats records.
		static constexpr std::size_t RESERVED_LINES = 600;
		// How often the writer thread looks for queued lines when fewer than WAKE_LINES are waiting.
		static constexpr std::chrono::milliseconds MAX_DELAY{5};
		static constexpr std::size_t WAKE_LINES = 256;

		// capacity must be positive.
		RecordWriter(std::ostream &out, WhenFull whenFull, std::size_t capacity = DEFAULT_CAPACITY);
		~RecordWriter();

		RecordWriter(const RecordWriter &) = delete;
		RecordWriter &operator=(const RecordWriter &) = delete;
		RecordWriter(RecordWriter &&) = delete;
		RecordWriter &operator=(RecordWriter &&) = delete;

		// Queues line, which must not contain a newline; the writer ends each line with one. Returns false, and counts
		// the line in dropped(), when the queue holds capacity lines and the policy is Drop, or after stop().
		bool push(std::string line);

		// Like push, but may also use the RESERVED_LINES beyond capacity. For the records that report loss, so they
		// still get through while ordinary lines are being dropped.
		bool pushReserved(std::string line);

		// Lines dropped since construction, a running total.
		[[nodiscard]] std::uint64_t dropped() const;

		// Writes every queued line, flushes out, and ends the thread. Later pushes are dropped. Safe to call twice.
		void stop();

	private:
		bool enqueue(std::string line, std::size_t limit);
		void run();

		std::ostream &out_;
		const WhenFull whenFull_;
		const std::size_t capacity_;

		std::mutex mutex_;
		std::condition_variable notEmpty_;
		std::condition_variable notFull_;
		std::vector<std::string> ring_; // capacity_ + RESERVED_LINES slots
		std::size_t head_{}; // oldest queued line
		std::size_t count_{};
		bool stopping_{};
		std::atomic<std::uint64_t> dropped_{};

		std::jthread thread_; // last, so everything it uses exists before it starts
	};

} // namespace wirewatch
