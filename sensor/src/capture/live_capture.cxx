#include "live_capture.hxx"

#include <atomic>
#include <chrono>
#include <optional>
#include <string>
#include <thread>

#include <pcapplusplus/PcapLiveDevice.h>
#include <pcapplusplus/PcapLiveDeviceList.h>
#include <pcapplusplus/RawPacket.h>

#include "source.hxx"

namespace wirewatch {

	namespace {

		// The stop flag can be set from a signal handler, which can't wake a waiting thread.
		constexpr auto STOP_POLL_INTERVAL = std::chrono::milliseconds{100};

		class OpenDevice {
		public:
			explicit OpenDevice(pcpp::PcapLiveDevice &dev) : dev_{dev} {}
			OpenDevice(const OpenDevice &) = delete;
			OpenDevice &operator=(const OpenDevice &) = delete;
			OpenDevice(OpenDevice &&) = delete;
			OpenDevice &operator=(OpenDevice &&) = delete;

			~OpenDevice() {
				if (dev_.captureActive()) {
					dev_.stopCapture();
				}
				dev_.close();
			}

		private:
			pcpp::PcapLiveDevice &dev_;
		};

	} // namespace

	std::optional<CaptureError> captureLive(
		const std::string &interfaceName, const PacketHandler &onPacket, const std::atomic<bool> &stop) {
		pcpp::PcapLiveDevice *const dev = pcpp::PcapLiveDeviceList::getInstance().getDeviceByName(interfaceName);
		if (dev == nullptr) {
			return CaptureError{"No interface named '" + interfaceName
				+ "': the capture library does not list it. Check the name, or start the app without --interface to use the default."};
		}

		if (!dev->open()) {
			return CaptureError{"Cannot open interface '" + interfaceName
				+ "': the sensor lacks capture permission or the interface is down. Run through scripts/dev.py, which grants permission, or pick another interface."};
		}
		const OpenDevice session{*dev};

		if (!dev->setFilter(std::string{CAPTURE_FILTER})) {
			return CaptureError{"Cannot apply the capture filter on '" + interfaceName
				+ "': libpcap rejected it (see the message above). This is a sensor bug; report it with that message."};
		}

		const bool started = dev->startCapture(
			[&onPacket](pcpp::RawPacket *raw, pcpp::PcapLiveDevice *, void *) {
				if (raw != nullptr) {
					onPacket(*raw);
				}
			},
			nullptr);
		if (!started) {
			return CaptureError{"Capture on '" + interfaceName
				+ "' did not start: libpcap reported an error (see the message above). Check that the interface is up, or pick another interface."};
		}

		while (!stop.load()) {
			std::this_thread::sleep_for(STOP_POLL_INTERVAL);
		}
		return std::nullopt;
	}

} // namespace wirewatch
