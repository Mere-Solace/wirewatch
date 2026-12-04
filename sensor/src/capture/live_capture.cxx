#include "live_capture.hxx"

#include <atomic>
#include <chrono>
#include <optional>
#include <string>
#include <thread>

#include <pcapplusplus/PcapDevice.h>
#include <pcapplusplus/PcapLiveDevice.h>
#include <pcapplusplus/PcapLiveDeviceList.h>
#include <pcapplusplus/RawPacket.h>

#include <stats.hxx>

#include "source.hxx"

namespace wirewatch {

	namespace {

		// The stop flag can be set from a signal handler, which can't wake a waiting thread. Also how often onTick
		// runs, so a stats interval ends at most this late.
		constexpr auto STOP_POLL_INTERVAL = std::chrono::milliseconds{100};

		double wallClockSeconds() {
			return std::chrono::duration<double>{std::chrono::system_clock::now().time_since_epoch()}.count();
		}

		DropCounters drops(const pcpp::PcapLiveDevice &dev) {
			pcpp::IPcapDevice::PcapStats stats{};
			dev.getStatistics(stats);
			return DropCounters{.kernel = stats.packetsDrop, .byInterface = stats.packetsDropByInterface};
		}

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

	std::optional<CaptureError> captureLive(const std::string &interfaceName, const std::string &filter,
		const PacketHandler &onPacket, const TickHandler &onTick, const std::atomic<bool> &stop) {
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
		if (!filter.empty() && !dev->setFilter(filter)) {
			return CaptureError{"Capture filter '" + filter
				+ "' is not valid BPF (libpcap's reason is above). Fix the expression, e.g. 'tcp port 443' or 'host 10.0.0.5', or drop --filter."};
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
			onTick(wallClockSeconds(), drops(*dev));
			std::this_thread::sleep_for(STOP_POLL_INTERVAL);
		}
		return std::nullopt;
	}

} // namespace wirewatch
