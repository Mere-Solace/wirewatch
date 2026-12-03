#include "frame_check.hxx"

#include <cstdint>

#include <pcapplusplus/EthLayer.h>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/IPv6Layer.h>
#include <pcapplusplus/Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/PayloadLayer.h>
#include <pcapplusplus/SystemUtils.h>

namespace wirewatch {

	namespace {

		constexpr bool isTransport(const std::uint8_t protocol) {
			return protocol == pcpp::PACKETPP_IPPROTO_TCP || protocol == pcpp::PACKETPP_IPPROTO_UDP;
		}

		// PcapPlusPlus falls back to a payload layer, or none, when the next header doesn't fit, so a layer that
		// names a header it decodes but is followed by neither that header nor anything else is cut short.
		bool announcesDecodedHeader(const pcpp::Layer &layer) {
			if (const auto *eth = dynamic_cast<const pcpp::EthLayer *>(&layer)) {
				const std::uint16_t etherType = pcpp::netToHost16(eth->getEthHeader()->etherType);
				return etherType == PCPP_ETHERTYPE_IP || etherType == PCPP_ETHERTYPE_IPV6 || etherType == PCPP_ETHERTYPE_ARP;
			}
			if (const auto *ipv4 = dynamic_cast<const pcpp::IPv4Layer *>(&layer)) {
				return !ipv4->isFragment() && isTransport(ipv4->getIPv4Header()->protocol);
			}
			if (const auto *ipv6 = dynamic_cast<const pcpp::IPv6Layer *>(&layer)) {
				return ipv6->getExtensionCount() == 0 && isTransport(ipv6->getIPv6Header()->nextHeader);
			}
			return false;
		}

		bool isPayloadOrMissing(const pcpp::Layer *layer) {
			return layer == nullptr || dynamic_cast<const pcpp::PayloadLayer *>(layer) != nullptr;
		}

	} // namespace

	bool isMalformedFrame(const pcpp::Packet &packet) {
		const pcpp::Layer *const first = packet.getFirstLayer();
		if (isPayloadOrMissing(first)) {
			return true;
		}
		for (const pcpp::Layer *layer = first; layer != nullptr; layer = layer->getNextLayer()) {
			if (announcesDecodedHeader(*layer) && isPayloadOrMissing(layer->getNextLayer())) {
				return true;
			}
		}
		return false;
	}

} // namespace wirewatch
