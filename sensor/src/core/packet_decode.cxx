#include "packet_decode.hxx"

#include <cstddef>
#include <cstdint>
#include <string>

#include <pcapplusplus/IPLayer.h>
#include <pcapplusplus/IPv4Layer.h>
#include <pcapplusplus/IPv6Layer.h>
#include <pcapplusplus/IcmpLayer.h>
#include <pcapplusplus/IcmpV6Layer.h>
#include <pcapplusplus/Layer.h>
#include <pcapplusplus/Packet.h>
#include <pcapplusplus/RawPacket.h>
#include <pcapplusplus/SystemUtils.h>
#include <pcapplusplus/TcpLayer.h>
#include <pcapplusplus/UdpLayer.h>

#include "timestamp.hxx"

namespace wirewatch {

	namespace {

		std::string tcpFlags(const pcpp::tcphdr &header) {
			std::string flags;
			if (header.finFlag != 0) {
				flags += 'F';
			}
			if (header.synFlag != 0) {
				flags += 'S';
			}
			if (header.rstFlag != 0) {
				flags += 'R';
			}
			if (header.pshFlag != 0) {
				flags += 'P';
			}
			if (header.ackFlag != 0) {
				flags += 'A';
			}
			if (header.urgFlag != 0) {
				flags += 'U';
			}
			if (header.eceFlag != 0) {
				flags += 'E';
			}
			if (header.cwrFlag != 0) {
				flags += 'C';
			}
			return flags;
		}

		// The TCP payload length from the IP header's own length, so a frame captured short still reports what was
		// sent. 0 when the lengths don't add up.
		std::uint32_t tcpPayloadLen(const pcpp::IPLayer &ip, const pcpp::TcpLayer &tcp) {
			std::size_t ipPayload = 0;
			if (const auto *v4 = dynamic_cast<const pcpp::IPv4Layer *>(&ip)) {
				const std::size_t total = pcpp::netToHost16(v4->getIPv4Header()->totalLength);
				const std::size_t header = v4->getHeaderLen();
				ipPayload = total > header ? total - header : 0;
			} else if (const auto *v6 = dynamic_cast<const pcpp::IPv6Layer *>(&ip)) {
				// counts extension headers too; with none, which is the usual case, it is exactly the TCP segment
				ipPayload = pcpp::netToHost16(v6->getIPv6Header()->payloadLength);
			}
			const std::size_t header = tcp.getHeaderLen();
			return static_cast<std::uint32_t>(ipPayload > header ? ipPayload - header : 0);
		}

		TcpSegment tcpSegment(const pcpp::IPLayer &ip, const pcpp::TcpLayer &tcp) {
			const pcpp::tcphdr &header = *tcp.getTcpHeader();
			return TcpSegment{
				.seq = pcpp::netToHost32(header.sequenceNumber),
				.payloadLen = tcpPayloadLen(ip, tcp),
				.syn = header.synFlag != 0,
				.ack = header.ackFlag != 0,
				.fin = header.finFlag != 0,
				.rst = header.rstFlag != 0,
			};
		}

		// Fills proto, ports and flags from the layer after the IP header. PcapPlusPlus builds a payload layer
		// instead of a transport layer for a truncated header or an IPv4 fragment, so those stay Other.
		void readTransport(const pcpp::IPLayer &ip, const pcpp::Layer *layer, ParsedPacket &parsed) {
			PacketRecord &record = parsed.record;
			if (const auto *tcp = dynamic_cast<const pcpp::TcpLayer *>(layer)) {
				record.proto = Proto::Tcp;
				record.srcPort = tcp->getSrcPort();
				record.dstPort = tcp->getDstPort();
				record.tcpFlags = tcpFlags(*tcp->getTcpHeader());
				parsed.tcp = tcpSegment(ip, *tcp);
			} else if (const auto *udp = dynamic_cast<const pcpp::UdpLayer *>(layer)) {
				record.proto = Proto::Udp;
				record.srcPort = udp->getSrcPort();
				record.dstPort = udp->getDstPort();
			} else if (dynamic_cast<const pcpp::IcmpLayer *>(layer) != nullptr) {
				record.proto = Proto::Icmp;
			} else if (dynamic_cast<const pcpp::IcmpV6Layer *>(layer) != nullptr) {
				record.proto = Proto::Icmpv6;
			}
		}

	} // namespace

	std::optional<ParsedPacket> parsePacket(const pcpp::Packet &packet) {
		const pcpp::RawPacket *const raw = packet.getRawPacketReadOnly();
		if (raw == nullptr || raw->getFrameLength() < 0 || raw->getRawDataLen() < 0) {
			return std::nullopt;
		}

		// Walk from the outside in; getLayerOfType<IPv4Layer> first would skip an outer IPv6 header.
		const pcpp::Layer *network = packet.getFirstLayer();
		while (network != nullptr && dynamic_cast<const pcpp::IPLayer *>(network) == nullptr) {
			network = network->getNextLayer();
		}
		if (network == nullptr) {
			return std::nullopt;
		}
		const auto &ip = dynamic_cast<const pcpp::IPLayer &>(*network);

		ParsedPacket parsed;
		PacketRecord &record = parsed.record;
		record.ts = epochSeconds(raw->getPacketTimeStamp());
		record.srcIp = ip.getSrcIPAddress().toString();
		record.dstIp = ip.getDstIPAddress().toString();
		record.frameLen = static_cast<std::uint32_t>(raw->getFrameLength());
		record.capLen = static_cast<std::uint32_t>(raw->getRawDataLen());
		readTransport(ip, network->getNextLayer(), parsed);
		return parsed;
	}

} // namespace wirewatch
