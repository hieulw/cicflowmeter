from enum import IntFlag


class TCPFlag(IntFlag):
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20
    ECE = 0x40
    CWR = 0x80


class FlagCount:
    """Count packets carrying a TCP flag. UDP packets carry none."""

    def __init__(self, flow):
        self.flow = flow

    def count(self, flag: TCPFlag, packet_direction=None) -> int:
        mask = int(flag)
        return sum(
            1 for packet in self.flow.packets_in(packet_direction) if packet.tcp_flags & mask
        )
