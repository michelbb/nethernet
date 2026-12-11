use super::crypto::{compute_checksum, decrypt, encrypt, verify_checksum};
use super::{AcknowledgementPacket, MessagePacket, ReliablePacket, RequestPacket, ResponsePacket};
use crate::error::{ProtocolError, Result};
use crate::protocol::codec::NetherCodec;
use crate::protocol::constants::{
    DISCOVERY_VERSION, ID_ACKNOWLEDGEMENT_PACKET, ID_MESSAGE_PACKET, ID_RELIABLE_PACKET,
    ID_REQUEST_PACKET, ID_RESPONSE_PACKET,
};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Cursor, Read, Write};

pub enum Packets {
    Request(RequestPacket),
    Response(ResponsePacket),
    Message(MessagePacket),
    Reliable(ReliablePacket),
    Acknowledgement(AcknowledgementPacket),
}

impl Packets {
    pub fn id(&self) -> u16 {
        match self {
            Packets::Request(_) => ID_REQUEST_PACKET,
            Packets::Response(_) => ID_RESPONSE_PACKET,
            Packets::Message(_) => ID_MESSAGE_PACKET,
            Packets::Reliable(_) => ID_RELIABLE_PACKET,
            Packets::Acknowledgement(_) => ID_ACKNOWLEDGEMENT_PACKET,
        }
    }

    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        match self {
            Packets::Request(packet) => packet.serialize(writer),
            Packets::Response(packet) => packet.serialize(writer),
            Packets::Message(packet) => packet.serialize(writer),
            Packets::Reliable(packet) => packet.serialize(writer),
            Packets::Acknowledgement(packet) => packet.serialize(writer),
        }
    }
}

/// Packet id, sender network id and the sender's discovery version.
#[derive(Debug, Clone)]
pub struct Header {
    pub packet_id: u16,
    pub sender_id: u64,
    /// 1 since Bedrock 1.26.70; older peers write 0. Only peers with a non-zero version
    /// accept [`ReliablePacket`].
    pub version: u64,
}

impl NetherCodec for Header {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_u16::<LittleEndian>(self.packet_id)?;
        writer.write_u64::<LittleEndian>(self.sender_id)?;
        writer.write_u64::<LittleEndian>(self.version)?;
        Ok(())
    }

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self> {
        Ok(Self {
            packet_id: reader.read_u16::<LittleEndian>()?,
            sender_id: reader.read_u64::<LittleEndian>()?,
            version: reader.read_u64::<LittleEndian>()?,
        })
    }

    fn size_hint(&self) -> usize {
        std::mem::size_of::<u16>() + 2 * std::mem::size_of::<u64>()
    }
}

/// The decrypted payload: length, header and packet. Like vanilla, the length counts the whole
/// payload.
pub(super) fn write_payload(packet: &Packets, sender_id: u64, version: u64) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(2 + 18 + 64 + 16);
    payload.extend_from_slice(&[0u8; 2]);
    let header = Header {
        packet_id: packet.id(),
        sender_id,
        version,
    };
    header.serialize(&mut payload)?;
    packet.serialize(&mut payload)?;

    if payload.len() > u16::MAX as usize {
        return Err(ProtocolError::MessageSizeExceeded(payload.len()));
    }
    let length = payload.len() as u16;
    payload[..2].copy_from_slice(&length.to_le_bytes());
    Ok(payload)
}

/// Reads the length and header of a decrypted payload. Rejects payloads shorter than their
/// declared length, while still reading past it like vanilla.
pub(super) fn read_payload(payload: &[u8]) -> Result<(Header, Cursor<&[u8]>)> {
    let mut cursor = Cursor::new(payload);
    let declared = cursor.read_u16::<LittleEndian>()? as usize;
    if payload.len() < declared {
        return Err(ProtocolError::Other(format!(
            "payload length {} is less than declared {}",
            payload.len(),
            declared
        )));
    }
    let header = Header::deserialize(&mut cursor)?;
    Ok((header, cursor))
}

/// Datagram layout: a 32-byte HMAC, then the AES-encrypted length, header and packet.
pub fn encode(packet: &Packets, sender_id: u64) -> Result<Vec<u8>> {
    encode_versioned(packet, sender_id, DISCOVERY_VERSION)
}

/// [`encode`] with another header version, as a peer before 1.26.70 writes 0.
pub fn encode_versioned(packet: &Packets, sender_id: u64, version: u64) -> Result<Vec<u8>> {
    let mut payload = write_payload(packet, sender_id, version)?;

    let checksum = compute_checksum(&payload);
    encrypt(&mut payload)?;

    let mut buf = Vec::with_capacity(32 + payload.len());
    buf.extend_from_slice(&checksum);
    buf.extend_from_slice(&payload);

    Ok(buf)
}

/// Verifies and decrypts a datagram into its payload. A failure means the datagram is not
/// NetherNet discovery traffic.
pub fn open(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 32 {
        return Err(ProtocolError::Other("packet too short".to_string()));
    }

    let checksum: [u8; 32] = data[..32].try_into().unwrap();

    let mut payload = data[32..].to_vec();
    decrypt(&mut payload)?;

    if !verify_checksum(&payload, &checksum) {
        return Err(ProtocolError::Other("checksum mismatch".to_string()));
    }
    Ok(payload)
}

/// Reads a payload that [`open`] returned into its packet and header. Messages read to the end of
/// the payload; other packets reject trailing bytes.
pub fn parse(payload: &[u8]) -> Result<(Packets, Header)> {
    let (header, mut cursor) = read_payload(payload)?;

    let packet = match header.packet_id {
        ID_REQUEST_PACKET => Packets::Request(RequestPacket::deserialize(&mut cursor)?),
        ID_RESPONSE_PACKET => Packets::Response(ResponsePacket::deserialize(&mut cursor)?),
        ID_MESSAGE_PACKET => Packets::Message(MessagePacket::deserialize(&mut cursor)?),
        ID_RELIABLE_PACKET => Packets::Reliable(ReliablePacket::deserialize(&mut cursor)?),
        ID_ACKNOWLEDGEMENT_PACKET => {
            Packets::Acknowledgement(AcknowledgementPacket::deserialize(&mut cursor)?)
        }
        id => {
            return Err(ProtocolError::Other(format!("unknown packet ID: {}", id)));
        }
    };

    let cursor_position = cursor.position() as usize;
    let payload_len = cursor.get_ref().len();
    if cursor_position < payload_len {
        let remaining = payload_len - cursor_position;
        return Err(ProtocolError::Other(format!(
            "trailing data in packet: {} remaining bytes out of {} total payload bytes",
            remaining, payload_len
        )));
    }

    Ok((packet, header))
}

/// Verifies, decrypts and reads a datagram into its packet and sender id.
pub fn decode(data: &[u8]) -> Result<(Packets, u64)> {
    let (packet, header) = parse(&open(data)?)?;
    Ok((packet, header.sender_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_roundtrip() {
        let header = Header {
            packet_id: 0x01,
            sender_id: 0x1234567890abcdef,
            version: 1,
        };

        let mut buf = Vec::new();
        header.serialize(&mut buf).unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded = Header::deserialize(&mut cursor).unwrap();

        assert_eq!(header.packet_id, decoded.packet_id);
        assert_eq!(header.sender_id, decoded.sender_id);
        assert_eq!(header.version, decoded.version);
    }

    /// One datagram a Nintendo Switch on Bedrock 26.70 sent to a bridge with network id
    /// 645812468528723096 (capture of 2026-12-10, issue michelbb/BlockBridge#34).
    const SWITCH_CONNECTREQUEST: &str = include_str!("testdata/switch-26.70-connectrequest.hex");
    const SWITCH_NETWORK_ID: u64 = 7397187927656746124;
    const BRIDGE_NETWORK_ID: u64 = 645812468528723096;

    #[test]
    fn a_captured_26_70_datagram_is_a_reliable_connectrequest() {
        let data = hex::decode(SWITCH_CONNECTREQUEST.trim()).unwrap();
        let (packet, header) = parse(&open(&data).unwrap()).unwrap();

        assert_eq!(header.packet_id, ID_RELIABLE_PACKET);
        assert_eq!(header.sender_id, SWITCH_NETWORK_ID);
        assert_eq!(header.version, 1);
        let Packets::Reliable(reliable) = packet else {
            panic!("not a reliable packet")
        };
        assert_eq!(reliable.recipient_id, BRIDGE_NETWORK_ID);
        assert_eq!(reliable.nonce, 556484815128405843);
        assert_eq!(reliable.sequence, 6);
        assert_eq!(reliable.sender_id, SWITCH_NETWORK_ID);
        assert_eq!(reliable.message.recipient_id, BRIDGE_NETWORK_ID);
        assert!(
            reliable
                .message
                .data
                .starts_with("CONNECTREQUEST 1267263529540824164 v=0\r\n"),
            "{}",
            reliable.message.data
        );
    }

    #[test]
    fn a_reliable_packet_encodes_like_vanilla() {
        let data = hex::decode(SWITCH_CONNECTREQUEST.trim()).unwrap();
        let payload = open(&data).unwrap();
        let (Packets::Reliable(reliable), _) = parse(&payload).unwrap() else {
            panic!("not a reliable packet")
        };

        let encoded = write_payload(&Packets::Reliable(reliable), SWITCH_NETWORK_ID, 1).unwrap();
        assert_eq!(encoded, payload);
    }

    #[test]
    fn a_long_plain_message_declares_all_its_data_for_older_peers() {
        let message = MessagePacket::new(7, "x".repeat(2000));
        let payload = write_payload(&Packets::Message(message), 9, 1).unwrap();
        assert_eq!(payload.len(), 32 + 2000);
        assert_eq!(u16::from_le_bytes([payload[0], payload[1]]), 32 + 2000);
        // Peers before 1.26.70 read exactly this many data bytes and reject trailing bytes.
        assert_eq!(&payload[28..32], &2000u32.to_le_bytes());

        let (Packets::Message(read), header) = parse(&payload).unwrap() else {
            panic!("not a message")
        };
        assert_eq!((header.sender_id, header.version), (9, 1));
        assert_eq!(read.data.len(), 2000);
    }

    #[test]
    fn a_long_reliable_message_declares_at_most_1140_data_bytes_and_still_reads_whole() {
        let reliable = ReliablePacket {
            recipient_id: 7,
            nonce: 1,
            sequence: 1,
            sender_id: 9,
            message: MessagePacket::new(7, "x".repeat(2000)),
        };
        let payload = write_payload(&Packets::Reliable(reliable), 9, 1).unwrap();
        let inner = &payload[2 + 18 + 24..];
        assert_eq!(inner.len(), 32 + 2000);
        assert_eq!(u16::from_le_bytes([inner[0], inner[1]]), 32 + 1140);
        assert_eq!(&inner[28..32], &1140u32.to_le_bytes());

        let (Packets::Reliable(read), _) = parse(&payload).unwrap() else {
            panic!("not a reliable packet")
        };
        assert_eq!(read.message.data.len(), 2000);
    }

    #[test]
    fn an_acknowledgement_roundtrips() {
        let ack = AcknowledgementPacket {
            recipient_id: 1,
            nonce: 2,
            sequence: 3,
        };
        let (packet, header) =
            parse(&open(&encode(&Packets::Acknowledgement(ack), 4).unwrap()).unwrap()).unwrap();
        assert_eq!(header.packet_id, ID_ACKNOWLEDGEMENT_PACKET);
        let Packets::Acknowledgement(read) = packet else {
            panic!("not an acknowledgement")
        };
        assert_eq!(read, ack);
    }

    #[test]
    fn a_reliable_packet_must_carry_a_message() {
        let reliable = ReliablePacket {
            recipient_id: 1,
            nonce: 2,
            sequence: 3,
            sender_id: 4,
            message: MessagePacket::new(1, "data".into()),
        };
        let mut payload = write_payload(&Packets::Reliable(reliable), 4, 1).unwrap();
        // Inner header packet id, after the outer length (2), header (18) and three u64 (24) and the inner length (2).
        payload[46] = ID_REQUEST_PACKET as u8;
        let error = parse(&payload).err().expect("accepted").to_string();
        assert!(
            error.contains("unexpected encapsulated packet ID: 0"),
            "{error}"
        );
    }

    #[test]
    fn an_unknown_packet_id_is_named() {
        let mut payload = write_payload(&Packets::Request(RequestPacket), 1, 1).unwrap();
        payload[2] = 9;
        let error = parse(&payload).err().expect("accepted").to_string();
        assert_eq!(error, "unknown packet ID: 9");
    }

    #[test]
    fn a_payload_shorter_than_declared_is_rejected() {
        let message = MessagePacket::new(1, "Ping".into());
        let payload = write_payload(&Packets::Message(message), 2, 1).unwrap();
        let error = parse(&payload[..payload.len() - 1])
            .err()
            .expect("accepted")
            .to_string();
        assert!(error.contains("is less than declared"), "{error}");
    }

    #[test]
    fn an_encapsulated_payload_shorter_than_declared_is_rejected() {
        let reliable = ReliablePacket {
            recipient_id: 1,
            nonce: 2,
            sequence: 3,
            sender_id: 4,
            message: MessagePacket::new(1, "Ping".into()),
        };
        let mut payload = write_payload(&Packets::Reliable(reliable), 4, 1).unwrap();
        payload.pop();
        let truncated_len = payload.len() as u16;
        payload[..2].copy_from_slice(&truncated_len.to_le_bytes());
        let error = parse(&payload).err().expect("accepted").to_string();
        assert!(error.contains("is less than declared"), "{error}");
    }

    #[test]
    fn a_payload_longer_than_declared_is_accepted() {
        let message = MessagePacket::new(1, "Ping".into());
        let mut payload = write_payload(&Packets::Message(message), 2, 0).unwrap();
        let legacy_len = (payload.len() - 2) as u16;
        payload[..2].copy_from_slice(&legacy_len.to_le_bytes());
        let (Packets::Message(read), header) = parse(&payload).unwrap() else {
            panic!("not a message")
        };
        assert_eq!(header.version, 0);
        assert_eq!(read.data, "Ping");
    }
}
