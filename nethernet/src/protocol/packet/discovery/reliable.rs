use super::MessagePacket;
use super::packet::{Packets, read_payload, write_payload};
use crate::error::{ProtocolError, Result};
use crate::protocol::codec::NetherCodec;
use crate::protocol::constants::{DISCOVERY_VERSION, ID_MESSAGE_PACKET};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Read, Write};

/// Data bytes vanilla declares at most in the message of a reliable packet.
const MAX_DECLARED_DATA: usize = 1140;
/// Bytes of a message payload before its data: length, header, recipient and data length.
const MESSAGE_HEADER: usize = 32;

/// A message that its sender repeats until the recipient answers with an
/// [`AcknowledgementPacket`] holding the same nonce and sequence. Sent since Bedrock 1.26.70.
#[derive(Debug, Clone)]
pub struct ReliablePacket {
    pub recipient_id: u64,
    /// The same for every reliable packet of one sender.
    pub nonce: u64,
    /// Numbers a sender's reliable packets from 1; vanilla ignores 0.
    pub sequence: u64,
    /// Sender id in the header of the encapsulated message.
    pub sender_id: u64,
    pub message: MessagePacket,
}

impl NetherCodec for ReliablePacket {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_u64::<LittleEndian>(self.recipient_id)?;
        writer.write_u64::<LittleEndian>(self.nonce)?;
        writer.write_u64::<LittleEndian>(self.sequence)?;
        let message = Packets::Message(self.message.clone());
        let mut payload = write_payload(&message, self.sender_id, DISCOVERY_VERSION)?;
        // Vanilla declares at most 1140 data bytes here, in the data length and the payload
        // length, and still sends all of them. A plain message keeps the full data length, which
        // peers before 1.26.70 read exactly.
        let declared = self.message.data.len().min(MAX_DECLARED_DATA);
        payload[..2].copy_from_slice(&((MESSAGE_HEADER + declared) as u16).to_le_bytes());
        payload[MESSAGE_HEADER - 4..MESSAGE_HEADER]
            .copy_from_slice(&(declared as u32).to_le_bytes());
        writer.write_all(&payload)?;
        Ok(())
    }

    /// The encapsulated message is a whole payload with its own length and header.
    fn deserialize<R: Read>(reader: &mut R) -> Result<Self> {
        let recipient_id = reader.read_u64::<LittleEndian>()?;
        let nonce = reader.read_u64::<LittleEndian>()?;
        let sequence = reader.read_u64::<LittleEndian>()?;
        let mut payload = Vec::new();
        reader.read_to_end(&mut payload)?;
        let (header, mut body) = read_payload(&payload)?;
        if header.packet_id != ID_MESSAGE_PACKET {
            return Err(ProtocolError::Other(format!(
                "unexpected encapsulated packet ID: {}",
                header.packet_id
            )));
        }
        let message = MessagePacket::deserialize(&mut body)?;
        Ok(Self {
            recipient_id,
            nonce,
            sequence,
            sender_id: header.sender_id,
            message,
        })
    }

    fn size_hint(&self) -> usize {
        3 * std::mem::size_of::<u64>() + 2 + 18 + self.message.size_hint()
    }
}

/// Answers every [`ReliablePacket`], repeats included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcknowledgementPacket {
    /// The network id that sent the reliable packet.
    pub recipient_id: u64,
    pub nonce: u64,
    pub sequence: u64,
}

impl NetherCodec for AcknowledgementPacket {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        writer.write_u64::<LittleEndian>(self.recipient_id)?;
        writer.write_u64::<LittleEndian>(self.nonce)?;
        writer.write_u64::<LittleEndian>(self.sequence)?;
        Ok(())
    }

    fn deserialize<R: Read>(reader: &mut R) -> Result<Self> {
        Ok(Self {
            recipient_id: reader.read_u64::<LittleEndian>()?,
            nonce: reader.read_u64::<LittleEndian>()?,
            sequence: reader.read_u64::<LittleEndian>()?,
        })
    }

    fn size_hint(&self) -> usize {
        3 * std::mem::size_of::<u64>()
    }
}
