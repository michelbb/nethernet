use super::MessagePacket;
use super::packet::{Packets, read_payload, write_payload};
use crate::error::{ProtocolError, Result};
use crate::protocol::codec::NetherCodec;
use crate::protocol::constants::{DISCOVERY_VERSION, ID_MESSAGE_PACKET};
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Read, Write};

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
        writer.write_all(&write_payload(&message, self.sender_id, DISCOVERY_VERSION)?)?;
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
