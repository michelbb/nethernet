use crate::error::{ProtocolError, Result};
use crate::protocol::codec::NetherCodec;
use crate::protocol::constants::MAX_BYTES;
use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Read, Write};

/// Data length vanilla declares at most; the full data still follows.
const MAX_DECLARED_DATA: usize = 1140;

/// A serialized signal addressed to one network id.
#[derive(Debug, Clone, Default)]
pub struct MessagePacket {
    pub recipient_id: u64,
    pub data: String,
}

impl MessagePacket {
    pub fn new(recipient_id: u64, data: String) -> Self {
        Self { recipient_id, data }
    }

    /// The length vanilla writes in front of a message: its 32 decrypted bytes before the data
    /// plus the declared data length.
    pub(super) fn declared_length(&self) -> usize {
        32 + self.data.len().min(MAX_DECLARED_DATA)
    }
}

impl NetherCodec for MessagePacket {
    fn serialize<W: Write>(&self, writer: &mut W) -> Result<()> {
        if self.data.len() > MAX_BYTES {
            return Err(ProtocolError::MessageSizeExceeded(self.data.len()));
        }
        writer.write_u64::<LittleEndian>(self.recipient_id)?;
        writer.write_u32::<LittleEndian>(self.data.len().min(MAX_DECLARED_DATA) as u32)?;
        writer.write_all(self.data.as_bytes())?;
        Ok(())
    }

    /// Like vanilla, ignores the declared data length and reads to the end of the payload.
    fn deserialize<R: Read>(reader: &mut R) -> Result<Self> {
        let recipient_id = reader.read_u64::<LittleEndian>()?;
        let _declared = reader.read_u32::<LittleEndian>()?;
        let mut data_bytes = Vec::new();
        reader
            .take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut data_bytes)?;
        if data_bytes.len() > MAX_BYTES {
            return Err(ProtocolError::MessageSizeExceeded(data_bytes.len()));
        }
        let data = String::from_utf8(data_bytes)
            .map_err(|e| ProtocolError::Other(format!("invalid UTF-8: {}", e)))?;
        Ok(Self { recipient_id, data })
    }

    fn size_hint(&self) -> usize {
        std::mem::size_of::<u64>() + std::mem::size_of::<u32>() + self.data.len()
    }
}
