//! Codec for direct messages between nodes, in the two versions of the packet protocol.

use futures::{AsyncRead, AsyncWrite};
use libp2p::request_response::{self, cbor::codec::Codec as CborCodec};
use libp2p::StreamProtocol;
use serde::{Deserialize, Serialize};
use std::io;

use super::behaviour::{SphinxPacket, SystemMessage};

/// CBOR with the packet as an array of numbers, about 1.9 bytes per packet byte.
pub const PACKET_PROTOCOL_V1: StreamProtocol = StreamProtocol::new("/nox/packet/1");
/// CBOR with the packet as a byte string.
pub const PACKET_PROTOCOL_V2: StreamProtocol = StreamProtocol::new("/nox/packet/2");

#[derive(Serialize, Deserialize)]
enum MessageV2 {
    Packet {
        id: String,
        #[serde(with = "byte_string")]
        data: Vec<u8>,
    },
    Other(SystemMessage),
}

impl From<SystemMessage> for MessageV2 {
    fn from(message: SystemMessage) -> Self {
        match message {
            SystemMessage::Packet(SphinxPacket { id, data }) => Self::Packet { id, data },
            other => Self::Other(other),
        }
    }
}

impl From<MessageV2> for SystemMessage {
    fn from(message: MessageV2) -> Self {
        match message {
            MessageV2::Packet { id, data } => Self::Packet(SphinxPacket { id, data }),
            MessageV2::Other(other) => other,
        }
    }
}

mod byte_string {
    use serde::de::{Error, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(data: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(data)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct Bytes;
        impl Visitor<'_> for Bytes {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte string")
            }

            fn visit_bytes<E: Error>(self, data: &[u8]) -> Result<Vec<u8>, E> {
                Ok(data.to_vec())
            }

            fn visit_byte_buf<E: Error>(self, data: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(data)
            }
        }
        deserializer.deserialize_byte_buf(Bytes)
    }
}

#[derive(Clone, Default)]
pub struct PacketCodec {
    v1: CborCodec<SystemMessage, SystemMessage>,
    v2: CborCodec<MessageV2, MessageV2>,
}

impl request_response::Codec for PacketCodec {
    type Protocol = StreamProtocol;
    type Request = SystemMessage;
    type Response = SystemMessage;

    async fn read_request<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<SystemMessage>
    where
        T: AsyncRead + Unpin + Send,
    {
        if *protocol == PACKET_PROTOCOL_V2 {
            Ok(self.v2.read_request(protocol, io).await?.into())
        } else {
            self.v1.read_request(protocol, io).await
        }
    }

    async fn read_response<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<SystemMessage>
    where
        T: AsyncRead + Unpin + Send,
    {
        if *protocol == PACKET_PROTOCOL_V2 {
            Ok(self.v2.read_response(protocol, io).await?.into())
        } else {
            self.v1.read_response(protocol, io).await
        }
    }

    async fn write_request<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        message: SystemMessage,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        if *protocol == PACKET_PROTOCOL_V2 {
            self.v2.write_request(protocol, io, message.into()).await
        } else {
            self.v1.write_request(protocol, io, message).await
        }
    }

    async fn write_response<T>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        message: SystemMessage,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        if *protocol == PACKET_PROTOCOL_V2 {
            self.v2.write_response(protocol, io, message.into()).await
        } else {
            self.v1.write_response(protocol, io, message).await
        }
    }
}
