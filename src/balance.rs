/*! Zero-copy view and builder types for MoonBlokz balance block payloads.

View types (`*View`) borrow directly from the underlying block buffer.
The `NodeInfo` builder type contains an owned byte array for constructing
balance entries before adding them to a block.
*/

use crate::block::{read_u32_le, read_u64_le};
use moonblokz_crypto::PUBLIC_KEY_SIZE;

/// Size of a single balance entry (node info) in bytes: owner u32 ‖ balance u64 ‖
/// vote_count u32 ‖ public key (DEC-251): 48 / 112 / 64 per scheme.
pub const NODE_INFO_SIZE: usize = 16 + PUBLIC_KEY_SIZE;

/// Size of the balance payload header: nodeinfo_count(4) + max_node_id(4).
///
/// The count is a `u32` (DEC-222): a balance replay must not be split by a count
/// limit, and at large block-size tiers a block holds more than 65 535 entries.
/// Exported for the blockchain's FR50 `K_max`, the entry count that fits a
/// chain's `block_size_limit` (DEC-517).
pub const BALANCE_HEADER_SIZE: usize = 8;

/// Offset of `max_node_id` in the balance payload header, after the count.
pub(crate) const BALANCE_MAX_NODE_ID_OFFSET: usize = 4;

// =======================================================================
// View types
// =======================================================================

/// Structural byte length of a balance-block payload's content — fixed-stride
/// arithmetic over the declared entry count, with no reliance on where the
/// caller's slice happens to end.
///
/// Exists so a block read back from durable storage — which arrives zero-padded
/// to a fixed slot with no recorded length — can recover the exact byte sequence
/// that was originally signed (FR59). Returns `None` when the declared count
/// over-runs the buffer. Deliberately **not** a trailing-zero scan: a balance
/// entry's last real byte may legitimately be zero.
pub(crate) fn payload_content_len(payload: &[u8]) -> Option<usize> {
    if payload.len() < BALANCE_HEADER_SIZE {
        return None;
    }
    let count = read_u32_le(payload, 0) as usize;
    let len = BALANCE_HEADER_SIZE.checked_add(count.checked_mul(NODE_INFO_SIZE)?)?;
    if len > payload.len() {
        return None;
    }
    Some(len)
}

/// Zero-copy view over a balance block payload.
pub struct BalanceBlockPayloadView<'a> {
    data: &'a [u8],
}

impl<'a> BalanceBlockPayloadView<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Option<Self> {
        if data.len() < BALANCE_HEADER_SIZE {
            return None;
        }
        Some(Self { data })
    }

    /// Number of node-info entries.
    pub fn count(&self) -> u32 {
        read_u32_le(self.data, 0)
    }

    /// Highest node id known to the network at block creation time.
    pub fn max_node_id(&self) -> u32 {
        read_u32_le(self.data, BALANCE_MAX_NODE_ID_OFFSET)
    }

    /// Returns an iterator over the node-info entries.
    pub fn iter(&self) -> BalanceIterator<'a> {
        BalanceIterator {
            data: self.data,
            offset: BALANCE_HEADER_SIZE,
            remaining: self.count(),
        }
    }
}

/// Zero-copy iterator over balance entries.
pub struct BalanceIterator<'a> {
    data: &'a [u8],
    offset: usize,
    remaining: u32,
}

impl<'a> Iterator for BalanceIterator<'a> {
    type Item = NodeInfoView<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        if self.offset + NODE_INFO_SIZE > self.data.len() {
            return None;
        }
        let entry = NodeInfoView {
            data: &self.data[self.offset..self.offset + NODE_INFO_SIZE],
        };
        self.offset += NODE_INFO_SIZE;
        self.remaining -= 1;
        Some(entry)
    }
}

/// Zero-copy view of a single node-info balance entry (`NODE_INFO_SIZE` bytes).
pub struct NodeInfoView<'a> {
    data: &'a [u8],
}

impl<'a> NodeInfoView<'a> {
    pub fn owner(&self) -> u32 {
        read_u32_le(self.data, 0)
    }
    pub fn balance(&self) -> u64 {
        read_u64_le(self.data, 4)
    }
    pub fn vote_count(&self) -> u32 {
        read_u32_le(self.data, 12)
    }
    pub fn public_key(&self) -> &[u8] {
        &self.data[16..NODE_INFO_SIZE]
    }
}

// =======================================================================
// Builder types
// =======================================================================

/// Owned node-info balance entry for block construction (`NODE_INFO_SIZE` bytes).
pub struct NodeInfo {
    data: [u8; NODE_INFO_SIZE],
}

impl NodeInfo {
    /// Creates a node-info entry with all required fields.
    pub fn new(
        owner: u32,
        balance: u64,
        vote_count: u32,
        public_key: &[u8; PUBLIC_KEY_SIZE],
    ) -> Self {
        let mut data = [0u8; NODE_INFO_SIZE];
        data[0..4].copy_from_slice(&owner.to_le_bytes());
        data[4..12].copy_from_slice(&balance.to_le_bytes());
        data[12..16].copy_from_slice(&vote_count.to_le_bytes());
        data[16..NODE_INFO_SIZE].copy_from_slice(public_key);
        Self { data }
    }

    /// Returns the serialized entry bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns the owner node id.
    pub fn owner(&self) -> u32 {
        read_u32_le(&self.data, 0)
    }
}

// =======================================================================
// Tests
// =======================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{BlockBuilder, BlockHeader};
    use moonblokz_crypto::{Crypto, CryptoTrait, PRIVATE_KEY_SIZE};
    use moonblokz_crypto::{PUBLIC_KEY_SIZE, SIGNATURE_SIZE};

    fn test_crypto() -> Crypto {
        Crypto::new([1u8; PRIVATE_KEY_SIZE])
            .ok()
            .expect("test private key should be accepted")
    }

    fn sample_balance_header() -> BlockHeader {
        BlockHeader {
            version: 1,
            sequence: 0,
            creator: 0,
            mined_amount: 0,
            payload_type: 0,
            consumed_votes: 0,
            first_voted_node: 0,
            consumed_votes_from_first_voted_node: 0,
            previous_hash: [0; 32],
            signature: [0; SIGNATURE_SIZE],
        }
    }

    // -- View tests --

    #[test]
    fn balance_view_round_trip() {
        let pub_key = [0xBB; PUBLIC_KEY_SIZE];
        let ni = NodeInfo::new(5, 2000, 3, &pub_key);
        let mut builder = BlockBuilder::new().header(sample_balance_header());
        builder.add_node_info(&ni).unwrap();
        builder.set_max_node_id(100).unwrap();
        let block = builder.build_signed(&test_crypto()).unwrap();

        let bp = block.balances().unwrap();
        assert_eq!(bp.count(), 1);
        assert_eq!(bp.max_node_id(), 100);

        let view = bp.iter().next().unwrap();
        assert_eq!(view.owner(), 5);
        assert_eq!(view.balance(), 2000);
        assert_eq!(view.vote_count(), 3);
        assert_eq!(view.public_key(), &[0xBB; PUBLIC_KEY_SIZE]);
    }

    #[test]
    fn wrong_type_returns_none() {
        let header = BlockHeader {
            payload_type: 1,
            ..sample_balance_header()
        };
        let block = BlockBuilder::new()
            .header(header)
            .build_signed(&test_crypto())
            .unwrap();
        assert!(block.balances().is_none());
    }

    #[test]
    fn multiple_entries_iterate() {
        let pub_key = [0xBB; PUBLIC_KEY_SIZE];
        let ni1 = NodeInfo::new(1, 100, 0, &pub_key);
        let ni2 = NodeInfo::new(2, 200, 1, &pub_key);
        let mut builder = BlockBuilder::new().header(sample_balance_header());
        builder.add_node_info(&ni1).unwrap();
        builder.add_node_info(&ni2).unwrap();
        builder.set_max_node_id(50).unwrap();
        let block = builder.build_signed(&test_crypto()).unwrap();

        let bp = block.balances().unwrap();
        assert_eq!(bp.count(), 2);

        let mut iter = bp.iter();
        assert_eq!(iter.next().unwrap().balance(), 100);
        assert_eq!(iter.next().unwrap().balance(), 200);
        assert!(iter.next().is_none());
    }

    // -- Builder tests --

    #[test]
    fn node_info_builder_round_trip() {
        let pub_key = [0xBB; PUBLIC_KEY_SIZE];
        let ni = NodeInfo::new(5, 2000, 3, &pub_key);
        assert_eq!(ni.as_bytes().len(), NODE_INFO_SIZE);
        assert_eq!(ni.owner(), 5);

        let view = NodeInfoView {
            data: ni.as_bytes(),
        };
        assert_eq!(view.owner(), 5);
        assert_eq!(view.balance(), 2000);
        assert_eq!(view.vote_count(), 3);
        assert_eq!(view.public_key(), &[0xBB; PUBLIC_KEY_SIZE]);
    }

    #[test]
    fn empty_balance_block() {
        let mut bytes = [0u8; crate::HEADER_SIZE + BALANCE_HEADER_SIZE];
        bytes[0] = 1; // version
        bytes[13] = 2; // payload_type = balance
        let block = crate::block::Block::from_bytes(&bytes).unwrap();
        let bp = block.balances().unwrap();
        assert_eq!(bp.count(), 0);
        assert_eq!(bp.max_node_id(), 0);
        assert!(bp.iter().next().is_none());
    }
}
