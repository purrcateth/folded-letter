#![no_std]

//! The Folded Letter — an encrypted "exquisite corpse" game on Stellar.
//!
//! A letter is folded into segments (head / torso / legs / …). Each player
//! draws one segment seeing only a faint *seam* of the previous one, then
//! SEALS it on-chain as a cryptographic commitment — sha256(content_hash ||
//! salt). The drawing itself stays hidden (encrypted) and unchangeable until
//! every segment is sealed (the letter is "shut") and any time-lock passes.
//! Then players REVEAL: the contract recomputes the hash and verifies it
//! against the seal, so nobody can peek early or swap their drawing afterwards.

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, symbol_short, Address, Bytes, BytesN,
    Env, String,
};

// ---------- Data types ----------

/// A folded letter in progress: a sequential exquisite corpse.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GameRecord {
    pub creator: Address,
    pub segment_count: u32,   // total segments (head/torso/legs = 3)
    pub committed_count: u32, // segments sealed so far (also the next index)
    pub revealed_count: u32,  // segments unfolded so far
    pub reveal_at: u64,       // unix time-lock; 0 = unfold as soon as it's shut
    pub created_at: u64,
}

/// One sealed segment. `commitment` binds + hides the drawing; `seam_hash`
/// commits to the public connector strip the next player draws from.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Segment {
    pub index: u32,
    pub player: Address,
    pub commitment: BytesN<32>, // sha256(content_hash || salt) — binding + hiding
    pub seam_hash: BytesN<32>,  // hash of the public seam strip (minimal disclosure)
    pub committed_at: u64,
    pub revealed: bool,
    pub content_hash: BytesN<32>, // the real drawing hash; zero until revealed
}

#[contracttype]
#[derive(Clone)]
pub enum DataKey {
    Game(String),            // game id -> GameRecord
    Segment(String, u32),    // (game id, index) -> Segment
}

// ---------- Errors ----------

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    InvalidCount = 1,            // segment_count must be 1..=MAX_SEGMENTS
    GameAlreadyExists = 2,
    GameNotFound = 3,
    GameFull = 4,               // every segment already sealed
    GameNotShut = 5,            // cannot reveal until all segments are sealed
    SegmentNotFound = 6,
    SegmentAlreadyRevealed = 7,
    RevealTooEarly = 8,         // time-lock has not elapsed
    InvalidReveal = 9,          // preimage does not match the seal
}

// ---------- Contract ----------

#[contract]
pub struct FoldedLetter;

const MAX_SEGMENTS: u32 = 8;

#[contractimpl]
impl FoldedLetter {
    /// Open a new folded letter. Anyone can start one; the creator signs.
    pub fn start_game(
        env: Env,
        creator: Address,
        game_id: String,
        segment_count: u32,
        reveal_at: u64,
    ) -> Result<(), Error> {
        creator.require_auth();

        if segment_count == 0 || segment_count > MAX_SEGMENTS {
            return Err(Error::InvalidCount);
        }

        let key = DataKey::Game(game_id.clone());
        if env.storage().persistent().has(&key) {
            return Err(Error::GameAlreadyExists);
        }

        let record = GameRecord {
            creator: creator.clone(),
            segment_count,
            committed_count: 0,
            revealed_count: 0,
            reveal_at,
            created_at: env.ledger().timestamp(),
        };

        env.storage().persistent().set(&key, &record);
        env.storage().persistent().extend_ttl(&key, 100, 518400);

        env.events().publish(
            (symbol_short!("game"), symbol_short!("start")),
            (creator, game_id, segment_count),
        );

        Ok(())
    }

    /// Seal the next segment blind. `commitment` = sha256(content_hash || salt)
    /// hides the drawing; `seam_hash` commits to the public connector strip the
    /// next player will draw from. Segments seal in order — returns the index
    /// that was just sealed.
    pub fn commit_segment(
        env: Env,
        player: Address,
        game_id: String,
        commitment: BytesN<32>,
        seam_hash: BytesN<32>,
    ) -> Result<u32, Error> {
        player.require_auth();

        let game_key = DataKey::Game(game_id.clone());
        let mut game: GameRecord = env
            .storage()
            .persistent()
            .get(&game_key)
            .ok_or(Error::GameNotFound)?;

        if game.committed_count >= game.segment_count {
            return Err(Error::GameFull);
        }

        let index = game.committed_count; // sequential play enforces order
        let segment = Segment {
            index,
            player: player.clone(),
            commitment,
            seam_hash,
            committed_at: env.ledger().timestamp(),
            revealed: false,
            content_hash: BytesN::from_array(&env, &[0u8; 32]),
        };

        let seg_key = DataKey::Segment(game_id.clone(), index);
        env.storage().persistent().set(&seg_key, &segment);
        env.storage().persistent().extend_ttl(&seg_key, 100, 518400);

        game.committed_count += 1;
        env.storage().persistent().set(&game_key, &game);
        env.storage().persistent().extend_ttl(&game_key, 100, 518400);

        env.events().publish(
            (symbol_short!("game"), symbol_short!("commit")),
            (player, game_id, index),
        );

        Ok(index)
    }

    /// Unfold a segment: reveal `content_hash` and `salt`. The contract
    /// recomputes sha256(content_hash || salt) and checks it against the seal.
    /// Only allowed once every segment is sealed and the time-lock elapsed.
    pub fn reveal_segment(
        env: Env,
        player: Address,
        game_id: String,
        index: u32,
        content_hash: BytesN<32>,
        salt: BytesN<32>,
    ) -> Result<(), Error> {
        player.require_auth();

        let game_key = DataKey::Game(game_id.clone());
        let mut game: GameRecord = env
            .storage()
            .persistent()
            .get(&game_key)
            .ok_or(Error::GameNotFound)?;

        if game.committed_count < game.segment_count {
            return Err(Error::GameNotShut);
        }

        if game.reveal_at != 0 && env.ledger().timestamp() < game.reveal_at {
            return Err(Error::RevealTooEarly);
        }

        let seg_key = DataKey::Segment(game_id.clone(), index);
        let mut segment: Segment = env
            .storage()
            .persistent()
            .get(&seg_key)
            .ok_or(Error::SegmentNotFound)?;

        if segment.revealed {
            return Err(Error::SegmentAlreadyRevealed);
        }

        // Recompute the commitment from the revealed preimage.
        let mut preimage = Bytes::new(&env);
        preimage.append(&Bytes::from_slice(&env, &content_hash.to_array()));
        preimage.append(&Bytes::from_slice(&env, &salt.to_array()));
        let computed = env.crypto().sha256(&preimage).to_bytes();

        if computed != segment.commitment {
            return Err(Error::InvalidReveal);
        }

        segment.revealed = true;
        segment.content_hash = content_hash;
        env.storage().persistent().set(&seg_key, &segment);
        env.storage().persistent().extend_ttl(&seg_key, 100, 518400);

        game.revealed_count += 1;
        env.storage().persistent().set(&game_key, &game);
        env.storage().persistent().extend_ttl(&game_key, 100, 518400);

        env.events().publish(
            (symbol_short!("game"), symbol_short!("reveal")),
            (player, game_id, index),
        );

        Ok(())
    }

    // ---------- Read functions ----------

    pub fn get_game(env: Env, game_id: String) -> Result<GameRecord, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Game(game_id))
            .ok_or(Error::GameNotFound)
    }

    pub fn get_segment(env: Env, game_id: String, index: u32) -> Result<Segment, Error> {
        env.storage()
            .persistent()
            .get(&DataKey::Segment(game_id, index))
            .ok_or(Error::SegmentNotFound)
    }
}

#[cfg(test)]
mod test;
