#![cfg(test)]

use super::*;
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    Address, Bytes, BytesN, Env, String,
};

fn sha256(env: &Env, content_hash: &BytesN<32>, salt: &BytesN<32>) -> BytesN<32> {
    let mut preimage = Bytes::new(env);
    preimage.append(&Bytes::from_slice(env, &content_hash.to_array()));
    preimage.append(&Bytes::from_slice(env, &salt.to_array()));
    env.crypto().sha256(&preimage).to_bytes()
}

fn setup(env: &Env) -> FoldedLetterClient<'_> {
    let id = env.register_contract(None, FoldedLetter);
    FoldedLetterClient::new(env, &id)
}

#[test]
fn full_commit_reveal_flow() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);

    let creator = Address::generate(&env);
    let game_id = String::from_str(&env, "game-1");

    client.start_game(&creator, &game_id, &3, &0);
    assert_eq!(client.get_game(&game_id).committed_count, 0);

    // Deterministic per-segment drawing hash + salt (recomputed at reveal).
    let content_hash = |i: u32| BytesN::from_array(&env, &[(i as u8) + 1; 32]);
    let salt = |i: u32| BytesN::from_array(&env, &[(i as u8) + 100; 32]);

    // Seal three segments blind.
    for i in 0..3u32 {
        let player = Address::generate(&env);
        let commitment = sha256(&env, &content_hash(i), &salt(i));
        let seam = BytesN::from_array(&env, &[(i as u8) + 50; 32]);
        let idx = client.commit_segment(&player, &game_id, &commitment, &seam);
        assert_eq!(idx, i);
    }

    let game = client.get_game(&game_id);
    assert_eq!(game.committed_count, 3);
    assert_eq!(game.revealed_count, 0);

    // Now unfold each segment.
    let revealer = Address::generate(&env);
    for i in 0..3u32 {
        client.reveal_segment(&revealer, &game_id, &i, &content_hash(i), &salt(i));
        let seg = client.get_segment(&game_id, &i);
        assert!(seg.revealed);
        assert_eq!(seg.content_hash, content_hash(i));
    }
    assert_eq!(client.get_game(&game_id).revealed_count, 3);
}

#[test]
fn cannot_reveal_before_shut() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);
    let creator = Address::generate(&env);
    let game_id = String::from_str(&env, "g");

    client.start_game(&creator, &game_id, &3, &0);
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let salt = BytesN::from_array(&env, &[2u8; 32]);
    let commitment = sha256(&env, &content_hash, &salt);
    let seam = BytesN::from_array(&env, &[3u8; 32]);
    client.commit_segment(&creator, &game_id, &commitment, &seam);

    // Only 1 of 3 sealed — reveal must fail.
    let res = client.try_reveal_segment(&creator, &game_id, &0, &content_hash, &salt);
    assert_eq!(res, Err(Ok(Error::GameNotShut)));
}

#[test]
fn rejects_forged_reveal() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);
    let creator = Address::generate(&env);
    let game_id = String::from_str(&env, "g");

    client.start_game(&creator, &game_id, &1, &0);
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let salt = BytesN::from_array(&env, &[2u8; 32]);
    let commitment = sha256(&env, &content_hash, &salt);
    let seam = BytesN::from_array(&env, &[3u8; 32]);
    client.commit_segment(&creator, &game_id, &commitment, &seam);

    // Reveal with the WRONG salt — the recomputed hash won't match the seal.
    let wrong_salt = BytesN::from_array(&env, &[9u8; 32]);
    let res = client.try_reveal_segment(&creator, &game_id, &0, &content_hash, &wrong_salt);
    assert_eq!(res, Err(Ok(Error::InvalidReveal)));
}

#[test]
fn honours_time_lock() {
    let env = Env::default();
    env.mock_all_auths();
    let client = setup(&env);
    let creator = Address::generate(&env);
    let game_id = String::from_str(&env, "g");

    env.ledger().set_timestamp(1000);
    client.start_game(&creator, &game_id, &1, &5000); // unlock at t=5000
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let salt = BytesN::from_array(&env, &[2u8; 32]);
    let commitment = sha256(&env, &content_hash, &salt);
    let seam = BytesN::from_array(&env, &[3u8; 32]);
    client.commit_segment(&creator, &game_id, &commitment, &seam);

    let early = client.try_reveal_segment(&creator, &game_id, &0, &content_hash, &salt);
    assert_eq!(early, Err(Ok(Error::RevealTooEarly)));

    env.ledger().set_timestamp(6000);
    client.reveal_segment(&creator, &game_id, &0, &content_hash, &salt);
    assert!(client.get_segment(&game_id, &0).revealed);
}
