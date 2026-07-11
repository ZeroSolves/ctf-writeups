/// Protocol definitions for minions-in-16k
/// Reversed from client_linux binary (symbols intact, no DWARF)
///
/// Wire format: QUIC reliable stream, [u32 LE body_len][bincode body]
/// bincode 1.3 defaults: fixint, little-endian, u32 enum tags, u64 seq/string lengths

use serde::{Deserialize, Serialize};

// ── Client → Server ──────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum ClientMessage {
    /// tag 0: Join handshake — first message after connect
    Join {
        channels: u16,
        name: String,
        key: Option<String>,
        skin: u8,
    },
    /// tag 1: per-tick player input
    Input {
        tick: u64,
        buttons: u16,
        yaw: f32,
        pitch: f32,
    },
    /// tag 2: unit — Quit
    Quit,
}

// ── Server → Client ──────────────────────────────────────────────────────────

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum ServerMessage {
    /// tag 0: roster / player list
    Roster(Vec<RosterEntry>),

    /// tag 1: game over / standings — binary shows same Vec deserializer as tag=0 (Roster)
    /// The "standings" field is the same RosterEntry layout (health/score in field3).
    GameOver(Vec<RosterEntry>),

    /// tag 2: CONFIRMED — server assigns our player id
    Welcome { player_id: u8, extra: u16 },

    /// tag 3: server rejected Join
    Reject { reason: String },

    /// tag 4: new player arrived
    PlayerJoined { id: u8, entry: RosterEntry },

    /// tag 5: player left
    PlayerLeft { id: u8 },

    /// tag 6: game events
    Events {
        tick: u64,
        events: Vec<GameEvent>,
    },

    /// tag 7: entity/player state batch — NOT decoded by bincode; see parse_player_update()
    /// Raw body stored after the 8-byte tick prefix.
    PlayerUpdate {
        tick: u64,
        /// Everything after the tick u64: count(u64) + entries + optional trailing byte
        raw: Vec<u8>,
    },
}

// ── Supporting types ──────────────────────────────────────────────────────────

/// Roster entry — CONFIRMED layout (7 serde fields):
///   id(u8), name(String), field3(u32), f4(u8), f5(u8), f6(u8), f7(u8)
/// field3 byte[1] = health; f7 = 1 means alive.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct RosterEntry {
    pub id: u8,
    pub name: String,
    pub field3: u32,
    pub field4: u8,
    pub field5: u8,
    pub field6: u8,
    pub field7: u8, // 1 = alive
}

impl RosterEntry {
    pub fn health(&self) -> u8 {
        ((self.field3 >> 8) & 0xFF) as u8
    }
    pub fn alive(&self) -> bool {
        self.field7 == 1
    }
}

/// Decoded entity snapshot from a PlayerUpdate (tag=7) frame.
///
/// Wire layout per entry — 9 bytes (confirmed by log: pos x=-51,y=-30,z=-7988 at body[20+]):
///   entity_id: u8  @+0
///   unk:       u8  @+1   (flags / type byte, usually 0)
///   x:         i16 @+2   (world X in game units; axis from observation)
///   y:         i16 @+4   (world Y — vertical in Quake-like engines)
///   z:         i16 @+6   (world Z)
///   alive:     u8  @+8   (1=active/spawned)
///
/// Optional single trailing byte after all entries = hint for our entity_id.
/// Self-identification: look for hint byte OR match entity_id to my_player_id.
#[derive(Clone, Debug)]
pub struct Snapshot {
    /// Entity slot id (0-N)
    pub id: u8,
    /// World position in game units: [x, y, z]
    pub pos: [f32; 3],
    pub active: bool,
}

/// Parse a tag=7 body (full bytes including the 4-byte tag=7 prefix).
/// Returns (tick, snapshots, None) — no hint byte exists (verified from disassembly).
///
/// verified from disassembly wire format (protocol::decode@0x25123b0, deserializer@0x237bd30):
///   [u32 LE tag=7][u64 LE tick][u64 LE count][count × 30-byte Snapshot]
///   Snapshot: victim(u32@+0), id(u8@+4), pos([i32;3]@+5), dir([i32;3]@+17), active(u8@+29)
///   pos/dir are i32 16.16 fixed-point → divide by 65536.0 to get world meters.
///   count ≤ 8 (world is [Option<Player>;8]). There is NO trailing hint byte.
pub fn parse_player_update(body: &[u8]) -> (u64, Vec<Snapshot>, Option<u8>) {
    if body.len() < 20 {
        return (0, vec![], None);
    }
    let tick = u64::from_le_bytes(body[4..12].try_into().unwrap_or([0; 8]));
    let count = u64::from_le_bytes(body[12..20].try_into().unwrap_or([0; 8])) as usize;
    let count = count.min(8); // world has at most 8 player slots

    if count == 0 {
        return (tick, vec![], None);
    }

    // 16.16 fixed-point i32 → f32 meters
    let fp = |b: &[u8]| i32::from_le_bytes(b.try_into().unwrap()) as f32 / 65536.0;

    let mut entities = Vec::with_capacity(count);
    let mut o = 20usize;
    for _ in 0..count {
        if o + 30 > body.len() {
            break; // truncated frame
        }
        // Offsets: victim(4B) id(1B) pos(12B) dir(12B) active(1B) = 30B
        entities.push(Snapshot {
            id: body[o + 4],
            pos: [fp(&body[o + 5..o + 9]), fp(&body[o + 9..o + 13]), fp(&body[o + 13..o + 17])],
            active: body[o + 29] != 0,
        });
        o += 30;
    }

    (tick, entities, None) // No hint byte — self-ID via Welcome.player_id
}

/// GameEvent — wire format unknown; using simple 2-field fallback.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GameEvent {
    pub victim: u8,
    pub kind: u8,
}

// ── Button flags (u16) — speculative (Quake-style) ───────────────────────────

pub mod buttons {
    pub const FORWARD: u16 = 1 << 0;
    pub const BACK: u16 = 1 << 1;
    pub const LEFT: u16 = 1 << 2;
    pub const RIGHT: u16 = 1 << 3;
    pub const JUMP: u16 = 1 << 4;
    pub const FIRE: u16 = 1 << 5;
    pub const USE: u16 = 1 << 6;
}

// ── Framing ───────────────────────────────────────────────────────────────────

/// Encode a ClientMessage into the wire frame: [u32 LE body_len][bincode body]
pub fn encode_message(msg: &ClientMessage) -> anyhow::Result<Vec<u8>> {
    let body = bincode::serialize(msg)?;
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decode a ServerMessage from a body slice (after stripping the 4-byte length prefix).
/// Tag 7 (PlayerUpdate) and tag 6 (Events) are handled manually to avoid bincode failures.
pub fn decode_server_message(body: &[u8]) -> anyhow::Result<ServerMessage> {
    if body.len() < 4 {
        anyhow::bail!("body too short: {} bytes", body.len());
    }
    let tag = u32::from_le_bytes(body[..4].try_into().unwrap());

    match tag {
        7 => {
            // Manual decode — bincode would choke on trailing entity-id byte or wrong struct size
            if body.len() < 12 {
                anyhow::bail!("tag7 body too short");
            }
            let tick = u64::from_le_bytes(body[4..12].try_into().unwrap());
            let raw = body[12..].to_vec();
            Ok(ServerMessage::PlayerUpdate { tick, raw })
        }
        6 => {
            // Events — try standard decode, fallback to empty event list
            match bincode::deserialize::<ServerMessage>(body) {
                Ok(msg) => Ok(msg),
                Err(_) => {
                    let tick = if body.len() >= 12 {
                        u64::from_le_bytes(body[4..12].try_into().unwrap())
                    } else {
                        0
                    };
                    Ok(ServerMessage::Events { tick, events: vec![] })
                }
            }
        }
        _ => {
            let msg = bincode::deserialize(body)?;
            Ok(msg)
        }
    }
}
