mod net;
mod proto;

use anyhow::{Context, Result};
use clap::Parser;
use proto::{ClientMessage, ServerMessage, Snapshot};
use std::collections::HashMap;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "minions-bot", about = "Combat bot for minions-in-16k ELO grind")]
struct Args {
    /// Remote host:port
    #[arg(long)]
    remote: String,

    /// 32-hex instance-id (16 bytes)
    #[arg(long)]
    instance_id: String,

    /// Per-match access key
    #[arg(long)]
    key: String,

    /// Bot display name
    #[arg(long, default_value = "zerosolves")]
    name: String,

    /// Strip 16-byte prefix from inbound UDP datagrams
    #[arg(long, default_value_t = false)]
    strip_recv: bool,

    /// How many inbound frames to dump then exit (0 = run forever)
    #[arg(long, default_value_t = 0)]
    dump_frames: usize,

    /// Observe-only mode: no Input sends (for protocol capture)
    #[arg(long, default_value_t = false)]
    observe: bool,
}

// ── Game state ────────────────────────────────────────────────────────────────

struct GameState {
    /// Our player slot from Welcome (used for Roster name matching)
    my_player_id: Option<u8>,
    /// Our entity_id in PlayerUpdate frames, set by hint byte — may differ from my_player_id
    my_entity_id: Option<u8>,
    /// All known entity snapshots by entity slot id
    entities: HashMap<u8, Snapshot>,
    /// Current server tick
    server_tick: u64,
    /// Current aimed yaw (radians, -π..π)
    yaw: f32,
    /// Current aimed pitch (radians, -π/2..π/2)
    pitch: f32,
    /// Scan yaw delta per tick when no target
    scan_rate: f32,
    /// Our position (world meters)
    my_x: f32,
    my_y: f32,
    my_z: f32,
    /// True once we've received at least one non-zero position for ourselves
    have_positions: bool,
    // ── Lead targeting ─────────────────────────────────────────────────────────
    /// Previous entity positions for velocity estimation: entity_id → [x, y, z]
    entity_prev_pos: HashMap<u8, [f32; 3]>,
    /// Server tick at which entity_prev_pos were captured
    entity_prev_tick: HashMap<u8, u64>,
    /// Estimated entity velocities (m/s): entity_id → [vx, vy, vz]
    entity_vel: HashMap<u8, [f32; 3]>,
    // ── Health-weighted targeting ───────────────────────────────────────────────
    /// Roster health by player slot id (from ROSTER messages): id → health
    /// Kill reward = victim's current health, so prioritize high-health targets.
    roster_health: HashMap<u8, u8>,
    // ── Chase logic ────────────────────────────────────────────────────────────
    /// True when we should press FORWARD this tick (set by aim_step):
    /// approach high-health targets (health ≥ 40) that are farther than 12m.
    /// Prevents aimless wandering when no target and keeps us in range.
    should_approach: bool,
    // ── Dead reckoning ─────────────────────────────────────────────────────────
    /// Estimated current position (m). Starts at spawn position (from first PlayerUpdate
    /// with our entity). Updated each tick when FORWARD is pressed, using yaw + estimated
    /// speed (5 m/s). This is more accurate than stale my_x/my_z after movement.
    my_x_est: f32,
    my_z_est: f32,
}

impl GameState {
    fn new() -> Self {
        Self {
            my_player_id: None,
            my_entity_id: None,
            entities: HashMap::new(),
            server_tick: 0,
            yaw: 0.0,
            pitch: 0.0,
            // ~1 full rotation every 4 seconds at 64Hz
            scan_rate: std::f32::consts::TAU / (4.0 * 64.0),
            my_x: 0.0,
            my_y: 0.0,
            my_z: 0.0,
            have_positions: false,
            entity_prev_pos: HashMap::new(),
            entity_prev_tick: HashMap::new(),
            entity_vel: HashMap::new(),
            roster_health: HashMap::new(),
            should_approach: false,
            my_x_est: 0.0,
            my_z_est: 0.0,
        }
    }

    /// Update from a PlayerUpdate body (full bytes including 4-byte tag prefix)
    fn on_player_update(&mut self, body: &[u8]) {
        let (tick, snapshots, hint) = proto::parse_player_update(body);
        if tick > 0 {
            self.server_tick = tick;
        }
        // Always trust hint byte as our entity_id for PlayerUpdate tracking.
        // my_player_id (from Welcome) is our lobby slot and may differ from the
        // entity slot the game engine assigns us (hint byte is authoritative).
        if let Some(h) = hint {
            self.my_entity_id = Some(h);
        }

        // Replace entities each tick.
        // Self-ID for POSITION TRACKING: hint byte is authoritative; fall back to player_id.
        // Self-ID for TARGETING: use ONLY hint byte (not player_id fallback).
        //   Reason: NPCs share entity_id=0. If we're slot 0 (player_id=0), using player_id
        //   as eid would block targeting all NPCs. Instead, exclude by position proximity.
        self.entities.clear();
        for s in &snapshots {
            // For position update: match hint entity OR (no hint, match player_id).
            let is_me_for_pos = Some(s.id) == self.my_entity_id
                || (self.my_entity_id.is_none() && Some(s.id) == self.my_player_id);
            if is_me_for_pos {
                let [x, y, z] = s.pos;
                // Sanity-bound: garbage i16 misparse produces values in hundreds or thousands.
                // Observed valid spawns are within ±50 of origin; use ±100 to be safe.
                // Also reject underground positions (y < -5 is below map floor ~y=1.5).
                let sane = x.abs() < 100.0 && y > -5.0 && y < 100.0 && z.abs() < 100.0;
                if sane && (x != 0.0 || y != 0.0 || z != 0.0) {
                    self.my_x = x;
                    self.my_y = y;
                    self.my_z = z;
                    // Sync dead-reckoning estimate to authoritative spawn position.
                    // After this, DR updates when FORWARD is pressed.
                    self.my_x_est = x;
                    self.my_z_est = z;
                    self.have_positions = true;
                }
                // Only set entity_id from HINT byte (not player_id fallback).
                // Keeping my_entity_id=None when only player_id matched lets best_enemy()
                // use position-based self-exclusion and still target NPCs at id=0.
            }

            // ── Velocity estimation for lead targeting ──────────────────────────
            // Keep entity_prev_pos / entity_prev_tick across ticks (NOT cleared each update).
            // Velocity = Δpos / Δtime; cap at 20 m/s to reject teleports / respawn jumps.
            {
                let [x, y, z] = s.pos;
                let in_bounds = x.abs() < 100.0 && y > -5.0 && y < 100.0 && z.abs() < 100.0;
                let non_zero = x != 0.0 || y != 0.0 || z != 0.0;
                if in_bounds && non_zero && tick > 0 {
                    if let Some(&prev_tick) = self.entity_prev_tick.get(&s.id) {
                        if tick > prev_tick {
                            let dt = (tick - prev_tick) as f32 / 64.0;
                            if dt > 0.05 && dt < 10.0 {
                                if let Some(&[px, py, pz]) = self.entity_prev_pos.get(&s.id) {
                                    let vx = (x - px) / dt;
                                    let vy = (y - py) / dt;
                                    let vz = (z - pz) / dt;
                                    // Cap at 20 m/s to reject teleports and respawn jumps
                                    if vx * vx + vy * vy + vz * vz < 400.0 {
                                        self.entity_vel.insert(s.id, [vx, vy, vz]);
                                    } else {
                                        // Big jump: clear stale velocity (entity respawned)
                                        self.entity_vel.remove(&s.id);
                                    }
                                }
                            }
                        }
                    }
                    self.entity_prev_pos.insert(s.id, [x, y, z]);
                    self.entity_prev_tick.insert(s.id, tick);
                }
            }

            self.entities.insert(s.id, s.clone());
        }
    }

    /// Find the best targetable enemy using a health-weighted distance score.
    ///
    /// Kill reward = victim's current health (observed from GameOver standings).
    /// So a 81-health enemy is worth 81× more than a 1-health enemy.
    ///
    /// Score = roster_health / sqrt(dist). This balances kill reward against hit probability:
    /// farther targets have staleness-induced angular error, but even at 2× distance a
    /// 80-health target outscores a 1-health target at any distance in our arena (≤72m wide).
    ///
    /// Exclusion: hint-based entity_id (primary) OR position proximity < 0.5m (fallback).
    /// NPCs share entity_id=0 with slot-0 players, so position proximity catches self.
    /// Note: active=false does NOT mean dead — observed players with health>0 as active=false.
    fn best_enemy(&self) -> Option<&Snapshot> {
        let my_eid = self.my_entity_id;
        let mx = self.my_x;
        let my = self.my_y;
        let mz = self.my_z;
        // Use dead-reckoning estimate for distance scoring (better than stale spawn position)
        let mx_est = self.my_x_est;
        let mz_est = self.my_z_est;
        self.entities
            .values()
            .filter(|s| {
                let [x, y, z] = s.pos;
                // Skip entities at exact origin (unspawned/null slots)
                let non_origin = x != 0.0 || y != 0.0 || z != 0.0;
                // Skip garbage positions from misaligned NPC frame parsing
                let in_bounds = x.abs() < 100.0 && y > -5.0 && y < 100.0 && z.abs() < 100.0;
                // Exclude self: by hint entity_id (precise) OR by position proximity < 0.5m
                // Use authoritative spawn position (my_x/my_z) for self-exclusion (proximity check)
                let is_self = my_eid.map_or(false, |m| s.id == m)
                    || (self.have_positions && dist2(x - mx, y - my, z - mz) < 0.25);
                non_origin && in_bounds && !is_self
            })
            .max_by(|a, b| {
                let da = dist2(a.pos[0] - mx_est, a.pos[1] - my, a.pos[2] - mz_est).sqrt().max(1.0);
                let db = dist2(b.pos[0] - mx_est, b.pos[1] - my, b.pos[2] - mz_est).sqrt().max(1.0);
                // health defaults to 30 (approx base) when ROSTER not yet received
                let ha = self.roster_health.get(&a.id).copied().unwrap_or(30) as f32;
                let hb = self.roster_health.get(&b.id).copied().unwrap_or(30) as f32;
                // score = health / sqrt(dist); higher is better
                let sa = ha / da.sqrt();
                let sb = hb / db.sqrt();
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            })
    }

    /// Compute aimed yaw/pitch toward best enemy (health-weighted), or scan if no target.
    ///
    /// verified from disassembly formula (client::autopilot@0x23b98c6, forward = -Z in Bevy):
    ///   yaw   = atan2(-Δx, -Δz)   (NOT atan2(Δx,Δz) — that aims 180° backwards)
    ///   pitch = atan2(Δy, horiz)   (positive = look up; no negation)
    ///
    /// Lead targeting: entity positions in PlayerUpdate are from tick T_update. By input
    /// tick T_in (server_tick ≈ T_in), entity has moved for (T_in - T_update)/64 s.
    /// We predict: pos_predicted = pos_update + vel × dt_since_update.
    /// Weapon is HITSCAN (raycast_hulls) so no additional bullet travel time needed.
    fn aim_step(&mut self, input_tick: u64) -> (f32, f32) {
        // Extract target info to avoid borrow conflict with self.entity_vel / self.entity_prev_tick
        let target = self.best_enemy().map(|s| (s.id, s.pos));

        if let Some((eid, [ex, ey, ez])) = target {
            // Lead targeting: time since entity's position was captured in PlayerUpdate
            let dt_since_update = if let Some(&prev_tick) = self.entity_prev_tick.get(&eid) {
                // server_tick is updated from the most recent PlayerUpdate
                (self.server_tick.saturating_sub(prev_tick)) as f32 / 64.0
            } else {
                0.0_f32
            };

            let (tx, ty, tz) = if let Some(&[vx, _vy, vz]) = self.entity_vel.get(&eid) {
                // Lead prediction: extrapolate entity position forward by dt_since_update.
                // Cap at 4s so we partially compensate for ~28s PlayerUpdate intervals.
                //
                // KEY: vy is ZEROED. Stale vy from a jump (vy≈2 m/s) × 4s = 8m up → 38° pitch
                // error, causing "shooting at sky." Entities are ground-level most of the time.
                // Zero vy keeps pitch near 0 (correct for ground targets) regardless of staleness.
                let lead = dt_since_update.clamp(0.0, 4.0);
                let px = ex + vx * lead;
                let pz = ez + vz * lead; // vy=0, py stays at ey
                if px.abs() < 100.0 && ey > -5.0 && ey < 100.0 && pz.abs() < 100.0 {
                    (px, ey, pz)
                } else {
                    (ex, ey, ez)
                }
            } else {
                (ex, ey, ez)
            };

            // Use dead-reckoning position for target aim (more accurate than stale spawn)
            let dx = tx - self.my_x_est;
            let dy = ty - self.my_y;
            let dz = tz - self.my_z_est;
            let horiz = (dx * dx + dz * dz).sqrt().max(1e-4);
            // forward = -Z; yaw = atan2(-Δx, -Δz)
            self.yaw = (-dx).atan2(-dz);
            // pitch = atan2(Δy, horiz); positive = look up (no negation)
            self.pitch = dy.atan2(horiz).clamp(-1.5, 1.5);

            // Chase ANY visible target that is > 12m away — we want kills regardless of HP.
            // Kill reward = victim's current HP (boosts our HP + score). Even a 1-HP kill
            // is worth chasing: we need contact to land shots. Stop at 12m so we don't run past.
            let dist_horiz = dx * dx + dz * dz; // squared distance (avoid sqrt until needed)
            self.should_approach = dist_horiz > 144.0; // 12^2 = 144

            return (self.yaw, self.pitch);
        }

        // No target — walk toward map center using dead-reckoning position estimate.
        // Enemies cluster near center; walking there from spawn gets us into visibility range.
        // DR position (my_x_est/my_z_est) is initialized to spawn and updated each FORWARD tick.
        self.should_approach = false;
        if self.have_positions {
            let to_cx = -self.my_x_est; // delta from DR position toward (0,_,0)
            let to_cz = -self.my_z_est;
            let dist2_to_center = to_cx * to_cx + to_cz * to_cz;
            if dist2_to_center > 9.0 {
                // > 3 m from center: aim toward center and walk
                self.yaw = (-to_cx).atan2(-to_cz);
                self.pitch = 0.0;
                self.should_approach = true;
                return (self.yaw, self.pitch);
            }
        }
        // Near center or no known position — scan (spin yaw) AND drift in scan direction.
        // Moving while scanning covers a larger search area than standing still at center.
        // The drift + repeated death/respawn creates a wandering patrol over the map.
        self.yaw += self.scan_rate;
        // Normalize to (-π, π] to avoid drift
        let pi = std::f32::consts::PI;
        let tau = std::f32::consts::TAU;
        self.yaw = ((self.yaw + pi) % tau + tau) % tau - pi;
        let phase = (input_tick / 128) % 4;
        self.pitch = match phase {
            1 => 0.4,
            3 => -0.4,
            _ => 0.0,
        };
        // Walk forward in the current scan direction — explores beyond center circle
        self.should_approach = true;
        (self.yaw, self.pitch)
    }

    fn buttons(&self, input_tick: u64) -> u16 {
        use proto::buttons::*;
        // THE GAP: FIRE (bit 0x20) is EDGE-TRIGGERED in World::advance @64Hz
        // (295b2c3: test FIRE-now; 295b2cd: AND prev-tick FIRE; fires ONLY on a 0->1 rising
        // edge). Holding FIRE every tick = exactly ONE shot per life. PULSE it: on even ticks,
        // off on odd -> a rising edge every 2 ticks = 32 shots/s (max semi-auto). This flips us
        // from out-DPS'd to out-DPS'ing. (Even ticks also satisfy flamethrower tick&7; respawn
        // still triggers within 1 tick.)
        let mut b = if input_tick % 2 == 0 { FIRE } else { 0 };
        // FORWARD when aim_step says so (chase high-HP target in range, or center-walk when idle).
        // Center-walk gets us into the ~15-20m visibility radius where enemies cluster.
        // Against h≥225 opponents at center, standing at spawn = dying repeatedly with 0 contact.
        // Strafe LEFT/RIGHT always to remain a harder hitscan target even while moving forward.
        if self.should_approach {
            b |= FORWARD;
        }
        if (input_tick / 24) % 2 == 0 {
            b |= RIGHT;
        } else {
            b |= LEFT;
        }
        if input_tick % 96 < 6 {
            b |= JUMP;
        }
        b
    }
}

fn dist2(dx: f32, dy: f32, dz: f32) -> f32 {
    dx * dx + dy * dy + dz * dz
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

fn lerp_angle(a: f32, b: f32, t: f32) -> f32 {
    let mut diff = b - a;
    while diff > std::f32::consts::PI {
        diff -= std::f32::consts::TAU;
    }
    while diff < -std::f32::consts::PI {
        diff += std::f32::consts::TAU;
    }
    a + diff * t
}

// ── Main ──────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("minions_bot=info".parse()?)
                .add_directive("quinn=warn".parse()?)
                .add_directive("rustls=warn".parse()?),
        )
        .init();

    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    let args = Args::parse();

    let id_bytes = hex::decode(&args.instance_id)
        .context("instance-id must be 32 hex chars")?;
    anyhow::ensure!(id_bytes.len() == 16, "instance-id must be 16 bytes");
    let mut instance_id = [0u8; 16];
    instance_id.copy_from_slice(&id_bytes);

    info!(remote = %args.remote, name = %args.name, "connecting");

    let conn = net::connect(&args.remote, instance_id, args.strip_recv)
        .await
        .context("QUIC connect failed")?;
    info!("connected");

    let (mut send, mut recv) = conn.open_bi().await.context("open_bi failed")?;
    info!("bi stream open");

    let join_msg = ClientMessage::Join {
        channels: 11,
        name: args.name.clone(),
        key: Some(args.key.clone()),
        skin: 0,
    };
    send_frame(&mut send, &join_msg).await?;
    info!("sent Join");

    if args.observe {
        read_loop(&mut recv, args.dump_frames).await?;
    } else {
        combat_loop(&mut send, &mut recv, args.dump_frames).await?;
    }

    Ok(())
}

// ── Combat loop ───────────────────────────────────────────────────────────────

async fn combat_loop(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    max_frames: usize,
) -> Result<()> {
    let tick_period = std::time::Duration::from_micros(15_625); // 64 Hz
    let mut interval = tokio::time::interval(tick_period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut input_tick: u64 = 0;
    let mut frame_count = 0usize;
    let mut len_buf = [0u8; 4];
    let mut state = GameState::new();

    loop {
        tokio::select! {
            biased;

            read_res = recv.read_exact(&mut len_buf) => {
                match read_res {
                    Ok(()) => {}
                    Err(e) => {
                        info!("stream ended: {e}");
                        break;
                    }
                }
                let body_len = u32::from_le_bytes(len_buf) as usize;
                if body_len == 0 || body_len > 65536 {
                    warn!("bad body_len={body_len}");
                    break;
                }
                let mut body = vec![0u8; body_len];
                recv.read_exact(&mut body).await.context("reading body")?;
                frame_count += 1;

                // Fast-path: feed PlayerUpdate to state immediately
                if body.len() >= 4 {
                    let tag = u32::from_le_bytes(body[..4].try_into().unwrap());
                    if tag == 7 {
                        state.on_player_update(&body);
                    }
                }

                match proto::decode_server_message(&body) {
                    Ok(msg) => {
                        handle_server_msg(&msg, &mut state);
                        // Always log critical events; sample routine frames
                        let always_log = matches!(msg,
                            ServerMessage::GameOver(_)
                            | ServerMessage::Welcome { .. }
                            | ServerMessage::Reject { .. }
                            | ServerMessage::PlayerJoined { .. }
                            | ServerMessage::PlayerLeft { .. }
                        );
                        if always_log || frame_count <= 5 || frame_count % 64 == 0 {
                            log_server_msg(frame_count, &msg, &state);
                        }
                        // Always log kill Events regardless of frame count
                        if let ServerMessage::Events { tick, events } = &msg {
                            if !events.is_empty() {
                                info!("[{frame_count}] EVENTS tick={tick} kills={}", events.len());
                                for ev in events {
                                    info!("  kill: victim={} kind={}", ev.victim, ev.kind);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let tag = if body.len() >= 4 { u32::from_le_bytes(body[..4].try_into().unwrap()) } else { 0xFFFF };
                        warn!("[frame {frame_count}] decode_err tag={tag} len={} err={e}", body.len());
                    }
                }

                if max_frames > 0 && frame_count >= max_frames {
                    info!("dump_frames limit reached");
                    break;
                }
            }

            _ = interval.tick() => {
                let (yaw, pitch) = state.aim_step(input_tick);
                let buttons = state.buttons(input_tick);

                let input = ClientMessage::Input {
                    tick: input_tick,
                    buttons,
                    yaw,
                    pitch,
                };
                let frame = proto::encode_message(&input)?;
                if let Err(e) = send.write_all(&frame).await {
                    warn!("send failed: {e}");
                    break;
                }

                // Dead reckoning: update estimated position when pressing FORWARD.
                // Estimated speed = 5.0 m/s (Bevy default; rough estimate).
                // Forward vector in Bevy (forward = -Z): dir = (-sin(yaw), 0, -cos(yaw))
                if buttons & proto::buttons::FORWARD != 0 && state.have_positions {
                    const SPEED: f32 = 5.0; // m/s estimate
                    const DT: f32 = 1.0 / 64.0;
                    state.my_x_est += -yaw.sin() * SPEED * DT;
                    state.my_z_est += -yaw.cos() * SPEED * DT;
                    // Clamp to map bounds to prevent runaway estimates
                    state.my_x_est = state.my_x_est.clamp(-60.0, 60.0);
                    state.my_z_est = state.my_z_est.clamp(-60.0, 60.0);
                }

                if input_tick % 256 == 0 {
                    let my_pid = state.my_player_id;
                    let my_eid = state.my_entity_id;
                    let player_count = state.entities.len();
                    let enemy_count = state.entities.values().filter(|s| {
                        my_eid.map_or(true, |m| s.id != m)
                            && (s.pos[0] != 0.0 || s.pos[1] != 0.0 || s.pos[2] != 0.0)
                    }).count();
                    let best = state.best_enemy().map(|s| {
                        let h = state.roster_health.get(&s.id).copied().unwrap_or(0);
                        (s.id, h)
                    });
                    let has_target = best.is_some();
                    let target_info = best.map(|(id, h)| format!("eid={id} h={h}")).unwrap_or_else(|| "none".to_string());
                    info!(
                        "tick={input_tick} server_tick={} yaw={:.3} pitch={:.3} \
                         buttons={buttons:#010b} entities={player_count} enemies={enemy_count} \
                         target={has_target} best={target_info} pid={my_pid:?} eid={my_eid:?} \
                         spawn=({:.1},{:.1},{:.1}) est=({:.1},{:.1}) have_pos={}",
                        state.server_tick, yaw, pitch,
                        state.my_x, state.my_y, state.my_z,
                        state.my_x_est, state.my_z_est,
                        state.have_positions,
                    );
                }
                input_tick += 1;
            }
        }
    }

    info!("combat_loop done: {frame_count} frames, {input_tick} input ticks");
    Ok(())
}

fn handle_server_msg(msg: &ServerMessage, state: &mut GameState) {
    match msg {
        ServerMessage::Welcome { player_id, .. } => {
            state.my_player_id = Some(*player_id);
            info!("Welcome: my player_id={player_id}");
        }
        ServerMessage::Roster(entries) => {
            // Update health for all known players — used for health-weighted targeting
            for e in entries {
                state.roster_health.insert(e.id, e.health());
            }
        }
        ServerMessage::PlayerJoined { id, entry } => {
            state.roster_health.insert(*id, entry.health());
        }
        ServerMessage::GameOver(standings) => {
            info!("GameOver — match ended! {} standings", standings.len());
            for e in standings {
                info!("  standings: id={} name={:?} score_field={} alive={}", e.id, e.name, e.field3, e.alive());
            }
            // Reset entity tracking for next match
            state.entities.clear();
            state.have_positions = false;
            state.my_entity_id = None;
            state.my_x = 0.0;
            state.my_y = 0.0;
            state.my_z = 0.0;
            // Reset velocity/health/chase/DR tracking (new game = new spawn and state)
            state.entity_prev_pos.clear();
            state.entity_prev_tick.clear();
            state.entity_vel.clear();
            state.roster_health.clear();
            state.should_approach = false;
            state.my_x_est = 0.0;
            state.my_z_est = 0.0;
        }
        ServerMessage::PlayerUpdate { tick, .. } => {
            state.server_tick = *tick;
        }
        _ => {}
    }
}

fn log_server_msg(frame: usize, msg: &ServerMessage, state: &GameState) {
    match msg {
        ServerMessage::Welcome { player_id, extra } => {
            info!("[{frame}] WELCOME player_id={player_id} extra={extra}");
        }
        ServerMessage::Reject { reason } => {
            warn!("[{frame}] REJECTED: {reason}");
        }
        ServerMessage::Roster(entries) => {
            info!("[{frame}] ROSTER: {} players", entries.len());
            for e in entries {
                info!("  id={} name={:?} health={} alive={}", e.id, e.name, e.health(), e.alive());
            }
        }
        ServerMessage::Events { tick, events } => {
            if !events.is_empty() {
                info!("[{frame}] EVENTS tick={tick} count={}", events.len());
            }
        }
        ServerMessage::PlayerUpdate { tick, raw } => {
            let (_, snapshots, hint) = proto::parse_player_update(&{
                let mut b = vec![7u8, 0, 0, 0];
                b.extend_from_slice(&tick.to_le_bytes());
                b.extend_from_slice(raw);
                b
            });
            let my_eid = state.my_entity_id;
            let targetable = snapshots.iter().filter(|s| {
                my_eid.map_or(true, |m| s.id != m)
                    && (s.pos[0] != 0.0 || s.pos[1] != 0.0 || s.pos[2] != 0.0)
            }).count();
            info!("[{frame}] PLAYERUPDATE tick={tick} entities={} hint={hint:?} eid={my_eid:?} targets={targetable}", snapshots.len());
            for s in &snapshots {
                let is_me = my_eid.map_or(false, |m| s.id == m);
                info!("  eid={} active={} pos=({:.0},{:.0},{:.0}) {}",
                    s.id, s.active, s.pos[0], s.pos[1], s.pos[2],
                    if is_me { "<- ME" } else { "" }
                );
            }
        }
        ServerMessage::PlayerJoined { id, entry } => {
            info!("[{frame}] PLAYER_JOINED id={id} name={:?}", entry.name);
        }
        ServerMessage::PlayerLeft { id } => {
            info!("[{frame}] PLAYER_LEFT id={id}");
        }
        ServerMessage::GameOver(standings) => {
            info!("[{frame}] GAME_OVER {} standings", standings.len());
            for e in standings {
                info!("  final: id={} name={:?} score={} alive={}", e.id, e.name, e.field3, e.alive());
            }
        }
    }
}

// ── Observe-only loop ─────────────────────────────────────────────────────────

async fn read_loop(recv: &mut quinn::RecvStream, max_frames: usize) -> Result<()> {
    let mut frame_count = 0usize;
    let mut state = GameState::new();

    loop {
        let mut len_buf = [0u8; 4];
        match recv.read_exact(&mut len_buf).await {
            Ok(()) => {}
            Err(e) => {
                info!("stream ended: {e}");
                break;
            }
        }
        let body_len = u32::from_le_bytes(len_buf) as usize;
        if body_len == 0 || body_len > 65536 {
            warn!("bad body_len={body_len}");
            break;
        }
        let mut body = vec![0u8; body_len];
        recv.read_exact(&mut body).await.context("reading body")?;
        frame_count += 1;

        let tag = if body.len() >= 4 {
            u32::from_le_bytes(body[..4].try_into().unwrap())
        } else {
            0xFFFF
        };

        println!("[frame {frame_count}] body_len={body_len} tag={tag} hex={}", hex::encode(&body[..body.len().min(64)]));

        match proto::decode_server_message(&body) {
            Ok(msg) => {
                log_server_msg(frame_count, &msg, &state);
                handle_server_msg(&msg, &mut state);
            }
            Err(e) => {
                println!("[frame {frame_count}] decode_err tag={tag} len={body_len} err={e}");
                analyze_raw(&body);
            }
        }

        if max_frames > 0 && frame_count >= max_frames {
            info!("dump limit reached");
            break;
        }
    }
    Ok(())
}

async fn send_frame(send: &mut quinn::SendStream, msg: &ClientMessage) -> Result<()> {
    let frame = proto::encode_message(msg)?;
    info!("send {:?}", msg);
    send.write_all(&frame).await.context("send_frame")?;
    Ok(())
}

fn analyze_raw(body: &[u8]) {
    if body.len() < 4 { return; }
    let tag = u32::from_le_bytes(body[..4].try_into().unwrap());
    println!("  [raw] tag={tag} total={}", body.len());
    for (i, chunk) in body[4..].chunks(8).enumerate() {
        if chunk.len() == 8 {
            let u = u64::from_le_bytes(chunk.try_into().unwrap());
            let fa = f32::from_le_bytes(chunk[..4].try_into().unwrap());
            let fb = f32::from_le_bytes(chunk[4..].try_into().unwrap());
            println!("  +{:3}: {:20} f32=[{:12.4},{:12.4}] {:?}", i*8+4, u, fa, fb, chunk);
        } else {
            println!("  tail: {:?}", chunk);
        }
    }
}
