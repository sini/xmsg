//! Exact selector comparison shared by the session and executor boundaries.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mismatch {
    Generation,
    Turn,
}

pub fn matches(
    generation: u64,
    turn: Option<&str>,
    current_generation: u64,
    current_turn: Option<&str>,
) -> Result<(), Mismatch> {
    if generation != current_generation {
        return Err(Mismatch::Generation);
    }
    if turn.is_some() && turn != current_turn {
        return Err(Mismatch::Turn);
    }
    Ok(())
}
