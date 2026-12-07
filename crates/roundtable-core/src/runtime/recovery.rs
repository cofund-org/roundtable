//! Local saved-fact recovery uses the shared retained sequence. Its hosts must
//! never execute commands or recreate private continuations from stored rows.
pub use super::stages::{
    Current, Dispatch, Host, Next, Refusal, Sequence as Recovery, Stage, TaskPoll,
};

#[cfg(test)]
mod tests;
