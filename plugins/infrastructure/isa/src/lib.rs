mod decoder;
mod encoder;

pub use decoder::{DecodeError, decode_one};
pub use encoder::{
    RelocateError, emit_conditional_exit, emit_jcc_exit_x64, encode_indirect_call_target_x64,
    encode_indirect_call_target_x86, encode_indirect_jump_target_x64,
    encode_indirect_jump_target_x86, near_return_cleanup, relocate_block, validate_direct_call_x86,
};
