use iced_x86::{
    BlockEncoder, BlockEncoderOptions, Code, Decoder, DecoderOptions, Encoder, IcedError,
    Instruction, InstructionBlock, MemoryOperand, OpKind, Register,
};
use std::io;

#[derive(Debug)]
pub enum RelocateError {
    EmptyBlock,
    InvalidInstruction { address: u64 },
    Iced(IcedError),
}

pub fn relocate_block(
    bytes: &[u8],
    bitness: u32,
    source_ip: u64,
    destination_ip: u64,
) -> Result<Vec<u8>, RelocateError> {
    if bytes.is_empty() {
        return Err(RelocateError::EmptyBlock);
    }
    let mut decoder = Decoder::try_with_ip(bitness, bytes, source_ip, DecoderOptions::NONE)
        .map_err(RelocateError::Iced)?;
    let mut instructions = Vec::new();
    for instruction in decoder.iter() {
        if instruction.is_invalid() {
            return Err(RelocateError::InvalidInstruction {
                address: instruction.ip(),
            });
        }
        instructions.push(instruction);
    }
    let block = InstructionBlock::new(&instructions, destination_ip);
    let encoded = BlockEncoder::encode(bitness, block, BlockEncoderOptions::NONE)
        .map_err(RelocateError::Iced)?;
    Ok(encoded.code_buffer)
}

pub fn emit_jcc_exit_x64(
    original: &[u8],
    guest_ip: u64,
    cache_ip: u64,
    fallthrough: &[u8],
    taken: &[u8],
    code: &mut Vec<u8>,
) -> io::Result<()> {
    emit_conditional_exit(64, original, guest_ip, cache_ip, fallthrough, taken, code)
}

/// Keep the condition in native code so both exits see the guest's flags.
pub fn emit_conditional_exit(
    bitness: u32,
    original: &[u8],
    guest_ip: u64,
    cache_ip: u64,
    fallthrough: &[u8],
    taken: &[u8],
    code: &mut Vec<u8>,
) -> io::Result<()> {
    const NEAR_JCC_LEN: usize = 6;

    let mut branch = decode_exit(bitness, original, guest_ip)?;
    if !matches!(
        (bitness, branch.op0_kind()),
        (32, OpKind::NearBranch32) | (64, OpKind::NearBranch64)
    ) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a native-width conditional branch",
        ));
    }

    if branch.is_loop() || branch.is_loopcc() || branch.is_jcx_short() {
        // These opcodes only have a rel8 form. Preserve the address-size
        // prefix selecting CX/ECX/RCX and replace only the final displacement.
        let skip = i8::try_from(fallthrough.len())
            .map_err(|_| io::Error::other("conditional exit exceeds rel8 range"))?;
        code.extend_from_slice(&original[..original.len() - 1]);
        code.push(skip as u8);
        code.extend_from_slice(fallthrough);
        code.extend_from_slice(taken);
        return Ok(());
    }

    if !branch.is_jcc_short_or_near() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported conditional branch",
        ));
    }

    let taken_ip = cache_ip
        .checked_add(NEAR_JCC_LEN as u64)
        .and_then(|ip| ip.checked_add(fallthrough.len() as u64))
        .ok_or_else(|| io::Error::other("conditional exit address overflow"))?;

    branch.as_near_branch();
    let local_branch =
        Instruction::with_branch(branch.code(), taken_ip).map_err(io::Error::other)?;

    let mut encoder = Encoder::new(bitness);
    let length = encoder
        .encode(&local_branch, cache_ip)
        .map_err(io::Error::other)?;

    if length != NEAR_JCC_LEN {
        return Err(io::Error::other("unexpected near Jcc length"));
    }

    code.extend(encoder.take_buffer());
    code.extend_from_slice(fallthrough);
    code.extend_from_slice(taken);

    Ok(())
}

fn decode_exit(bitness: u32, original: &[u8], guest_ip: u64) -> io::Result<Instruction> {
    let mut decoder = Decoder::try_with_ip(bitness, original, guest_ip, DecoderOptions::NONE)
        .map_err(io::Error::other)?;
    let instruction = decoder.decode();
    if instruction.is_invalid() || decoder.can_decode() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected one exit instruction at {guest_ip:#x}"),
        ));
    }
    Ok(instruction)
}

/// RET pops the native return address first, then discards an unsigned byte count.
pub fn near_return_cleanup(bitness: u32, original: &[u8], guest_ip: u64) -> io::Result<u16> {
    let instruction = decode_exit(bitness, original, guest_ip)?;
    match (bitness, instruction.code()) {
        (32, Code::Retnd) | (64, Code::Retnq) => Ok(0),
        (32, Code::Retnd_imm16) | (64, Code::Retnq_imm16) => Ok(instruction.immediate16()),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported return width at {guest_ip:#x}"),
        )),
    }
}

pub fn validate_direct_call_x86(original: &[u8], guest_ip: u64) -> io::Result<()> {
    if decode_exit(32, original, guest_ip)?.code() != Code::Call_rel32_32 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("expected a 32-bit near call at {guest_ip:#x}"),
        ));
    }
    Ok(())
}

pub fn encode_indirect_call_target_x86(original: &[u8], guest_ip: u64) -> io::Result<Vec<u8>> {
    encode_near_indirect_target(32, original, guest_ip, Code::Call_rm32)
}

pub fn encode_indirect_jump_target_x86(original: &[u8], guest_ip: u64) -> io::Result<Vec<u8>> {
    encode_near_indirect_target(32, original, guest_ip, Code::Jmp_rm32)
}

pub fn encode_indirect_call_target_x64(original: &[u8], guest_ip: u64) -> io::Result<Vec<u8>> {
    encode_near_indirect_target(64, original, guest_ip, Code::Call_rm64)
}

pub fn encode_indirect_jump_target_x64(original: &[u8], guest_ip: u64) -> io::Result<Vec<u8>> {
    encode_near_indirect_target(64, original, guest_ip, Code::Jmp_rm64)
}

fn encode_near_indirect_target(
    bitness: u32,
    original: &[u8],
    guest_ip: u64,
    expected: Code,
) -> io::Result<Vec<u8>> {
    let instruction = decode_exit(bitness, original, guest_ip)?;
    if instruction.code() != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected {expected:?} at {guest_ip:#x}"),
        ));
    }

    let (mov, accumulator) = if bitness == 32 {
        (Code::Mov_r32_rm32, Register::EAX)
    } else {
        (Code::Mov_r64_rm64, Register::RAX)
    };
    let mut load = match instruction.op0_kind() {
        OpKind::Register => Instruction::with2(mov, accumulator, instruction.op0_register()),
        OpKind::Memory if instruction.is_ip_rel_memory_operand() => {
            let slot = MemoryOperand::with_displ(instruction.ip_rel_memory_address(), 8);
            Instruction::with2(Code::Mov_RAX_moffs64, Register::RAX, slot)
        }
        OpKind::Memory => {
            let operand = MemoryOperand::new(
                instruction.memory_base(),
                instruction.memory_index(),
                instruction.memory_index_scale(),
                instruction.memory_displacement64() as i64,
                instruction.memory_displ_size(),
                false,
                Register::None,
            );
            Instruction::with2(mov, accumulator, operand)
        }
        _ => return Err(io::Error::other("unsupported indirect branch operand")),
    }
    .map_err(io::Error::other)?;

    if instruction.op0_kind() == OpKind::Memory {
        load.set_segment_prefix(instruction.segment_prefix());
    }

    let mut encoder = Encoder::new(bitness);
    encoder.encode(&load, 0).map_err(io::Error::other)?;
    Ok(encoder.take_buffer())
}
